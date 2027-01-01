#!/usr/bin/env python3
"""Explicit temporary TLS reverse proxy; never changes the ARES stand or firewall."""
import argparse
from contextlib import contextmanager
import http.client
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

DEFAULT_IMAGE = "nginx:1.30.9-alpine-slim"
TEMPLATE = Path(__file__).with_suffix(".nginx.conf")
BACKEND = 8765
LABEL = "com.ares.dashboard.https.session"
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
CONTAINER_ID = re.compile(r"[0-9a-f]{64}\Z")
IMAGE_TAG = re.compile(r"nginx:[0-9]+\.[0-9]+\.[0-9]+-alpine(?:-slim)?\Z")
FINGERPRINT = re.compile(r"(?:[0-9A-F]{2}:){31}[0-9A-F]{2}\Z")
PROXY_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "ALL_PROXY", "NO_PROXY")


class LaunchError(ValueError):
    """Closed operator-safe reason, never command stderr, URL token or key."""


def ipv4(value):
    try:
        addr = ipaddress.IPv4Address(value)
    except ValueError:
        raise argparse.ArgumentTypeError("use a literal IPv4 address") from None
    if (str(addr) != value or addr.is_loopback or addr.is_link_local or addr.is_multicast
            or addr.is_unspecified or int(addr) >> 24 == 0 or int(addr) >> 28 == 15):
        raise argparse.ArgumentTypeError("use an explicit non-loopback unicast IPv4 address")
    return str(addr)


def port(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{3,4}", value) or not 1024 <= int(value) <= 65535 or int(value) == BACKEND:
        raise argparse.ArgumentTypeError("use a separate unprivileged port (1024–65535, not 8765)")
    return int(value)


def image_tag(value):
    if not (IMAGE_TAG.fullmatch(value) or IMAGE_ID.fullmatch(value)):
        raise argparse.ArgumentTypeError("use an exact official nginx version tag or approved local image ID")
    return value


def options(argv):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("public_ip", type=ipv4, help="exact client-facing IPv4")
    p.add_argument("bind_ip", type=ipv4, help="exact IPv4 assigned to this Linux host (may differ under NAT)")
    p.add_argument("--port", type=port, default=8443)
    p.add_argument("--image", type=image_tag, default=DEFAULT_IMAGE,
                   help="already installed official image version or approved local ID; never pulled")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--self-signed", action="store_true", help="generate a 2-day IP-SAN certificate; client must verify fingerprint and explicitly trust it")
    g.add_argument("--cert-dir", type=Path, help="absolute, owner-private directory with server.crt and server.key; no symlinks")
    return p.parse_args(argv)


def call(args, *, reason, timeout=15, data=None):
    try:
        result = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise LaunchError(reason) from None
    if result.returncode:
        raise LaunchError(reason)
    return result.stdout


def docker_text(args, reason):
    try:
        return call(["docker", *args], reason=reason).decode("ascii").strip()
    except UnicodeError:
        raise LaunchError(reason) from None


def local_image(tag):
    if sys.platform != "linux" or any(os.environ.get(k) for k in ("DOCKER_HOST", "DOCKER_CONTEXT")):
        raise LaunchError("proxy.local_linux_docker_required")
    context = docker_text(["context", "show"], "proxy.docker_context_unavailable")
    if not context or context.startswith("-"):
        raise LaunchError("proxy.docker_context_unavailable")
    endpoint = docker_text(["context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}"], "proxy.docker_context_unavailable")
    if not endpoint.startswith("unix:///"):
        raise LaunchError("proxy.local_linux_docker_required")
    if docker_text(["info", "--format", "{{.OSType}}"], "proxy.docker_unavailable") != "linux":
        raise LaunchError("proxy.local_linux_docker_required")
    os_name = docker_text(["info", "--format", "{{.OperatingSystem}}"], "proxy.docker_unavailable")
    security = docker_text(["info", "--format", "{{json .SecurityOptions}}"], "proxy.docker_unavailable")
    if "desktop" in os_name.lower() or "rootless" in security.lower() or "name=userns" in security.lower():
        raise LaunchError("proxy.native_linux_docker_required")
    image = docker_text(["image", "inspect", tag, "--format", "{{.Id}}"], "proxy.approved_local_image_missing")
    if not IMAGE_ID.fullmatch(image) or (IMAGE_ID.fullmatch(tag) and image != tag):
        raise LaunchError("proxy.image_identity_invalid")
    return image


def backend_ready():
    """Only confirm the real loopback route denies a tokenless read; no metadata requested."""
    conn = http.client.HTTPConnection("127.0.0.1", BACKEND, timeout=3)
    try:
        conn.request("GET", "/api/snapshot")
        response = conn.getresponse()
        data = response.read(1025)
        if response.status != 403 or len(data) > 1024 or json.loads(data) != {
                "format": "ares.local.dashboard/1.0.0", "available": False, "reason": "access_capability_required"}:
            raise LaunchError("proxy.loopback_dashboard_not_verified")
    except (OSError, ValueError, http.client.HTTPException):
        raise LaunchError("proxy.loopback_dashboard_not_verified") from None
    finally:
        conn.close()


def port_available(bind, number):
    # No listening / packet / firewall operation. nginx itself must also bind.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind((bind, number))
    except OSError:
        raise LaunchError("proxy.bind_ip_or_port_unavailable") from None


def config_text(public, bind, number):
    # Validate here as well: safe if called by a test or future caller.
    public, bind = ipv4(public), ipv4(bind)
    number = port(str(number))
    result = TEMPLATE.read_text(encoding="utf-8")
    return result.replace("@PUBLIC_IP@", public).replace("@BIND_IP@", bind).replace("@PORT@", str(number))


def copy_certificate(source, target):
    """Read only explicitly approved owner-private material, not a system key directory."""
    if not source.is_absolute():
        raise LaunchError("proxy.private_cert_directory_required")
    fd = None
    try:
        fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        directory = os.fstat(fd)
        if directory.st_uid != os.getuid() or directory.st_mode & 0o077:
            raise LaunchError("proxy.private_cert_directory_required")
        for name, limit in (("server.crt", 1024 * 1024), ("server.key", 64 * 1024)):
            item = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(item, "rb") as stream:
                s = os.fstat(stream.fileno())
                if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or s.st_nlink != 1
                        or s.st_mode & 0o077 or not 0 < s.st_size <= limit):
                    raise LaunchError("proxy.private_cert_file_required")
                data = stream.read(limit + 1)
                if not data or len(data) > limit:
                    raise LaunchError("proxy.private_cert_file_required")
                with (target / name).open("xb") as output:
                    output.write(data)
                (target / name).chmod(0o600)
    except OSError:
        raise LaunchError("proxy.private_cert_file_required") from None
    finally:
        if fd is not None:
            os.close(fd)


def certificate(public, target, *, self_signed, source):
    crt, key = target / "server.crt", target / "server.key"
    if self_signed:
        call(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
              "-subj", "/CN=" + public, "-addext", "subjectAltName=IP:" + public,
              "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,digitalSignature",
              "-addext", "extendedKeyUsage=serverAuth", "-keyout", str(key), "-out", str(crt)], reason="proxy.certificate_generation_failed")
        key.chmod(0o600); crt.chmod(0o600)
    else:
        copy_certificate(source, target)
    # OpenSSL's checkip prints both match/mismatch and may return zero for a
    # mismatch on some versions. Compare its documented exact positive result.
    ip_check = call(["openssl", "x509", "-in", str(crt), "-noout", "-checkip", public], reason="proxy.certificate_ip_mismatch")
    if ip_check.decode("ascii", errors="replace").strip() != f"IP {public} does match certificate":
        raise LaunchError("proxy.certificate_ip_mismatch")
    call(["openssl", "x509", "-in", str(crt), "-noout", "-checkend", "0"], reason="proxy.certificate_expired")
    public_cert = call(["openssl", "x509", "-in", str(crt), "-noout", "-pubkey"], reason="proxy.certificate_invalid")
    cert_der = call(["openssl", "pkey", "-pubin", "-outform", "DER"], data=public_cert, reason="proxy.certificate_invalid")
    key_der = call(["openssl", "pkey", "-in", str(key), "-passin", "pass:", "-pubout", "-outform", "DER"], reason="proxy.private_key_invalid")
    if not cert_der or cert_der != key_der:
        raise LaunchError("proxy.certificate_key_mismatch")
    digest = call(["openssl", "x509", "-in", str(crt), "-noout", "-fingerprint", "-sha256"], reason="proxy.certificate_invalid")
    thumbprint = digest.decode("ascii", errors="replace").strip().partition("=")[2]
    if not FINGERPRINT.fullmatch(thumbprint):
        raise LaunchError("proxy.certificate_invalid")
    return thumbprint


def owner_mount(directory):
    # Root-run launcher still starts nginx as an unprivileged numeric user.
    uid, gid = (65532, 65532) if os.getuid() == 0 else (os.getuid(), os.getgid())
    if os.getuid() == 0:
        for path in (*directory.iterdir(), directory):
            os.chown(path, uid, gid)
    return f"{uid}:{gid}"


def container_args(image, directory, user, *, network):
    if network not in ("none", "host") or not IMAGE_ID.fullmatch(image) or not re.fullmatch(r"[1-9][0-9]*:[0-9]+", user):
        raise LaunchError("proxy.container_configuration_invalid")
    path = str(directory.absolute())
    if any(c in path for c in ('\n', '\r', ',', '=')):
        raise LaunchError("proxy.private_temp_path_invalid")
    args = ["--pull", "never", "--network", network, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
            "--init", "--log-driver", "none", "--user", user, "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
            "--mount", f"type=bind,src={path},dst=/run/ares-tls,readonly"]
    # Docker's client proxy config may otherwise inject authenticated proxy URLs.
    # Clear only these known automatic injections; never pass ambient credentials.
    for name in PROXY_ENV:
        args.extend(("--env", name + "=", "--env", name.lower() + "="))
    return [*args, "--entrypoint", "nginx", image, "-e", "/dev/null", "-c", "/run/ares-tls/nginx.conf"]


def inspect_owned(name, label):
    # A successful empty list, unlike a failed inspect, proves absence.
    value = docker_text(["container", "ls", "--all", "--no-trunc", "--filter", "name=^/" + name + "$",
                         "--format", '{{.ID}} {{.Names}} {{.Label "' + LABEL + '"}}'], "proxy.container_unavailable")
    if not value:
        return None
    parts = value.split()
    if len(parts) != 3 or not CONTAINER_ID.fullmatch(parts[0]) or parts[1:] != [name, label]:
        raise LaunchError("proxy.container_owner_mismatch")
    return parts[0]


def cleanup_owned(name, label):
    # Never stop by a broad selector, nor touch a stand container or volume.
    cid = inspect_owned(name, label)
    if cid is None:
        return
    try:
        call(["docker", "container", "rm", "--force", cid], reason="proxy.cleanup_failed", timeout=15)
    except LaunchError:
        # --rm may have won the race. Verify absence from the daemon.
        if inspect_owned(name, label) is not None:
            raise


def verify_listener(args, crt, fingerprint, proc):
    # Trust only the explicitly selected leaf/chain, verify its public IP SAN,
    # then additionally match its exact fingerprint. No bearer is ever sent.
    context = ssl.create_default_context(cafile=str(crt))
    context.verify_flags |= getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        try:
            with socket.create_connection((args.bind_ip, args.port), timeout=2) as raw:
                with context.wrap_socket(raw, server_hostname=args.public_ip) as conn:
                    if hashlib.sha256(conn.getpeercert(binary_form=True)).hexdigest().upper() != fingerprint.replace(":", ""):
                        raise LaunchError("proxy.tls_fingerprint_mismatch")
                    host = args.public_ip + ":" + str(args.port)
                    conn.sendall(("GET /api/snapshot HTTP/1.1\r\nHost: " + host + "\r\nOrigin: https://" + host + "\r\nConnection: close\r\n\r\n").encode("ascii"))
                    res = http.client.HTTPResponse(conn); res.begin(); data = res.read(1025)
                    if res.status != 403 or len(data) > 1024 or json.loads(data) != {"format":"ares.local.dashboard/1.0.0", "available":False, "reason":"access_capability_required"}:
                        raise LaunchError("proxy.tokenless_denial_not_verified")
                    return
        except (ConnectionRefusedError, TimeoutError):
            time.sleep(0.2)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            if isinstance(exc, LaunchError): raise
            raise LaunchError("proxy.tls_or_origin_probe_failed") from None
    raise LaunchError("proxy.listener_start_or_run_failed")


@contextmanager
def interrupts():
    def stop(_signum, _frame):
        raise KeyboardInterrupt
    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    prior = {s: signal.signal(s, stop) for s in signals}
    try:
        yield
    finally:
        for s, handler in prior.items():
            signal.signal(s, handler)


def launch(args):
    os.umask(0o077)
    image = local_image(args.image)
    backend_ready()
    port_available(args.bind_ip, args.port)
    root = Path(tempfile.mkdtemp(prefix="ares-dashboard-https-"))
    tls = root / "tls"; tls.mkdir(mode=0o700)
    label = secrets.token_hex(16)
    name = "ares-dashboard-https-" + label
    proc = None
    started = False
    cleanup_ok = True
    try:
        fingerprint = certificate(args.public_ip, tls, self_signed=args.self_signed, source=args.cert_dir)
        conf = tls / "nginx.conf"
        conf.write_text(config_text(args.public_ip, args.bind_ip, args.port), encoding="utf-8")
        conf.chmod(0o600)
        # nginx -t binds its configured address; test the identical config on
        # loopback in a no-network container before the real exact interface.
        test_conf = tls / "nginx-test.conf"
        test_conf.write_text(conf.read_text().replace("listen " + args.bind_ip + ":", "listen 127.0.0.1:"), encoding="utf-8")
        test_conf.chmod(0o600)
        # The public leaf certificate is not a credential; it can be copied
        # from a trusted terminal for exact client trust without sharing the key.
        leaf_pem = (tls / "server.crt").read_text(encoding="ascii") if args.self_signed else None
        user = owner_mount(tls)
        test_args = container_args(image, tls, user, network="none")
        test_args[-1] = "/run/ares-tls/nginx-test.conf"
        call(["docker", "run", "--rm", *test_args, "-t"],
             reason="proxy.nginx_config_test_failed", timeout=30)
        # Separate creation from start. An interrupted create can leave only a
        # stopped, identifiable proxy; no asynchronous listener can appear
        # before its exact identity is recorded and checked.
        started = True
        cid = docker_text(["create", "--name", name, "--label", LABEL + "=" + label, "--restart", "no",
                           *container_args(image, tls, user, network="host"), "-g", "daemon off;"], "proxy.container_create_failed")
        if not CONTAINER_ID.fullmatch(cid) or inspect_owned(name, label) != cid:
            raise LaunchError("proxy.container_owner_mismatch")
        print("Temporary proxy container: " + name, flush=True)
        proc = subprocess.Popen(["docker", "start", "--attach", cid], start_new_session=True,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        verify_listener(args, tls / "server.crt", fingerprint, proc)
        print("Temporary HTTPS dashboard: https://" + args.public_ip + ":" + str(args.port) + "/#<copy private dashboard fragment>", flush=True)
        print("Certificate SHA-256 fingerprint: " + fingerprint, flush=True)
        if leaf_pem:
            print("Self-signed public certificate (verify fingerprint before explicitly trusting; never disable TLS checks):", flush=True)
            print(leaf_pem.strip(), flush=True)
        print("Paste the exact URL in the browser address bar. No firewall changes were made. Ctrl-C stops this temporary proxy.", flush=True)
        if proc.wait() != 0:
            raise LaunchError("proxy.listener_start_or_run_failed")
    finally:
        cleanup_signals = {sig: signal.signal(sig, signal.SIG_IGN) for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
        if proc is not None and proc.poll() is None:
            # Terminate only the local Docker client before exact container cleanup.
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill(); proc.wait()
        if started:
            try:
                cleanup_owned(name, label)
            except LaunchError:
                cleanup_ok = False
                print("proxy.cleanup_unverified: inspect/stop only " + name + " before removing its private TLS files at " + str(root), file=sys.stderr)
        if cleanup_ok:
            shutil.rmtree(root)
        for sig, handler in cleanup_signals.items():
            signal.signal(sig, handler)
    return 0 if cleanup_ok else 1


def main(argv=None):
    try:
        args = options(argv)
        with interrupts():
            return launch(args)
    except KeyboardInterrupt:
        # launch() finally block cleans only its own temporary proxy/files.
        return 130
    except LaunchError as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, ValueError):
        print("proxy.local_operation_failed", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
