"""Read-only ARES operator dashboard, fixed loopback HTTP, owner-local snapshot.

The URL fragment is an ephemeral in-memory access capability and is never
sent to the server as part of a URL. Local OS owner/private stand root and the
exact identity pin are the only supported deployment model.
"""
from __future__ import annotations

import argparse
from hmac import compare_digest
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import secrets
import socket
import sys

from .contracts import canonical_json
from .runtime_stand import CONFIG, StandError, _decode_config, _lock, _private_dir, _read_json
from .stand_observability import ObservationError, snapshot
from .stand_dashboard_assets import HTML, CSS, JS

FORMAT = "ares.local.dashboard/1.0.0"
_DETAIL_LIMIT = 25
_MAX_JSON = 1024 * 1024
_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; object-src 'none'"
_ALLOWED_ASSETS = {"/": ("text/html; charset=utf-8", HTML.encode()),
                   "/dashboard.css": ("text/css; charset=utf-8", CSS.encode()),
                   "/dashboard.js": ("text/javascript; charset=utf-8", JS.encode())}


class DashboardError(ValueError):
    """Stable reason code only."""


def _identity(root):
    """Pin one private owner root/stand identity under the standard lock."""
    fd = None
    try:
        root = _private_dir(Path(root))
        fd = _lock(root, writable=False)
        scope, source, operator, _, _ = _decode_config(_read_json(root / CONFIG, 32 * 1024, private=True))
        return {"scope": scope, "source": source, "operator_id": operator}
    except (StandError, OSError, ValueError) as exc:
        if isinstance(exc, StandError) and str(exc) == "stand.busy":
            raise DashboardError("dashboard.stand_busy") from None
        raise DashboardError("dashboard.private_stand_unavailable") from None
    finally:
        if fd is not None: os.close(fd)


class DashboardSource:
    """No mutable stand session and no caller-supplied HTTP scope/path."""
    def __init__(self, root, *, runtime_binary=None):
        self._root = Path(root).absolute()
        self._runtime_binary = runtime_binary
        self._identity = _identity(self._root)

    def observe_results(self):
        from .stand_owner_results import observe
        return observe(self._root,self._identity,_DETAIL_LIMIT)

    def observe(self):
        return snapshot(self._root, runtime_binary=self._runtime_binary,
                        details_limit=_DETAIL_LIMIT, expected_identity=self._identity)


class DashboardServer(HTTPServer):
    """Single-request local server with no public address option."""
    allow_reuse_address = True
    address_family = socket.AF_INET
    request_queue_size = 8

    def __init__(self, source, *, port=0):
        if type(source) is not DashboardSource or type(port) is not int or not 0 <= port <= 65535:
            raise DashboardError("dashboard.configuration")
        self.source = source
        self._token = secrets.token_urlsafe(32)
        super().__init__(("127.0.0.1", port), DashboardHandler)
        self.expected_host = "127.0.0.1:" + str(self.server_port)
        self.origin = "http://" + self.expected_host

    def operator_url(self):
        """Return the private ephemeral launch URL to the controlling operator."""
        return self.origin + "/#" + self._token

    def authorized(self, header):
        if type(header) is not str or not header.isascii() or len(header) > 128:
            return False
        return compare_digest(header, "Bearer " + self._token)

    def handle_error(self, request, client_address):
        # Never dump exception/context or request metadata to the terminal.
        return

    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(3)
        return conn, addr


class DashboardHandler(BaseHTTPRequestHandler):
    # Closing connections bounds local half-open request lifetime. The UI does
    # not need streaming, cookies, websockets, or cross-origin requests.
    protocol_version = "HTTP/1.0"
    server_version = "ARES-local-dashboard"
    sys_version = ""

    def log_message(self, *_):
        # Avoid access logs (including raw request targets or headers).
        return

    def _headers(self, status, media, length):
        self.send_response_only(status)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", _CSP)
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def _send(self, status, media, data):
        self._headers(status, media, len(data))
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, status, obj):
        data = canonical_json(obj)
        if len(data) > _MAX_JSON:
            return self._error(503, "snapshot_size_limit")
        return self._send(status, "application/json; charset=utf-8", data)

    def _error(self, status, reason):
        return self._json(status, {"format": FORMAT, "available": False, "reason": reason})

    def send_error(self, code, message=None, explain=None):
        # Never reflect malformed path, header, or request line in error text.
        self._error(code if 400 <= code <= 599 else 400, "request_rejected")

    def _single_header(self, name):
        values = self.headers.get_all(name, [])
        return values[0] if len(values) == 1 else None

    def _checked_request(self):
        if self.client_address[0] != "127.0.0.1" or self._single_header("Host") != self.server.expected_host:
            return False
        origin_values = self.headers.get_all("Origin", [])
        if origin_values and origin_values != [self.server.origin]:
            return False
        fetch_values = self.headers.get_all("Sec-Fetch-Site", [])
        if fetch_values and (len(fetch_values) != 1 or fetch_values[0] not in ("same-origin", "none")):
            return False
        lengths = self.headers.get_all("Content-Length", [])
        if (lengths and lengths != ["0"]) or self.headers.get_all("Transfer-Encoding", []):
            return False
        return True

    def do_GET(self):
        if not self._checked_request():
            return self._error(403, "local_origin_required")
        if self.path in _ALLOWED_ASSETS:
            media, data = _ALLOWED_ASSETS[self.path]
            return self._send(200, media, data)
        if self.path not in ("/api/snapshot","/api/results"):
            return self._error(404, "not_found")
        if not self.server.authorized(self._single_header("Authorization")):
            return self._error(403, "access_capability_required")
        try:
            if self.path=="/api/results":
                result=self.server.source.observe_results()
                if result.get("available") is not True:
                    return self._error(503,result.get("reason","snapshot_unavailable"))
                return self._json(200,{"format":FORMAT,"available":True,"results":result})
            result = self.server.source.observe()
            return self._json(200, {"format": FORMAT, "available": True, "snapshot": result})
        except StandError as exc:
            reason = "stand_busy" if str(exc) == "stand.busy" else "stand_unavailable"
            return self._error(503, reason)
        except ObservationError as exc:
            if str(exc) == "observe.postgres_control_authoritative":
                return self._error(503, "postgres_control_results_required")
            if str(exc) == "observe.scope_changed":
                return self._error(403, "stand_identity_changed")
            reason = "uncheckpointed_state" if str(exc) == "observe.uncheckpointed_state" else "snapshot_unavailable"
            return self._error(503, reason)
        except (OSError, ValueError, TypeError):
            return self._error(503, "snapshot_unavailable")

    def _method_denied(self):
        return self._error(405, "read_only_get_required")

    do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_CONNECT = do_TRACE = _method_denied


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--root", required=True, type=Path)
    p.add_argument("--runtime", type=Path)
    p.add_argument("--port", type=int, default=0, help="IPv4 loopback port; 0 chooses a free port")
    a = p.parse_args(argv)
    try:
        source = DashboardSource(a.root, runtime_binary=a.runtime)
        with DashboardServer(source, port=a.port) as server:
            # Deliberately not a persistent credential or a logged HTTP path.
            # Do not copy this URL to a public/shared destination.
            print("Owner-local read-only dashboard; keep this link private:", flush=True)
            print(server.operator_url(), flush=True)
            try:
                server.serve_forever(poll_interval=0.5)
            except KeyboardInterrupt:
                return 0
    except (DashboardError, OSError, ValueError):
        print("dashboard.start_unavailable", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
