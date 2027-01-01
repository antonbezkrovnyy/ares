"""Explicit built-in stand sample preparation and approved local intake.

Preparing a fixture never approves intake, admits a bundle, activates a rule
or calls a model. The two local teaching bundles are deterministic F05 assets,
not rules learned from the sample or a vendor export.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys
from uuid import uuid4

from .contracts import canonical_json, load_json, validate_id, validate_scope
from .domains.examples import (SOURCE, baseline_examples, baseline_record, baseline_rules,
                               demo_examples, demo_record, demo_rules)
from .domains.rules import RuleSet
from .f07_pilot import runtime_binary

_SAMPLE = "synthetic-sample"
_MANIFEST = "sample-plan.json"
_INPUT = "sample.log"
_ROWS = 3


class SampleError(ValueError):
    """Fixed operator-visible reason code, not private material/exception text."""


def _need(ok, code):
    if not ok:
        raise SampleError(code)


def _digest(value):
    return sha256(value).hexdigest()


def _sample_bytes():
    # A complete known KV observation, a valid JSON layout unknown to the KV
    # bundle, and a genuinely unsupported line that must stay unresolved.
    rows = [baseline_record(user="stand-kv-actor", object="stand-kv-document", bytes="31"),
            demo_record(user="stand-json-actor", object="stand-json-document", bytes="57"),
            "synthetic-unstructured record with no supported framing"]
    return ("\n".join(rows) + "\n").encode("utf-8")


def teaching_assets(scope):
    """Independent existing F05 controls, pinned to the actual stand scope."""
    scope = validate_scope(scope)
    kv, j = baseline_rules().to_dict(), demo_rules().to_dict()
    expanded = RuleSet.from_dict({name: kv[name] + j[name] for name in ("parsers","normalizers","taxonomies")})
    controls = deepcopy(baseline_examples())
    for row in controls:
        row["scope"] = scope
    more = deepcopy(demo_examples())
    for row in more:
        row["scope"] = scope
        row["id"] = "json-" + row["id"]
        # This is an explicit owner expectation for a mixed-codec source.
        # A malformed JSON input with no match is parser.no_match when a KV
        # parser also participates; raw prefix acceptance is still forbidden.
        if row["id"] == "json-trailing":
            row["expected"]["diagnostics"] = ["parser.no_match"]
    return kv, controls, expanded.to_dict(), controls + more


def _write(directory, name, content):
    fd = os.open(directory/name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())


def _read(path, limit):
    # The stand remains private/owner-local. This read rejects symbolic links,
    # special files and hard links rather than following input substitutions.
    fd = os.open(path,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st = os.fstat(f.fileno())
        _need(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
              and not st.st_mode & 0o077 and 0 <= st.st_size <= limit,"sample.unsafe_file")
        value = f.read(limit+1)
        _need(len(value) <= limit,"sample.file_limit")
    return value


def prepare(stand, root):
    """One fresh, unapproved sample; never touches the active bundle pointer."""
    _need(stand.source == SOURCE,"sample.synthetic_source_required")
    scope = validate_scope(stand.scope)
    path = Path(root)/_SAMPLE
    path.mkdir(mode=0o700,exist_ok=False)
    kv,controls,expanded,expanded_controls = teaching_assets(scope)
    for name,value in (("rules-kv.json",kv),("controls-kv.json",controls),
                       ("rules-expanded.json",expanded),("controls-expanded.json",expanded_controls)):
        _write(path,name,canonical_json(value))
    data = _sample_bytes()
    _write(path,_INPUT,data)
    manifest = {"format":"ares.stand.synthetic-sample-plan/1","scope":scope,"source":SOURCE,
                "classification":"synthetic_fixture","upload_id":str(uuid4()),"sha256":_digest(data),
                "max_file_bytes":len(data),"max_rows":_ROWS,"rows":_ROWS,"approval_required":True}
    _write(path,_MANIFEST,canonical_json(manifest))
    return {"status":"prepared_not_approved","scope":scope,"source":SOURCE,"upload_id":manifest["upload_id"],
                "sha256":manifest["sha256"],"rows":manifest["rows"],"max_file_bytes":manifest["max_file_bytes"],
                "max_rows":manifest["max_rows"],"directory":_SAMPLE,
            "files":{"kv_rules":"rules-kv.json","kv_controls":"controls-kv.json",
                     "expanded_rules":"rules-expanded.json","expanded_controls":"controls-expanded.json",
                     "input":_INPUT},"approval_required":True}


def approved_ingress_args(stand, root, binary, approved):
    """Bind only the immutable built-in synthetic bytes to explicit operator approval."""
    _need(approved is True,"sample.approval_required")
    _need(stand.source == SOURCE,"sample.synthetic_source_required")
    scope = validate_scope(stand.scope)
    d = Path(root)/_SAMPLE
    _need(d.is_dir() and not d.is_symlink() and os.stat(d).st_uid == os.geteuid() and
          not os.stat(d).st_mode & 0o077,"sample.private_directory_required")
    manifest = load_json(_read(d/_MANIFEST,8192))
    data = _sample_bytes()
    expected = {"format":"ares.stand.synthetic-sample-plan/1","scope":scope,"source":SOURCE,
                "classification":"synthetic_fixture","upload_id":manifest.get("upload_id"),
                "sha256":_digest(data),"max_file_bytes":len(data),"max_rows":_ROWS,
                "rows":_ROWS,"approval_required":True}
    _need(manifest == expected and validate_id(manifest["upload_id"]) == manifest["upload_id"],
          "sample.manifest_mismatch")
    _need(_read(d/_INPUT,len(data)) == data,"sample.synthetic_input_mismatch")
    return ["--stand-root",str(root),"--runtime-bin",str(binary),"--input-root",str(d),
            "--file",_INPUT,"--upload-id",manifest["upload_id"],"--sha256",manifest["sha256"],
            "--scope-json",canonical_json(scope).decode("utf-8"),"--source",SOURCE,
            "--classification","synthetic_fixture","--max-file-bytes",str(len(data)),
            "--max-rows",str(_ROWS),"--approve-local-processing"]


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    cli.add_argument("--root",type=Path,required=True)
    cli.add_argument("--runtime",type=Path,help="Trusted local executable; no downloads.")
    commands = cli.add_subparsers(dest="command",required=True)
    commands.add_parser("prepare")
    ingest = commands.add_parser("ingest")
    ingest.add_argument("--approve-local-processing",action="store_true",required=True)
    args = cli.parse_args(argv)
    try:
        binary = runtime_binary(args.runtime)
        _need(binary is not None,"sample.runtime_required")
        from .runtime_stand import RuntimeStand
        root = args.root.resolve(strict=True)
        with RuntimeStand.open(root,runtime_binary=binary) as stand:
            if args.command == "prepare":
                print(json.dumps(prepare(stand,root),sort_keys=True))
                return 0
            ingress_args = approved_ingress_args(stand,root,binary,args.approve_local_processing)
        # FixtureIngress itself reopens the trusted stand, independently checks
        # approval, exact digest and bounded delivery identity before intake.
        from .fixture_ingress import main as ingress_main
        return ingress_main(ingress_args)
    except SampleError as exc:
        print(json.dumps({"status":"rejected","reason":str(exc)},sort_keys=True),file=sys.stderr)
        return 2
    except Exception:
        print('{"status":"failed","reason":"sample.local_operation_failed"}',file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
