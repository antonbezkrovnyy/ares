"""Explicit bounded standard-input bridge into the existing stand fixture owner.

The chosen non-customer file is read by the invoking operator. No host volume
mount, remote upload, second retained RAW copy or provider route is created.
The same immutable approval/delivery contract as fixture_ingress still applies.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import hmac
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory

from .contracts import canonical_json, load_json, validate_id, validate_scope
from .f07_pilot import runtime_binary


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    cli.add_argument("--root",type=Path,required=True)
    cli.add_argument("--runtime",type=Path)
    cli.add_argument("--scope-json",required=True)
    cli.add_argument("--source",required=True)
    cli.add_argument("--upload-id",required=True)
    cli.add_argument("--sha256",required=True)
    cli.add_argument("--classification",choices=("synthetic_fixture","noncustomer_local_fixture"),required=True)
    cli.add_argument("--max-file-bytes",required=True,type=int)
    cli.add_argument("--max-rows",required=True,type=int)
    cli.add_argument("--approve-local-processing",required=True,action="store_true")
    args=cli.parse_args(argv)
    try:
        from .fixture_ingress import MAX_FILE_BYTES,MAX_ROWS,main as ingest
        from .runtime_stand import RuntimeStand
        binary=runtime_binary(args.runtime)
        scope=validate_scope(load_json(args.scope_json))
        validate_id(args.upload_id)
        if (binary is None or re.fullmatch(r"[0-9a-f]{64}",args.sha256) is None or
                not 0 < args.max_file_bytes <= MAX_FILE_BYTES or not 0 < args.max_rows <= MAX_ROWS):
            raise ValueError("stand input preflight")
        root=args.root.resolve(strict=True)
        with RuntimeStand.open(root,runtime_binary=binary) as stand:
            if stand.scope != scope or stand.source != args.source:
                raise ValueError("stand scope refused")
        # No retained copy: the maximum read occurs only after approval and
        # verified stand identity. The owner independently rechecks digest,
        # scope, source and local authorization upon durable acceptance.
        body=sys.stdin.buffer.read(args.max_file_bytes+1)
        if len(body)>args.max_file_bytes or not hmac.compare_digest(sha256(body).hexdigest(),args.sha256):
            print('{"status":"rejected","reason":"stand.input_digest_or_bound"}')
            return 2
        with TemporaryDirectory(prefix="ares-stand-input-") as temp:
            path=Path(temp)/"input.log"
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,"wb") as out:
                out.write(body)
            return ingest(["--stand-root",str(root),"--runtime-bin",str(binary),"--input-root",temp,
                           "--file",path.name,"--scope-json",canonical_json(scope).decode("utf-8"),
                           "--source",args.source,"--upload-id",args.upload_id,"--sha256",args.sha256,
                           "--classification",args.classification,"--max-file-bytes",str(args.max_file_bytes),
                           "--max-rows",str(args.max_rows),"--approve-local-processing"])
    except Exception:
        print('{"status":"rejected","reason":"stand.input_preflight_failed"}')
        return 2


if __name__ == "__main__":
    sys.exit(main())
