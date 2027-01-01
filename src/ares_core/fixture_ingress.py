"""Operator-approved, bounded local fixture intake into an existing RuntimeFlow.

This is an operator-side local adapter, not a public or model-facing endpoint.
It never infers a source, manufactures controls, invokes research or exports RAW.
The configured RuntimeFlow must use the trusted admitted Rust evaluator.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys

from .bundle_registry import BundleError
from .contracts import canonical_json, load_json, validate_id, validate_scope
from .domains.rules import MAX_INPUT_BYTES, token
from .runtime_flow import FlowError

MAX_ROWS = 128  # one bounded K06 research_failures page / report
MAX_FILE_BYTES = MAX_ROWS * (MAX_INPUT_BYTES + 1)  # native input bytes plus LF
MAX_UPLOAD_MANIFESTS = 1024  # fallback for standalone reference FlowPolicy without metadata budget
_CLASSIFICATIONS = frozenset({"synthetic_fixture", "noncustomer_local_fixture"})


class FixtureError(ValueError):
    """Stable reason codes only; never contain paths or supplied bytes."""


def _require(condition, reason):
    if not condition:
        raise FixtureError(reason)


def _uuid(value):
    try:
        return validate_id(value)
    except ValueError:
        raise FixtureError("fixture.identity") from None


def _scope(value):
    try:
        return validate_scope(value)
    except ValueError:
        raise FixtureError("fixture.scope") from None


def _digest(value):
    return (type(value) is str and len(value) == 64
            and all(c in "0123456789abcdef" for c in value))


@dataclass(frozen=True)
class FixtureApproval:
    """Trusted operator declaration, not an authorization token for other purposes.

    All fields must be supplied explicitly. The owner must independently approve
    these exact bytes, data class, scope, source, ingestion purpose, and limits.
    The local command inherits trust from its configured single-operator stand;
    this declaration is not a signature or a claim that the bytes are synthetic.
    """
    scope: dict
    source: str
    upload_id: str
    principal_id: str
    expected_sha256: str
    classification: str
    local_processing_authorized: bool
    max_file_bytes: int
    max_rows: int


def _read_local(root, relative_path, max_bytes):
    """Read one regular file without pathname reopen, symlink following or traversal.

    The root is chosen by a trusted operator. A writable input tree shared with
    arbitrary users is outside this single-operator adapter's security boundary.
    """
    _require(type(relative_path) is str and 0 < len(relative_path) <= 512
             and "\\" not in relative_path and "\x00" not in relative_path,
             "fixture.path")
    parts = relative_path.split("/")
    _require(1 <= len(parts) <= 8 and all(p not in {"", ".", ".."} for p in parts), "fixture.path")
    _require(os.name == "posix" and hasattr(os, "O_NOFOLLOW")
             and hasattr(os, "O_DIRECTORY") and os.open in os.supports_dir_fd
             and os.stat in os.supports_dir_fd and os.stat in os.supports_follow_symlinks,
             "fixture.filesystem_unsupported")
    directory = None
    fd = None
    try:
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        for name in parts[:-1]:
            next_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = next_fd
        before = os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)
        _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "fixture.not_regular")
        _require(0 < before.st_size <= max_bytes, "fixture.file_size")
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        current = os.fstat(fd)
        _require(stat.S_ISREG(current.st_mode) and current.st_nlink == 1, "fixture.not_regular")
        _require((current.st_dev, current.st_ino) == (before.st_dev, before.st_ino),
                 "fixture.file_changed")
        chunks = bytearray()
        while len(chunks) <= max_bytes:
            chunk = os.read(fd, min(16 * 1024, max_bytes + 1 - len(chunks)))
            if not chunk:
                break
            chunks.extend(chunk)
        _require(0 < len(chunks) <= max_bytes, "fixture.file_size")
        after = os.fstat(fd)
        _require((current.st_size, current.st_mtime_ns, current.st_ctime_ns)
                 == (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                 and after.st_size == len(chunks), "fixture.file_changed")
        return bytes(chunks)
    except OSError:
        raise FixtureError("fixture.file_unavailable") from None
    finally:
        if fd is not None:
            os.close(fd)
        if directory is not None:
            os.close(directory)


def _rows(body, max_rows, max_row_bytes):
    # Match the RuntimeFlow LF framing exactly. Do not strip CR, BOM, spaces
    # or blank rows, and do not create a phantom row for a final LF.
    rows = body.split(b"\n", max_rows + 1)
    if rows[-1] == b"":
        rows.pop()
    _require(1 <= len(rows) <= max_rows, "fixture.row_limit")
    _require(all(len(row) <= max_row_bytes for row in rows), "fixture.row_size")
    try:
        return tuple(row.decode("utf-8", "strict") for row in rows)
    except UnicodeError:
        raise FixtureError("fixture.encoding") from None


def _receipt(row, position):
    # Deliberately exclude all event/capture data, diagnostics, raw, input
    # digests, and path. Exact pins and IDs enable trusted owner investigation.
    result = {"position": position, "ack": row["ack"], "duplicate": row["duplicate"],
              "outcome": row["outcome"]}
    if row["ack"]:
        pin = row["pin"]
        result.update({"observation_id": row["observation_id"], "attempt": row["attempt"],
                       "availability": row["availability"], "bundle_id": pin["bundle_id"],
                       "artifact_digest": pin["artifact_digest"]})
    return result


def read_fixture_manifest(journal, *, scope, source, upload_id, operator_id, runtime_stream_id):
    """Read the original local owner approval by exact scoped upload identity.

    Trusted single-operator caller only. No input file, RAW, external transfer
    permission or mutable classification is returned. Missing/corrupt journals
    fail closed; this function never creates a database.
    """
    scope = _scope(scope)
    _require(token(source), "fixture.source")
    upload_id, operator_id, runtime_stream_id = map(_uuid, (upload_id, operator_id, runtime_stream_id))
    path = Path(journal)
    db = None
    try:
        st = path.lstat()
        _require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid()
                 and not (st.st_mode & 0o077), "fixture.journal_unavailable")
        db = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=5)
        row = db.execute("SELECT manifest FROM fixture_uploads WHERE scope=? AND source=? AND upload=?",
                         (canonical_json(scope), source, upload_id)).fetchone()
        _require(row is not None, "fixture.manifest_missing")
        m = load_json(row[0])
        _require(type(m) is dict and set(m) == {"version","scope","source","upload_id","operator_id","purpose",
                    "classification","local_processing_authorized","external_transfer_authorized","file_sha256",
                    "file_bytes","row_count","max_file_bytes","max_rows","framing","max_row_bytes","runtime_stream_id"}
                 and m["version"] == "ares.fixture.approval/1" and m["scope"] == scope and m["source"] == source
                 and m["upload_id"] == upload_id and m["operator_id"] == operator_id
                 and m["runtime_stream_id"] == runtime_stream_id and m["purpose"] == "local_fixture_ingest"
                 and m["local_processing_authorized"] is True and m["external_transfer_authorized"] is False
                 and m["classification"] in _CLASSIFICATIONS and m["framing"] == "lf-utf8"
                 and _digest(m["file_sha256"]) and all(type(m[k]) is int for k in
                     ("file_bytes","row_count","max_file_bytes","max_rows","max_row_bytes"))
                 and 1 <= m["row_count"] <= m["max_rows"] <= MAX_ROWS
                 and 0 <= m["file_bytes"] <= m["max_file_bytes"] <= MAX_FILE_BYTES
                 and 1 <= m["max_row_bytes"] <= MAX_INPUT_BYTES, "fixture.manifest_invalid")
        return m
    except FixtureError:
        raise
    except (OSError, sqlite3.Error, TypeError, ValueError, KeyError):
        raise FixtureError("fixture.journal_unavailable") from None
    finally:
        if db is not None:
            db.close()


class FixtureIngress:
    """Persist only the approved upload manifest; delegate durable rows to RuntimeFlow.

    A restart or backpressure retry with the same upload ID must approve the
    same whole file. The existing RuntimeFlow delivery IDs supply per-row
    idempotence; no separate copy of RAW is written by this adapter.
    """
    def __init__(self, journal_path, input_root, flow, *, scope, source, operator_id):
        self.scope = _scope(scope)
        _require(token(source), "fixture.source")
        self.source = source
        self.operator_id = _uuid(operator_id)
        self.root = Path(input_root)
        self.journal = Path(journal_path)
        self.flow = flow

    def _approval(self, approval):
        _require(type(approval) is FixtureApproval, "fixture.approval_required")
        _require(approval.local_processing_authorized is True, "fixture.approval_required")
        _require(type(approval.classification) is str and approval.classification in _CLASSIFICATIONS,
                 "fixture.classification")
        _require(_scope(approval.scope) == self.scope and approval.source == self.source, "fixture.scope_source")
        _require(_uuid(approval.principal_id) == self.operator_id, "fixture.operator")
        _require(_digest(approval.expected_sha256), "fixture.digest")
        _require(type(approval.max_file_bytes) is int and 0 < approval.max_file_bytes <= MAX_FILE_BYTES
                 and type(approval.max_rows) is int and 0 < approval.max_rows <= MAX_ROWS,
                 "fixture.limits")
        return _uuid(approval.upload_id)

    def _bind_upload(self, manifest):
        # The journal is in the same owner-controlled stand state directory.
        # Its durable identity prevents accepting a changed suffix under a
        # resumed upload ID even if early rows happen to be identical.
        if os.name != "posix":
            raise FixtureError("fixture.filesystem_unsupported")
        try:
            fd = os.open(self.journal, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            try:
                current = self.journal.lstat()
                _require(stat.S_ISREG(current.st_mode) and current.st_nlink == 1
                         and current.st_uid == os.getuid() and not (current.st_mode & 0o077),
                         "fixture.journal_unavailable")
            except OSError:
                raise FixtureError("fixture.journal_unavailable") from None
        except OSError:
            raise FixtureError("fixture.journal_unavailable") from None
        else:
            os.close(fd)
        key = canonical_json(self.scope), self.source, manifest["upload_id"]
        value = canonical_json(manifest)
        db = None
        try:
            db = sqlite3.connect(self.journal, isolation_level=None, timeout=10)
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS fixture_uploads(
                 scope BLOB NOT NULL, source TEXT NOT NULL, upload TEXT NOT NULL,
                 manifest BLOB NOT NULL, PRIMARY KEY(scope,source,upload))""")
            existing = db.execute("SELECT manifest FROM fixture_uploads WHERE scope=? AND source=? AND upload=?",
                                  key).fetchone()
            _require(existing is None or existing[0] == value, "fixture.upload_conflict")
            if existing is None:
                limit = self.flow.policy.max_observations if getattr(self.flow.policy, "max_observations", None) is not None else MAX_UPLOAD_MANIFESTS
                _require(db.execute("SELECT count(*) FROM fixture_uploads").fetchone()[0] < limit,
                         "fixture.upload_manifest_limit")
            db.execute("INSERT OR IGNORE INTO fixture_uploads VALUES(?,?,?,?)", (*key, value))
            db.commit()
        except sqlite3.Error:
            if db is not None:
                db.rollback()
            raise FixtureError("fixture.journal_unavailable") from None
        finally:
            if db is not None:
                db.close()

    def ingest_file(self, approval, relative_path):
        upload = self._approval(approval)  # No file access before authorization.
        body = _read_local(self.root, relative_path, approval.max_file_bytes)
        actual_digest = hashlib.sha256(body).hexdigest()
        _require(actual_digest == approval.expected_sha256, "fixture.digest_mismatch")
        row_limit = self.flow.policy.max_input_bytes
        # Keep the owner adapter bound even if the service permits larger rows.
        _require(type(row_limit) is int and row_limit > 0, "fixture.runtime_policy")
        rows = _rows(body, approval.max_rows, min(row_limit, MAX_INPUT_BYTES))
        manifest = {
            "version": "ares.fixture.approval/1", "scope": self.scope, "source": self.source,
            "upload_id": upload, "operator_id": self.operator_id, "purpose": "local_fixture_ingest",
            "classification": approval.classification, "local_processing_authorized": True,
            "external_transfer_authorized": False, "file_sha256": actual_digest,
            "file_bytes": len(body), "row_count": len(rows), "max_file_bytes": approval.max_file_bytes,
            "max_rows": approval.max_rows, "framing": "lf-utf8", "max_row_bytes": min(row_limit, MAX_INPUT_BYTES),
            "runtime_stream_id": _uuid(self.flow.research_stream_id),
        }
        self._bind_upload(manifest)  # Committed BEFORE any observations.
        report = {"version": "ares.fixture.ingress/1", "manifest": manifest, "status": "ingested",
                  "stop_reason": None, "next_position": None, "acknowledged": 0,
                  "new_observations": 0, "duplicate_deliveries": 0, "outcomes": {},
                  "rows": []}

        # Preflight only; each new RuntimeFlow observation still pins exactly
        # through its own durable intake. No fake empty bundle for new sources.
        try:
            self.flow.pin_provider(self.scope.copy(), self.source)
        except BundleError as err:
            report["status"] = "blocked"
            report["stop_reason"] = "source.not_bootstrapped" if str(err) == "activation.none" else "fixture.bundle_unavailable"
            report["next_position"] = 0
            return report

        for position, raw in enumerate(rows):
            try:
                row = self.flow.ingest(self.scope.copy(), self.source, upload, position, raw)
            except BundleError as err:
                report["stop_reason"] = "source.not_bootstrapped" if str(err) == "activation.none" else "fixture.bundle_unavailable"
                report["next_position"] = position
                break
            except FlowError:
                # The flow may have rejected due to a durable identity conflict
                # or its stand limits. Surface a safe bounded stop, never infer success.
                report["stop_reason"] = "fixture.runtime_rejected"
                report["next_position"] = position
                break
            item = _receipt(row, position)
            report["rows"].append(item)
            if not item["ack"]:
                report["stop_reason"] = ("storage.metadata_limit" if row.get("reason") == "storage.metadata_limit"
                                         else "backpressure" if item["outcome"] == "backpressure"
                                         else "fixture.runtime_rejected")
                report["next_position"] = position
                break
            report["acknowledged"] += 1
            report["duplicate_deliveries"] += int(item["duplicate"])
            report["new_observations"] += int(not item["duplicate"])

        if report["stop_reason"]:
            report["status"] = "partial" if report["acknowledged"] else "blocked"

        # An earlier failure may have expired/been evicted while later rows
        # were admitted. Use the existing live status instead of claiming
        # its original RAW remains available.
        for item in report["rows"]:
            if item["ack"]:
                current = self.flow.status(self.scope, item["observation_id"])
                updated = _receipt({**current, "ack": True, "duplicate": item["duplicate"]}, item["position"])
                item.update(updated)
                outcome = item["outcome"]
                report["outcomes"][outcome] = report["outcomes"].get(outcome, 0) + 1
        return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Ingest one explicitly approved small non-customer LF/UTF-8 fixture; never call a model.", allow_abbrev=False)
    for arg in ("stand-root", "input-root", "file", "upload-id", "sha256", "scope-json", "source"):
        parser.add_argument("--" + arg, required=True)
    parser.add_argument("--runtime-bin", required=True, help="Trusted already-built local ARES Rust runtime")
    parser.add_argument("--classification", required=True, choices=sorted(_CLASSIFICATIONS))
    parser.add_argument("--approve-local-processing", action="store_true", required=True,
                        help="Operator confirms exact digest and local scope/source; no external transfer")
    parser.add_argument("--max-file-bytes", required=True, type=int)
    parser.add_argument("--max-rows", required=True, type=int)
    args = parser.parse_args(argv)
    try:
        # The existing stand composition owns trusted evaluator, state and policy.
        from .runtime_stand import RuntimeStand
        with RuntimeStand.open(Path(args.stand_root), runtime_binary=Path(args.runtime_bin)) as stand:
            approval = FixtureApproval(load_json(args.scope_json), args.source, args.upload_id, stand.operator_id,
                                       args.sha256, args.classification, args.approve_local_processing,
                                       args.max_file_bytes, args.max_rows)
            ingress = FixtureIngress(Path(args.stand_root) / "fixture-uploads.db", args.input_root, stand.flow,
                                     scope=stand.scope, source=stand.source, operator_id=stand.operator_id)
            result = ingress.ingest_file(approval, args.file)
        print(json.dumps(result, ensure_ascii=False, sort_keys=True))
        return 0 if result["status"] == "ingested" else 3
    except FixtureError as exc:
        print(json.dumps({"status": "rejected", "reason": str(exc)}))
        return 2
    except (ValueError, OSError, RuntimeError, sqlite3.Error):
        # Never print unexpected engine/host exception bodies.
        print(json.dumps({"status": "failed", "reason": "fixture.local_stand_failed"}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
