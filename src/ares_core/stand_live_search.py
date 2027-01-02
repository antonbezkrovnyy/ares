"""Explicit owner authority for parser public documentation searches on a live source."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

from .contracts import canonical_json, content_digest, load_json
from .parser_searxng import PublicSearch, SearchPolicyError, need, validate_policy
from .runtime_stand import RuntimeStand, StandError
from .runtime_live_origin import policy_for
from .stand_learning import now, js
from .stand_research import _read_private

SCHEMA = """CREATE TABLE IF NOT EXISTS stand_live_search_policy(
    scope TEXT NOT NULL, source TEXT NOT NULL, operator_id TEXT NOT NULL,
    body BLOB NOT NULL, digest TEXT NOT NULL, file_sha TEXT NOT NULL,
    origin_digest TEXT NOT NULL, revoked INTEGER NOT NULL,
    PRIMARY KEY(scope,source,operator_id))"""


def _identity(stand):
    return {k: getattr(stand, k) for k in ("scope", "source", "operator_id")}


def _key(stand):
    return stand.session.scope_key, stand.source, stand.operator_id


def _origin(stand):
    with stand.flow._tx():
        row = policy_for(stand.flow.db, canonical_json(stand.scope), stand.source)
    need(row is not None and not row[3] and row[0]["operator_id"] == stand.operator_id
         and row[0]["runtime_stream_id"] == stand.flow.research_stream_id
         and now() < row[0]["expires_at_epoch"], "live_origin_inactive")
    return row


def _row(stand):
    with stand.session.atomic() as db:
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stand_live_search_policy'").fetchone()
        if not exists:
            return None
        row = db.execute("SELECT * FROM stand_live_search_policy WHERE scope=? AND source=? AND operator_id=?",
                         _key(stand)).fetchone()
    if row is None:
        return None
    body = bytes(row["body"])
    p = validate_policy(load_json(body), _identity(stand))
    need(content_digest(p) == row["digest"] and hashlib.sha256(body).hexdigest() == row["file_sha"]
         and row["revoked"] in (0, 1), "policy_integrity")
    return body, p, row["digest"], row["file_sha"], row["origin_digest"], bool(row["revoked"])


def install(stand, body, sha, *, authorize):
    need(type(stand) is RuntimeStand and authorize is True and type(body) is bytes
         and 0 < len(body) <= 65536 and hashlib.sha256(body).hexdigest() == sha, "approval")
    stand.session.require_role("owner")
    stand.session.authorize("parser.web_reference.approve")
    p = validate_policy(load_json(body), _identity(stand))
    src = _origin(stand)
    need(now() < p["expires_at_epoch"] <= src[0]["expires_at_epoch"], "deadline")
    row = _row(stand)
    pd = content_digest(p)
    if row is not None:
        need(row == (body, p, pd, sha, src[1], False), "policy_conflict")
    else:
        with stand.session.atomic() as db:
            db.execute(SCHEMA)
            db.execute("INSERT INTO stand_live_search_policy VALUES(?,?,?,?,?,?,?,0)",
                       (*_key(stand), body, pd, sha, src[1]))
    return status(stand)


def revoke(stand, *, authorize):
    need(type(stand) is RuntimeStand and authorize is True, "approval")
    stand.session.require_role("owner")
    need(_row(stand) is not None, "policy_missing")
    with stand.session.atomic() as db:
        db.execute("UPDATE stand_live_search_policy SET revoked=1 WHERE scope=? AND source=? AND operator_id=?",
                   _key(stand))
    return status(stand)


def status(stand):
    row = _row(stand)
    active = False
    if row is not None and not row[5] and now() < row[1]["expires_at_epoch"]:
        try:
            active = _origin(stand)[1] == row[4]
        except SearchPolicyError:
            pass
    return {"configured": row is not None, "enabled": active,
            "policy_digest": row[2] if row else None, "topics": len(row[1]["topics"]) if row else 0,
            "public_queries_only": True, "raw_egress_authorized": False}


def for_task(stand, *, transport=None):
    """No mutation or network. A detached worker reads the exact owner pin."""
    row = _row(stand)
    if row is None or row[5] or now() >= row[1]["expires_at_epoch"]:
        return None
    need(_origin(stand)[1] == row[4], "live_origin_changed")

    def verify():
        return _row(stand) == row and _origin(stand)[1] == row[4]

    kwargs = {} if transport is None else {"transport": transport}
    return PublicSearch(row[0], row[3], _identity(stand), verify=verify, **kwargs)


def main(argv=None):
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("--runtime", type=Path)
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("approve")
    a.add_argument("--policy", type=Path, required=True)
    a.add_argument("--sha256", required=True)
    a.add_argument("--approve-public-query-egress", action="store_true")
    a = sub.add_parser("revoke")
    a.add_argument("--approve", action="store_true")
    sub.add_parser("status")
    a = sub.add_parser("smoke")
    a.add_argument("--topic", required=True)
    a.add_argument("--approve-public-query-smoke", action="store_true", required=True)
    args = p.parse_args(argv)
    try:
        with RuntimeStand.open(args.root, runtime_binary=args.runtime) as stand:
            if args.command == "approve":
                result = install(stand, _read_private(args.policy), args.sha256,
                                 authorize=args.approve_public_query_egress)
            elif args.command == "revoke":
                result = revoke(stand, authorize=args.approve)
            elif args.command == "smoke":
                need(args.approve_public_query_smoke is True, "approval")
                search = for_task(stand)
                need(search is not None, "inactive")
                result, _ = search.search(args.topic)
                result = {**result, "public_query_only": True, "model_calls": 0}
            else:
                result = status(stand)
        print(js(result))
        return 1 if args.command == "smoke" and result["status"] != "results" else 0
    except SearchPolicyError as e:
        print(js({"error": str(e)}))
    except StandError as e:
        print(js({"error": "stand.busy" if str(e) == "stand.busy" else "parser.web_search.failed_closed"}))
    except Exception:
        print('{"error":"parser.web_search.failed_closed"}')
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
