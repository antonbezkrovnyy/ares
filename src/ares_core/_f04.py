"""Small shared primitives for the in-process F04 adapters (not a network API)."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from .contracts import canonical_json, content_digest


class ControlError(Exception):
    """Safe machine reason; does not forward provider messages or protected material."""
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def reject(code):
    raise ControlError(code)


def uid():
    return str(uuid4())


def check_id(value):
    try:
        parsed = UUID(value)
    except (ValueError, TypeError, AttributeError):
        reject("schema.invalid")
    if parsed.version != 4 or str(parsed) != value:
        reject("schema.invalid")
    return value


def token(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.:-]{0,127}", value):
        reject("schema.invalid")
    return value


def count(value, minimum=0):
    if type(value) is not int or not minimum <= value <= (1 << 53) - 1:
        reject("schema.invalid")
    return value


def now_utc():
    return datetime.now(timezone.utc)


def timestamp(value):
    if value.tzinfo is None:
        reject("schema.invalid")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def check_time(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z", value):
        reject("schema.invalid")
    try:
        datetime.fromisoformat(value[:-1]+"+00:00")
    except ValueError:
        reject("schema.invalid")
    return value


def expires(now, seconds):
    if not 1 <= count(seconds, 1) <= 86400:
        reject("schema.invalid")
    return timestamp(now + timedelta(seconds=seconds))


def dump(value):
    return canonical_json(value).decode("utf-8")


def scope(session):
    return json.loads(session.scope_key)


def provision(db, statements):
    with db.atomic() as c:
        for sql in statements:
            c.execute(sql)


def check_receipt(c, skey, kind, op, body):
    check_id(op)
    row = c.execute("SELECT kind, digest, outcome FROM f04_operations WHERE scope=? AND operation_id=?",
                    (skey, op)).fetchone()
    if not row:
        return None
    if row[0] != kind or row[1] != content_digest(body):
        reject("operation.key_conflict")
    return json.loads(row[2])


def record_receipt(c, skey, kind, op, body, outcome):
    c.execute("INSERT INTO f04_operations VALUES(?,?,?,?,?)",
              (skey, kind, op, content_digest(body), dump(outcome)))
    return outcome


OP_SCHEMA = """CREATE TABLE IF NOT EXISTS f04_operations (
  scope TEXT NOT NULL, kind TEXT NOT NULL, operation_id TEXT NOT NULL, digest TEXT NOT NULL,
  outcome TEXT NOT NULL, PRIMARY KEY(scope,operation_id))"""
