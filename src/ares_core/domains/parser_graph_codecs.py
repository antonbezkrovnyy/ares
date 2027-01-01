"""Deterministic, closed parser-layer codecs. No regex/code from rule sources."""
from __future__ import annotations

from ..contracts import ContractError, load_json


class CodecMismatch(ValueError):
    def __init__(self, reason="parser.graph.codec_no_match"):
        super().__init__(reason)


def fail():
    raise CodecMismatch()


def delimited(text, delimiter, quote):
    """One complete CSV record, doubled literal quote, no newline."""
    if "\r" in text or "\n" in text:
        fail()
    fields = []
    i = 0
    while True:
        row = []
        if i < len(text) and text[i] == quote:
            i += 1
            while i < len(text):
                if text[i] != quote:
                    row.append(text[i]); i += 1
                elif i + 1 < len(text) and text[i + 1] == quote:
                    row.append(quote); i += 2
                else:
                    i += 1; break
            else:
                fail()
            if i < len(text) and text[i] != delimiter:
                fail()
        else:
            while i < len(text) and text[i] != delimiter:
                if text[i] == quote:
                    fail()
                row.append(text[i]); i += 1
        fields.append("".join(row))
        if i == len(text):
            return fields
        i += 1


def kv(text, separator, assignment, quote):
    """Exact single separator, quoted values with explicit quote/backslash escape."""
    out = {}
    i = 0
    if not text:
        return out
    while i < len(text):
        start = i
        while i < len(text) and text[i] not in (separator, assignment):
            if text[i].isspace() or text[i] in ('\\', quote):
                fail()
            i += 1
        if i == start or i == len(text) or text[i] != assignment:
            fail()
        key = text[start:i]
        if key in out:
            fail()
        i += 1; value = []
        if quote is not None and i < len(text) and text[i] == quote:
            i += 1
            while i < len(text):
                c = text[i]; i += 1
                if c == quote:
                    break
                if c == "\\":
                    if i == len(text) or text[i] not in (quote, "\\"):
                        fail()
                    c = text[i]; i += 1
                value.append(c)
            else:
                fail()
            if i < len(text) and text[i] != separator:
                fail()
        else:
            while i < len(text) and text[i] != separator:
                if text[i] in (assignment, quote, "\\", "\r", "\n"):
                    fail()
                value.append(text[i]); i += 1
        out[key] = "".join(value)
        if i == len(text):
            break
        i += 1
        if i == len(text):
            fail()
    return out


def cef(text):
    """CEF:version|vendor|product|deviceVersion|signature|name|severity|extension.

    Explicit escapes, full header, no duplicate extension keys; never guess
    whether embedded '=' begins a new key (requires preceding space/key token).
    """
    if not text.startswith("CEF:") or "\r" in text or "\n" in text:
        fail()
    names = ("version", "vendor", "product", "device_version", "signature", "name", "severity")
    fields = {}
    cursor = 4
    for name in names:
        chars = []
        while cursor < len(text):
            c = text[cursor]; cursor += 1
            if c == "|":
                break
            if c == "\\":
                if cursor == len(text) or text[cursor] not in ("\\", "|"):
                    fail()
                c = text[cursor]; cursor += 1
            chars.append(c)
        else:
            fail()
        fields[name] = "".join(chars)
    if not fields["version"].isascii() or not fields["version"].isdigit():
        fail()
    if not all(fields[n] for n in names[1:]):
        fail()
    extension = {}
    while cursor < len(text):
        start = cursor
        while cursor < len(text) and (text[cursor].isascii() and (text[cursor].isalnum() or text[cursor] in "_.-")):
            cursor += 1
        if cursor == start or cursor == len(text) or text[cursor] != "=":
            fail()
        key = text[start:cursor]
        if key in extension:
            fail()
        cursor += 1; chars = []
        while cursor < len(text):
            c = text[cursor]
            if c == "\\":
                cursor += 1
                if cursor == len(text) or text[cursor] not in ("\\", "=", "n", "r", "|"):
                    fail()
                chars.append({"n":"\n","r":"\r"}.get(text[cursor], text[cursor]))
                cursor += 1; continue
            if c == "=":
                fail()
            if c == " ":
                i = cursor + 1
                while i < len(text) and text[i].isascii() and (text[i].isalnum() or text[i] in "_.-"):
                    i += 1
                if i > cursor + 1 and i < len(text) and text[i] == "=":
                    cursor += 1; break
            chars.append(c); cursor += 1
        extension[key] = "".join(chars)
    return {"header": fields, "extensions": extension}


def decode(operation, raw):
    if type(raw) is not str:
        fail()
    kind = operation["kind"]
    if kind == "json":
        try:
            value = load_json(raw)
        except ContractError:
            fail()
        if type(value) is not (dict if operation["root"] == "object" else list):
            fail()
        return value
    if kind == "csv":
        fields = delimited(raw, operation["delimiter"], operation["quote"])
        if len(fields) != len(operation["columns"]):
            fail()
        return dict(zip(operation["columns"], fields))
    if kind == "kv":
        return kv(raw, operation["separator"], operation["assignment"], operation["quote"])
    if kind == "cef":
        return cef(raw)
    fail()
