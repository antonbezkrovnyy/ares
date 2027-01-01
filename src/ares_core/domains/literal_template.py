"""Bounded, deterministic literal-template reference decoder.

The rule controls only literal delimiters and closed capture modes. No regex,
generated code, backtracking, arbitrary field transformations or timezone
interpretation. Each capture retains the exact observed ASCII text.
"""
from __future__ import annotations


def _digits(text):
    return bool(text) and all("0" <= c <= "9" for c in text)


def _valid_value(value, mode):
    if not value or " " in value:
        return False
    if mode == "token":
        return True
    if mode == "uint":
        return _digits(value)
    if mode == "hex":
        return value.startswith("0x") and len(value) > 2 and all(c in "0123456789abcdefABCDEF" for c in value[2:])
    if mode == "ipv4":
        octets = value.split(".")
        return len(octets) == 4 and all(0 < len(o) <= 3 and _digits(o) and
               (len(o) == 1 or o[0] != "0") and int(o) <= 255 for o in octets)
    return False


def _words_end(raw, start, count):
    cursor = start
    for i in range(count):
        if cursor >= len(raw) or raw[cursor] == " ":
            return None
        end = raw.find(" ", cursor)
        if end == -1:
            end = len(raw)
        if i + 1 == count:
            return end
        if end == len(raw):
            return None
        cursor = end
        while cursor < len(raw) and raw[cursor] == " ":
            cursor += 1
    return None


def decode_literal_template(raw, rule):
    """One deterministic bounded pass; caller checked rule shape/input bytes."""
    if not all(" " <= ch <= "~" for ch in raw):
        return None
    template = rule["template"]
    parts = template["parts"]
    cursor = 0
    record = {}
    for index, part in enumerate(parts):
        literal = part["literal"]
        if not raw.startswith(literal, cursor):
            return None
        start = cursor + len(literal)
        delimiter = parts[index + 1]["literal"] if index + 1 < len(parts) else template["suffix"]
        if part["mode"] == "words":
            end = _words_end(raw, start, part["words"])
            if end is None or not raw.startswith(delimiter, end):
                return None
        else:
            end = raw.find(delimiter, start) if delimiter else len(raw)
            if end < 0 or not _valid_value(raw[start:end], part["mode"]):
                return None
        record[part["key"]] = raw[start:end]
        cursor = end
    suffix = template["suffix"]
    return record if raw[cursor:] == suffix else None
