"""K03 bounded observations and frozen owner checks. No model, regex authoring or network."""
from __future__ import annotations

import copy
from typing import Any

from .contracts import ContractError, canonical_json, content_digest, digest_bytes, load_json
from .domains.pipeline import parse
from .domains.rules import MAX_FIELDS, MAX_INPUT_BYTES, MAX_RULES, DomainError, parser_shape, ref, token

MAX_CONTROLS = 64
CATEGORIES = ("positive", "negative", "boundary")
OUTCOMES = ("unique_match", "unknown_format", "ambiguous_parser", "parser_error")


class ParserResearchError(ValueError):
    """Stable local reason; never echo the sample, capture or rule text."""
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def ensure(ok: bool, code: str) -> None:
    if not ok:
        raise ParserResearchError(code)


def check_rule(rule: dict) -> dict:
    try:
        ensure(type(rule) is dict and rule.get("format") == "ares.parser/1.0.0", "parser.invalid_rule")
        ensure(len(canonical_json(rule)) <= 16384, "parser.rule_size")
        parser_shape(rule)
        return copy.deepcopy(rule)
    except (KeyError, TypeError, DomainError, ContractError, RecursionError):
        raise ParserResearchError("parser.invalid_rule") from None


def record_bytes(raw: str) -> bytes:
    try:
        ensure(isinstance(raw, str) and len(raw) <= MAX_INPUT_BYTES * 2, "parser.sample_size")
        data = raw.encode("utf-8", "strict")
        # A single bounded over-limit observation can verify refusal by the parser.
        ensure(len(data) <= MAX_INPUT_BYTES * 2, "parser.sample_size")
        return data
    except UnicodeError:
        raise ParserResearchError("parser.invalid_encoding") from None


class _ParserSet:
    """A checked Parser-only projection for the very same F05 interpreter as Runtime validation.

    RuleSet also requires downstream rules; don't invent any just to test a parser.
    """
    def __init__(self, rule: dict, peers):
        ensure(isinstance(peers, (tuple, list)) and len(peers) <= MAX_RULES, "parser.peer_limit")
        self.rule = check_rule(rule)
        self.peers = []
        seen = {content_digest(self.rule)}
        for peer in peers:
            peer = check_rule(peer)
            digest = content_digest(peer)
            if digest not in seen:
                self.peers.append(peer)
                seen.add(digest)
        ensure(len(self.peers) + 1 <= MAX_RULES, "parser.peer_limit")

    def to_dict(self):
        return {"parsers": [self.rule, *self.peers]}


def _execute(family: _ParserSet, raw: str, source: str) -> dict:
    ensure(token(source), "parser.source_invalid")
    data = record_bytes(raw)
    result = parse(family, raw, source)
    unique = result["outcome"] == "unique_match"
    # Neither F05 codec accepts a prefix. Without one unambiguous *full* match
    # no byte is attributed to an accepted parser; retain the entire input locally.
    return {**result, "residual": "" if unique else raw,
            "provenance": {"source": source, "input_digest": digest_bytes(data),
                           "input_bytes": len(data), "target": ref(family.rule),
                           "matched_parsers": copy.deepcopy(result["matched_parsers"])}}


def run_parser(rule: dict, raw: str, *, source: str, competing_rules=()) -> dict:
    """Owner-only observation; contains source values. Not a model/control-plane result."""
    return _execute(_ParserSet(rule, competing_rules), raw, source)


def freeze_controls(controls, *, max_path=106) -> list[dict]:
    ensure(type(max_path) is int and 106 <= max_path <= MAX_INPUT_BYTES+102, "parser.controls_invalid")
    ensure(isinstance(controls, (tuple, list)) and len(controls) <= MAX_CONTROLS, "parser.controls_invalid")
    ids, samples = set(), set()
    for row in controls:
        ensure(type(row) is dict and set(row) == {"id", "category", "raw", "expected"}
               and token(row["id"]) and row["id"] not in ids and row["category"] in CATEGORIES,
               "parser.controls_invalid")
        ids.add(row["id"])
        raw, expected = row["raw"], row["expected"]
        digest = digest_bytes(record_bytes(raw))
        ensure(digest not in samples, "parser.duplicate_control_input")
        samples.add(digest)
        ensure(type(expected) is dict and set(expected) == {"outcome", "captures", "residual"}
               and expected["outcome"] in ("unique_match", "unknown_format", "candidate_rejected")
               and type(expected["residual"]) is str, "parser.controls_invalid")
        record_bytes(expected["residual"])
        unique = expected["outcome"] == "unique_match"
        ensure((row["category"] != "positive" or unique) and (row["category"] != "negative" or not unique),
               "parser.controls_invalid")
        captures = expected["captures"]
        if not unique:
            ensure(captures is None, "parser.controls_invalid")
            continue
        ensure(type(captures) is dict and 0 < len(captures) <= MAX_FIELDS, "parser.controls_invalid")
        for key, c in captures.items():
            ensure(token(key) and type(c) is dict and c.get("state") in ("present", "missing")
                   and set(c) == ({"state", "path", "value"} if c["state"] == "present" else {"state", "path"})
                   and type(c["path"]) is str and len(c["path"]) <= max_path
                   and (c.get("value") is None or type(c.get("value")) in (str, bool, int)), "parser.controls_invalid")
    try:
        data = list(controls)
        ensure(len(canonical_json(data)) <= 1024 * 1024, "parser.controls_invalid")
        return copy.deepcopy(data)
    except (ContractError, RecursionError, TypeError):
        raise ParserResearchError("parser.controls_invalid") from None


def evaluate_parser(rule: dict, controls, *, competing_rules=()) -> dict:
    """Validate exactly this grammar against independently supplied, frozen cases.

    A second match or a resource error never passes. Empty/missing categories fail.
    A positive must match the *candidate*, not just some peer. A candidate report is
    not evidence of global uniqueness, downstream compatibility or safe publication.
    """
    frozen = freeze_controls(controls)
    family = _ParserSet(rule, competing_rules)
    target, rows = ref(family.rule), []
    alone = _ParserSet(family.rule, ())
    for row in frozen:
        observed = _execute(family, row["raw"], family.rule["source"])
        expect = row["expected"]
        match = observed["outcome"]
        projection = {k: observed[k] for k in ("outcome", "captures", "residual")}
        if expect["outcome"] == "candidate_rejected" and match in ("unique_match", "unknown_format"):
            # Explicit cross-family negative: the candidate must reject the raw
            # record; another legitimate parser may consume it. Never let a peer
            # error or ambiguity become a pass, even on such a negative.
            own = _execute(alone, row["raw"], family.rule["source"])
            if own["outcome"] == "unknown_format":
                projection = {"outcome": "candidate_rejected", "captures": own["captures"], "residual": own["residual"]}
        reason = "ok"
        if match in ("parser_error", "ambiguous_parser") or projection["outcome"] != expect["outcome"]:
            reason = "outcome"
        elif projection["outcome"] == "unique_match" and observed["parser"] != target:
            reason = "different_rule"
        elif canonical_json(projection["captures"]) != canonical_json(expect["captures"]):
            reason = "captures"
        elif projection["residual"] != expect["residual"]:
            reason = "residual"
        rows.append({"id": row["id"], "category": row["category"], "outcome": match, "reason": reason,
                     "passed": reason == "ok", "sample_digest": observed["provenance"]["input_digest"],
                     "projection_digest": content_digest(projection),
                     "expected_digest": content_digest(expect),
                     "matched_parsers": observed["matched_parsers"]})
    checks = {cat: any(r["category"] == cat for r in rows) and
              all(r["passed"] for r in rows if r["category"] == cat) for cat in CATEGORIES}
    return {"passed": all(checks.values()), "checks": checks, "rows": rows,
            "rule_ref": target, "controls_digest": content_digest(frozen),
            "peer_refs": [ref(p) for p in family.peers], "validator": "parser.exact.v1"}


def probe_format(raw: str | None) -> dict:
    """Bounded structural hint only. Probe never establishes parser applicability."""
    if raw is None:
        return {"format": "unavailable", "fields": 0, "bytes": 0}
    data = record_bytes(raw)
    if len(data) > MAX_INPUT_BYTES:
        return {"format": "over_budget", "fields": 0, "bytes": len(data)}
    try:
        obj: Any = load_json(raw)
    except ContractError:
        obj = None
    if type(obj) is dict and 0 < len(obj) <= MAX_FIELDS and all(type(v) not in (dict, list) for v in obj.values()):
        return {"format": "json-object", "fields": len(obj), "bytes": len(data)}
    parts = raw.split(" ", MAX_FIELDS)
    if (0 < len(parts) <= MAX_FIELDS and parts[0] and "=" not in parts[0]
            and all(c == " " or not c.isspace() for c in raw)
            and all(p.count("=") == 1 and token(p.partition("=")[0]) for p in parts[1:])
            and len({p.partition("=")[0] for p in parts[1:]}) == len(parts) - 1
            and not raw.lstrip().startswith(("{", "["))):
        return {"format": "ordered-kv", "fields": len(parts), "bytes": len(data)}
    # Conservative structural hint, not a universal syslog decoder or a
    # candidate rule. A printable PRI-prefixed record can be investigated by
    # literal-template; the owner still must prove every boundary and capture.
    if raw.startswith("<") and all(" " <= ch <= "~" for ch in raw):
        end = raw.find(">", 1, 5)
        pri = raw[1:end] if end > 0 else ""
        if pri and all("0" <= c <= "9" for c in pri) and int(pri) <= 191 and end + 1 < len(raw):
            return {"format": "literal-template", "fields": min(MAX_FIELDS, len(raw.split())), "bytes": len(data)}
    return {"format": "unsupported", "fields": 0, "bytes": len(data)}


def parser_publication_gate(context, *, trusted_controls):
    """Independent K01 Parser publisher for native rules without foreign dependencies.

    The trust set must come from an owner separate from the candidate writer. K01
    supplied these detached, integrity-checked, exact references. Re-evaluate the
    prospective peer set in BOTH directions; never infer coverage from search rank.
    A change with downstream consumers requires a stronger cross-domain gate.
    """
    checks = dict.fromkeys((*CATEGORIES, "regression"), False)

    def controls_for(record, records):
        target = record["ref"]
        matches = [e for e in records if e["ref"] in trusted_controls and e["ref"] in record["evidence"]
                   and e["ref"]["kind"] == "controls" and e["ref"]["domain"] == "parser"
                   and e["ref"]["scope"] == target["scope"] and type(e["content"]) is dict
                   and set(e["content"]) == {"target", "cases"} and e["content"]["target"] == target["id"]]
        ensure(len(matches) == 1, "parser.independent_controls_required")
        return matches[0]["content"]["cases"]

    try:
        rec, previous = context["candidate"], context["previous"]
        target, rule = rec["ref"], check_rule(rec["content"])
        ensure(target["domain"] == "parser" and target["kind"] == "rule"
               and target["id"] == rule["id"] and target["version"] == rule["version"], "parser.wrong_identity")
        # Parser can run this subset standalone. Do not wave through an IR,
        # dictionary or downstream compatibility edge this validator cannot prove.
        ensure(not context["dependencies"] and not context["dependency_closure"] and not context["impacted"],
               "parser.impact_unverified")
        peers = []
        for peer in context["peers"]:
            p = peer["ref"]
            ensure(p["domain"] == "parser" and p["kind"] == "rule" and p["scope"] == target["scope"]
                   and p["id"] == peer["content"]["id"] and p["version"] == peer["content"]["version"],
                   "parser.wrong_identity")
            if peer["content"]["source"] == rule["source"]:
                peers.append(peer)
        peer_rules = [p["content"] for p in peers]
        # Check that the new rule accepts the right things and doesn't create
        # ambiguities with the owner's current set, on the candidate's own suite.
        report = evaluate_parser(rule, controls_for(rec, context["evidence"]), competing_rules=peer_rules)
        checks.update(report["checks"])
        regression = True
        if previous is not None:
            ensure(previous["ref"]["scope"] == target["scope"] and previous["ref"]["id"] == target["id"]
                   and previous["content"]["source"] == rule["source"], "parser.baseline_mismatch")
            regression = evaluate_parser(rule, controls_for(previous, context["previous_evidence"]),
                                         competing_rules=peer_rules)["passed"]
        for peer in peers:
            prospective = [rule, *(p["content"] for p in peers if p["ref"] != peer["ref"])]
            regression &= evaluate_parser(peer["content"], controls_for(peer, context["related_evidence"]),
                                          competing_rules=prospective)["passed"]
        checks["regression"] = bool(regression)
    except (ParserResearchError, ContractError, KeyError, TypeError, ValueError):
        # Leave unproven checks false; K01 retains rejected idempotent publication intent.
        checks["regression"] = False
    return {"passed": all(checks.values()), "validator": "parser.exact.v1", "policy": "parser.owner.frozen.v1",
            "checks": checks}
