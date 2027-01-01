"""Conservative experimental prefilter; never selects a winning parser.

Every excluded candidate must be known to return a plain no-match (never
resource/error) for the same input. Capacity exhaustion falls back to all.
"""
from __future__ import annotations
from collections import deque
from bisect import bisect_left
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class IndexLimits:
    max_states: int
    max_pattern_bytes: int
    max_scan_bytes: int
    max_json_pins: int

    def __post_init__(self):
        for bound in (self.max_states, self.max_pattern_bytes,
                      self.max_scan_bytes, self.max_json_pins):
            if type(bound) is not int or bound < 1:
                raise ValueError("candidate.index.limit")


class _Capacity(Exception):
    pass


class _Automaton:
    """Shared trie storage; optional Aho–Corasick links, bitset outputs."""

    def __init__(self, patterns, max_states, *, aho):
        if max_states < 1:
            raise _Capacity
        self.edges = [{}]
        self.direct = [0]
        self.failure = [0]
        self.aho = aho
        for pattern, bit in patterns:
            state = 0
            for ch in pattern:
                child = self.edges[state].get(ch)
                if child is None:
                    if len(self.edges) >= max_states:
                        raise _Capacity
                    child = len(self.edges)
                    self.edges[state][ch] = child
                    self.edges.append({})
                    self.direct.append(0)
                    self.failure.append(0)
                state = child
            self.direct[state] |= bit
        if aho:
            pending = deque(self.edges[0].values())
            while pending:
                state = pending.popleft()
                for ch, child in self.edges[state].items():
                    pending.append(child)
                    ancestor = self.failure[state]
                    while ancestor and ch not in self.edges[ancestor]:
                        ancestor = self.failure[ancestor]
                    fallback = self.edges[ancestor].get(ch, 0)
                    self.failure[child] = fallback
                    self.direct[child] |= self.direct[fallback]

    def find(self, raw):
        state = hits = 0
        if self.aho:
            for ch in raw:
                while state and ch not in self.edges[state]:
                    state = self.failure[state]
                state = self.edges[state].get(ch, 0)
                hits |= self.direct[state]
        else:
            for ch in raw:
                child = self.edges[state].get(ch)
                if child is None:
                    break
                state = child
                hits |= self.direct[state]
        return hits


@dataclass(frozen=True)
class Selection:
    positions: tuple[int, ...]
    source_count: int
    used_index: bool

    @property
    def evaluated_count(self):
        return len(self.positions)


@dataclass(frozen=True)
class _Group:
    positions: tuple[int, ...]
    thresholds: tuple[int, ...]
    resource_masks: tuple[int, ...]
    fallback: int
    prefix: _Automaton | None
    aho: _Automaton | None
    json_pins: dict[tuple[str, str], int] | None
    disabled: bool
    states: int
    pattern_bytes: int


class CandidateIndex:
    """Detached shape-validated RuleSet parser snapshot only.

    Positions refer to original immutable parser array entries, not priority.
    All stored material is trusted grammar metadata; no observed records retained.
    Explicit experimental index counts are not runtime/product policy.
    """
    def __init__(self, parsers, *, limits: IndexLimits, strategy="hybrid"):
        if type(limits) is not IndexLimits or strategy not in ("trie", "aho", "hybrid"):
            raise ValueError("candidate.index.config")
        self._limits = limits
        self._groups = {}
        groups = {}
        for position, parser in enumerate(parsers):
            groups.setdefault(parser["source"], []).append((position, parser))
        states_left = limits.max_states
        bytes_left = limits.max_pattern_bytes
        json_left = limits.max_json_pins
        for source, rows in groups.items():
            positions = tuple(pos for pos, _ in rows)
            sizes={}
            for local,(_,p)in enumerate(rows):
                sizes[p["max_bytes"]]=sizes.get(p["max_bytes"],0)|(1<<local)
            thresholds=tuple(sorted(sizes));masks=[0]
            for n in thresholds:masks.append(masks[-1]|sizes[n])
            resource_masks=tuple(masks)
            prefix, substring, json_pins = [], [], {}
            fallback = pattern_bytes = pins = 0
            try:
                for local, (_, rule) in enumerate(rows):
                    bit = 1 << local
                    codec = rule["codec"]
                    pattern = None
                    if codec == "json-object":
                        # Exact decoded comparisons: raw JSON can use escapes.
                        key, value = min(rule["discriminators"].items())
                        pins += 1
                        if pins > json_left:
                            raise _Capacity
                        json_pins[(key, value)] = json_pins.get((key, value), 0) | bit
                        continue
                    if codec == "literal-template":
                        parts = rule["template"]["parts"]
                        first = parts[0]["literal"]
                        literals = [x["literal"] for x in parts] + [rule["template"]["suffix"]]
                        if first and strategy in ("trie", "hybrid"):
                            pattern = first
                            dest = prefix
                        elif strategy in ("aho", "hybrid"):
                            pattern = max(literals, key=lambda x: (len(x.encode("utf-8")), x))
                            dest = substring
                    elif codec == "ordered-kv" and strategy in ("aho", "hybrid"):
                        # Later mandatory capture implies literal ASCII space + key + '='.
                        mandatory = [" " + c["key"] + "=" for c in rule["captures"][1:] if c["required"]]
                        if mandatory:
                            pattern = max(mandatory, key=lambda x: (len(x), x))
                            dest = substring
                    # Graph can fail before testing a necessary success literal;
                    # all graph and otherwise uncertain candidates stay.
                    if not pattern:
                        fallback |= bit
                        continue
                    pattern = pattern.encode("utf-8")
                    pattern_bytes += len(pattern)
                    if pattern_bytes > bytes_left:
                        raise _Capacity
                    dest.append((pattern, bit))
                trie = _Automaton(prefix, states_left, aho=False) if prefix else None
                states = len(trie.edges) if trie else 0
                ac = _Automaton(substring, states_left - states, aho=True) if substring else None
                states += len(ac.edges) if ac else 0
                group = _Group(positions, thresholds, resource_masks, fallback, trie, ac, json_pins,
                               False, states, pattern_bytes)
                states_left -= states
                bytes_left -= pattern_bytes
                json_left -= pins
            except _Capacity:
                # Atomic per-source degradation, never a partial proof table.
                group = _Group(positions, thresholds, resource_masks, (1 << len(rows)) - 1,
                               None, None, None, True, 0, 0)
            self._groups[source] = group

    def source_positions(self, source):
        group = self._groups.get(source)
        return group.positions if group else ()

    def statistics(self):
        return {"sources": len(self._groups),
                "disabled_sources": sum(g.disabled for g in self._groups.values()),
                "states": sum(g.states for g in self._groups.values()),
                "pattern_bytes": sum(g.pattern_bytes for g in self._groups.values()),
                "json_pins": sum(len(g.json_pins or {}) for g in self._groups.values())}

    def select(self, raw_utf8: bytes, source: str, json_record: Any) -> Selection:
        """Caller supplies exact shared F01 strict decoder result.

        Encoding, global input bounds and JSON-load error semantics belong to the
        full evaluator. Individually over-limit rules are retained even when
        provably not a match, because reference evaluation reports their errors.
        """
        g = self._groups.get(source)
        if not g:
            return Selection((), 0, False)
        count = len(g.positions)
        if g.disabled or len(raw_utf8) > self._limits.max_scan_bytes:
            return Selection(g.positions, count, False)
        hits = g.fallback
        if g.prefix:
            hits |= g.prefix.find(raw_utf8)
        if g.aho:
            hits |= g.aho.find(raw_utf8)
        if isinstance(json_record, dict):
            for key, value in json_record.items():
                if type(value) is str:
                    hits |= g.json_pins.get((key, value), 0)
        hits |= g.resource_masks[bisect_left(g.thresholds,len(raw_utf8))]
        positions=[]
        while hits:
            lowest=hits&-hits
            positions.append(g.positions[lowest.bit_length()-1]);hits^=lowest
        return Selection(tuple(positions),count,True)


class IndexedParser:
    """Explicit opt-in A73 experiment for an immutable exact RuleSet.

    Full scan and indexed calls share the same detached snapshot and evaluator.
    No state or metrics includes raw observations. No production path uses this
    class unless explicitly chosen by the experiment harness.
    """
    def __init__(self,rules,*,limits:IndexLimits,strategy="hybrid"):
        from .rules import RuleSet
        if type(rules)is not RuleSet:raise ValueError("candidate.index.ruleset")
        self._snapshot=rules.to_dict()
        self.rules_digest=rules.digest
        groups={}
        for parser in self._snapshot["parsers"]:groups.setdefault(parser["source"],[]).append(parser)
        # Full and indexed experiments share the same source partition and
        # cached diagnostic predicate; no hidden all-parser scan on lookup.
        self._source_groups={source:(tuple(ps),all(p["codec"]=="json-object" for p in ps)) for source,ps in groups.items()}
        self._index=CandidateIndex(self._snapshot["parsers"],limits=limits,strategy=strategy)

    def statistics(self):
        return self._index.statistics()

    def observe(self,raw,source,*,indexed=True):
        from .pipeline import _parse_snapshot
        metrics={}
        result=_parse_snapshot(self._snapshot,raw,source,index=self._index if indexed else None,measurement=metrics,source_groups=self._source_groups)
        return result,metrics
