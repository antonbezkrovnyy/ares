"""Separate S17 customer source-rule export for explicitly approved local material.

An exact-content allow decision is supplied by a trusted local operator, not by a
model, a source record, or a license inferred from data. No IR/events are exported.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat
import tempfile

from .bundle_registry import BundleRegistry, BundleError, _require
from .contracts import canonical_json, content_digest, digest_bytes
from .domains import RuleSet, ref

FORMAT_SPEC = {
    "id": "ares.f05.rules-format-guide/1.0.0",
    "common": "Each rule has format, id and version; IDs are unique tokens, versions semantic major.minor.patch. "
              "Exact refs are {id,version,digest} with SHA-256 over RFC 8785 canonical JSON of the entire source rule. "
              "A rule snapshot contains parsers, normalizers and taxonomies, each 1..32 rules; fields are limited to 32, "
              "one exact version per ID. No external dictionaries: enum mappings and module definitions are inline. "
              "Source selection is exact; execution never substitutes latest. Unknown or multiple Parser matches stop execution.",
    "parser": "ares.parser/1.0.0: source, capture_schema, codec, max_bytes (1..4096), discriminators, captures "
              "(unique name/key/required). ordered-kv: first bare required token, then single-space separated, ordered "
              "key=value tokens; optional tokens may be absent, values cannot contain '=', no extra tokens or other whitespace; "
              "no discriminators. json-object: exact string discriminators, closed key set, required captures present, "
              "flat scalar captures only; strict JSON (no duplicate keys, floats or unsafe integers). "
              "Presence distinct from null/empty. Full source candidate set is considered; resource error prevents unique success.",
    "normalization": "ares.normalization/1.0.0: parser exact ref, capture_schema must match, fields "
                     "(name,capture,operation,required,unit,mapping). Missing capture => missing. Null, empty, non-string "
                     "=> null, empty, type respectively. nonempty-string returns original string; enum uses exact inline "
                     "mapping or unknown_enum; uint-bytes accepts canonical unsigned decimal 0..9007199254740991, "
                     "unit bytes, negative/overflow => range, malformed => invalid; utc-timestamp requires YYYY-MM-DDTHH:MM:SS "
                     "plus Z or explicit +/-HH:MM (not -00:00), validates calendar/offset and converts to UTC seconds. "
                     "No inferred context; malformed/missing-zone => timestamp_context_or_format, invalid calendar/offset => invalid. "
                     "All non-byte units null. Required failure stops; optional failure omits value but records diagnostic. "
                     "Diagnostics ordered by field: normalization.<name>.<reason>.",
    "taxonomy": "ares.taxonomy/1.0.0: normalization exact ref; class_id, class_version, condition "
                "(field,equals on a normalized enum), core (event_time,action,subject,object mapped to normalized field names), "
                "module (id,version,fields [{name,field,type,unit,required}]). Exactly one applicable class required: "
                "none => taxonomy.no_class, multiple => taxonomy.multiple_classes. All core values and required module "
                "fields must exist or taxonomy.missing_capability. Type and unit must match exact Normalization field. "
                "Core event_time timestamp, other core roles string; module fields integer or string; optional absent omitted. "
                "Success includes class, typed core, module and version/lineage links, never fabricates missing values.",
    "examples": "Frozen positive, negative and boundary examples have id, category, raw (approved control input only), "
                "source, scope, observation_id, expected. Expected includes outcome, diagnostics, and only on complete "
                "core and modules. Compare exact expected JSON values/types and diagnostics order. Outcomes: complete, "
                "unknown_format, ambiguous_parser, parser_error, normalization_error, taxonomy_error. "
                "Use source rules and this guide to trace captures, normalized typed values and the class/module result."
}


# Old admitted exports are byte-for-byte unchanged. Only an actual v1.1
# snapshot with independent definitions selects the extended owner guide.
FORMAT_SPEC_MULTI = {
    **FORMAT_SPEC,
    "id":"ares.f05.rules-format-guide/1.1.0",
    "common":"Each rule/definition has format, id and version; IDs are unique tokens, versions semantic. "
             "Exact native refs are {id,version,digest}; digest covers the whole canonical source body. "
             "Snapshot contains parsers, normalizers, taxonomies and module_definitions when any taxonomy "
             "uses format 1.1.0. Definitions are independent semantic artifacts, not source bindings. "
             "No latest substitution. K01 release-manifest refs are separate from these native refs.",
    "parser":FORMAT_SPEC["parser"]+" literal-template: bounded exact ordered literal/capture parts and suffix; "
             "typed lexical modes token,uint,ipv4,hex,words, full consumption, all declared captures required.",
    "normalization":FORMAT_SPEC["normalization"]+" uint-port is canonical unsigned 0..65535, "
                    "uint-count canonical unsigned 0..9007199254740991, both unit null. "
                    "syslog-year-timestamp requires explicit owner fixed numeric offset mapping and local English-month "
                    "wall-clock capture; never infer source timezone.",
    "taxonomy":FORMAT_SPEC["taxonomy"]+" Version 1.1.0 replaces inline module with ordered modules attachments "
               "{module_ref,required,bindings:[{slot,field}]}. module_ref is exact native definition; "
               "each semantic slot is mapped to one compatible typed normalized field. Definition "
               "ares.taxonomy.module/1.0.0 has id/version/description, slots, fields, and applicability.all_of "
               "present/equals predicates. False optional applicability omits module; unknown applicability, "
               "false required applicability, missing required field or empty applied module fails closed. "
               "Each applied module row has id/version/definition_ref/fields; qualified lineage "
               "module/<id>/<field> includes exact module_definition ref. Legacy mapping still emits v1.0 shape "
               "even within a v1.1 bundle; v1.1 can have zero applied optional modules.",
    "examples":FORMAT_SPEC["examples"]+" Every complete v1.1 expected projection includes semantic lineage "
               "(capture,path,operation,module_definition for module paths); module definition refs and "
               "qualified field paths must match. Preserve all prior legacy controls exactly; include positive "
               "and successful boundary emissions for every referenced module."
}


@dataclass(frozen=True)
class ExportPolicy:
    scope: dict
    source_id: str
    rules_digest: str
    examples_digest: str
    mode: str = "read_export"


def _publish(directory: Path, filename: str, data: bytes):
    """Create a deterministic result without exposing a partial file or overwriting."""
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / filename
    fd, temporary = tempfile.mkstemp(prefix=".rules-export-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        try:
            os.link(temporary, target)
        except FileExistsError:
            pass
        # Check existing path with no symlink traversal and no pipe/device reads.
        readfd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            with os.fdopen(readfd, "rb") as inp:
                _require(stat.S_ISREG(os.fstat(inp.fileno()).st_mode), "export.destination")
                _require(inp.read(len(data) + 1) == data, "export.conflict")
        except Exception:
            raise
        dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        os.unlink(temporary)
    return target


def export_rules(registry: BundleRegistry, pin: dict, policy: ExportPolicy, directory: str | Path) -> dict:
    """Read a pinned admitted snapshot, validate exact authorization, write one JSON export.

    Caller must authorize every source literal and control input in the two digests.
    Modes are local labels only (not license verification). Refuse anything outside
    approved exact content, including otherwise well-formed real source records.
    """
    _require(policy.mode in {"active", "read_export"} and policy.scope == pin.get("scope")
             and policy.source_id == pin.get("source_id"), "export.policy")
    evidence = registry.evidence(pin)
    m = evidence["manifest"]
    rules = RuleSet.from_dict(registry.rules(pin)).to_dict()
    _require(all(n["format"]=="ares.normalization/1.0.0" for n in rules["normalizers"]), "export.chain_unverified")
    examples = evidence["examples"]
    _require(content_digest(rules) == m["rules_digest"] == policy.rules_digest
             and content_digest(examples) == m["examples_digest"] == policy.examples_digest, "export.policy")
    _require({e["category"] for e in examples} == {"positive", "negative", "boundary"}, "export.examples")
    # Local admitted RuleSet already verifies entire exact closure. Rebuilding here
    # ensures that export does not rely on trusting an arbitrary reference payload.
    releases = {name: [ref(r) for r in rows] for name, rows in rules.items()}
    dependencies = [{"rule": ref(n), "depends_on": n["parser"]} for n in rules["normalizers"]]
    dependencies += [{"rule": ref(t), "depends_on": t["normalization"]} for t in rules["taxonomies"]]
    dependencies += [{"rule":ref(t),"depends_on":a["module_ref"]}
                     for t in rules["taxonomies"] if t["format"]=="ares.taxonomy/1.1.0"
                     for a in t["modules"]]
    documents = {"source_rules": rules, "control_examples": examples,
                 "format_guide": FORMAT_SPEC_MULTI if "module_definitions" in rules else FORMAT_SPEC,
                 "validation_summary": {"passed": evidence["gate"]["passed"],
                                        "validator_version": m["validator_version"],
                                        "runtime_version": m["runtime_version"],
                                        "validation_digest": m["validation_digest"],
                                        "examples_digest": m["examples_digest"],
                                        "checks": [{"id": row["id"], "category": row["category"],
                                                    "passed": row["passed"]} for row in evidence["gate"]["checks"]],
                                        "limitations": "F05 bounded local controls, not production quality or SIEM conversion"}}
    manifest = {"format": "ares.source-rules-export/1.0.0", "scope": policy.scope, "source_id": policy.source_id,
                "source_bundle_id": pin["bundle_id"], "formats": sorted({r["format"] for rows in rules.values() for r in rows}),
                "releases": releases, "dependencies": dependencies,
                "rights": "operator-approved local source-rule read/export; not distribution or Exchange authorization",
                "objects": {k: content_digest(v) for k, v in documents.items()}}
    export_id = content_digest(manifest)
    manifest["export_id"] = export_id
    body = canonical_json({"manifest": manifest, **documents}) + b"\n"
    target = _publish(Path(directory), export_id + ".source-rules.json", body)
    return {"export_id": export_id, "path": str(target), "digest": digest_bytes(body)}
