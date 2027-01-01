"""Read-only K03 Parser investigation views over exact local F05 capabilities and receipts.

No interpreter expansion, raw evidence export, catalog mutation, external retrieval or
new user-selected identity. The Parser owner supplies the same scoped accessors as K03.
"""
from __future__ import annotations

from .domains.rules import MAX_FIELDS, MAX_INPUT_BYTES, MAX_RULES, capture_path
from .parser_controls import CATEGORIES, MAX_CONTROLS, OUTCOMES, ensure

_FORMATS = ("ordered-kv", "json-object", "literal-template")
_UNSUPPORTED = ("csv", "cef", "kv-flex", "grok", "pipeline", "xml", "syslog-envelope")
_COMPONENTS = ("rule", "capture", "discriminator", "literal", "atom", "composite", "pipeline")
_SIGNALS = ("missing_sample", "ambiguous", "capture_gap", "unsupported_codec")
_NEXT = ("probe", "search", "inspect", "draft", "evaluate", "repair", "finish_candidate",
         "request_evidence", "request_capability", "defer", "operator", "readback", "continue")
# Static developer-owned meanings/recovery. Never interpolate raw arguments or
# return a provider exception. These are descriptions of observed/registered
# codes, not model-written explanations masquerading as verified diagnoses.
_EXPLANATIONS = {
    "unique_match": ("validation", "evaluate", "Exactly one complete parser matched.", "Verify the independent controls before finish."),
    "unknown_format": ("format", "probe", "No confirmed parser consumed the record.", "Probe the permitted sample, inspect candidates and their framing."),
    "ambiguous_parser": ("validation", "inspect", "Two or more complete candidates matched.", "Compare applicability and refine a candidate; do not choose first match."),
    "parser_error": ("validation", "inspect", "A potential parser could not be safely evaluated.", "Inspect the bounded failure and resource constraints."),
    "parser.source": ("identity", "search", "No parser for this source was selected.", "Search the authorized local registry for the declared source."),
    "parser.encoding": ("format", "request_evidence", "The input is not a permitted UTF-8 record.", "Request a correctly encoded observation or report unsupported format."),
    "parser.resource": ("resource", "request_capability", "Input exceeds a parser resource bound.", "Report the bounded format/resource limitation; do not truncate evidence."),
    "parser.decode": ("format", "probe", "Strict JSON decoding failed.", "Probe the observed record and check its supported framing."),
    "parser.no_match": ("format", "repair", "The input did not satisfy the grammar.", "Inspect a permitted training sample; revise the hypothesis."),
    "parser.multiple": ("validation", "inspect", "Multiple parsers matched the same record.", "Inspect both candidates and their applicability; retain ambiguity."),
    "outcome": ("validation", "evaluate", "A frozen outcome differed or execution was uncertain.", "Compare candidate outcomes on authorized training; re-evaluate a corrected draft."),
    "different_rule": ("validation", "inspect", "A different parser matched the positive control.", "Do not claim the peer's captures; inspect competing candidates."),
    "captures": ("validation", "repair", "The frozen capture projection differed.", "Inspect allowed capture names, states, types and source paths on training."),
    "residual": ("validation", "repair", "Full consumption or rejection residual differed.", "Check the grammar's boundaries rather than discarding a suffix."),
    "missing_sample": ("input", "request_evidence", "More independent or training observations are required.", "Report the concrete evidence need."),
    "ambiguous": ("validation", "inspect", "An ambiguity was observed.", "Inspect competing applicability and revise only with evidence."),
    "capture_gap": ("validation", "repair", "A capture contract mismatch was observed.", "Review candidate capture definitions; report a capability gap if unsupported."),
    "unsupported_codec": ("capability", "request_capability", "The required format is outside the supported profile or bounds.", "Report the missing capability; no arbitrary interpreter is available."),
    "tool.invalid_arguments": ("schema", "inspect", "Tool arguments did not satisfy the closed schema.", "Read the registered argument contract; correct the specific selector."),
    "tool.rejected": ("validation", "inspect", "The owner rejected a tool call without an effect.", "Check workspace, actual task slots, inputs and preconditions before a different call."),
    "parser.slot_unbound": ("identity", "inspect", "The requested catalog, draft or proposal position has no authorized binding.", "Read workspace. Catalog and draft positions are separate. To create a candidate use action=propose with a fresh draft slot and the full rule. Evaluate only a committed draft or bound catalog position."),
    "parser.sample_missing": ("input", "request_evidence", "The selected zero-based training sample is unavailable.", "Read training_count in workspace or case_status. Only probe or run existing indices; request authorized evidence or defer if absent."),
    "parser.base_invalid": ("identity", "inspect", "Repair did not select a distinct existing draft base.", "Use workspace to select an existing draft base and a new free draft position."),
    "parser.slot_invalid": ("schema", "inspect", "The selected slot is outside its bounded namespace.", "Use actual workspace positions, not guessed IDs."),
    "parser.stale_proposal": ("identity", "inspect", "The protected proposal was not bound to this exact step.", "Do not replay the old action. Use a fresh slot and inline propose if a new hypothesis is justified."),
    "parser.stale_base": ("identity", "inspect", "The repair base no longer matches its exact precondition.", "Read the exact current draft position and choose a fresh hypothesis or defer."),
    "parser.stale_candidate": ("identity", "inspect", "The candidate no longer matches its exact precondition.", "Read the authorized position and evaluate only the exact candidate."),
    "parser.unsupported_signal": ("validation", "inspect", "No owner-observed basis supports the requested typed signal.", "Inspect actual outcomes and choose a grounded report or defer, not a fabricated signal."),
    "tool.repeated_failed_mutation": ("validation", "defer", "An unchanged failed mutation was repeated.", "Change the evidence-backed hypothesis or report the unresolved limitation."),
    "validation.failed": ("validation", "repair", "Independent owner validation did not pass.", "Inspect candidate status and repair; never force finish."),
    "proposal.invalid_output": ("schema", "inspect", "The proposed response did not satisfy its approved schema.", "Review the allowed rule fields and tool selectors; submit a different valid response."),
    "artifact.stale_validation": ("identity", "evaluate", "A pinned artifact or validation basis changed.", "Re-read current authorized inputs and obtain fresh validation."),
    "resource.quota_exhausted": ("resource", "defer", "The approved resource budget is exhausted.", "Stop; request a new trusted allowance if appropriate."),
    "resource.unavailable": ("resource", "defer", "An admitted resource is currently unavailable.", "Defer without substituting another payer or provider."),
    "input.unavailable": ("input", "request_evidence", "The requested material is unavailable.", "Request a permitted input; do not fabricate an observation."),
    "input.expired": ("input", "request_evidence", "The authorized input has expired.", "Request new authorization or new evidence."),
    "policy.denied": ("policy", "operator", "The actor or action is not authorized.", "Respect the boundary; ask the authorized owner to decide."),
    "scope.denied": ("policy", "operator", "The selected reference is outside this task scope.", "Never substitute or inspect neighboring tenant material."),
    "effect.unknown": ("effect", "readback", "The outcome of a prior dispatch is uncertain.", "Only authorized readback/reconciliation may settle it; no replay."),
    "schema.invalid": ("schema", "inspect", "A registered contract did not validate.", "Review the contract; do not echo submitted contents as diagnostics."),
    "schema.unsupported": ("capability", "request_capability", "The requested schema profile is unavailable.", "Report the required capability rather than bypass validation."),
    "executor.stale_epoch": ("effect", "defer", "The execution attempt is no longer current.", "Stop; wait for a trusted new admission."),
    "integrity.failed": ("identity", "operator", "A trusted reference or receipt integrity check failed.", "Do not retry or treat the artifact as usable; escalate."),
}


def _enum(*values):
    return {"type": "string", "enum": list(values)}


def _number(maximum):
    return {"type": "integer", "minimum": 0, "maximum": maximum}


def _array(values):
    return {"type": "array", "items": _enum(*values), "maxItems": len(values), "uniqueItems": True}


_BOOL = {"type": "boolean"}
_SLOT = {"target": _enum("catalog", "draft"), "slot": _number(7)}
_NEXT_SCHEMA = _enum(*_NEXT)
_MISMATCH_REASONS = ("outcome", "different_rule", "captures", "residual")
_SLOT_LIST = {"type": "array", "items": _number(7), "maxItems": 8, "uniqueItems": True}
NAMES = frozenset("parser." + t for t in ("capabilities", "workspace", "inspect_format", "inspect_component", "case_status", "explain"))


def evaluation_fields():
    return {"failed_outcomes": _array(OUTCOMES), "mismatch_reasons": _array(_MISMATCH_REASONS),
            "overlap_controls": _number(MAX_CONTROLS)}


def evaluation_observations(report):
    """Exact bounded aggregate over actual failed controls; no IDs or values."""
    failed = [r for r in report["rows"] if not r["passed"]]
    return {"failed_outcomes": [v for v in OUTCOMES if any(r["outcome"] == v for r in failed)],
            "mismatch_reasons": [v for v in _MISMATCH_REASONS if any(r["reason"] == v for r in failed)],
            "overlap_controls": sum(r["outcome"] == "ambiguous_parser" for r in failed)}



def inspection_specs():
    """Append the returned rows to Parser's ordinary F03 descriptors; all are read tools."""
    return (
        ("capabilities", "read", ("parser.observe",), {},
         {"formats": _array(_FORMATS), "max_input_bytes": _number(MAX_INPUT_BYTES),
          "max_fields": _number(MAX_FIELDS), "max_rules": _number(MAX_RULES),
          "reusable_component_authoring": _BOOL, "pipeline_execution": _BOOL,
          "external_reference_search": _BOOL, "semantic_rank_available": _BOOL}),
        ("workspace", "read", ("parser.observe", "parser.catalog"), {},
         {"catalog_slots": _SLOT_LIST, "draft_slots": _SLOT_LIST, "free_draft_slots": _SLOT_LIST,
          "training_count": _number(16), "observed_signals": _array(_SIGNALS)}),
        ("inspect_format", "read", ("parser.observe",), {"codec": _enum(*_FORMATS, *_UNSUPPORTED)},
         {"supported": _BOOL, "max_bytes": _number(MAX_INPUT_BYTES), "flat_only": _BOOL,
          "discriminator_required": _BOOL, "ordered_fields": _BOOL, "quoted_values": _BOOL,
          "optional_fields": _BOOL, "next": _NEXT_SCHEMA}),
        ("inspect_component", "read", ("parser.observe", "parser.catalog"),
         {**_SLOT, "component": _enum(*_COMPONENTS), "index": _number(MAX_FIELDS - 1)},
         {"supported": _BOOL, "present": _BOOL, "codec": _enum(*_FORMATS, "unavailable"),
          "captures": _number(MAX_FIELDS), "discriminators": _number(MAX_FIELDS),
          "required": _BOOL, "next": _NEXT_SCHEMA}),
        ("case_status", "read", ("parser.observe", "parser.catalog"), _SLOT,
         {"present": _BOOL, "training_count": _number(16), "control_categories": _array(CATEGORIES),
          "validation": _enum("not_run", "passed", "failed"), "failed_controls": _number(MAX_CONTROLS),
          "observed_signals": _array(_SIGNALS), **evaluation_fields(), "next": _NEXT_SCHEMA}),
        ("explain", "read", ("parser.observe",), {"code": _enum(*_EXPLANATIONS)},
         {"category": _enum("validation", "format", "identity", "resource", "input", "capability", "schema", "policy", "effect"),
          "next": _NEXT_SCHEMA, "retry_unchanged": _BOOL}),
    )


def _slot_key(args):
    return f"{args['target']}:{args['slot']}"


def record_evaluation(domain, task_id, args, data, candidate, report_ref):
    """Index only the immutable control summary and refs, inside the evaluation transaction.

    No raw rows or expected capture values are copied into this task-local lane.
    """
    domain._put(task_id, "inspection_evaluation", _slot_key(args),
                {"candidate": candidate, "report": report_ref, "data": data})


def _candidate(domain, task_id, args):
    if args.get("component") in set(_COMPONENTS) - {"rule", "capture", "discriminator", "literal"}:
        return None
    return domain.candidate_for_slot(task_id, args["slot"], target=args["target"])


def _unique_refs(refs):
    result = []
    for ref in refs:
        if ref not in result:
            result.append(ref)
    return result


def _workspace(domain, task_id):
    """Inventory exact scoped positions, not model-supplied guesses.

    Include protected proposal refs only as immutable preconditions. A slot
    with a bound proposal but no committed draft is not free and must not be
    advertised as a candidate. Catalog aliases are reauthorized as metadata.
    """
    from .parser_research import _ref
    catalog, drafts, free, signals = [], [], [], []
    refs, evidence = [], []
    for slot in range(8):
        published = domain.candidate_for_slot(task_id, slot, target="catalog")
        draft = domain.candidate_for_slot(task_id, slot, target="draft")
        proposal = domain._get(task_id, "proposal", slot, optional=True)
        if published is not None:
            catalog.append(slot); refs.append(published); evidence.append(published)
        if draft is not None:
            domain._rule(task_id, "draft", slot)
            drafts.append(slot); refs.append(draft); evidence.append(draft)
        if proposal is not None:
            refs.append(_ref(domain.scope, "parser_proposal", proposal))
        if draft is None and proposal is None:
            free.append(slot)
    for reason in _SIGNALS:
        observed = domain._get(task_id, "signal", reason, optional=True)
        if observed is not None:
            signals.append(reason); refs.append(observed); evidence.append(observed)
    return {"catalog_slots": catalog, "draft_slots": drafts, "free_draft_slots": free,
            "training_count": len(domain._training), "observed_signals": signals}, tuple(_unique_refs(refs)), _unique_refs(evidence)


def _status_refs(domain, task_id, args, candidate):
    refs = []
    test = domain._get(task_id, "inspection_evaluation", _slot_key(args), optional=True)
    if test is not None:
        ensure(candidate is not None and candidate == test["candidate"], "parser.inspection_stale")
        receipt = domain.evidence(task_id, test["report"])
        report = receipt["report"]
        expected = {"passed": report["passed"], **report["checks"],
                    "failed": sum(not row["passed"] for row in report["rows"]),
                    **evaluation_observations(report)}
        ensure(receipt["candidate"] == candidate and receipt["inputs"] == domain.task_inputs and
               all(test["data"].get(key) == value for key, value in expected.items()),
               "parser.inspection_stale")
        refs.append(test["report"])
    signals = []
    for reason in _SIGNALS:
        observed = domain._get(task_id, "signal", reason, optional=True)
        if observed is not None:
            signals.append(reason)
            refs.append(observed)
    return test, signals, refs


def inspection_preconditions(domain, task, tool_id, args):
    if tool_id not in ("parser.inspect_component", "parser.case_status", "parser.workspace"):
        return ()
    with domain._lock:
        if tool_id == "parser.workspace":
            return _workspace(domain, task["task_id"])[1]
        candidate = _candidate(domain, task["task_id"], args)
        refs = [candidate] if candidate else []
        if tool_id == "parser.case_status":
            _, _, more = _status_refs(domain, task["task_id"], args, candidate)
            refs.extend(more)
        return tuple(refs)


def recheck_inspection_observation(domain, task_id, tool_id, args):
    """A cached view cannot extend a catalog material grant. No mutation."""
    if tool_id not in ("parser.inspect_component", "parser.case_status", "parser.workspace"):
        return
    if tool_id == "parser.workspace":
        _workspace(domain, task_id)  # current scoped authorization, not stale grant
        return
    candidate = _candidate(domain, task_id, args)
    if candidate is not None:
        domain._rule(task_id, args["target"], args["slot"])


def inspection_dispatch(domain, call):
    """Return ordinary K03 dispatch tuple: data, evidence, protected material, signal, effect."""
    name, args, tid = call.tool_id, call.typed_args["data"], call.task_id
    refs, material = [], None
    if name == "parser.capabilities":
        data = {"formats": list(_FORMATS), "max_input_bytes": MAX_INPUT_BYTES,
                "max_fields": MAX_FIELDS, "max_rules": MAX_RULES, "reusable_component_authoring": False,
                "pipeline_execution": False, "external_reference_search": False,
                "semantic_rank_available": domain._semantic is not None}
        material = {"limitations": "Flat F05 codecs and bounded literal-template framing only. Reusable atom/composite/pipeline execution and arbitrary code are not supported.",
                    "search": "Local scoped registry; semantic rank, if configured, is not proof of applicability."}
    elif name == "parser.workspace":
        data, expected, refs = _workspace(domain, tid)
        ensure(expected == tuple(call.precondition_refs), "parser.inspection_stale")
        material = {"note": "Task-local inventory at this receipt. Catalog and draft slots are distinct. Only committed drafts can run/evaluate; never reuse a proposal slot. Probe/run indices start at zero and are below training_count. No samples or held-out answers are disclosed by inventory."}
    elif name == "parser.inspect_format":
        codec = args["codec"]
        supported = codec in _FORMATS
        is_json = codec == "json-object"
        data = {"supported": supported, "max_bytes": MAX_INPUT_BYTES if supported else 0, "flat_only": supported,
                "discriminator_required": is_json, "ordered_fields": codec in ("ordered-kv", "literal-template"), "quoted_values": is_json,
                "optional_fields": codec in ("ordered-kv", "json-object"), "next": "probe" if supported else "request_capability"}
        if is_json:
            material = {"contract": "A strict flat object, exact declared keys, required discriminator(s); duplicate keys, nested captures, trailing garbage and invalid scalar types are rejected."}
        elif codec == "ordered-kv":
            material = {"contract": "One bare first value followed by ordered single-space key=value fields. No value discriminators: a published ordered-kv rule can match both value families with the same layout. No quoting, nesting, extra or duplicate keys; explicitly optional captures preserve missing state. A new more specific grammar cannot suppress an already matching peer; investigate actual overlap and request owner review or defer if necessary."}
        elif codec == "literal-template":
            material = {"contract": "Printable ASCII, exact ordered literal boundaries, required captures only. Template parts have literal/key/mode/words and an exact suffix. Modes token, uint, ipv4, hex use words=1; words mode consumes a fixed count of 2..32 words with internal ASCII spaces. Exact first delimiter, no backtracking or regex; preserve raw text and require full consumption. PRI-looking syslog is an inspection hint, not an entire syslog standard decoder."}
        else:
            material = {"contract": "No executable F05/IR implementation is registered for this format. Report the observed missing capability; do not invent a codec or substitute a partial match."}
    elif name == "parser.explain":
        category, next_, meaning, recovery = _EXPLANATIONS[args["code"]]
        data = {"category": category, "next": next_, "retry_unchanged": False}
        material = {"meaning": meaning, "recovery": recovery}
    else:
        ensure(name in ("parser.inspect_component", "parser.case_status"), "parser.tool_invalid")
        # Same basis is recomputed at owner commit. Read only the exact scoped
        # candidate chosen by the bounded selector; never browse other cases.
        expected = inspection_preconditions(domain, {"task_id": tid}, name, args)
        ensure(expected == tuple(call.precondition_refs), "parser.inspection_stale")
        candidate = _candidate(domain, tid, args)
        rule = None
        if candidate is not None:
            _, rule = domain._rule(tid, args["target"], args["slot"])
            refs.append(candidate)
        if name == "parser.inspect_component":
            component = args["component"]
            supported = component in ("rule", "capture", "discriminator") or (component == "literal" and rule is not None and rule["codec"] == "literal-template")
            index = args["index"]
            data = {"supported": supported, "present": False, "codec": rule["codec"] if rule else "unavailable",
                    "captures": len(rule["captures"]) if rule else 0,
                    "discriminators": len(rule["discriminators"]) if rule else 0, "required": False,
                    "next": "request_capability" if not supported else "inspect" if rule else "draft"}
            allow = (rule is not None and (args["target"] == "draft" or
                     domain._get(tid, "catalog", args["slot"]) in domain._export))
            if not supported:
                material = {"limitation": "Reusable executable registry components are not implemented for native F05; report a capability request."}
            elif rule is not None and component == "rule" and index == 0:
                data.update(present=True, required=True, next="evaluate")
                if allow:
                    material = {"rule": {k: rule[k] for k in ("format", "id", "version", "capture_schema", "codec", "max_bytes")}}
            elif rule is not None and component == "capture" and index < len(rule["captures"]):
                capture = rule["captures"][index]
                data.update(present=True, required=capture["required"], next="evaluate")
                if allow:
                    material = {"capture": {**capture, "path": capture_path(rule["codec"], capture["key"])}}
            elif supported and rule is not None and component == "literal" and index < len(rule["template"]["parts"]):
                part = rule["template"]["parts"][index]
                data.update(present=True, required=True, next="evaluate")
                if allow:
                    material = {"part": {**part, "path": capture_path(rule["codec"], part["key"])},
                                "suffix": rule["template"]["suffix"] if index + 1 == len(rule["template"]["parts"]) else None}
            elif rule is not None and component == "discriminator" and index < len(rule["discriminators"]):
                key = sorted(rule["discriminators"])[index]
                data.update(present=True, required=True, next="evaluate")
                if allow:
                    # Name only; no discriminator value or captured source value.
                    material = {"discriminator": {"key": key, "value_type": "string", "value_disclosed": False}}
        else:
            test, signals, more = _status_refs(domain, tid, args, candidate)
            refs.extend(more)
            categories = [c for c in CATEGORIES if any(r["category"] == c for r in domain._controls)]
            data = {"present": rule is not None, "training_count": len(domain._training),
                    "control_categories": categories, "validation": "not_run" if test is None else
                    "passed" if test["data"]["passed"] else "failed",
                    "failed_controls": 0 if test is None else test["data"]["failed"], "observed_signals": signals,
                    **({"failed_outcomes": [], "mismatch_reasons": [], "overlap_controls": 0}
                       if test is None else {k: test["data"][k] for k in evaluation_fields()}),
                    "next": "request_evidence" if not domain._training or len(categories) != len(CATEGORIES)
                    else ("search" if args["target"] == "catalog" else "draft") if rule is None
                    else "evaluate" if test is None
                    else "finish_candidate" if test["data"]["passed"] else "repair"}
            material = {"note": "Case status is for the exact selected target and slot, not another draft. Signals are historical. A failed overlap count means multiple actual matches on controls; a repair must preserve positive controls and all peers. If no unique hypothesis is justified under current peer authority, report the observed obstacle or defer. Finish revalidates through the owner."}
    return data, refs, material if domain._allow_synthetic else None, None, None
