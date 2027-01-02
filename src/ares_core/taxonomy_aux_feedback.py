"""K09 composition for independently authored Taxonomy module/class definitions.

Uses the existing frozen owner partition and transaction, never K01 stage or
publication. Only these two domain classes opt in.
"""
from dataclasses import replace

from .contracts import content_digest
from .domains.rules import require
from .downstream_research import _fref
from .engine_types import NoEffect
from .research_feedback import (FeedbackError, FeedbackJournal, FEEDBACK_TOOLS,
                                descriptors, reject_corpus_copy, validate_feedback_text)


def descriptor_with_feedback(scope, descriptor, native_format):
    tools = descriptor.tools + tuple(descriptors("taxonomy", scope))
    return replace(descriptor, tools=tools,
        definition_ref=_fref(scope, "descriptor", {"toolset_revision":"1.1.0", "format":native_format,
            "tools":[t.definition_ref for t in tools]}),
        instruction_ref=_fref(scope, "instruction", {"prior":descriptor.instruction_ref,
            "format":native_format, "feedback":"ares.research-feedback/1"}))


def _short_values(part):
    """Protect literal short dynamic values as well as ordinary long strings.

    Callers pass only validated dynamic subtrees, not fixed structural statuses.
    No traversal exemptions are made by recursive key name.
    """
    if isinstance(part, str):
        yield part
    elif isinstance(part, list):
        for item in part:
            yield from _short_values(item)
    elif isinstance(part, dict):
        for item in part.values():
            yield from _short_values(item)


def _corpus(rows, teaching, controls, *, module):
    """Protect original upstream values (even those not projected for model),
    semantic teaching, and independent frozen data. Metadata exclusions are
    limited to exact known positions in constructor-validated envelopes.
    """
    training, frozen = [], []
    for r in rows:
        upstream = r["upstream"]
        # The existing journal screens the validated upstream envelope, with
        # only fixed top-level typed outcome/diagnostic exclusions.
        training.append(upstream)
        for item in upstream["stage"]["values"].values():
            training.extend(_short_values(item["value"]))
        # Original binding values and original expected dynamic data too.
        if module:
            training.extend(_short_values(r["bindings"]))
        else:
            training.extend(_short_values([r["alias"], r["action_field"]]))
        training.append({k:v for k,v in r["expected"].items() if k != "status"})
    for rr, dst in ((teaching, training), (controls, frozen)):
        for r in rr:
            # Constructor-validated metadata at these exact positions only.
            if "id" in r:
                dst.append(r["id"])
            if module:
                for name, state in r["slots"].items():
                    if state["state"] == "present":
                        dst.extend(_short_values(state["value"]))
                fields = r["expected"].get("fields", {})
                dst.extend(_short_values(fields))
                dst.extend(fields)
            else:
                dst.extend(_short_values([r["alias"], r["action"]]))
                dst.extend(_short_values(r["expected"].get("class_id", "")))
                dst.extend(_short_values(r["expected"].get("module_relations", [])))
            dst.append({k:v for k,v in r["expected"].items() if k != "status"})
    return training, frozen


def _fold_spacing(value):
    if isinstance(value, str):return " ".join(value.split())
    if isinstance(value, list):return [_fold_spacing(x) for x in value]
    if isinstance(value, tuple):return tuple(_fold_spacing(x) for x in value)
    if isinstance(value, dict):return {k:_fold_spacing(x) for k,x in value.items()}
    return value


class TaxonomyAuxFeedback:
    """Mixin restricted to the two owner domains with the existing _Vault.

    The domain's task and live K01 access checks remain authoritative. F03
    supplies the exact invocation and permission fence before and after the
    local journal+receipt transaction. Ordinary legacy result rows are intact.
    """
    def _init_feedback(self):
        self._feedback = FeedbackJournal(self._vault.conn, self.scope, self.owner,
            self._vault.key, self.task_inputs, read_result=self.model_summary)

    def bind_feedback(self, task_id, step_id, slot, feedback):
        self._task(task_id)
        self._authorized()
        require(self._allow is True, "feedback.denied")
        corpora = _corpus(self._training_input, self._teaching, self._controls,
                          module=self.task_type == "research_module_definition")
        # Also compare whitespace-normalized literals: original text is
        # validated and stored verbatim, not rewritten. Existing journal
        # screens promoted scalar strings at its 4-character threshold.
        validated = validate_feedback_text(feedback)
        reject_corpus_copy(_fold_spacing(validated), _fold_spacing(corpora), owner=self.owner)
        with self._vault.txn():
            self._authorized()
            result = self._feedback.bind(task_id, step_id, slot, validated,
                authorized=self._allow, corpora=corpora)
            self._authorized()
            return result

    def read_feedback(self, task, slot, *, authorize, exact_ref=None):
        require(self._bound(task), "feedback.denied")
        self._task(task["task_id"])
        self._authorized()
        with self._vault.lock:
            return self._feedback.read_owner(task["task_id"], slot, authorize, exact_ref=exact_ref)

    def review_feedback(self, task, slot, **authority):
        require(self._bound(task), "feedback.denied")
        self._task(task["task_id"])
        self._authorized()
        with self._vault.txn():
            result = self._feedback.review(task["task_id"], slot, **authority)
            self._authorized()
            return result

    def _feedback_preconditions(self, task, tool_id, typed_args):
        basis = tuple(self.task_inputs)
        if tool_id == "taxonomy.report_feedback":
            require(self._allow is True, "feedback.denied")
            with self._vault.lock:
                basis += self._feedback.preconditions(task["task_id"], typed_args["data"])
        return basis

    def _valid_feedback_preconditions(self, call):
        pre, pins = list(call.precondition_refs), self.task_inputs
        if call.tool_id == "taxonomy.report_feedback":
            return self._allow and pre[:len(pins)] == pins and len(pre) in (len(pins)+1, len(pins)+2)
        return pre == pins

    def _record_feedback_basis(self, call, result_ref):
        # An immutable, private receipt-to-descriptor binding. Pre-K09 receipt
        # rows lack it and cannot become new feedback bases on readback.
        self._vault.put(call.task_id,"receipt-tool."+call.invocation_id,call.tool_id)
        self._feedback.observe(call, result_ref)

    def _check_feedback_result(self, task_id, result_ref, row, *, tool=None):
        require(result_ref["entity"]["kind"] == "tool_result" and result_ref["revision"] == 1,
                "feedback.integrity")
        marker = self._vault.get(task_id,"receipt-tool."+result_ref["entity"]["id"])
        if tool is not None:
            require(marker == "taxonomy."+tool, "feedback.integrity")
        if marker is not None:
            require(marker in self._tool, "feedback.integrity")
            d = self._tool[marker]
            require(content_digest(d.output.check(row["data"],"schema.invalid")) == result_ref["content_digest"],
                    "feedback.integrity")
            suffix = marker.split(".",1)[1]
            if suffix in FEEDBACK_TOOLS:
                require(self._allow is True, "feedback.denied")
                self._feedback.recheck(task_id, suffix, row["data"])

    def _execute_feedback(self, call, d):
        suffix = call.tool_id.split(".",1)[1]
        task, args = call.task_id, call.typed_args["data"]
        require(self._allow is True and suffix in FEEDBACK_TOOLS, "feedback.denied")
        try:
            material = None; effect = None
            if suffix == "report_feedback":
                data, refs, effect = self._feedback.report(call, authorized=self._allow, prefix=self.task_inputs)
            elif suffix == "list_open_feedback":
                data, refs = self._feedback.list_open(task,args)
            else:
                data, material, refs = self._feedback.get(task,args["feedback_slot"])
            call.reauthorize()
            result = self._receipt(call,d,data,material=material,refs=refs,effect=effect)
            # Last fence before the *same* journal and receipt transaction ends.
            self._authorized()
            call.reauthorize()
            return result
        except FeedbackError:
            raise NoEffect("research.feedback_rejected") from None
