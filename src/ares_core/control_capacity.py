"""Engineering representation capacities, not tariffs or empirical budgets.

120 model decisions / 240 tool invocations are the owner's requested supported
F03 task configuration. The owner still explicitly chooses actual budgets.
Byte capacities independently apply; counts do not authorize oversized state.
"""
from .contracts import MAX_WIRE_BYTES, canonical_json

MAX_TASK_MODEL_CALLS = 120
MAX_TASK_TOOL_CALLS = 240
MAX_TOOL_BATCH = 16
MAX_RESULT_EVIDENCE_REFS = 32
MAX_REF_KIND_CHARS = 96  # same bounded token profile as F03 tool/domain identifiers
# F02 checkpoint record/command/receipt envelopes contain fixed UUIDs, integer
# revisions, operation fingerprint and small control metadata, not rule bodies.
# Keep 16 KiB headroom below the F01 8 MiB wire decoder for these envelopes.
MAX_CHECKPOINT_BYTES = MAX_WIRE_BYTES - 16 * 1024

_UUID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
_SCOPE = {k: _UUID for k in ("installation_id", "tenant_id", "environment_id")}
_REF = {"entity":{"scope":_SCOPE,"id":_UUID,"kind":"x"*MAX_REF_KIND_CHARS},
        "revision":(1 << 53)-1,"content_digest":"f"*64}
MAX_VERSION_REF_BYTES = len(canonical_json(_REF))
# Control output data are retained by the domain, NOT in the F03 checkpoint.
# A positive receipt may contain the largest bounded reference thirty-two
# times and two additional exact refs. Reject receipts have much smaller body.
_RECEIPT = {"step_id":_UUID,"tool_id":"x"*96,"invocation_id":_UUID,"operation_id":_UUID,
            "status":"success","result_ref":_REF,"effect_ref":_REF,"evidence_refs":[_REF]*MAX_RESULT_EVIDENCE_REFS}
MAX_TOOL_RECEIPT_BYTES = len(canonical_json(_RECEIPT))
# Every receipt is stored once in outcomes, and its distinct evidence refs may
# also appear once in the accumulated set. Account for list delimiters, failed
# mutation key, latest mutation ref, bounded issue reason and control counters.
MAX_TOOL_CHECKPOINT_GROWTH = (
    MAX_TOOL_RECEIPT_BYTES + 1 + MAX_RESULT_EVIDENCE_REFS * (MAX_VERSION_REF_BYTES + 1)
    + MAX_VERSION_REF_BYTES + 256
)
# Final validation may add its own bounded proof refs plus the evidence union.
MAX_VALIDATION_CHECKPOINT_GROWTH = 2 * MAX_RESULT_EVIDENCE_REFS * (MAX_VERSION_REF_BYTES + 1) + 512


def checkpoint_fits(checkpoint, *, reserve=0):
    return len(canonical_json(checkpoint)) + reserve <= MAX_CHECKPOINT_BYTES


def checkpoint_capacity_note(checkpoint, reserve):
    """Safe control metadata; no task material or arbitrary owner message."""
    return {"kind":"checkpoint_bytes", "planned_bytes":len(canonical_json(checkpoint)),
            "reserved_growth_bytes":reserve, "limit_bytes":MAX_CHECKPOINT_BYTES}
