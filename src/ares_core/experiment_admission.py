"""Explicit K07 experiment admission; no learned default or production quota.

Provider limits constrain capability. Operator budgets constrain this one
synthetic run. Representation bounds constrain this implementation's receipts.
They are deliberately separate.
"""
from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
from math import ceil, isfinite
from time import monotonic, sleep


from .control_capacity import MAX_TASK_MODEL_CALLS, MAX_TASK_TOOL_CALLS

TASK_DECISION_LIMIT = MAX_TASK_MODEL_CALLS
TASK_TOOL_LIMIT = MAX_TASK_TOOL_CALLS
CONTEXT_RESULT_LIMIT = 32         # F03 bounded prompt result window
TASK_CORRECTION_LIMIT = 4         # F03 Limits.max_corrections
CASE_TASKS = 3                    # this scenario's sequential domain owners
TRACE_CALL_LIMIT = TASK_DECISION_LIMIT * CASE_TASKS
RESEARCH_OUTPUT_LIMIT = 16384     # K05 bounded Chat Completions adapter
ADMISSION_TTL_LIMIT = 86400       # F04 scheduler lease representation
REGRESSION = "k07-regression"
OWNER_EVIDENCE = "owner-evidence"


class AdmissionError(ValueError):
    """Fixed configuration/deadline reason, not provider content."""


def _need(ok, reason):
    if not ok:
        raise AdmissionError(reason)


def _count(n, lo, hi):
    return type(n) is int and lo <= n <= hi


@dataclass(frozen=True)
class ProviderPlan:
    max_concurrent: int
    requests_per_minute: int
    context_tokens: int
    max_completion_tokens: int

    def __post_init__(self):
        _need(all(_count(v, 1, (1 << 53) - 1) for v in asdict(self).values())
              and self.max_completion_tokens < self.context_tokens, "config.invalid_provider_plan")

    def enforce(self, inputs, outputs):
        _need(_count(inputs, 1, 1 << 20) and _count(outputs, 1, RESEARCH_OUTPUT_LIMIT)
              and outputs <= self.max_completion_tokens and inputs + outputs <= self.context_tokens,
              "config.provider_context_or_output_limit")


# User supplied current plan, NOT an empirical estimate or a provider SLA.
CONFIRMED_CHAT_PLAN = ProviderPlan(12, 120, 138000, 16384)


@dataclass(frozen=True)
class ExperimentAdmission:
    plan: ProviderPlan
    calls: int
    input_tokens: int
    output_tokens: int
    case_timeout_seconds: int
    io_timeout_seconds: float
    finish_corrections: int
    acceptance_policy: str
    # Explicit when supplied; API callers can instead inherit the global allowance
    # with only the engineering capacity. K07 CLI requires both selectors.
    task_model_calls: int | None = None
    task_tool_calls: int | None = None

    def __post_init__(self):
        _need(_count(self.calls, 1, TRACE_CALL_LIMIT), "config.representation_call_limit")
        _need((self.task_model_calls is None and self.task_tool_calls is None) or
              (_count(self.task_model_calls, 1, TASK_DECISION_LIMIT) and
               _count(self.task_tool_calls, 0, TASK_TOOL_LIMIT)), "config.representation_task_limit")
        _need(_count(self.finish_corrections, 0, TASK_CORRECTION_LIMIT), "config.representation_correction_limit")
        _need(_count(self.case_timeout_seconds, 1, ADMISSION_TTL_LIMIT - 300),
              "config.case_deadline_limit")
        _need(type(self.io_timeout_seconds) in (int, float) and isfinite(self.io_timeout_seconds)
              and 0 < self.io_timeout_seconds <= self.case_timeout_seconds, "config.invalid_io_timeout")
        _need(self.acceptance_policy in (REGRESSION, OWNER_EVIDENCE), "config.invalid_acceptance_policy")
        self.plan.enforce(self.input_tokens, self.output_tokens)

    def task_ceiling(self):
        # Not a per-domain allowance inferred from observations.
        return min(self.calls, self.task_model_calls if self.task_model_calls is not None else TASK_DECISION_LIMIT)

    def task_tool_ceiling(self):
        return self.task_tool_calls if self.task_tool_calls is not None else min(self.calls, TASK_TOOL_LIMIT)

    def report(self):
        return {"provider_plan": asdict(self.plan),
                "run": {"max_calls": self.calls, "max_input_tokens_per_call": self.input_tokens,
                        "max_output_tokens_per_call": self.output_tokens, "case_timeout_seconds": self.case_timeout_seconds,
                        "io_timeout_ms": ceil(self.io_timeout_seconds * 1000), "finish_corrections": self.finish_corrections,
                        "acceptance_policy": self.acceptance_policy, "task_model_calls": self.task_model_calls,
                        "task_tool_calls": self.task_tool_calls},
                "representation": {"domain_model_decisions": TASK_DECISION_LIMIT, "domain_tool_invocations": TASK_TOOL_LIMIT,
                                   "prompt_result_window": CONTEXT_RESULT_LIMIT,
                                   "trace_calls": TRACE_CALL_LIMIT, "adapter_output_tokens": RESEARCH_OUTPUT_LIMIT,
                                   "sequential_case_domains": CASE_TASKS},
                "rate_scope": "one_process_only", "case_scheduler_concurrency": 1}


class CaseClock:
    """One monotonic case deadline + sliding local rate window.

    A rate wait occurs before F04 reserve/dispatch, not after an unknown charge.
    Sequential K07 topology means no competing handoffs inside this process.
    Account-wide coordination across other processes needs a shared limiter;
    this object makes no claim about other consumers of the plan.
    """
    def __init__(self, admission, *, now=monotonic, wait=sleep):
        self.admission, self.now, self.wait = admission, now, wait
        self.started = now()
        self.deadline = self.started + admission.case_timeout_seconds
        self._sent = deque()

    def remaining(self):
        return max(0.0, self.deadline - self.now())

    def check(self):
        _need(self.remaining() > 0, "research.case_deadline")

    def before_intent(self):
        while True:
            self.check()
            now = self.now()
            while self._sent and now - self._sent[0] >= 60:
                self._sent.popleft()
            if len(self._sent) < self.admission.plan.requests_per_minute:
                return
            delay = max(0, self._sent[0] + 60 - now)
            _need(delay < self.remaining(), "research.case_deadline")
            self.wait(delay)

    def on_handoff(self):
        # Never retry an already marked dispatch; actual provider usage is F04's ledger.
        self._sent.append(self.now())

