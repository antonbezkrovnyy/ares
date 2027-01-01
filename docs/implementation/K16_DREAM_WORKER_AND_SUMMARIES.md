# K16. Dream worker и реальный F02 handoff, task-bound summary tools

Восстановленный после потери среды инкремент K15. Separate PostgreSQL
schema/explicit migrate_maintenance_postgres, application never DDL,
same ACL and append-only review/CAS, no SQLite fallback.

Owner authorize_review_schedule immutable scope/domain/worker/volume/age
thresholds; DreamReviewWorker.tick writes durable intent before scan and
replays same operation on failure, baseline only successful scan.
Revoke separate owner CAS. No auto daemon.

bind_dream_dispatch requires exact current owner recommendation and actual
domain task_inputs/goal_criteria/descriptor/authoring target. Affected
rule family or exact affected release must be related. Component findings
without supported owner binder remain advisory. Exact recommendation
digest as F02 dream_recommendation trigger, baseline refs in sidecar
(the concrete domain _bound rejects added baseline_refs). Explicit policy/
budget refs, bound worker and F02 principal. Stable task+operation IDs,
authoritative F02 read-back before enqueue, single REQUESTED and outbox.
Recover lost sidecar receipt using same committed F02 operation; stale/
revoked plan cannot start new task. binding_for_task requires matching
current approval, inventory, real owner plan, actual F02 receipt and
sidecar receipt before ordinary READY/F04 admission. No dispatch of
model, attempt, publish/delete or runtime activation.

SummaryResearchTools wraps existing rule owners only, finite owner-pinned
query index, exact approved summary refs and approval digest, explicit
task/route ResearchMaterial grant and independent disclosure policy.
Read-only search_research and get_research_summary via actual F03/K05;
no raw/evidence body or arbitrary query. Returned slots bound, exact
immutable operation/result replay; revocation or changed currentness
blocks further model projection. Underlying independent gate unchanged.
Summaries informational, never proof of applicability.
