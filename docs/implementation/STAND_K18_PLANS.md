# Protected owner-plan reconstruction for the local K18 host

This is a trusted host library, not a new agent engine, public service or
default daemon route. It connects the actual private stand to the existing
K18 ResearchCoordinator, its owner policies, F02 task lifecycle, K05 material
journal, F04 accounting, K06 requester revalidation and K01 independent
release gate. The current K18 host accepts a local finite scripted provider
only. The real caller configures its explicit routes, shared budgets, deadline,
case/stage/release owner callbacks and private journal; no credential or remote
provider is discovered by this port.

1. Ingest a locally approved synthetic fixture, collect the actual unknown and
   explicitly prepare the existing stand Parser owner plan and F07 control
   suite. This does not start a task.
2. Create a K18 case for its exact original feedback ref through
   ResearchCoordinator.create_case. Under the RuntimeStand owner lock, open
   StandResearch and StandK18Plans(svc, coordinator).
3. Explicitly call bind_parser with the coordination case ID, original stand
   case ID, approved Parser plan SHA-256, approved F07 suite SHA-256 and
   authorize=True. This reserves that exact REQUESTED task to the coordinated
   mode before any model effect. Cases previously run one-shot or reserved to
   the worker queue are refused; an existing reservation is idempotent. One-shot
   stand research, direct descendant import and ordinary bundle assembly cannot
   bypass a coordinated reservation.
4. tick(case, "parser") advances one existing K18 activity only. The same
   private files/refs reconstruct the domain after a clean close/reopen.
   Any uncertain claimed activity remains uncertain, not a retry.
5. Once the actual task is SUCCEEDED, the owner supplies its exact
   candidate_ref and evidence_refs to publish_terminal(..., authorize=True).
   Parser teaching applicability, adaptive controls and separate held-out
   blind controls are still independently checked. The K01 publisher is
   independent of the F03 candidate. accept_release is a separate explicit
   call through K18's owner release policy; no publication/activation follows
   merely from a successful task.
6. Each downstream owner supplies a separate exact protected JSON document and
   SHA-256 to approve_downstream(case, body, sha256, authorize=True). The closed
   shape is:

   - format: ares.local.k18.owner-plan/1.0.0
   - scope, source, operator_id, stand_case_id, coordination_case_id
   - owner: normalization or taxonomy
   - rule_id, version, exact accepted upstream_ref and exact catalog_refs
   - training, frozen: the ordinary K04 typed upstream samples/independent
     owner validation controls. No raw sample or model-produced answer keys.
   - required_capabilities: ordinary typed adjacent-domain requests.
   - upstream_expected: owner-authored exact projected expected outcome of
     the retained original (unique_match + captures for normalization;
     normalized + values with exact type/unit/value for taxonomy).

   An exact, current accepted upstream is mandatory. The host independently
   reexecutes that native upstream on the authorized retained original
   observation, compares the owner-declared projection, and invokes the
   actual K06 requester recheck before the downstream stage runs. Missing
   material or a differing result refuses rather than creating requirements
   with invented evidence. The downstream owner document is immutable after
   approval, stored privately; the F02 sidecar stores only its SHA-256 and
   exact case/owner binding. Reopen reconstructs the same domain, no
   substitution of current/equivalent rules or unapproved controls.
7. Run each stage using tick, publish its exact chosen terminal with an
   independent K01 gate, then separately accept it. Only after all three
   releases are accepted can assemble(case, exact_releases, authorize=True)
   invoke existing F07 admission against the independently frozen full
   runtime suite and prior regression controls. Activation and same-observation
   replay remain separate explicit existing StandResearch operations.

The first slice is deliberately limited to the legacy native Parser and
Normalization owner ports; independent component-graph and transform-chain
profile host reconstruction need their own protected owner documents. It
requires the actual original authorized synthetic fixture ingress manifest and
retained original for a new adjacent recheck. No extra source-stream RAW
retention is introduced; protected owner-authored teaching/controls are the
existing local research artifacts. The actor separation represents role
separation on a single trusted OS operator, not independent organizations.

The test_stand_k18_plans integration uses actual Rust input/replay, the actual
K18 ActivityBackend/F02/F03/F04/K01/K06 execution path and finite local scripted
observed-tool decisions, not a real LLM, HTTP route or Temporal server. It
closes/reopens the full stand and coordinator between owners, rejects a false
requester expectation and a different approved plan, checks exact terminal
proof, verifies no activation until explicit F07/CAS, and checks a repeat
known event with zero further model calls. A separate injected lost activity
test proves restart does not reissue its one uncertain handoff. No external
requests or customer data are permitted by this test.
