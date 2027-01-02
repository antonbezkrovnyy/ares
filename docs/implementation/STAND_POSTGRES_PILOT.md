# Fresh PostgreSQL-authoritative live pilot

**Integration acceptance, not a released production installation.** This profile is deliberately separate from the previous SQLite-controlled pilot. It is designed for a new Ubuntu 24.04 amd64 host, not an in-place migration of an existing installation. No existing volume is deleted, imported or silently relabelled.

## What runs

- Vector accepts the explicitly configured TCP/UDP endpoint and uses a persistent bounded disk buffer.
- F07 Rust evaluates the native runtime bundle and the atomically exported provisional Parser overlay. SQLite is retained only for local F07 delivery/retention/projection during this transition; the old SQLite task/control workers are fenced by the PostgreSQL marker.
- PostgreSQL stores per-occurrence queue/claim/candidate/receipt state, F02/F04/K06 business facts, provider limits and effects, provisional lexical parser rules and publication receipts, review requests and distinct observed evidence, draft Normalization and Taxonomy rules, safe agent traces and immutable provisional chain cache facts. No content clustering is required before admission. The separately approved draft chain can expose provisional normalized/classified previews from native cached artifacts without a PostgreSQL call per event. A preview is not an authoritative normalized event.
- K01 uses its separate private PostgreSQL authority. The optional embedding worker indexes exact pinned published metadata with a separate key; only derived vectors are cached locally. NeuralDeep uses a separate immutable minimal request profile (model+input, verified 2560); older explicit-shape profiles are not silently reused. SearXNG is private and can search explicit public documentation topics, never raw event text.
- The provider account shares the approved Qwen concurrency, request rate and token bounds. Unknown effects remain in reconciliation; there is no blind retry.
- The Temporal namespace is provisioned; the prior SQLite supervisor is not started in PostgreSQL mode. Automatic reviewer/draft execution and native provisional chain preview are separately observable. Full semantic publication/activation remains subject to the actual acceptance gates, not inferred from lexical publication.
- Local owner web and Grafana/Prometheus are available through the selected approved transport. PostgreSQL business state must never be shown as an apparent zero from the old database.

## Sizing and installation

The previous observed load was 10 EPS. The installer uses the chosen `--live-expected-eps` times the explicit raw retention to size the pending RAW buffer and job capacity, and times the delivery horizon to size the tombstone allowance. This is a declared capacity policy, **not an assertion that 12 model slots can learn arbitrary new formats at 10 EPS**. Sustained unmatched input can exceed research throughput. Observe queue lag, buffer utilization, expiry and reconciliation, and adjust owner policy/host resources based on measured load.

The explicit retirement grant allows F07 to delete expired local unknown/provisional metadata only after PostgreSQL has durable exact disposition and terminal evidence, preserving typed tombstones and rollups, independent of provider availability. The future verified release command will use the immutable tag and exact source commit plus:

- `--approve-fresh-install --approve-persistent-raw-buffer`
- `--approve-live-neuraldeep --approve-postgres-control --approve-expired-provisional-retirement`
- `--approve-live-embedding` for the separate private embedding key
- `--approve-public-query-egress` for the source-pinned general public documentation catalogue (or a private custom catalogue and exact SHA)
- an explicitly approved non-loopback Vector bind and port, if receiving external traffic
- direct HTTPS with explicit bind/public IP, and separately approved monitoring retention, if using remote owner UI.

Enter secrets only at the installer's hidden prompts. Do not copy them into command-line parameters, logs, the repository or deployment docs. Do not send customer traffic until installation readiness succeeds. The public TCP/UDP Vector listener is plaintext and does not authenticate senders; restrict it at the network layer if a trusted-source requirement exists.

## Readiness and operation

The host launcher uses `scripts/stand-pg-control.py`:

1. `init` records immutable fresh authority and capacity.
2. `provision` verifies restricted PG roles, exact origin and K01 binding, writes separate provider approval and key, and verifies readiness. No model requests are made during this phase.
3. `stand-pilot.py start ... --delivery-v2 --disk-buffer --control-profile --pg-control-profile` verifies and starts the collector, native ingress, snapshot anchor and owner web without starting the old control worker.
4. `start-scan` starts the PG metadata bridge; `start --approve-live-neuraldeep --approve-provisional-publication` starts the PG Parser worker and approved optional features.
5. The stand's `status`, authenticated owner dashboard, and narrowly scoped metrics show actual availability, active workers, queue and provider effect facts. Stop intentionally via the PG profile to retain volumes.

A failed/unknown model output is not a successfully published rule. An independently agreeing model and a real native lexical proof are valuable evidence, not objective semantic ground truth. Explicit K01 release, full native bundle gate, replay and complete normalized output are separate states.

## Release gate

Before advising an owner to deploy, test the exact installation revision on an isolated fresh host: actual pinned Vector with paced known and unknown events, concurrent PG task claims, native Rust publication/recognition, restart with no duplicate provider handoff, unknown outcome reconciliation, actual authenticated PG web results, protected monitoring, and both actual provider keys. Exercise normalization and taxonomy with the actual domain tools, native proof and retained knowledge; label any manual or incomplete portion explicitly. A synthetic scripted or fake HTTPS test does not establish that the real model returns an acceptable result.
