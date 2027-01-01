# Native ARES → MP SIEM 28.0 normalization XP candidate

Source-only, deterministic candidate, not a vendor SDK result. The exporter
takes an exact admitted Parser + Normalization snapshot and owner-approved
semantic target projection. It does not translate correlation, enrichment,
UEBA, arbitrary XP or native Taxonomy ontology; no LLM/old reverse converter.

```sh
umask 077
python -m ares_core.mp_xp_export --demo --runtime /trusted/ares-runtime --output-dir ./private-mp-xp
```
The owner-authored ASA-shaped synthetic fixture has documentation IPs, explicit
source offset +05:30, 17 independently declared full-chain/stage/MP target
controls (four target events, thirteen rejects). The actual Rust gate admits
the exact native rules first; no activation. One 42,506-byte XP formula SHA
`d7d55419b6a07ade2a2683fe6d8051871ffb1e59274d384714419301d85c2edf` and immutable
private candidate JSON. Status `candidate_unverified`. Private AST test
interpreter checks intended documented operator semantics; it is not an XP
compiler, SDK or product. No official SDK compile/replay/import performed.

## Owner export

API `build_candidate(readonly_registry,pin,XPPolicy(...),stage_controls,mapping,target_controls)`
rechecks exact scope/pin, native digest/frozen examples and real admitted gate.
Control rows bind every exact case ID and raw SHA. Stage controls are the
existing S11 independent stage projection; target controls separately declare
flattened MP fields or null. Mapping format `ares.mp-siem-xp-mapping/1.0.0`
contains product_version 28.0, source_id, exact native parser/normalization
refs and sorted unique field bindings. Bindings contain target, required, kind
and normalized field, explicit constant value, or exact full-domain enum
lookup. All mandatory target fields must be bound: time, event_src.title,
event_src.vendor, action, object, status, event_src.category, importance, id.
Target enums/types use conservative documented subset; source identity and ID
explicit owner constants, not raw-derived. No invented timezone, status,
importance, address or class. The demo's status measures attempted
connection success/failure, not a general inference from a firewall deny.
Time must derive from normalized timestamp. IP fields require canonical IPv4
capture proven by parser; ports use uint-port. Required failure drops, optional
failure omits. Fields are assigned only after all native and target gates.

Private request file `ares.mp-siem-xp-request/1.0.0` has exact pin, rules_digest,
examples_digest, stage_controls, mapping, target_controls; owner approves its
exact file SHA-256. Registry parent and request private, no symlinks, no latest
selection, no customer data authorization inferred.

```sh
python -m ares_core.mp_xp_export --registry /private/stand/bundles.db \
  --request ./request.json --request-sha256 <sha256> --approve-synthetic-export \
  --output-dir ./private-mp-xp
```

Export only isolated graph for exact approved source. Multiple or overlapping
native parsers cannot be replaced by XP first-match. No partial formula.

## Versioned capability matrix

`capability_matrix()` has ARES operation, Rust contract, XP docs and guard/status.
All implemented rows candidate-unverified; other rows blocked.

* Literal-template all five lexical modes: REST/COND, ASCII and byte bound,
  exact first delimiter, full consumption; preserve lexical strings. SDK must
  prove REST whitespace/empty behavior.
* Identity, unsigned count/bytes/port, exact enum: no coercion/prefix parsing,
  canonical leading zero/range checks, no enum fallback, optional omission.
* Exact ISO UTC/fixed-offset syslog-year: lexical/year/Gregorian calendar and
  zone guards, explicit datetime/epoch conversion; SDK must verify pre-epoch
  and endpoint behaviors. No host clock or inferred zone.
* IPv4 explicit canonical lexical guard then vendor address conversion and
  null check; actual installed schema must be bound.
* JSON, ordered-kv, parser graphs/submessage, multiple competing parsers,
  external lookup/new primitives blocked; no approximate syntax. XP regex()
  and match() are correlation/enrichment-only, never emitted.

## Official SDK and source semantics

Separate trusted owner adapter `OfficialSDKAdapter.compile_and_replay` receives
formula and exact raw inputs by case ID/SHA with **no expected answers**,
approved SDK 28.0 binding hashes/version of rcc/normalizer-cli, taxonomy/schema,
appendix/macros. Isolated compile graph and one-case-per-input replay.
CR/LF/NUL cannot be submitted via line framing. Receipt must bind exact graph,
formula, SDK, IDs, one-or-zero events, exact typed target projection, no silent
missing rows. Only actual trusted official replay can return separate
`sdk_replay_verified_by_trusted_adapter` (no product import/deployment/Community
delivery). Immutable candidate remains unverified. Other Logicore target is
separate downstream converter, not MP proof.

Reference mirrored MP 28.0 pages in MVP++ main
`docs/mp_siem_28.0/INDEX.md`: official
[normalization structure](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/735274379),
[REST](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/511735563),
[COND](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/735707915),
[mandatory fields](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/737430539),
[enums](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/1084849419),
[number](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/344993547),
[replace](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/1256747275),
[datetime](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/347019403),
[rcc](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/1621343499),
[normalizer-cli](https://help.ptsecurity.com/ru-RU/projects/siem/28.0/help/678122507).

See [typed chains and explicit native class selection](MP_XP_TYPED_CHAIN.md)
for the separately authorized chain/1.1 and expanded MP target vocabulary.
Generic unbound chains remain blocked; exact K01 closure, independent frozen
controls and official SDK replay are not interchangeable evidence.
