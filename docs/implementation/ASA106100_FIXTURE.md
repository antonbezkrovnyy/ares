# Bounded ASA 106100 source fixture: Parser → Normalization → Taxonomy

This is a new V2 owner-authored *fixture contract*, not a port of old rules and not an automatically installed vendor library. The bounded native grammar is the generic F05 literal-template codec. No ASA message-specific branch is added to the Runtime. The observed source subset is an IPv4/TCP ACL-log message in the form:

`<priority>Mon DD YYYY HH:MM:SS host : %ASA-severity-106100: access-list acl action protocol source_zone/source_IP(source_port) -> destination_zone/destination_IP(destination_port) hit-cnt hit_count hit_status [hash1, hash2]`

The generic template constrains exact delimiters and capture lexemes. It consumes the entire record or refuses it; another message ID, malformed IPv4, ambiguous parse, trailing data or unrecognized framing is not a complete event. Lexical parsing preserves source strings (including case and hexadecimal spelling), not normalized values. The fixture's rule IDs are in `ares_core.asa106100_fixture.owner_rules`. It is an explicit option for local validation and never a default parser selected from source name.

## Source time is unknown until the operator provides context

The public test fixture supplies year and local wall-clock timestamp, but **no time zone or offset**. It does not establish UTC. `owner_rules(None)` uses a timestamp conversion that requires an offset in the capture and therefore produces `normalization.event_time.timestamp_context_or_format` on these records. Other confirmed fields are available in local owner inspection, but F05 emits no complete event and successful full-set admission is refused. Do not assign collection time, infer a timezone from addresses, use an OS default, or label this source UTC.

If the operator separately establishes a fixed source offset, the new generic `syslog-year-timestamp` operation accepts exactly four English-month ASCII words (month, one/two-digit day, four-digit year, hh:mm:ss, one or more ASCII spaces between). Its rule parameter `mapping={"offset":"+HH:MM"}` or negative equivalent is explicit, numeric, not -00:00, and has valid hour/minute bounds. Calendar/time/UTC overflow errors fail closed; no DST or IANA-zone inference. The fixed offset is in the native normalization rule digest and hence the exact compiled dependency chain. Changing it requires owner review, a new version and frozen controls, not editing a current release. The example with `+00:00` is solely an explicitly stated **conditional fixture assumption** (no evidence that these real public test records are UTC).

The other added generic operations are:
* `uint-port`: decimal canonical unsigned integer 0–65535, no byte unit.
* `uint-count`: decimal canonical unsigned integer up to the existing safe JSON integer boundary, no byte unit.

Invalid lexical values, negative values and out-of-range values have closed diagnostics; ports are not converted by a bytes operation. Source/destination strings come from strict IPv4 capture. The raw syslog PRI, ASA severity and hexadecimal identifiers remain exact strings; no additional facility/bitfield semantics are invented.

## Explicit fixture field semantics

| Observed field | Normalized / classified semantics |
|---|---|
| `event_time_local` | unchanged wall-clock string; canonical UTC event_time only with the explicit owner offset |
| `host` | reporting device identifier, not the connection subject |
| `action` | observed `denied` maps to `deny`; owner example `permitted` maps to `allow` but this fixture does not classify allow |
| `protocol` | observed `tcp` only; other protocols need expanded independently checked knowledge |
| `src_ip`, `src_port`, `src_zone` | source IPv4 string, bounded numeric port, zone string; source IP is the core subject |
| `dst_ip`, `dst_port`, `dst_zone` | destination IPv4 string, bounded numeric port, zone string; destination IP is the core object |
| `acl`, `hit_count`, `hit_status`, `hash1`, `hash2` | ACL name, bounded count, status and exact hex strings |

Fixture taxonomy class `network.acl.denied`, module `network.acl`, each output field carries actual Parser capture path, normalization operation and exact Parser/Normalization/Taxonomy references. This fixture does not assert that all Cisco ASA 106100 variants or every protocol, address family, action or source-time policy are supported.

K04 capabilities may now optionally include an exact `operation` and `mapping` pair in addition to existing name/capture/type/unit/required. For contextual timestamp conversion the owner catalog must explicitly pin the operation and offset. A same-type substituted offset/operation is incompatible. Additional enum fields (e.g. protocol) require explicit owner-pinned mapping; the primary dictionary remains required. Operation preview cannot invent a missing timezone or dictionary. Existing capability documents without the optional pair retain their previous behavior.

## Verification and data separation

`tests/test_asa106100_fixture.py` contains independently authored synthetic controls using documentation networks only. It checks missing timezone/failed full admission, Gregorian/date and offset boundaries, numeric port/count validity, incompatible K04 operation/offset pin, and actual Rust admission, explicit activation, local file intake and field provenance. The actual public corpus used in local acceptance is an authorized bounded read of [test_data/artifact_cisco_firewall.log at exact repository revision](https://github.com/antonbezkrovnyy/react-open-agent/blob/7e52eaaeb3da444666aa340cc1ec1df47d0bbebd/test_data/artifact_cisco_firewall.log), blob `eca9b68d4880ca8a9155abd5cbc112141ad1410e`. Only raw observations were used, no legacy rule or legacy expected output.

For that local proof, lines 1 and 5 are teaching observations; independently stated expected captures/complete projections of lines 2 and 6 exercise different values and the short hexadecimal spelling, line 21 is a different message ID (negative); lines 17, 31 and 33 are separated held-out executions across different hosts, zones, times and ports. The corpus does not establish true numeric extrema or all negative stage cases: separate synthetic port/count boundary, invalid port/date, unsupported protocol and allow/no-class cases cover these conditions. No real corpus data or model credentials are included in committed fixture tests. This is limited owner-controlled fixture validation, not a statistical estimate of model quality or coverage of the real source.

The local fixture route may inspect the no-offset input via `inspect_reference` without admitting a bundle. A complete operational path requires the operator-approved source offset, independently frozen full suite, actual Rust admission, explicit active-pointer operation and local intake. It is native owner admission, not an invented K01 research-task success. No model, external request, product-level throughput claim, SIEM vendor export, or automatic learning is involved.
