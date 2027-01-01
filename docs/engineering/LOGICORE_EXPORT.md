# Logicore/Saturn normalization target handoff

The user clarified Logicore log manager uses XP→YAML/VRL conversion. This is
a distinct downstream target of the exact ARES native→MP XP candidate,
not a replacement for the ARES runtime and not proof of MP SIEM acceptance.

MVP++ main `src/logicore_export` used the public
`mpsiem_xp_converter` normalization interface. The vendored package is
0.2.0, upstream revision cb7265b4a237b120c275060d745c6e8d8eb7ac0a; its
`VENDORED.md` explicitly reports the supplied upstream archive had no LICENSE
file. **No converter source is copied, bundled, downloaded or imported here;
no redistribution rights are assumed.** The operator must provide a compatible
legitimately available local converter installation. The original CLI is:
`mpsiem-xp-converter dump --type normalization --input <JSON> --output <YAML> --results <JSON>`.
It returns exit 0 even when a rule fails; we check the actual report and emitted
rule. We do not reproduce old latest-selection, partial success, HTTP
service, or silently skip an unsupported rule. A failure means no target YAML.

## Exact approved handoff

From the synthetic native XP run, use its candidate package file SHA-256 and
candidate ID (not a latest rule):

```sh
umask 077
python -m ares_core.logicore_export \
  --xp-candidate /private/<candidate-id>.mp-xp-candidate.json \
  --xp-candidate-file-sha256 <sha256> --xp-candidate-id <candidate-id> \
  --approve-synthetic-export --output-dir ./private-logicore
```

This creates private immutable `<handoff-id>.logicore-input.json` (exact
converter input `{rules:[{id,name,formula}]}`) and separate handoff JSON
binding native rules, examples, XP formula, mapping and every independently
frozen target replay case. No converter or platform is called: status
`awaiting_converter`. The input contains **only** formula and identities, no
held-out raw/expected cases. The adapter retains controls separately.
Exact one-source candidate; no shared appendix or subformulas are invented.

## Explicit installed converter execution

Install ARES optional `logicore` extra for safe YAML structure validation
(PyYAML 6; no converter dependency). Owner approves private 0600 installation
config JSON with exact file SHA-256:

```json
{
  "format": "ares.logicore.converter-config/1.0.0",
  "kind": "owner_attested_converter",
  "version": "0.2.0",
  "source_revision": "<exact-authorized-revision>",
  "installation_root": "/absolute/trusted/converter",
  "executable": "/absolute/trusted/converter/bin/mpsiem-xp-converter",
  "executable_sha256": "<sha256>",
  "installation_files": [{"path":"bin/mpsiem-xp-converter","sha256":"<sha256>"}],
  "timeout_seconds": 30,
  "max_output_bytes": 8388608
}
```

The example's limits and version are illustrative operator choices, not defaults
or production caps. List and hash every required installed package/helper/file
in sorted relative path manifest. The old CLI has no version command, so
version/revision and completeness of this installation manifest are explicit
owner attestations; the listed files/executable are independently hashed before
and after invocation. The caller must trust the local installation and isolate
it appropriately, including OS network/disk policy. The exporter supplies no
credentials, strips ambient environment from the child, uses fixed argument
vector and isolated temporary directory, no shell or retry. POSIX subprocess
deadline and regular file size limit, bounded reads; suppress diagnostics that
may contain source paths/values.

Append to the command above:
```sh
--converter-config ./converter-config.json \
--converter-config-file-sha256 <exact-sha256> --approve-converter-execution
```

Only exact success for the candidate UUID and source parser name plus one
matching output rule is accepted. We reject empty/partial/mismatched rule,
shared appendix, unanticipated nested rule, mismatched source pattern, custom
tags, anchors/aliases, duplicate mappings, malformed or over-limit output.
No manual VRL rewrite. The YAML is preserved byte-for-byte, and manifest records
converter version/revision attestation, exact installation/config/report/YAML
hashes, and potential mp_* helper identifiers (not an exhaustive runtime proof).
Status `converter_produced_yaml_unverified` explicitly does not mean compatible
Logicore helpers, accepted target runtime, import, deployment or Community
delivery. `protocol_fixture_not_converter_proof` cannot produce deployment
filename or be accepted by the runtime receipt path.

## Separate runtime receipt

`LogicoreRuntimeAdapter.replay` is a trusted owner-provided compatible local
Logicore/Saturn adapter port. It receives exact YAML, raw IDs/body SHA and
projection fields, **not expected answers**. Binding pins runtime version,
executable/helper/configuration digests with explicit approved binding and
candidate digest. The receipt must prove loading and one exact actual typed
projection or no event per each frozen input; missing/extra rows, wrong schema
or result fail. Only actual owner-trusted target runtime replay can yield
`logicore_runtime_replay_verified_by_trusted_adapter`. That status never
establishes deployment or vendor tenant import, nor official MP SIEM SDK
equivalence; those are separate.

Current evidence: actual independently Rust-gated synthetic 17-case native XP
candidate prepares a real converter input. Isolated subprocess tests exercise
the old documented CLI wire using an explicitly marked protocol fixture,
including zero-exit failure, incorrect UUID, duplicate YAML, timeout, tamper
and hidden ambient secret checks. No actual old converter or compatible
Logicore runtime was installed/available, so **no actual converted YAML or
target replay is claimed**.
