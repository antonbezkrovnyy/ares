# MP SIEM 28.0 SDK execution boundary

This is an optional **local, owner-approved, offline execution adapter**, not an
embedded XP interpreter and not a claim of a working MP SIEM installation.
The existing ARES candidate export proves its own deterministic/native rules
independently. Target SDK compilation and replay are a separate gate;
product import and behavior verification are separate again.

The prior MVP++ installation contract (react-open-agent at
7e52eaaeb3da444666aa340cc1ec1df47d0bbebd, src/mp_siem_sdk/{AGENTS.md,README.md},
services/validate.py) and its stored 28.0 vendor pages
docs/mp_siem_28.0/pages/{1621343499,678122507}.md document the RCC and
normalizer CLI entry points. No vendor executable, SDK data or license is
bundled. The local Qt rcc is not MP SIEM SDK. At implementation time no
authorized official SDK was installed, and no external SDK process, network,
model request or product import was attempted.

## Private SDK submodule

The owner-supplied MP SIEM 28.0 delivery is held in the private `mpsmsdk`
repository. This public repository pins its Git revision as a submodule at
`vendor/mp-siem-sdk`; it contains no vendor archive or documentation bytes.
Authorized operators can explicitly initialize the pinned submodule and fetch its
LFS objects from the ARES checkout:

```sh
git submodule update --init -- vendor/mp-siem-sdk
git -C vendor/mp-siem-sdk lfs pull
```

Use your existing authorized GitHub access. Do not embed credentials in
`.gitmodules`, URLs, source code, container images or public CI. The ordinary
ARES Rust/Python acceptance does not initialize the private submodule. Actual
MP SIEM XP acceptance **requires** the SDK: the operator must verify the archive
hashes and establish a supported, pinned installation before the RCC compile
and normalizer-cli replay gate. If the private submodule, LFS objects, or required
runtime/support files are unavailable, XP acceptance is blocked, not replaced by
fixture or Rust-only validation. The separate private SDK compatibility study is
not product-side import or vendor-supported Linux certification.

## Explicit installation inspection

Prepare an owner-controlled offline host with official binaries, matching
taxonomy, schema, knowledge base, optional appendix and macro library and
necessary support files. Pin every such SDK/support root. This example is a
**placeholder configuration**: substitute independently verified actual paths,
version output and limits; it is not a supported installation recipe.

```json
{
  "product_version": "28.0",
  "rcc": "/opt/owner-mp-sdk/rcc",
  "normalizer_cli": "/opt/owner-mp-sdk/normalizer-cli",
  "taxonomy": "/opt/owner-mp-sdk/taxonomy.json",
  "schema": "/opt/owner-mp-sdk/schema.json",
  "knowledge_base": "/opt/owner-mp-sdk/kb",
  "appendix": "/opt/owner-mp-sdk/appendix.xp",
  "macros": "/opt/owner-mp-sdk/macros",
  "support_roots": ["/opt/owner-mp-sdk/support"],
  "environment": {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC"},
  "rcc_version": "REPLACE WITH EXACT OFFICIAL VERSION OUTPUT",
  "normalizer_cli_version": "REPLACE WITH EXACT OFFICIAL VERSION OUTPUT",
  "limits": {
    "timeout_seconds": 60, "overall_timeout_seconds": 1800,
    "max_cases": 32, "max_formula_bytes": 1048576, "max_raw_bytes": 65536,
    "max_graph_bytes": 67108864, "max_support_file_bytes": 268435456,
    "max_support_total_bytes": 2147483648, "max_support_files": 2048,
    "max_output_bytes": 1048576, "max_stderr_bytes": 1048576
  }
}
```

These limits are example bounds, not measured capacity. Explicit null appendix
means an empty local appendix file; null macros means no macro path and the
canonical empty list digest. The installation approval additionally binds the
knowledge base, support roots, paths, environment and limits.
The knowledge base and support files are pinned context; no undocumented extra
CLI flag is invented. Binaries must be actual files, not symlink aliases.
Group/world-writable input files or directories are rejected. Use a private
immutable installation and OS-level network isolation; hashing and process
limits do not provide a complete filesystem or network sandbox. No ambient API
keys or arbitrary environment variables are inherited.

```sh
python -m ares_core.mp_sdk_adapter --config sdk.json --config-sha256 CONFIG_SHA256 inspect
```

Inspect reads and hashes files only, never executes version probes. It reports
the exact SDK binding, its digest, installation digest, knowledge-base digest
and versions_observed:false. This does not prove the files are genuine
vendor executables; the owner must independently establish provenance and
offline authorization. Expected versions must match actual --version output
exactly during the authorized run. The macros digest is the canonical content
digest of sorted relative file names and SHA-256 values.

## Execute only an approved candidate

Use the existing private exact ARES XP candidate package (owner-only mode 0600,
with SHA-256 and manifest candidate ID independently reviewed). The local owner
explicitly approves candidate, binding and installation digests and offline
execution together:

```sh
python -m ares_core.mp_sdk_adapter --config sdk.json --config-sha256 CONFIG_SHA256 verify --candidate PRIVATE_CANDIDATE_JSON --candidate-sha256 CANDIDATE_FILE_SHA256 --approve-candidate-id MANIFEST_CANDIDATE_ID --approve-binding-digest APPROVED_SDK_BINDING_DIGEST --approve-installation-digest APPROVED_INSTALLATION_DIGEST --authorize-offline-sdk
```

The adapter uses absolute approved executable paths, no shell, private per-run
and per-case directories, bounded input and graph size, process-group cleanup,
pipe/output limits, POSIX file-size/core limits, and per-process plus whole-run
deadlines. It performs exact version checks and rehashes admitted installation
content at gate boundaries.

1. RCC: --lang=normalization --taxonomy=... --schema=...
   --formula-appendix=... <formula.xp> --output=<formulas_graph.json> and
   optionally --lib-path=.... Require successful exit and nonempty strict
   JSON graph, with formula and graph digest readback.
2. For each independently authored candidate case, send only one exact
   hash-bound UTF-8 RAW line plus LF via stdin (reject embedded CR/LF/NUL).
   Invoke normalizer-cli --raw --mime=text/plain --stat --not-norm=...
   <graph>. Verifiable result requires unique normalized/not-normalized/total
   statistics matching exactly one input, exactly one corresponding JSON
   event or rejection, and exact input body equality. Missing rejection
   evidence, indistinguishable cardinality, malformed/duplicate-key JSON, graph
   changes, process failure or unsupported output representation fail closed.
3. Only requested flattened target fields are projected. Missing remains
   missing; explicit null remains null; strings are not coerced to numbers.
   UTC fractional-zero seconds may be rendered in the equivalent whole-second
   Z form, with no inferred timezone. Independent expected target answers
   are never passed to the adapter or subprocess. The existing export verifier
   then compares actual projected values and every rejection case independently.

The typed official receipt binds SDK digest, formula, graph and observed case
results. A successful adapter process alone does not mean all controls passed.
Safe process metadata contains bounded byte counts, SHA-256, elapsed time,
exit codes and stable reason codes, never raw SDK stdout/stderr, event body,
formula or environment values. Temporary evidence is removed on normal exit.
The owner is responsible for filesystem crash handling and SDK side effects
under the offline execution policy.

## Verified tests, outstanding boundary

Local tests create explicitly scripted **fixture** executables and really spawn
them, covering strict version/hash/authorization checks, exact argv and stdin,
success/rejection evidence, projection typing, duplicate/bad output, graph
modification, time and pipe budgets, private file readback, and no ambient
secret inheritance. The fixture adapter is programmatic-test-only; its receipt
ares.mp-siem-xp-sdk-fixture-receipt/1.0.0 is incompatible with the official
receipt verifier. The CLI accepts only the official profile; it cannot certify
a fixture result as official. Execution under the direct official adapter profile
is still unverified; the separate compatibility study below is not that receipt. No target
product was imported and no product-side behavioral result is claimed.

## Controlled ASA XP compatibility result

A separate Linux Wine compatibility study successfully compiled and replayed
one synthetic Cisco ASA 106100 candidate using genuine RCC 1.2.4429 and
normalizer-cli 28.0.6218. All 17 independently expected controls matched:
4 normalized events and 13 rejections, including whitespace mutations.

The export generator uses modulo call syntax and checks the automatic event
body against the REST capture before parsing to preserve whole-message
fidelity. This result is limited to the tested candidate and its controls.
It is not a vendor-certified Linux SDK installation, a direct official SDK
adapter receipt, proof of general XP compatibility, MP SIEM product import,
or product-side behavior verification. The ordinary candidate remains
unverified unless it passes its own applicable acceptance gates.
