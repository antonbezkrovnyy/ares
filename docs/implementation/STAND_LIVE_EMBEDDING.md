# Owner-approved NeuralDeep embedding profile

Fresh Ubuntu installer: add `--approve-live-embedding` in addition to
`--approve-live-neuraldeep`. The installer prompts separately for the chat
credential and embedding credential without echo; equal keys are refused.
Existing direct launcher (before initial live-parser container creation):

```sh
read -rs -p 'Separate embedding API key: ' key; printf '\n'
printf '%s\n' "$key" | sudo python3 scripts/stand-pilot.py provision-live-embedding /opt/ares-v2/stand \
  --delivery-v2 --disk-buffer --control-profile --approve-live-embedding \
  --expires-at-epoch OWNER_EXPIRY_EPOCH --timeout-seconds 900 --lease-seconds 3600
unset key
```

Set the timeout and expiry within the already approved chat account policy.
This command persists the separate private credential and profile without an
external call, verifies the exact existing K01 backend and creates only the
derived vector cache. An empty approved catalog is valid. Existing running
live-parser containers are not silently recreated; this is fresh-only until
an explicit controlled upgrade is performed.

Provider catalog [NeuralDeep](https://neuraldeep.ru/en) explicitly advertises
`qwen3-embedding-4b`, 2560 dimensions, 16k context; [Qwen model card](https://huggingface.co/Qwen/Qwen3-Embedding-4B)
confirms maximum 2560. Configuration uses exact 2560 and conservative 16000
serialized-byte token reservation within provider-advertised context. This is
a provider catalog assertion, not a measured live response or immutable provider
model revision. The first owner-authorized actual K08 dispatch validates model,
dimensions, and usage. No dummy probe or outbound call on provisioning. Only
the already approved included-plan route and separate secret are used.

The worker uses the existing internal K01 application role (never admin or
migration role), exact scope and published parser metadata. The metadata
projection contains title, description, tags, logical rule/component ID,
domain, kind, not rule body or examples. Owner approval explicitly covers
this exact published metadata and structural queries to the NeuralDeep route;
provisional lexical rules do not become K01 publications. No outbound raw
input to the embedding endpoint, no public search fallback. The structural
query includes source, inferred format, lexical field names and recognized
event code tokens; never full raw or field values. Field names themselves are
source-derived, not certified anonymized.

A metadata-only poll reuses the existing live service pool outside the owner
stand lock and dispatches only uncached published metadata. It observes the
immutable ordinal cutoff, paginates without a global 256-document ceiling,
and fills bounded K02 batches of at most the existing 16-call command
contract; on unchanged completed cutoff, no rescan or new call. The same
provider-account permit and F04 shared budget govern chat, metadata and query
calls. One nonblocking private index lock and deterministic metadata task IDs
prevent concurrent duplicate dispatch; an uncertain prior index effect is
not redispatched or silently repaired. Later publications remain eligible.
F03 preparation records the exact K01 ordinal cutoff and first reference
binding before detached execution, so new publication cannot change existing
task tool surface. With an empty catalog there is no query dispatch. Derived
vectors remain in the existing local K02 cache (not an authoritative business
state database); index/query effects live in existing F04 accounting.

Local tests use actual K01 fixture, actual K02/K08/F04 and fake HTTPS transport.
They verify empty bootstrap and no calls, separate key rejection, metadata
indexing with no input occurrence, cache reuse plus dynamic query, 2560
dimensions, no outbound RAW/body, and ordinal-pinned pagination through >256
published objects. Real NeuralDeep and actual container network/PG startup
require the separate owner-approved end-to-end gate.
