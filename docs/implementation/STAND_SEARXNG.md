# Owner-approved SearXNG documentation search

The parser agent has two independent search surfaces. `parser.search` is the
local K01 catalogue; `parser.web_search` is optional public-documentation
search through a private SearXNG sidecar. A search result is untrusted external
reference material, never a rule, a held-out expected answer, or publication
authority. The native parser gates are unchanged.

## Fresh one-script install and explicit existing-stand lifecycle

The Ubuntu installer accepts an optional private **catalogue**, rather than a
pre-bound stand identity. The catalogue has only these fields:

```json
{
  "format": "ares.parser.searxng.catalog/1",
  "max_queries": 2,
  "max_results": 5,
  "timeout_seconds": 15,
  "max_response_bytes": 262144,
  "max_result_chars": 1000,
  "topics": [
    {"id": "public.syslog.rfc5424", "label": "Syslog protocol reference",
     "public_query": "RFC 5424 syslog message format"},
    {"id": "public.product.manual", "label": "Public product log schema",
     "public_query": "Example Product public log format reference"}
  ]
}
```

Save the owner-reviewed catalogue as an absolute regular mode-0600 file.
Add the following to the existing installer invocation (the exact release,
fresh host, persistent raw buffer and live NeuralDeep approvals remain required):

```sh
--approve-live-neuraldeep \
--search-catalog /private/public-search-catalog.json \
--search-catalog-sha256 "$(sha256sum /private/public-search-catalog.json | cut -d' ' -f1)" \
--approve-public-query-egress
```

Dry-run validates the exact owner catalogue digest and bounded public-query
structure without printing query strings. The immutable installer plan
records only its digest. On real install it binds the policy to the actual
live source and generation, generates an independent private SearXNG
configuration, pulls the pinned image and starts the sidecar before starting
the live worker. It does **not** make a public search or model request itself.

On an already provisioned V2 disk/control live stand use the same pilot
profile flags:

```sh
python3 scripts/stand-pilot.py provision-live-search "$D" \
  --delivery-v2 --disk-buffer --control-profile \
  --catalog /private/public-search-catalog.json --catalog-sha256 REVIEWED_SHA \
  --expires-at-epoch APPROVED_SOURCE_EXPIRY --approve-public-query-egress
python3 scripts/stand-pilot.py start-live-search "$D" --delivery-v2 --disk-buffer --control-profile
python3 scripts/stand-pilot.py live-search-status "$D" --delivery-v2 --disk-buffer --control-profile
```

An existing live-worker container without the internal search network is not
silently stopped or recreated. Use the explicitly authorized stand upgrade
procedure to replace it; no implicit network attachment occurs. The search
policy is immutable; changing a provisioned catalogue requires a new
explicit policy-generation/migration workflow, not editing files in place.

Only an explicit operator smoke invokes a real approved public query:

```sh
python3 scripts/stand-pilot.py smoke-live-search "$D" \
  --delivery-v2 --disk-buffer --control-profile \
  --topic public.syslog.rfc5424 --approve-public-query-smoke
```

It verifies the sidecar container identity, network isolation and health, then
returns status and result count only; no source event or provider secret is
sent. Empty/unavailable results fail the smoke check rather than claiming
working public upstream. Stop or revoke separately using the approved
`stop-live-search --approve` and `revoke-live-search --approve` actions.
Revocation removes search authority without stopping the parser service.

## Enable an exact owner policy directly

Provision the ordinary live source and live parser route first. Prepare a
private mode-0600 JSON policy with the actual stand identity and a finite
owner-reviewed list of **public** documentation topics. Example shape (replace
placeholders with the stand's values and an explicit expiry):

```json
{
  "format": "ares.parser.searxng.policy/1",
  "scope": {"installation_id": "INSTALLATION_UUID", "tenant_id": "TENANT_UUID", "environment_id": "ENVIRONMENT_UUID"},
  "source": "SOURCE",
  "operator_id": "OPERATOR_UUID",
  "expires_at_epoch": 0,
  "public_query_egress_authorized": true,
  "max_queries": 2,
  "max_results": 5,
  "timeout_seconds": 15,
  "max_response_bytes": 262144,
  "max_result_chars": 1000,
  "topics": [
    {"id": "public.syslog.rfc5424", "label": "Syslog protocol reference",
     "public_query": "RFC 5424 syslog message format"},
    {"id": "public.product.manual", "label": "Public product log schema",
     "public_query": "Example Product public log format reference"}
  ]
}
```

The example is not an implicit production policy. The owner chooses any
vendor, product, public identifier or documentation topics without changing
ARES code. Only approved literal query text is sent; raw log lines, event
values, internal addresses, provider credentials, arbitrary model-generated
queries and URLs are not accepted as tool arguments. A selected public topic
discloses that topic (not the raw event). No evidence is fetched automatically
and URLs in snippets are not followed. Queries are bounded per task; the
existing campaign/job limits bound concurrent work. The initial limits are
owner configuration, not measured provider capacity.

Approve the exact file SHA inside the existing operator container/stand
(or equivalent owner CLI, as UID owning the stand):

```sh
python -m ares_core.stand_live_search --root /var/lib/ares approve \
  --policy /private/search-policy.json --sha256 REVIEWED_SHA \
  --approve-public-query-egress
python -m ares_core.stand_live_search --root /var/lib/ares status
```

Do not include credentials or raw observations in the query policy. The policy
is bound to the exact current live-origin generation, immutable and
revocable. Existing worker tasks pin it in their K03 task inputs. Revocation:

```sh
python -m ares_core.stand_live_search --root /var/lib/ares revoke --approve
```

If no policy is active, the tool is absent. If the private search service is
unavailable, the tool reports an unavailable result without redirecting,
falling back to another service or retrying the same topic. A changed policy
cannot silently change the tool during a previously prepared task.

## Optional Compose sidecar

Merge `compose.stand-searxng.yaml` alongside the existing live service
overlay, using the same project and owner-verified operator image. Set
`ARES_SEARXNG_CONFIG_DIR` to an existing private host directory containing
`settings.yml`; generate a fresh random SearXNG-only secret in it, separate
from every LLM/provider credential:

```yaml
use_default_settings: true
general:
  debug: false
server:
  bind_address: "0.0.0.0"
  port: 8080
  secret_key: "REPLACE_WITH_RANDOM_PRIVATE_SEARXNG_SECRET"
  limiter: false
  public_instance: false
  image_proxy: false
search:
  formats: [html, json]
```

The overlay exposes no host port. Only the live parser and SearXNG share the
internal search network; SearXNG has a separate outbound network, no runtime
volume and no API-key mount. Its image is pinned to the prior locally checked
MVP++ digest as a reference choice. Validate the composed effective networks
and image/container identity before starting the profile. The health endpoint
does not submit a search. The live parser can continue when search is down;
only model-requested approved topics invoke the search API.

References: [SearXNG Search API](https://docs.searxng.org/dev/search_api.html),
[SearXNG container configuration](https://docs.searxng.org/admin/installation-docker.html).

## Verification

Run the unit fake transport and actual loopback HTTP tests, plus the real
F02/F03/F04/K05 fake-model integration:

```sh
PYTHONPATH=src:tests python -m unittest -v test_parser_searxng test_research_gateway
PYTHONPATH=src:tests ARES_RUNTIME_BIN=/path/to/ares-runtime python -m unittest -v test_stand_live_search
```

Native live acceptance is distinct from the unit suite, and real upstream
availability/actual Docker image startup are distinct from a fake HTTP test.
No test contacts a public search engine or real model provider.

The dedicated `stand-searxng.yml` workflow executes the pinned actual SearXNG
image with a private JSON fake upstream and the actual ARES adapter over a
Compose network with no external egress. Its CI override removes the
live-worker runtime mount and external network, uses only synthetic public
terms, and verifies that one approved query reaches the fake upstream while
an unapproved topic and cached repeat do not. This exercises the real image
/API without disclosing logs or contacting public engines; the explicit
operator smoke above is separately required to establish actual upstream
availability.
