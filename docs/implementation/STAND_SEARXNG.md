# Owner-approved SearXNG documentation search

The parser agent has two independent search surfaces. `parser.search` is the
local K01 catalogue; `parser.web_search` is optional public-documentation
search through a private SearXNG sidecar. A search result is untrusted external
reference material, never a rule, a held-out expected answer, or publication
authority. The native parser gates are unchanged.

## Enable an exact owner policy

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
