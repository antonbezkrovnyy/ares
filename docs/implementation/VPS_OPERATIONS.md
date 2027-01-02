# Owner-local VPS operations (metadata only)

From the installed checkout, with the original private stand path (default
`/opt/ares-v2/stand`):

```sh
cd /opt/ares-v2/source
sudo python3 scripts/ares-ops.py status /opt/ares-v2/stand
sudo python3 scripts/ares-ops.py results /opt/ares-v2/stand --limit 20
sudo python3 scripts/ares-ops.py logs /opt/ares-v2/stand --limit 50
sudo python3 scripts/stand-pilot.py status /opt/ares-v2/stand --delivery-v2 --disk-buffer --control-profile
sudo sh scripts/stand.sh operator /opt/ares-v2/stand observe --format prometheus
```

All commands are observation only: the new ops script uses the local Docker
socket and exact stand project label; it does not recreate, start or stop any
container. Container state and restart count are not application health.
`restarting` is never reported as a running application. Results use the
existing dashboard container with its read-only state mount, not the writer
or provider service. If it is unavailable, the command fails closed instead
of reporting empty results.

* **Status:** exact container states, exit codes and restart counts.
* **Results:** bounded recent occurrence IDs and task IDs, job/candidate/
  provisional publication states, lexical proof flags, accounted call/tool
  counts where recorded, expiration and queue capacities. They are current
  durable local metadata, not a reconstructed event history. The command
  never exports raw input, rule body, captures, prompt, provider response,
  key, or full trace.
* **Logs:** only the closed, structured live learner lifecycle/heartbeat
  records, with process-local counters. Use the existing pilot logs command
  for ingress and control status. Vector raw logging remains disabled; the
  existing disk-buffer metrics report queue pressure. Older containers with
  disabled logging do not have recoverable historical stdout.
* **Metrics:** the existing local snapshot exposes finite-category
  Prometheus text; an external Prometheus/Grafana service is not installed
  by this change. Do not expose unauthenticated metrics, databases, NATS or
  Temporal. The authenticated dashboard bearer is not a permanent scraping
  credential.

Results distinguish staged lexical candidates, provisional publication, reused
lexical matches and blocked/conflicted candidates. These are not independently
validated capture semantics or full F07 normalization/taxonomy. K01 contains
independently reviewed knowledge; provisional live candidate receipts remain in
local durable F02 metadata. A live candidate's full prompt/response is
intentionally memory-only, not a durable trace archive. Source values are not
stored in the runtime parser-preview counters. No external calls are made by
these commands.
