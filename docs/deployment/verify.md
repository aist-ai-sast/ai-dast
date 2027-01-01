# Verify a deployment

Seven checks, in the order that isolates a problem fastest. Placeholders are resolved in
[Configuration](configuration.md#placeholders-used-in-these-pages).

## 1. Is the host on the revision you think?

```bash
deployment/deploy status --config <config>
```

Reports the revision deployed on the host and how your working tree differs from it.

## 2. Are the containers up?

```bash
docker compose --project-directory <gateway install root>/deployment --profile gateway ps
docker compose --project-directory <triage install root>/deployment --profile triage ps
```

Naming the profile is not optional. Every service carries one, so an invocation that names none
selects nothing, prints nothing, and exits successfully — which reads exactly like a stack that is
down.

## 3. Are the host units healthy?

```bash
systemctl status dast-runner.service --no-pager
systemd-cgls --unit dast.slice --no-pager      # the runner, and the onboarding worker when enabled
systemctl status dast-network.service --no-pager   # absent where the network reserve is 0 or could not be set
systemctl list-timers 'aws-sso-keepalive@*'
systemctl status fluent-bit --no-pager        # only where log shipping is configured
```

A service missing from `dast.slice` runs without the reserve that keeps the host responsive during a scan;
the deployment refuses to finish in that state.

A timer can report itself perfectly healthy while the command it fires fails every time, so if
cloud-backed runs are failing, check the unit's own recent status rather than the timer's.

## 4. Does the edge answer?

```bash
curl -sk -o /dev/null -w '%{http_code}\n' https://<fqdn>:<edge port>/integrations/v2/ping
```

**A 401 here means healthy.** The request carried no credential, and the door refusing it is the
door working. A connection error or a TLS failure is the real bad outcome.

The edge answers only on the name its certificate was issued for. Probing it by IP address or by
short hostname returns a TLS alert, which looks like a dead stack and is not one — use the fully
qualified name, with `--resolve` if DNS does not point there yet.

## 5. Is anything being recorded?

```bash
journalctl -t dast-engine -n 20 -o cat
sudo journalctl -t dast-gateway -n 20 -o cat
```

Which journal a process writes to differs, and that decides whether you need elevated access to read
it — an empty result is ambiguous between "no records" and "no access". See
[Logs and metrics](../operations/telemetry.md).

## 6. Did anything actually leave the machine?

```bash
dast verify-backup
```

Re-checks the durable repository against its own hashes. Reports and evidence that exist only on
this host are one disk failure from being gone, so a deployment is not really verified until this
passes.

## 7. Is the log shipper delivering?

Only where the deployment configuration names an ingest endpoint. A deploy that did not require
delivery leaves this unproven, which is the state a host is in while its network path to the platform
is still being opened.

```bash
curl -s localhost:<shipper monitor port>/api/v1/metrics | jq '.output["dast-loki"]'
```

These counters are cumulative over the shipper's whole lifetime, so a single reading answers nothing:
`proc_records` above zero is a delivery that happened at some point, and one blip months ago leaves
`dropped_records` above zero forever. Read them twice around something you know was written — the
deploy's own delivery check does exactly that — and judge the difference: `proc_records` moved, with
`errors` and `dropped_records` unmoved, is delivery.

## If something is wrong

[Troubleshooting](../operations/troubleshooting.md) covers the failures that look like something
other than what they are.
