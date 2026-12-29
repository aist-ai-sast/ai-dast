# Logs and metrics

Every process writes structured records carrying the identity of the run they belong to, so one scan
can be followed across the command line, the gateway, the host runner and the board. The two
long-lived servers also expose metrics on a listener of their own.

![Where records and metrics go](../assets/telemetry.svg)

## Reading the records

Which journal a process writes to differs, and that is what decides whether you need elevated access.
The command line runs as the operator, so its records are in that user's own journal — when it is
invoked through the `dast` wrapper, which is what turns journal logging on. The two containers and
the host runner write to the system journal.

```bash
journalctl -t dast-engine -n 50 -o cat | jq -Rr 'fromjson? | [.event, .redaction] | @tsv'
sudo journalctl -t dast-gateway -n 50 -o cat | jq -Rr 'fromjson? | .event'
sudo journalctl -t dast-triage  -n 50 -o cat | jq -Rr 'fromjson? | .event'
sudo journalctl -u dast-runner  -n 50 -o cat | jq -Rr 'fromjson? | .event'
```

Follow one run across all of them:

```bash
journalctl -t dast-engine -o cat | jq -Rr 'fromjson? | select(.run_id=="<run id>") | .event'
```

Workflow job events name the work, not just a phase number:

| Record | Carries |
|---|---|
| `workflow.job.added` `.claimed` `.completed` `.failed` `.requeued` `.recovered` | `purpose`, bounded objective and scope summaries, executor, origin, parent, expected outputs, validation factor count, attempt, `operator_message` |
| …and `.failed` additionally | a safe error summary, the retry policy and the next action, as fields |
| `workflow.job.operation_failed` — a **rejected** operation, a different record | `operation`, `error_type`, `error_summary`, `job_id`, `operator_message`. Its next action, and its retry policy where the named job exists, are inside the message text |

`operation` on that last one names the store method (`add`, `claim`, `complete`, `fail`, `requeue`,
`recover`) — not the ledger's `rejected`. The same refusal is recorded in the run's own ledger as a
`rejected` event, which is what the metric counts.

Use the structured fields in a central log store; use `operator_message` when showing the event to a
person.

The AIST integration log endpoint deliberately has a smaller, stable v2 shape. It returns
`event_id`, `level`, `message` and `timestamp`, so the durable workflow event's operator message is mirrored
into `message` for a run this gateway process is supervising; it is not reduced to text such as
“phase 7 started”. A run the gateway reconciled after a restart has no event sink, so its workflow events
stay in the ledger and do not reach the log page. For example:

```text
Verify findings · validate work queued (not started): Independently validate queued check <item>; expected:
verification:inputs; job: queue-verify-<16 hex>; attempt: 0.
```

That is the shape a run produces today. Two clauses appear only when the job declares them: `scope:` for a job
that carries one — a plan row's target, a scenario work unit, or an attended objective's hosts — and
`validation factors:` for an attended run bootstrapped with `--validation-requirement`. A job added through
`workflow-add-job` carries the scope its work order names, and its `job:` value is the id the engine derives
from that work order, as it does for a lead a result proposes; the `job:` clause itself is always present.

Count what a stack has been doing:

```bash
sudo journalctl -t dast-gateway --since -1h -o cat | jq -Rr 'fromjson? | .event' | sort | uniq -c
```

Two details that otherwise cost an afternoon:

- **Read with `-Rr` and the tolerant `fromjson?`.** These journals also carry plain-text startup
  lines from the web server, and result objects from the administrative command line that are a
  different shape entirely. Without raw input, the first of those aborts the whole query instead of
  being skipped.
- **Read a container from the journal, not from Compose.** Because the containers log through the
  journal driver, `docker compose logs` returns nothing at all, while `docker logs` against the
  container name still works. Compose builds that name as `<project>-<service>-1`, so with the default
  project names the gateway is `dast-integration-gateway-dast-gateway-1` and the board is
  `dast-triage-tls-triage-1`. Both project names are settable, so check yours if these do not match.

An empty result is ambiguous three ways: no records, no access, or a process whose logging target is
`null` and which therefore wrote nothing anywhere. Before concluding a process is silent, confirm you
can read that journal and that the process was started with a target set.

## Redaction

Every record states whether the exact values from the credentials store were removed from it.

| Status | Means | Is it a fault? |
|---|---|---|
| `applied` | they were removed | no |
| `unavailable` | the store was not read | only where the organisation configuration **declares** a store — then the file at that path could not be read. The gateway correctly carries no store, and a clone that declares none says the same |

**The trap.** An organisation configuration that cannot be parsed resolves to "no store declared",
which is indistinguishable here from genuinely having none — so a broken configuration reports
`unavailable` while a real credentials store sits on disk unread. The start-up check below cannot see
that case.

Two things `unavailable` does **not** mean:

- Not "unscrubbed". The rules that recognise tokens by shape, and the ones that recognise tokens this
  system minted, are separate mechanisms, unaffected by the exact-value rule being skipped.
- Not "our own issued tokens were still caught". This status reports on the credentials store alone
  and says nothing about whether the minted-token database was reachable. The two fail independently,
  and where one is unavailable the other often is too.

A store that is **present but unreadable** stops the process at start-up rather than letting it log
that way — the failure mode being avoided is a process running normally while writing secrets into a
journal that gets copied elsewhere. A store that is absent, or a configuration too broken to name
one, does not stop anything.

Prove the rule holds by looking for something that should never be there — take a value from the
credentials store and search the whole journal for it. The expected result is nothing:

```bash
journalctl -o cat | grep -F '<a value from the credentials store>'
```

That proves the exact-value rule and nothing more. Tokens are also truncated by shape wherever they
appear, including ones a target handed back — but nothing recognises an arbitrary credential the run
obtained from a target, such as a session cookie it was issued or a value in a bespoke header. A
clean result here is not full coverage.

## Volume and retention

One record per command, per gateway request and per run state change — tens to a few hundred a day,
comfortably under a megabyte. A scan's own output is not in here; it lives in the run's evidence and
is journalled only at debug level.

Retention is a single ceiling on the system journal — `SystemMaxUse`, written by the deployment into
`journald.conf.d/90-dast-retention.conf` from the `journal_system_max_use` setting. Because both
containers log through that journal, that one value bounds everything, and nothing rotates a file of
its own.

Four values decide where a process's records go, and each is set in a different place:

| Value | Set by | Effect |
|---|---|---|
| `DAST_LOG_TARGET` | the `dast` wrapper (`journal`), compose (`stream`), the runner unit (`journal`) | `journal`, `stream` or `null`; unset means `null` |
| `DAST_LOG_LEVEL` | compose and the runner unit | the level; `INFO` unless set |
| `DAST_ENVIRONMENT` | compose and the runner unit | the environment label every record carries |
| `DAST_METRICS_PORT` | compose | unset starts no metrics listener at all |

The default target is `null`, and it has to stay that way for anything an agent invokes directly —
see [Configuration](../deployment/configuration.md#environment-values) for why. An interactive command
line is outside the deployment, so it carries an empty environment label unless you export one.

## Metrics

**From the run tree**, published by the gateway because it is the process with that tree mounted:

```
dast_run_last_progress_timestamp_seconds   dast_run_phase{phase}
dast_run_checks{status}                    dast_run_steps_done{step}
dast_run_coverage{unit,stage}              dast_run_gate_degraded{gate}
dast_run_findings{severity}                dast_run_spool_readable
dast_run_reports_readable                  dast_run_tokens{kind,phase}
dast_run_model_calls{agent_type}           dast_run_economy{measure}
dast_workflow_jobs{status}                 dast_workflow_transitions{operation}
dast_workflow_last_transition_timestamp_seconds
```

**From each server's own memory**, on both the gateway and the board:

```
dast_http_requests_total{endpoint,status}  dast_http_request_duration_seconds{endpoint}
dast_auth_failures_total{surface}
```

**From the gateway only**, because it admits and supervises runs. On the board these have no child
series at all, so they are absent there rather than zero:

```
dast_gateway_rejections_total{reason}      dast_runs_total{outcome}
dast_runs_in_flight                        dast_run_cap
dast_run_rate_limited                      dast_run_last_event_timestamp_seconds
```

**Where a cloud profile is certificate-backed**, the two series saying whether its credentials are
still being minted — the failure described in [AWS access](aws-access.md#the-interactive-path), the
one that looks healthy:

```
dast_aws_credential_expiry_timestamp_seconds   dast_aws_credential_last_refresh_timestamp_seconds
```

Every series carries which service and which environment it came from.

### Zero or nothing — get this wrong and the rule is silent

A series that reports **zero** needs `== 0`. One that reports **nothing** needs `absent()`.

| Family | With no run in flight, or a run started at a keyboard | Rule to write |
|---|---|---|
| `dast_run_phase` `_checks` `_steps_done` `_findings` `_gate_degraded`, all `dast_workflow_*` | zeros | `== 0` |
| `dast_run_coverage` | absent | `absent()` **joined against `dast_run_phase`** |
| `dast_run_tokens`, `dast_run_model_calls` | absent | `absent()` |
| `dast_run_economy` | absent | `absent()` — but it fires for most of a healthy run's life |
| `dast_run_last_progress_timestamp_seconds` | moves | the one series that sees a hand-started run |
| `dast_run_spool_readable`, `dast_run_reports_readable` | a reading about the spool or the report tree, not about any run | |

The progress timestamp is read from the whole tree rather than from the spool, which is why it alone
follows a hand-started run — and it moves on a job transition as well as on a state write, because a
run advancing its ledger is a run that is working.

The subtraction it exists for — *time since a run last made progress* — answers even when there are
no runs at all, because it reads zero rather than going absent. "Scans have quietly stopped" is
otherwise invisible.

### Four families worth a note

**`dast_run_coverage`** — the figure described under [what a run leaves
behind](../architecture/how-a-run-works.md#what-a-run-leaves-behind), published while the run
executes, so an alert can fire on a run that found a large surface and checked little of it.

It is absent, not zero, in seven cases:

- no run in flight
- a run started at a keyboard
- a run that has not yet reached the step, near its end, that records coverage
- the spool could not be listed
- the scenario counts no such surface
- the run is a re-test, which researches no surface
- **the gateway is pointed at a different runtime tree than the runs** — a real fault that reads
  exactly like an idle box, because `dast_run_spool_readable` stays at 1 throughout

So: a recorded coverage **does** report zeros — a run whose surface came back empty records its unit
with zeros, and that is the run most worth asking about. And never write bare `absent()`: the samples
exist only in a window at the tail of a run, so a standing absence rule is true almost all the time on
a monthly cadence, fires at once, gets silenced, and is then not there for the run that died early.

**`dast_run_gate_degraded`** — one per gate the run passed by degrading rather than meeting. Alert on
a run testing less than it was asked to.

**`dast_run_findings`** — the stored finding reports, by the grade each payload carries. Beside the
graded severities, four buckets, each a distinct fact:

| Bucket | Means |
|---|---|
| `inconclusive` | an inconclusive report |
| `ungraded` | the author left the grade out |
| `unknown` | a label the vocabulary does not recognise |
| `unreadable` | a payload this process could not read |

Read from the report tree **by the run's own id**, so another run's reports in the same program
directory are not counted. Zeros, not absent — including for a hand-started run, which reports zeros
however many reports it stored. The one case it reports nothing at all is a report tree this process
cannot read: unset, absent, or another runtime tree's. `dast_run_reports_readable` is 0 for exactly
those, so write the alert against the pair.

**`dast_run_spool_readable` / `dast_run_reports_readable`** — what separates a quiet deployment from
one the gateway can no longer see, which is otherwise the same reading. The runs and the reports of
one runtime tree are siblings under its root, which is what makes "a different tree's" checkable from
a scrape at all.

### The two the gateway sets while reading a session

Both are created at zero when the gateway's metrics listener starts — and only the gateway's — so
each is a reading rather than an absence on an idle or freshly restarted gateway, and neither appears
on the board's scrape.

- **`dast_run_rate_limited`** separates a stalled run from a throttled one: a session waiting out a
  five-hour window makes no tool calls and no progress, and every other series says only that nothing
  is happening. It is 1 while **any** in-flight run is waiting — a run id would be unbounded label
  cardinality — and returns to 0 when the last of them resumes or ends.
- **`dast_run_last_event_timestamp_seconds`** says whether the supervisor is still reading a session
  at all, which the progress timestamp does not: that one moves only when a run writes state or
  transitions a job, and a run spends long stretches between both.

Neither tells one run from another. Join by `run_id` through the journal when that is the question —
those lines ride at debug level, so the deployment must be running with `DAST_LOG_LEVEL=DEBUG` for
the join to find them.

### Which command moves which series

| Command | Transitions it moves |
|---|---|
| `dast snapshot` | creates the ledger, where it resolved a target |
| `dast state-set` | `added`, `completed` — it adds and settles the queue jobs |
| `dast workflow-next` | `added`, `claimed`, `requeued`, `recovered`, `completed`, `failed`; puts agent jobs in `running` |
| host-side settlement, after a one-shot agent exits | `completed` or `failed` |
| a repair | `publication-pending` first, `completed` only once the host publishes the authorised candidate |
| `dast workflow-complete` / `workflow-fail` | the same terminal transitions — but not the normal one-shot result path |

The workflow families are recomputed from `work/jobs.json`, so a process restart does not erase an
error. `status` and `operation` come from finite lifecycle vocabularies; job ids, objectives, scopes
and parent ids are absent from labels — those unbounded values belong in the structured log event. A
failed job appears as `dast_workflow_jobs{status="failed"}`. The workflow timestamp is not tree-wide:
it returns to 0 when the run leaves the spool, so gate any staleness rule on `dast_run_phase`.

### What `rejected` does and does not count

It comes from the store's own error path rather than a lifecycle call, counting a refused operation —
a stale claim token, a lost revision race, an invalid job — under whichever command made it.

- That path needs a readable ledger to write into, so a refusal on a run whose ledger cannot be loaded
  is reported by the caller's exit status and error output alone.
- Two writers bypass it entirely: the queue update behind `state-set`, and the scope relation behind
  `workflow-add-scope`. A refused queue mutation and a refused related asset are reported by their
  exit codes and nothing else.

So a rule keyed to `rejected` sees the lifecycle operations refused on a *healthy* run, not every
refusal.

### What is not covered

- **No run-duration metric.** The run tree records when a run last advanced, not when it ended, so a
  scrape cannot compute one. For runs it admitted the gateway's own history records both the start and
  the terminal transition — answerable by querying, not by scraping.
- **Audit and durable-sync failures stay journal events.** Both are short-lived commands with no
  surface to expose a counter on.
- **No distributed tracing.**

## Handing metrics to a monitoring team

They supply one thing: the address their scraper will call from. Until that is configured, neither
stack publishes a metrics port at all and no scraper credential is created.

They receive a client certificate and its key, issued during deployment. Each edge pins that exact
certificate, so no certificate authority is involved and none has to be trusted. The key is mounted
nowhere and exists only to be handed over.

**`dast_metrics_require_client_cert: false` drops that pinning check.** It is a meant-to-be-temporary
bridge for a scraper that has the address restriction ready but has not wired the certificate into
its scrape config yet — while it is set, the source-address restriction above is the ONLY guard on
the endpoint, including for the gateway's own auth-rejection-reason counters, which are otherwise
never returned to a caller by design. Every deploy announces this out loud when it is in effect
(`Announce a relaxed metrics-edge posture` in each role's tasks) precisely because it is easy to leave
set. Confirm with the monitoring team that they have the certificate configured before treating this
as done, and flip it back (or unset it — the default is `true`) once they do.

A deployment run within a month of expiry issues a fresh pair — after which the monitoring team needs
the new key. Every edge that publishes metrics pins that certificate, and nothing restarts them for
you, so restart each one that exists on this host:

```bash
docker compose --project-directory <gateway install root>/deployment --profile gateway restart caddy-gateway
docker compose --project-directory <triage install root>/deployment  --profile triage  restart caddy-triage
```

Restarting only the first leaves the board's metrics endpoint rejecting the new certificate, and it
fails at an unrelated moment later.

Check the whole path end to end:

```bash
# the listener itself, from inside the container network
docker compose --project-directory <gateway install root>/deployment --profile gateway \
  exec dast-gateway curl -s localhost:<metrics listener port>/metrics | grep dast_run_

# from the host: refused, because the listener is not on the host network
curl -s 127.0.0.1:<metrics listener port>/metrics

# the published port: closed while no scraper address is configured
nmap -p <metrics edge port> <fqdn>

# with the client certificate
curl --cert scraper.crt --key scraper.key -k https://<fqdn>:<metrics edge port>/metrics
```

## Shipping records to a log platform

Metrics are pulled; records are pushed. The deployment installs Fluent Bit as a host service that
reads the journal and pushes to the platform's ingest over HTTPS, so nothing inbound is opened for it
and no port is published. Its own monitoring API answers on loopback only.

Three settings, all in the deployment configuration: the ingest URL, the tenant it expects, and
whether a deploy fails when the shipper is not delivering. The URL names the scheme and host, and
leaves the push path off unless your platform uses a non-default one.

Naming no endpoint is the off switch, and it retracts rather than skips: a host that was shipping has
its agent stopped and disabled, and its configuration, token, journal cursor and disk buffer removed —
so "not configured" and "not shipping" are the same state, and re-enabling starts from the tail rather
than replaying the interval. What retraction deliberately leaves is the machine's side of it: the
vendor package, its unit with the vendor's own configuration, and the vendor apt source and keyring.

The bearer token the ingest requires is not in the deployment configuration. It is read on the target
from the credentials store, under the `log-shipping-token` ref, which is why a rebuilt machine needs
nothing a running one did not already have. Store it before setting the endpoint: without that ref the
deploy fails. Rotating it means storing the new value and deploying again — nothing on the host picks
up a rotation by itself.

Leave delivery unrequired while the network path to the ingest is still being opened; the shipper is
installed and started either way, and starts delivering by itself once the path is live. What was
produced during the outage is a different question: the disk buffer holds what is queued, and a chunk
the platform refuses three times is dropped rather than replayed from the journal.

### What actually leaves the box

Only the identifiers this deployment writes under — `dast-engine`, `dast-gateway`, `dast-triage`,
`dast-runner`, `dast-aws-creds`, and `dast-log-shipper` for the record each delivery-checked deploy
writes — and the rest of the host journal stays where it is. Selection is by identifier, so anything
filed under one of them ships, including the plain-text startup lines and command-line result objects
described under [Reading the records](#reading-the-records), which never passed through a redactor.

What ships is the journal entry, not only the fields the process wrote: journald's own envelope
(`_PID`, `_UID`, `_SYSTEMD_UNIT`, and the rest) rides along, minus `SYSLOG_RAW` and `_CMDLINE`, which
the shipper drops.

Records carry whatever [redaction](#redaction) status they were written with. A process whose records
say `unavailable` — normally the gateway, which correctly carries no credentials store — ships without
the exact-value rule having been applied, and that now reaches a third party rather than a local
journal. Settle the `unavailable` cases you are not expecting before turning shipping on.

### What the platform sees

Three labels, because a label value becomes a Loki stream and the set has to stay bounded:

| Label | Value |
|---|---|
| `host` | the host's own name |
| `service` | one constant for the whole deployment (`ai-dast`) |
| `component` | the journal identifier — `dast-engine`, `dast-gateway`, … |

Query by `component` for one process; `service` is not the per-process name it is elsewhere on this
page. `run_id` rides as structured metadata rather than as a label, so one stream per run cannot
happen; records emitted outside a run context carry none.

```bash
sudo systemctl status fluent-bit
curl -s localhost:<shipper monitor port>/api/v1/uptime                  # the shipper answers
curl -s localhost:<shipper monitor port>/api/v1/metrics | jq '.output'  # delivered, retried, dropped
sudo journalctl -u fluent-bit -n 30 -o cat                              # what the ingest answered
```

The deploy proves both of these when delivery is required: that the shipper answers, and that a record
written during that deploy reached the endpoint — measured against the counters as they read before
it, because they are cumulative and a host that delivered last week would otherwise pass on last
week's total. `/api/v1/health` is a different question: it reports on recent delivery failures, so it
can answer 500 on a host whose path is not yet open. That is the endpoint for a monitoring team to
alert on, and the reason the deploy's own aliveness check reads uptime instead.
