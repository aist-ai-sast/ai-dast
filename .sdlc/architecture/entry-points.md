# Entry points — every way the system is started or contacted

Asking "what starts this, and who can reach it" surfaces subsystems that a file walk can miss.

Rule: every entry point is attributed to exactly one owner. An entry point with no owner is a defect.

The `C<n>` codes are this table's own shorthand for the SUBSYSTEM an entry point belongs to — the engine
CLI, the triage server, the integration gateway, the host runner, the activity hooks, the agent
contracts, the check library, CI. They are not `scope.yaml` parts and must not be read as them: a code
spans two parts wherever its files do. `C8` is `host-session` for `dast_runner.py` and `deployment` for
`deployment_config.py`, `deployment_admin.py` and the unit file; `C9` is `engine` for `dast/bin/dast-aws-creds`
and `deployment` for the rest.

**Which part owns a file is `.sdlc/architecture/scope.yaml`'s answer and only its**, and
`python3 .sdlc/gate.py` resolves changed paths against it. This inventory identifies entry points,
not a second path-to-reviewer mapping.

## Externally reachable over the network

| Entry point | Owner | Notes |
|---|---|---|
| `GET /integrations/v2/ping` | C7 | readiness + credential check; **not** IP-gated by design; launches nothing |
| `GET /integrations/v2/targets` | C7 | allowlisted target capabilities |
| `GET /integrations/v2/onboarding/descriptor` | C7 | provider-owned forms and actions; requires onboarding capability |
| `POST /integrations/v2/onboarding/tasks` | C7 | admits an onboarding dialogue; does not launch a scan |
| `GET /integrations/v2/onboarding/tasks/{task_id}` | C7 | scoped dialogue, proposal and publication state |
| `POST /integrations/v2/onboarding/tasks/{task_id}/messages` | C7 | appends operator input to the same dialogue |
| `POST /integrations/v2/onboarding/tasks/{task_id}/resources` | C7 | accepts a scoped attachment through the resource owner |
| `POST /integrations/v2/onboarding/tasks/{task_id}/resources/removals` | C7 | withdraws an attachment; the host worker deletes its file |
| `POST /integrations/v2/onboarding/tasks/{task_id}/settings` | C7 | changes task research settings |
| `POST /integrations/v2/onboarding/tasks/{task_id}/approve` | C7 | approves the exact proposed revision for publication |
| `POST /integrations/v2/onboarding/tasks/{task_id}/cancel` | C7 | durable cancellation of the task |
| `POST /integrations/v2/runs` | C7 | idempotently admits one autonomous run |
| `POST /integrations/v2/retests/preview` | C7 | states where a re-test would check each finding and what it would refuse; starts nothing |
| `GET /integrations/v2/runs/<id>` | C7 | typed run status |
| `GET /integrations/v2/runs/<id>/logs` | C7 | bounded cursor-based activity events |
| `GET /integrations/v2/runs/<id>/results` | C7 | typed terminal result |
| `POST /integrations/v2/runs/<id>/stop` | C7 | cooperative idempotent stop |
| `GET /integrations/v2/runs/<id>/queue` | C7 | bounded queue projection; owner, target and `queue:read` |
| `GET /integrations/v2/runs/<id>/queue/descriptor` | C7 | the queue's own vocabulary and affordances; owner, target and `queue:read` |
| `GET /integrations/v2/runs/<id>/queue/<item_id>` | C7 | one item and its command history; `queue:read` |
| `POST /integrations/v2/runs/<id>/queue/holds` | C7 | durable pause; revision and idempotency key; `queue:control` |
| `DELETE /integrations/v2/runs/<id>/queue/holds/<hold_id>` | C7 | release exactly one hold; `queue:control` |
| `PATCH /integrations/v2/runs/<id>/queue/<item_id>` | C7 | allowlisted pending-work correction; `queue:control` |
| `POST /integrations/v2/runs/<id>/queue/<item_id>/rerun` | C7 | ask an inconclusive check again in this run; `queue:control` |
| `POST /integrations/v2/runs/<id>/queue/<item_id>/cancel` | C7 | durable cancellation or acknowledged process stop; `queue:control` |
| `POST /integrations/v2/runs/<id>/queue/<item_id>/delay` | C7 | compatible-run handoff, without launching a run; `queue:control` |
| `POST /integrations/v2/runs/<id>/annotations` | C7 | append context for subsequent packets; `run:annotate` |
| `GET /openapi.json` | C7 | machine-readable contract, behind the same auth |
| `GET,POST /login`, `GET,POST /logout` | C6 | triage server session auth |
| `GET /` | C6 | triage hub |
| `POST /api/set`, `POST /api/status-add` | C6 | triage mutations |
| `GET /<path:p>` | C6 | **catch-all** serving the static report tree — carries findings; path handling is a data-boundary surface |
| `GET /metrics`, `/livez`, `/readyz` on the gateway's published metrics port | C7 | scrape and probes; no credential of their own |
| `GET /metrics`, `/livez`, `/readyz` on the triage stack's published metrics port | C6 | scrape and probes; no credential of their own |

Owner of each metrics row is the component whose code answers, as everywhere else in this table; the
Caddy container that publishes the port does not become the owner and already has its own row among the
containers. The application's own metrics listener (`dast_metrics_listener_port`) is not a row: it is on the
container network and unreachable from outside.

Gateway auth chain, fail-closed, in order: source-IP allowlist (trusting exactly one proxy
hop) → bearer token `<public_id>.<secret>` with constant-time compare → strict payload schema
rejecting unknown fields → target allowlist → rate limiting. Caddy sits in front
with `Content-Security-Policy: default-src 'none'`; the Swagger UI is deliberately disabled
rather than loosening it.

The two exemptions from that chain are not the same exemption. `/ping` is excused the source-address
check and still requires a token. `/metrics`, `/livez` and `/readyz` carry no credential at all: they
are on a separate listener the chain never reaches, and what guards them is the edge's pinned client
certificate, its source-address restriction, and a host port that stays unpublished until a scraper
address is configured. So `/ping`'s precedent narrows here rather than widening — a further path added
to the metrics listener does not inherit it.

## Command line

| Entry point | Owner | Notes |
|---|---|---|
| `python dast/engine/dast_engine.py <subcommand>` | C1 | 90 top-level subcommands |
| `dast/bin/dast` | C1 | wrapper |
| `dast/bin/dast-aws-creds` | C9 | a profile's `credential_process`, run by the AWS CLI; reads the private key and prints STS credentials on stdout |
| `deployment/gateway/dast_runner.py drive <run_id>` | C8 | own `ArgumentParser` + `__main__`; the host driver `.claude/commands/monthly-dast.md` instructs an attended run to attach, and the loop the gateway's own `serve` runs |
| `deployment/gateway/dast_runner.py check-in-flight` | C8 | same parser; the gate `deployment/deploy` runs so a release refuses rather than syncing the tree under a live scan, and the question the role asks before it measures the line. Its third subcommand, `serve`, is the `dast-runner.service` row above |
| `deployment/gateway/deployment_admin.py` | C8 | own `ArgumentParser` + `__main__` |
| `deployment/deployment_config.py` | C8 | own `ArgumentParser` + `__main__` |
| `scripts/generate-integration-openapi.py` | C7 | `__main__`; regenerates `contracts/dast-integration.openapi.json` |
| `scripts/generate-queue-examples.py [--output <dir>] [--moment <name>] [--limit <n>]` | C7 | `__main__`; renders the worked v2 queue examples under `contracts/examples/queue/`, which are produced on demand and not committed |

This table is verified by `grep -rln '__main__'` plus `grep -rln 'ArgumentParser'` across the
tree, not by re-reading the component list: a pass that only re-reads what an earlier pass
produced finds nothing it missed.

Subcommand inventory — **derived from `cli.registry.build_parser()`, not maintained by hand**. Regenerate with the snippet under "Regenerating the subcommand inventory" at the end of this file.

**90 top-level:** `activity arm-activity assert-synced audit backfill-decisions canary canary-selfcheck changeset check check-library credentials dashboard decision diff explore-plan export-findings gate-answer gate-degraded ingest-agents init integrator job list list-inconclusive-candidates lookup model-check onboarding oob perimeter-assets perimeter-discover perimeter-external-view perimeter-reachable perimeter-select perimeter-view pin-source plan-build plan-mark plan-row plan-rows publish queue reconcile record-coverage recorded reindex relink report report-format request-stop reset resolve-stand restore retract-finding run-files schema scope selftest set-analysis set-decision set-finding set-inconclusive-finding set-recon snapshot state-set subagent-canary sync targets tokens tracker-issues tracker-record tracker-sync triage verdict verify-backup workflow-add-job workflow-add-scope workflow-apply workflow-bootstrap workflow-complete workflow-fail workflow-finalize workflow-job workflow-next workflow-operation workflow-release-connection workflow-repair-commit workflow-repair-diagnose workflow-retry-stage workflow-status workflow-terminal-issue`

**Nested, 37 pairs:** `integrator` (list register revoke rotate show-policy update); `lookup` (open search); `onboarding` (attach check-hand-in publish-pending start-draft work); `queue` (annotate cancel delay descriptor edit list pause rerun resume show); `triage` (board dup export import link list refresh set show status-add status-list useradd userdel userlist)

## Long-running processes and schedules

| Entry point | Owner | Notes |
|---|---|---|
| `dast-runner.service` (systemd, template) | C8 | host-side scan runner, operator's own user, outside the gateway container |
| `dast.slice` (systemd, template) | C8 | control group of both host services, their processes, and the containers and builds the engine asks Docker for; reserves cores and memory for the host. Exceptions: `deployment/gateway/README.md` |
| `dast-network.service` (systemd, template) | C8 | keeps part of the line's measured speed free by limiting the host's traffic; absent where the network reserve is 0 or the deployment could not set the limit |
| `dast-onboarding.service` (systemd, template) | C8 | host-side onboarding worker, enabled with onboarding capability; shares model connection, confined execution and preparation owners |
| `aws-sso-keepalive@.service` + `.timer` (systemd, templates) | C9 | credential session upkeep |
| gunicorn `integration_gateway:app` on `:8771` | C7 | `Dockerfile.gateway` CMD |
| gunicorn `triage_server:app` on `${TRIAGE_PORT}` | C6 | triage Dockerfile CMD, preceded by `dast_engine.py triage board` |
| `fluent-bit.service` (systemd, vendor unit + DAST drop-in) | C9 | ships this deployment's journal records to the configured ingest; started and enabled only while `dast_log_shipper_endpoint` is set, and its monitor API is loopback-only on `dast_log_shipper_monitor_port`. What retraction removes and what it leaves: [Logs and metrics](../../docs/operations/telemetry.md#shipping-records-to-a-log-platform) |

The non-interactive chain, end to end: gateway admits a run and publishes it through the file
spool (`dastlib.host_run_spool`) → `dast_runner.py` under systemd picks up only a run id and a
target name → builds the command itself from `dastlib.scan_launch`. The runner prepares the run with
`dast workflow-bootstrap`, then asks `dast workflow-next` what happens next. Mechanical phases are engine
operations and start no model. For an agent job, the engine returns a bounded typed input, a fixed named-agent
profile and a closed result schema; the runner starts one process for that job, sends the input on ordinary
stdin, validates its one structured stdout result and applies it through the artifact owners before settling
the held claim. Jobs still occupy the run's bounded pool; which of them may overlap is the ledger's answer. If the runner dies, recovery terminates an orphaned one-shot process and fails that exact held attempt;
the workflow store decides whether it may retry. The runner drives a run one way, and neither the launch
request nor an operator selects it. Stated intent, verbatim from
`dast_runner.py`: *"A compromised gateway cannot choose what executes here"*, and it
*"refuses any request whose run directory is not already present"*. This is a security
boundary with a declared threat model; it belongs in `system-architecture.md` and the C7/C8 security rubric
must protect it.

## Containers

One compose file, rendered by the `dast_compose` role from
`roles/dast_compose/templates/docker-compose.yml.j2`. Every service carries a `profiles:` key, so an
invocation naming no profile selects nothing — see `deployment/README.md`.

| Entry point | Profile | Publishes a host port | Owner |
|---|---|---|---|
| `dast-gateway` | `gateway` | no | C9 |
| `step-ca` | `gateway` | no | C9 |
| `caddy-gateway` | `gateway` | yes | C9 |
| `triage` | `triage` | no | C6 |
| `step-ca-triage` | `triage` | no | C6 |
| `caddy-triage` | `triage` | yes | C6 |

## Provisioning and deployment

| Entry point | Owner |
|---|---|
| `deployment/deploy` (`init-config` / `setup-ssh` / `check` / `provision` / `release` / `status`) | C9 |
| `deployment/site.yml` — the one playbook, tags `os`/`gateway`/`triage`/`backup`/`logs`/`oob` | C9 |
| `deployment/bootstrap.yml` (hosts: all; role `dast_backup`) | C9 |
| `deployment/collect_target_facts.sh` — read over ssh stdin BY `deploy init-config --probe` | C9 |

`deployment/deploy` is the only one an operator runs to deploy. `site.yml` is what it runs, and `collect_target_facts.sh` is a
fact source it reads. Neither is a second entry point in the sense of being something to invoke
instead — but `site.yml` refuses nothing on its own, so a hand-run `ansible-playbook site.yml` reaches
every role with none of the three refusals `deploy` performs. What makes `deploy` the only way in is
that it is the only thing that owns them, not a gate inside the playbook.

`bootstrap.yml` is the one other playbook: it applies `dast_backup` against a WORKING tree on a box
that is not a deployment target and has no typed config, where `site.yml` applies the same role
against the DEPLOYED tree.

## Harness-driven

| Entry point | Owner | Notes |
|---|---|---|
| `PreToolUse` hook → `boundary_guard.py` | C12 | refuses a shell, fetch or script-write call naming a host the run's engagement excludes; fails closed inside an armed run |
| `PreToolUse`, `PostToolUse` and `PostToolUseFailure` hooks → `activity_logger.py` | C12 | product logging (shell calls: Bash, Monitor); ground-truth trail for verdict rejection; before a call it only starts that agent's watch for processes killed for memory, and after any call it tells the agent of one |
| `SubagentStop` hook → `activity_logger_subagent.py` | C12 | product logging — **out of scope for review triggers per I4** |
| `/monthly-dast` | C13 | the orchestrator an operator runs; dispatches to a scenario contract |
| 22 further top-level skills | C13 | |
| 92 check skills | C14 | invoked by name: the engine composes `/checks:<skill> <values>` from the skill's own `arguments:` front matter and opens the job session's message with it |

## Development checks

| Entry point | Owner |
|---|---|
| `run-dast-unit-tests.sh` | C17 |
| `.sdlc/routing_invariants.py`, `.sdlc/contract_invariants.py` | C17 |
| `.sdlc/component_verdict.py` | C17 |
| `tests/containers/compose.yaml` and documented acceptance overrides | C17 |

Repository checks hold properties of the tree's text separately from product tests:
`.sdlc/routing_invariants.py` holds the routing invariants `scope.yaml`'s head declares,
and `.sdlc/contract_invariants.py` holds what the agent contracts name against what the engine has — the
run artifacts, the scenario gates, the agent profiles, the contract file each scenario dispatches to —
and reads the subcommand list and count this file
publishes, so a subcommand added to the parser without this table fails the check rather than drifting
silently.

`.sdlc/component_verdict.py` executes the canonical selectors in `.sdlc/component-evidence.yaml` and publishes
`component-verdict.json`. It reports known absent external evidence as `unverified`, separately from a failing
selector and from toolchain health.

Commands, required services and optional live-model evidence are documented in
`docs/development/testing.md`. CI wiring belongs to the repository hosting these checks;
private instance jobs and runner settings are not engine configuration.

## Deployment acceptance

Check host scheduling outside systemd as part of an installation audit. Verify clean-machine
`provision` separately from upgrades: syntax and tag resolution do not prove toolchain installation.
Keep installation-specific results in the private release evidence.

## Regenerating the subcommand inventory

The list above is a projection of the parser, so it is regenerated rather than edited:

```
python - <<'EOF'
import sys, argparse; sys.path.insert(0, "dast/engine")
from dastlib.cli import registry
p = registry.build_parser()
for a in p._actions:
    if isinstance(a, argparse._SubParsersAction):
        for name, sub in sorted(a.choices.items()):
            kids = sorted({n for b in sub._actions if isinstance(b, argparse._SubParsersAction) for n in b.choices})
            print(name, "->", " ".join(kids) if kids else "")
EOF
```

A count in this file that disagrees with that output is a documentation defect.
