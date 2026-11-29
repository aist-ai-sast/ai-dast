# DAST documentation

DAST performs authorised security testing against a declared list of targets and produces
evidence-backed findings. One launch resolves the target and its environment, prepares whatever the
test needs, executes a required floor of security checks plus wider exploration, challenges every
candidate finding as a possible false positive, audits the evidence behind each verdict, writes a
report per confirmed finding, and persists the whole record off the machine.

There are two ways to start a run and only one engine behind them. An operator starts a run and
answers its gates in person. An authorised external service starts a run over HTTPS with nobody
present, and the gates resolve from the policy that service was registered with. Both produce the
same kind of run against the same accumulated history.

What a finished run leaves behind: a report per confirmed finding, a run bundle, and a
command-level record of everything that was executed — so a second person can audit how a verdict
was reached rather than take it on trust.

## Understand the system

- [System overview](architecture/system-overview.md) — the four things that run, and where the
  truth lives
- [How a run works](architecture/how-a-run-works.md) — one run from launch to persisted report
- [Targets and scenarios](architecture/targets-and-scenarios.md) — how a target declares what it is
  and what gets tested
- [One check, from handout to verdict](architecture/check-lifecycle.md) — what an agent is given,
  what it owes back, and what happens when it cannot answer
- [The work queue](architecture/work-queue.md) — what a run owes, and how an operator pauses,
  cancels or defers it
- [Findings and evidence](architecture/findings-and-evidence.md) — how a verdict becomes a report,
  and what rejects one
- [Integration gateway](architecture/integration-gateway.md) — the external door, and the boundary
  it defends
- [Triage board](architecture/triage-board.md) — reviewing findings after the run

## Deploy it

- [Deployment overview](deployment/README.md) — what gets installed, on what, from where
- [Topology](deployment/topology.md) — what runs where on the host
- [Install a new host](deployment/install.md)
- [Ship a new revision](deployment/release.md)
- [Configuration](deployment/configuration.md) — the three configuration surfaces
- [Verify a deployment](deployment/verify.md)

## Operate it

- [Run a scan](operations/run-a-scan.md)
- [Logs and metrics](operations/telemetry.md)
- [AWS access](operations/aws-access.md)
- [Backup and recovery](operations/backup-and-recovery.md)
- [Troubleshooting](operations/troubleshooting.md)

## Security model

- [Trust boundaries](security/trust-boundaries.md) — what each part is trusted with, and what
  crosses between them
- [Data handling](security/data-handling.md) — findings, evidence and credentials, and what leaves
  the machine

## Development

- [Container tests and real model integration](development/testing.md)

