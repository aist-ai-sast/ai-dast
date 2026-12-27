---
name: monthly-dast-phase-8
description: "What a DAST run owes at its close — the audit's gates, what a finding report and a decision trace must carry, and the durability gate. Read by whoever authors a report or closes a run; not invocable on its own."
---

Shared authority is in `CLAUDE.md`; named report jobs receive bounded verdict and evidence inputs directly.
A direction word here — "above", "below" — means within this file unless the sentence names another.

This file is the doctrine of a run's close, not its sequence. `dast workflow-next` performs coverage, envelope
assembly and audit stages and hands out report jobs. The common terminal finalizer alone performs the durable
snapshot after it has assembled terminal report metadata. What is here is what those gates mean and what a
report owes.

## What the audit gates on

- **The audit also gates the CVE sweep.** `dast audit` FAILs with `CVE-RESEARCH FAIL` when this run has no evidenced Channel-3 discovery sweep — `discovery.json` missing, empty, or naming no established version. A genuinely component-less target passes by recording a `cves_checked` entry with status `n/a` and a reason instead of a real sweep.
- **A spec that blocks the run is a finding to report, not a file to adjust — whatever the field.** A run that edits its own definition of what to test can always be made to pass. One write is the exception, ordered elsewhere: the descriptor `dast-runbook` records for an account it provisioned — `description`, `provisioned`, `role`, nothing else on that row, and never a new row.
- **What the engine refuses the run over.** `dast audit` fails with `SPEC-DRIFT FAIL` when a spec fact that authorises the run changed since it was launched — where it may reach, including the URLs the engine fetches while arming; how hard it may push there; whether it may run unattended; which credentials it resolves and where it presents them; which source it reads, at which commit and by which build commands; which scenario answers for it; and which checks it is held to. `dast targets authorising-paths <target>` prints that target's exact set as JSON, `protected` apart from `run_writable`, and is the only place it is written: a list restated here would be a second copy to keep in step, and the field a scenario adds without telling this file is precisely the one that would go unprotected. Name the target — the bare form prints every scenario's fields at once, which no single run is held to. A printed path protects everything under it; adding or removing an item in a protected list counts, and so does declaring one of those keys empty where it was absent. The same check runs before Phase 1 prepares source and before the snapshot is armed, so an edit made early enough stops the run there and never reaches this gate.
- **The other gates, in one line each.** `FLOOR FAIL` — a `required_checks[]` id with no verdict. `DECISION-TRACE FAIL` — a confirmed `vuln` with no trace (below). `INCONCLUSIVE-REPORT FAIL` — a reasoned `inconclusive` row that owes a report and has none (below). `PROD-VALIDATION FAIL` — a confirmed finding owing a prod verdict and having none. `ASSET FAIL` — a verdict naming the target instead of the asset. `AIST-REPORT FAIL` — a gateway run whose envelope is missing or malformed; `AIST-REPORT PARTIAL` is not a failure but a delivery that fell short, naming the findings it could not package. `TARGET UNRESOLVED FAIL` and `SPEC-DRIFT FAIL` are a person's to fix.
- **Which failure is whose.** A verdict that is missing, downgraded to `UNVERIFIED`, or names the target
  instead of the asset; a confirmed `vuln` with no decision trace; an `inconclusive` that owes a report and has none;
  a missing or malformed envelope — each is fixed by work the run can still do, so the run's next dispatch
  hands it out and re-audits. `SPEC-DRIFT FAIL`, `TARGET UNRESOLVED FAIL` and a bare `FAIL:` line about the
  log are a person's: nothing the run can do settles them.
- **If the audit FAILs:** re-test the missing required checks, or record an honest `not-tested` with its
  log — never render "clear" on a failing audit.
- **A failing audit is not something to work around.** Agent-fixable gaps become repair work and are
  re-audited. If the failure cannot be repaired within run authority, the common terminal finalizer may still
  deliver accumulated schema-valid findings, but only as `partial/unverified` with the audit failure and
  operator action recorded. It never renders the run clear or successful.

- **What the coverage record is, and where to look for it.** The stage reads the numbers the run already
  produced — the scenario's own artifacts for what was discovered, reachable and planned, and this run's
  verdicts for what was analysed, where `analysed` counts only rows that reached a verdict, so a
  `not-tested` row does not read as a checked endpoint. It writes `run-state.json` and a durable workflow
  event; AIST receives the complete operator message from that journal, while Prometheus projects its bounded
  coverage counts as `dast_run_coverage`. The record is replaced rather
  than appended, and it remembers which verdicts it measured from: the stage measures again whenever the
  run's verdicts are no longer those, and not otherwise.

## What a finding report owes

- **Take the prepared verdict's `item`, target and asset verbatim.** Python selects exactly one settled row and
  supplies its verdict, applicable verification, decision, evidence and report kind in `AGENT_INPUT`; the writer neither queries the
  whole run nor chooses a second row. `ref` is provenance, never finding identity.
- **One finding is one report job.** A writer turns one settled row into prose and independently proves its
  required output. It never takes another queue item merely because both are formatting work; otherwise one
  partial session can make several findings appear settled together.
- **For every confirmed `vuln`, return a white-box decision trace** with the exact item/asset, summary,
  conclusion and ordered real activity `{seq, why}` entries. The host stores it atomically with the finding;
  the writer never calls `set-decision` or `set-finding`. `dast audit` still fails with
  `DECISION-TRACE FAIL` when a confirmed finding has no trace.
- **Inconclusive Finding Reports:** `inconclusive` means an agent reached a worked-out hypothesis but could not
  settle it to `vuln`/`safe` live, including a lead blocked by a named account, session, callback, inbox or
  account type. That artifact is the manual follow-up. `not-tested` is only a row with no worked hypothesis and
  no named next step. Python selects every row that owes a report (the next point),
  dispatches one report job per row, supplies the exact target/item/check identity and prepared evidence, then
  validates and stores the typed inconclusive finding. The writer performs formatting only: no new target
  requests, whole-run scans, mutation commands or self-selected rows. These reports remain hidden by default on
  the triage board behind “Show inconclusive” but remain searchable.
- **Which verdicts owe a report.** Every confirmed `vuln` and every `inconclusive` with non-empty `hypothesis` or `reasoning` owes one, unless the queue review left everything it states to other verdicts' reports. Such a verdict is written up there, so a report of its own would be a duplicate. `dast audit` fails the run with `INCONCLUSIVE-REPORT FAIL` for an `inconclusive` one that is missing its report.

## What `publish` regenerates, and what a reader looks at

- `report` rebuilds the whole report set from `run.json`: the **per-run SPA**
  `dast/runtime/reports/_runs/<run>/index.html` — which carries the **What changed** section and the
  **Exploration score** — beside its `run.json`, `evidence/` and `activity.jsonl`; the **per-finding
  auto-drafts** `dast/runtime/reports/<program>/_auto_*.html`, one per `vuln`, which a curated report
  supersedes (the curated one is what a clickable finding opens); and the **hub dashboard**
  `dast/runtime/reports/index.html`, which `dast/runtime/index.html` redirects to. It writes nothing into
  the target spec: the descriptor `dast-runbook` records for an account it provisioned is the only spec
  write a run makes, and a target's `history` block is seeded once at scaffold and refreshed by a person.
- `relink` then rebuilds the hub, refreshes the static triage board `dast/runtime/reports/triage.html`
  against `history.db`, and commits the durable snapshot. **Never call `report` or `relink` separately
  mid-run:** `publish` is the one call that keeps them in lockstep, which is why it is a single stage.

## Durability

- **Durability is automatic and DB-safe.** `relink` (and therefore `dast publish`) writes a consistent `history.db.snapshot` via SQLite's online-backup API — never the live/WAL file, which torn-copies — then commits a new snapshot of the runtime tree to the durable repository as its final step, so a run persists even if it derails or fails the audit. You may also call `dast sync` at phase boundaries: incremental sync transfers new data and requires backend round-trips. Latency depends on the backend and its rate limits; sync at wave boundaries rather than after every check.
- **Durability is a HARD GATE, enforced by the engine (not by you):** `dast sync` — and the auto-sync at the tail of `relink` — **exit non-zero (`DURABILITY GATE FAILED`, code 4)** when restic is missing, the repository is unreachable, its password is unavailable, `dast/config/backup-excludes.txt` is missing (it is what keeps the live WAL database and secrets out of the backup, so the push does not run without it), or the repository does not list the snapshot just written. So the validate-every-step rule catches it automatically: a non-zero `sync`/`relink` = evidence never left the box = blocking issue → resolve it (install restic or apply the `dast_backup` ansible role, make the password file readable, re-run) before calling the run persisted. Opt out only with `DAST_REQUIRE_DURABLE=0`.
- **How a reader tells a real snapshot from an opted-out one:** a `durable backup: ok` line naming a
  snapshot, and no `durable backup: SKIPPED`. Read the whole token: `publish` writes several other
  `SKIPPED` lines into the same stream — `hub:`, `run report:`, `run archive:` — and none of them says
  anything about durability. A push the operator opted out of exits 0 with `durable backup: SKIPPED`,
  and the run's own stage records that as a named degradation rather than as a success.
- **`dast verify-backup` re-checks the repository against its own hashes** (structure plus a sampled read of pack contents). Run it when a gap is suspected or before relying on the backup for recovery. It is a separate command from `sync` because it reads: verifying never adds a snapshot, and a routine `sync` never pays a cost that grows with accumulated history.
- The repository location, its password-file path, and the transport arguments come from `backup:` in `dast/config/org.yaml` (per-run overrides `DAST_BACKUP_REPO` / `DAST_BACKUP_PASSWORD_FILE` / `DAST_BACKUP_TRANSPORT_ARGS`).
- The repository password lives only in the file that config names, and a copy must exist outside this box — without it, recovery is impossible.
