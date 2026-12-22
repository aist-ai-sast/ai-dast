---
name: monthly-dast-phase-6
description: "The depth doctrine of a DAST run — the four channels and how each is worked. Read by whoever performs a check, explore, discovery or change-driven job; not invocable on its own."
---

This is Phase 6 research doctrine. Shared authority comes from `CLAUDE.md`; each named agent receives its
bounded assignment, scenario rules and prepared artifacts in `AGENT_INPUT`.

## Phase 6 — depth: floor → explore → discovery → change-driven (cover broadly, go deep)
This phase runs **four channels**, in this order of priority: **floor** (the audited `required_checks[]`), **explore** (the spec's `explore[]` candidate-surface menu), **discovery** (`dast-discovery` — novel surfaces/CVEs/chains BEYOND the floor and the menu; this is what actually drives finding NEW approaches each run, not the menu), and **change-driven** (the Phase-4 change-analyst's `prioritized_checks`). Each channel is defined below — floor of shame rule per the governing rules above. `recon-orchestrator` is a separate recon skill that FEEDS surfaces into this phase (it is not itself a Phase-6 step).

**How to work every channel below** — act as a top-tier bughunter, not a box-ticker:
- For each endpoint/surface, write the **non-obvious hypotheses the surface and its evidence support** before probing (where none apply, record why), **chain primitives** into kill-chains, **permute payloads** with `.claude/dictionaries/`, and **consult HackTricks** (https://hacktricks.wiki — open-source mirror on GitHub `HackTricks-wiki/hacktricks` if paywalled) for the stack's techniques.
- **Hunt the confinement-EXEMPT surfaces first.** When one gate blocks the main API (a profile/tenant/role confinement), that gate usually covers ONE mount, not everything — enumerate what's mounted OUTSIDE it: MCP servers, telemetry/OTLP ingress, admin/impersonation sub-routers, health/debug, static/asset + source-maps, alternate API versions, sub-apps, other ports. These carry their OWN (often weaker or absent) auth and are where the bug you "couldn't reach" actually lives. A low-priv/confined session is a *starting point for breakout*, not a stopping point.
- **Prove `not-tested` with an actual probe of the reachable-another-way path — never assert `safe`/`not-tested` from source-reasoning alone.** Before recording "unreachable," first prove you tried the alternate mount/port/verb/transport. The audit downgrades unbacked `safe` verdicts, and "I reasoned it from the code" is not a test — a `safe`/`not-tested` verdict must be backed by the seqs of the probes you actually ran, not "didn't look."
- **Hunt fresh vulnerabilities, not just version-in-range.** Pull ExploitDB (`searchsploit`), NVD, GitHub Security Advisories, vendor advisories, and web-search for techniques and CVEs published since the previous run of this target — its snapshot timestamp is the anchor, and for a first run use the current snapshot's own timestamp minus twelve months, so the window is reproducible rather than dependent on the calendar date the run happens to execute on — for every component — especially young/hot surfaces (MCP SDKs, OTel collector, LLM tooling, the exact framework/lib builds). Test for the *specific* vulnerable pattern rather than the version string, then try to reproduce. `dast-discovery` (below) runs this systematically across the whole stack; do the same lighter-weight check yourself on anything you touch in floor/explore.
- **Chain across layers instead of testing each surface in isolation.** The best findings cross components: telemetry/OTLP-ingested content rendered unsafely in the UI (stored XSS), an MCP tool call reaching SSRF/IDOR, a markdown renderer (marked/mermaid/DOMPurify) allowing script injection, an auth-callback's token parsing reachable from a surface other than where you tested it. Before closing a surface as "clean," ask two things: what OTHER surface could feed it attacker-controlled input, and what angle did you NOT try (a different payload encoding, auth level, HTTP verb, transport, or timing).
- Record each probe and its evidence through the activity hook while it happens; that record, not stdout, is
  the canonical evidence of a command having run. Material conclusions come from the validated terminal
  structured result. The Python supervisor publishes failed shell actions immediately and derives a
  five-minute liveness summary from the durable record.

- **Do not stop early out of token-budget worry.** A deep run's context may be compacted across many jobs;
  what the run has done is in its own files, so a job that ends early loses work rather than saving it.
- **A scenario contract may widen the UNIT of work** in its own addition — a set of rows one job works,
  where the rows genuinely share one pass — and it says so there. What no scenario widens is how many jobs
  run at once: that is the dispatcher's one limit.

**What holds the fan-out together is the dispatcher, not this file.** `dast workflow-next` atomically claims
one eligible unit of work at a time, oldest phase first, while the run's persisted
`execution_policy.session_capacity` and opaque `concurrency_key` determine how many independent sessions the
driver may supervise. No doctrine file declares another numeric cap. A job it hands out is a row of the run's
own worklist, so nothing here counts runners, marks rows or resumes work. What each job owes before it settles
is in its typed result contract: its verdict and its decision trace where it confirmed something. The host
publishes these through their owners. The dispatcher advances only after the current phase's
open jobs and mechanical postconditions settle; the final audit independently verifies the recorded evidence.

**Channel 1 — Floor (audited).** One job per pending floor row. The row names the check id, the skill and
the scope; the job runs that existing `<skill>`, records an evidence-cited verdict with
the assigned row id. Each distinct beyond-plan lead is returned as separate bounded child work.

**Channel 2 — Explore (the spec's `explore[]` menu, not optional).** **Deep run → the ENTIRE menu**;
**light run → a rotating slice**, which `plan-build` already selected into the worklist (rows outside it are
`deferred-rotation`). One job per worked item, recorded with **`--check-id <row id>`** — the id the menu
entry declares, as the worklist row carries it — so the Exploration score tracks menu coverage. Every worked item gets a real
evidence-cited verdict — `vuln`/`safe`/`inconclusive`/`not-tested`, never silently dropped — and the
`safe`-proof discipline above applies here too. Truly-novel chains beyond the menu become separate child work.

**Channel 3 — Discovery (every run; the new-approaches driver).** One job per run, performed by
**dast-discovery**: it establishes the deployed version and stack, sweeps CVE sources (`searchsploit`/ExploitDB, NVD,
HackTricks, vendor advisories) for that exact version+stack, correlates Security Hub and Inspector signals
from any AWS-backed tier in scope, explores novel chains nothing above covers, returns separate child work,
and proposes skill-file growth. It owes
`dast/runtime/runs/<run_id>/artifacts/discovery.json` with the versions it established, CVEs checked,
`security_signals`, `signal_correlations`, `advisory_correlations`, new checks and skill-growth
suggestions — the audit's CVE-RESEARCH gate reads it. The discovery result schema carries one field for a
lead, `new_checks`; how a candidate or validation candidate travels there is stated in `dast-discovery.md`.
Signals are leads, not findings. Its new-check rows retain evidence for angles discovery disproved and the
registered id for every angle handed to a child, so restart does not turn investigated-safe into skipped.

**Channel 4 — Change-driven.** One job per `prioritized_checks` item the change analysis produced, identified
by the current change-driven plan row id — what the code diff says matters most this run.

The audit prints `BEYOND-FLOOR: N` and explore coverage; a floor-only run is flagged as a miss. **Exceed the
floor every time.**
