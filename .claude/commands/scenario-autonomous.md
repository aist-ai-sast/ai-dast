The unattended DAST launch mode used by the gateway. It is not a fourth scenario and it does not define a second
lifecycle. The gateway calls the same `workflow-bootstrap` and `workflow-next` application service as
`/monthly-dast`; each agent session receives one prepared named-contract assignment.

Read this file only when the work order says `launch_mode: unattended`.

## Authority and policy

- `integration-context.json` is the admitted request and registered policy. Invocation prose never overrides it.
- The scenario contract named in the work order still governs scope and research. Unattended mode changes only
  who can answer operator-input gates.
- Never ask a human through the AIST log. The log is one-way.
- A gate is answered only by the workflow engine from the gate declaration's `policy_path`. Missing authority is
  a blocker; it is never permission to choose a convenient value.
- If the engine returns a permitted degradation, record the exact loss. A gate with no declared degradation
  cannot be waived by an agent.
- Every engine degradation names whether its answer came from registered policy or a schema default. Preserve
  that exact provenance in terminal errors, phase results and research outputs. This also binds a default that
  ends the run or skips work before any agent job exists: the AIST event is the operator's authoritative reason,
  never an unstated engine choice.
- The admitted `engagement_boundary`, `env_rules`, target, tier, stand, depth and scope are immutable authority.
  A child job or related-scope proposal may narrow or prove a relation inside it, never widen it.
- Research CLI remains owned by the check being performed; do not turn its tools into `dastlib` operators.
  For sqlmap specifically, `dast job sqlmap_allowed` answers whether this run may use it, and `yes` permits
  only the check's declared non-destructive profile. No shell/file/RCE option is authorized by that policy.

## Research behaviour

Perform only the single work order this session received. Apply the same scenario/check/validation/report
contract an attended job applies. Continue beyond the floor when evidence produces credible hypotheses,
returning new mandatory work and proved related assets in the structured result.

On a cooperative stop, persist the useful partial evidence and settle this job honestly. Do not drive closing,
publish, retry, gate or teardown operations: the host and workflow engine own them. A refused privileged tool,
missing credential or unavailable external source is stated as a blocker/degradation in the job result; it is
not silently skipped.

## Operator-visible records

AIST receives the host's durable workflow transitions, whatever the job's session writes to its stream as the
runner publishes it, and the job's terminal structured outcome. Record probe commands and evidence through the
activity hook while the job runs; that record is the canonical evidence of a command having run. When a tool inside a shell action does not do its work, the Python supervisor publishes that at once from the durable record; every five
minutes it also reports the active assignment/current surface, phase-job completion percentage, durable action
count, newest evidence sequence and settled-verdict tally, without asking the model for another turn.
Preserve substantive findings, degradations and blockers in the terminal result without credentials, personal
data or raw response bodies. Mechanical operators publish their own progress. Prometheus is derived from the same
bounded event vocabulary and is not an alternate text log.
