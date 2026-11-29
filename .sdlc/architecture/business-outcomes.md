# Business outcomes

This is the canonical list of outcomes used to decide whether the product works. `units.md` owns component
responsibilities and `scope.yaml` owns path membership; this file owns the observable results required from
those components. Coverage percentages and counts of passing tests are diagnostics, not outcomes.

An outcome is `working` only when evidence performs the operation through a production entry point or a real
producer-to-consumer boundary and asserts what its consumer observes. A source-text assertion, mock-call
assertion, implementation-authored snapshot, or test of the test harness cannot establish `working`.

Evidence states are:

- `working` — current executable evidence proves the outcome;
- `degraded` — the operation completed with an explicitly accepted reduced result;
- `failing` — executable evidence reached the outcome and contradicted it;
- `unverified` — no executable evidence can currently settle it.

The product state is the minimum state of its required product components: it is `working` only when every
required outcome from `host-session` through `product-data` is `working`. A `failing` or `unverified` outcome
must remain visible and prevents a product-working claim. `reader-documentation` and `toolchain` are reported
alongside product health, but passing them cannot upgrade product health; `tests` has no outcome to report.

## Required outcomes by component

| Component | Required observable outcomes |
|---|---|
| `host-session` | An admitted run starts under the operator identity; survives runner restart or is adopted; a stop reaches the session; teardown releases its connection and owned resources. |
| `gateway-stack` | An authorised request starts only its permitted target; every failed admission check starts nothing; status and result remain addressable by the returned run id; the published schema accepts exactly what the gateway accepts. |
| `triage-stack` | An authenticated reviewer can read a rendered finding, record a disposition, and read the same disposition after refresh/reindex; an unauthorised reader cannot reach the report tree. |
| `activity-logging` | Main-session and subagent commands and outputs reach the armed run; credentials are redacted before persistence; logging failure prevents evidence from being treated as valid. |
| `findings-and-audit` | A verdict with supporting activity is retained; an unsupported verdict is rejected or downgraded; a confirmed production-applicable finding cannot pass without its production decision; captured content is redacted. |
| `reporting` | Recorded verdicts render with their identity, status, severity and evidence intact; relinking and reindexing preserve addressability; inconclusive content cannot be presented as confirmed. |
| `persistence` | A run can be rebuilt from its authoritative files; sync makes the required snapshot durable; restore does not overwrite newer local work; reset never deletes the durable repository. |
| `targets-and-config` | A valid target resolves deterministically from its spec and organisation config; invalid or cross-scenario declarations are refused before a run is armed; secrets are referenced rather than embedded. |
| `engine` | Each public command dispatches to its declared operation; a workflow advances only after its current obligations settle; crash/retry does not duplicate completed effects; completion means every declared obligation is satisfied. |
| `deployment` | A clean supported host can install the selected stacks; release updates the shipped code and prerequisites; rendered services start with the declared identities, mounts, profiles and security boundaries; an upgrade preserves durable state. |
| `agent-contracts` | A scenario evaluation that runs each scenario contract now drives it through its declared lifecycle; every engine command and artifact it names exists and has the consumed shape; the contract does not perform lifecycle mechanics owned by the engine. |
| `check-library` | A representative vulnerable fixture for each methodology family is detected; a corresponding safe fixture is not reported as vulnerable; execution stays inside the scenario's scope and tier rules; evidence supports the emitted verdict. |
| `target-runbooks` | A runbook can establish its target's declared precondition and emit the completion artifact its consumer reads without embedding another target or organisation's values. |
| `product-data` | The shared provisioning flow creates the declared account, stores the secret only in the credential store, and reports a result the requesting run can consume. |
| `reader-documentation` | A reader can perform the documented operation against the current product; documentation-only correctness is established by adversarial reading, not pytest. |
| `reader-documentation-security` | Every published security property is supported by the implementation and deployment configuration a reader receives. |
| `toolchain` | Each required lint, test and build job executes on its intended files and reports tool failure as job failure; toolchain health is reported separately from product health. |
| `tests` | Retired: the suite has no outcome of its own. Isolation is a precondition every workspace asserts when it is built — `workspace_env` in `tests/conftest.py` refuses an engine location outside the test's directory — so it is not evidence, and a test of the harness is a shape `CR6` does not allow. |

## Evidence selection

Use the highest-fidelity affordable evidence for the outcome:

1. a local end-to-end scenario through public entry points, its inputs built by the product's own constructors
   rather than recorded from a real run (`CR6`);
2. a component integration through its real producer and consumer;
3. a boundary-contract test over a maintained schema;
4. a unit test only where the unit's return value is itself the consumer-visible decision.

For a changed run-critical outcome, demonstrate that reversing the behavioural change or applying a focused
mutation makes the named evidence fail. Do not mutate the whole repository as a routine review step.
