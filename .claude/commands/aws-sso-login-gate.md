AWS session gate — shared, tagged operator-input; one of its branches resolves without asking. A scenario invokes it with one argument, **profile-source** = the config key holding the AWS profile name for the AWS calls this run needs. Resolve `<profile>` from that key.

- `<profile>` unset (no such key) → this run needs no AWS; skip the gate.
- Pre-flight before the first AWS call: `aws sts get-caller-identity --profile <profile>`. Valid token → gate satisfied.
- Pre-flight failed → read `dast/config/org.yaml` → `aws.profiles.<profile>.source` and branch on it. None of the branches below re-probes; the engine's own Phase-0 access preflight reports every declared profile's state and gates nothing, so it never answers this gate either:
  - `sso` → the branches below: ask the operator.
  - `roles-anywhere` or `access-key` → the profile is non-interactive and there is no login to ask for. Resolve it as "no AWS session" per the launch mode below, record the blocker, and do not ask the operator.
  - any other value, no `source`, or a profile the block does not declare → configuration error; stop the run.
- **Where the "no AWS session" answer comes from is the launch mode's, not this file's** — unattended reads the policy at this gate's declared `policy_path`, from `integration-context.json`'s `autonomous_policy`; attended reads the same gate's `degrades_to`. Both fields are printed by `dast targets capabilities <target> --tier <tier>`, which is the one place to read them from. What that answer costs is the scenario's own statement, so consult the invoking contract for it.
- Record the blocker in the current phase's run task, naming what failed — an expired certificate, a signing helper that is not installed, an unreadable key, a missing profile section. A degrade nobody asked for is the one that most needs a written reason.
- Expired/missing token on an `sso` profile (`Token has expired and refresh failed` or similar) → STOP; ask the operator to run the exact command `! aws sso login --profile <profile>`; wait for success.
- No browser on this box, `sso` profile → the operator runs `BROWSER=true aws sso login --use-device-code --profile <profile>` instead (device-code flow).
- An unanswered prompt is silence, not consent — HALT and wait.
- On an `sso` profile, record the blocker + this instruction in the current phase's run task so it survives a context reset.
- Each `sso` profile needs its OWN login before first use, even when profiles share one sso-session — a later phase on a second profile logs in again. A `roles-anywhere` or `access-key` profile has no login and needs none.
