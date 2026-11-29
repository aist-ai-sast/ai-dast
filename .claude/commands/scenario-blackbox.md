Black-box web/application DAST research contract: an already deployed target with no source or build pipeline.
Python owns fixed-host resolution and all shared lifecycle mechanics. Do not add fictitious source sync,
change-analysis or pinning stages.

A tier with no `aws_profile` uses its fixed host and skips AWS. If the selected tier declares an `aws_profile`,
this scenario owns the same `blackbox:aws-sso-login` gate: Python prepares
the stand/version menu and the workflow resolves the session gate. This adds no source or change-analysis phase.

## Phase 0 research

Judge the passive candidates already prepared in `artifacts/recon-collection.json`: subdomains, historical URLs,
likely routed vhosts/application prefixes, authentication surfaces and technology/misconfiguration hypotheses.
Do not contact the target in Phase 0. A related host is testable only after the workflow accepts an
evidence-backed scope relation; live-service discovery and fingerprinting belong to Phase 6 after operator
confirmation. Return the judged `ReconArtifact` once in the typed job result; the host publishes it. Raw
collector output is not completion.

## Depth without source

- Fingerprint the live deployment and confirm versions from current responses before using CVE/vendor leads.
- Work every floor/explore row and continue into credible novel hypotheses. Ground `safe` as well as `vuln` in an
  actual probe and response; there is no source evidence to substitute for it.
- Read no source of the product under test, by any route: neither `source-target/`, which is what the
  scenario's read boundary denies a job session, nor a clone, archive or third-party rendering of it this
  session reaches itself. A verdict reached with the source open is not a black-box verdict, and nothing
  downstream can tell the difference — the audit reads the verdict, not how it was obtained.
- Exercise all declared auth methods and account boundaries. Treat banners, third-party indexes and historical
  data as leads until the live target corroborates them.
- `depends_on` means reachability for this scenario; the dedicated runbook job owns its mechanics.

## Production cross-validation

Only a distinct `controlled-write` production tier creates Phase 7b work. Re-test the exact finding within that
policy and record the matching `PRODVAL-<check-id>` verdict. A single-tier
black-box target has no separate production verdict.

This scenario performs the same engine-owned production-access measurement and gate as source-driven; the rule
is stated in full in `.claude/commands/scenario-source-driven.md` § Production cross-validation.
