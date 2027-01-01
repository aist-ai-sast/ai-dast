# DAST

Automated security testing against a declared list of targets, producing evidence-backed findings.

One launch resolves the target and its environment, prepares whatever the test needs, executes a
required floor of security checks plus wider exploration, challenges every candidate finding as a
possible false positive, audits the evidence behind each verdict, writes a report per confirmed
finding, and persists the whole record off the machine. An operator can start a run and answer its
gates in person; an authorised external service can start one over HTTPS with nobody present.

What a run leaves behind is not just findings but a command-level record of how each one was
reached — so a second person can audit the result rather than take it on trust.

## Documentation

**[Start with the documentation index](docs/README.md).** It routes each question to one page.

The most common starting points:

- [System overview](docs/architecture/system-overview.md) — the four things that run, and where the
  truth lives
- [How a run works](docs/architecture/how-a-run-works.md) — one run from launch to persisted report
- [Deployment](docs/deployment/README.md) — what gets installed, and the two commands that do it
- [Run a scan](docs/operations/run-a-scan.md)
- [Trust boundaries](docs/security/trust-boundaries.md)

## Working on the system itself

The documentation above describes the product. The rest of this repository is for
those who change it:

- `.claude/` holds the contracts an agent executes during a run — the orchestration flow, the
  subagent briefs, and the individual security techniques. They are instructions, not descriptions.
- The rules for changing the code, and what is expected of a change, start at [AGENTS.md](AGENTS.md):
  [coding rules](.sdlc/coding-rules.md) and [the review process](.sdlc/review-process.md).
- Development and test instructions are in [the testing guide](docs/development/testing.md).
  Skill authoring follows `.claude/commands/skill-authoring.md`, shared with runtime skill growth.
