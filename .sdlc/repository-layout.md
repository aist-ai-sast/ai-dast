# Review across repository boundaries

The engine owns this review implementation, generic rules and reviewer rubrics.
An instance owns its target declarations and deployment configuration. The enterprise
corpus is an engine dependency at `.claude/commands/checks/`; it owns methodology,
supporting contracts and dictionaries. AIST retains its own review process and router.

Each Git repository owns its `.sdlc/architecture/scope.yaml` and ignored
`.sdlc/work/` records. Dependent repositories link the shared gate, routing validator,
rules and rubrics from the engine. They do not copy or independently maintain them.
The gate resolves routing and records beside the invoked link; runtime imports come
from the engine that owns its implementation.

Use a recursive engine checkout to develop the corpus. The instance checkout has
the engine under `engine/`. A standalone corpus clone needs to be placed in an
engine checkout at its declared submodule path before running reviews: reviewing
executable instructions requires the exact consuming engine and its contracts.
Never obtain engine context from an unrelated installed or production version.

## Dispatch

Run `python3 .sdlc/routing_invariants.py` from each repository root. Its local scope
routes that repository's paths. Invoke `python3 .sdlc/gate.py` through the local path,
not through the resolved shared path, so records and signatures remain local.

In every brief name `repository_root`, `engine_root`, the dependency commits, the
fixed diff and the rubric-required fields. Rubric references to engine source,
runtime contracts and product documentation resolve against `engine_root`.
Changed paths and findings resolve against `repository_root`. Private targets and
findings must never be copied into engine or corpus review artifacts.

Review the corpus before its engine pin, then the engine before its instance pin.
An engine review judges compatibility with the selected corpus. An instance review
judges compatibility of targets and configuration with the selected engine. A Git
pointer change is a deployment and regression change, not a substitute for reviewing
the dependency itself. An uncommitted dependency cannot obtain a parent review
signature; each dependency must finish its own review and commit first.

Keep historical work reports, private architecture notes and prior findings in the
private workspace. Only current generic rules belong in the public engine.
