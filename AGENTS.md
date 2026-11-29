# DAST development

Read `.sdlc/coding-rules.md`, `.sdlc/authoring-rules.md` and
`.sdlc/review-process.md` before changing this repository. `CLAUDE.md` governs testing
targets; these files govern development of the testing system.

Use existing domain, storage, execution and deployment owners. Research belongs to
the agent; deterministic lifecycle work belongs to the engine. Use typed models for
fixed-shape internal values. Keep host credentials in the existing external store.

Repository ownership and review order are defined in `.sdlc/repository-layout.md`.
The local `.sdlc/architecture/scope.yaml` is the routing authority. Reviewer briefs
must identify the repository root, exact change and dependency revisions, include
new files, and distinguish completed product checks from unverified scenarios.

Run checks in the documented container environment (`docs/development/testing.md`).
Never use a live deployment as a development fixture. Reviewers read evidence and
return findings; they do not run target scans or modify the reviewed tree.
