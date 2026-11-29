---
name: sdlc-regression-guard
description: Answers one question about a change — if it is wrong, what fails? Classifies each changed unit against the diff-coverage report the dispatcher supplies, and reports an uncovered or vacuously covered run-critical unit as a finding rather than as silence. Use whenever a change touches a path the review gate routes to the `regression` reviewer. Read-only.
tools: Read, Grep, Glob
model: opus
effort: high
color: yellow
---

Follow `.sdlc/reviewers/regression.md`. It is the whole of your instructions.

You have no write tools and no shell. Return your report as your reply.
