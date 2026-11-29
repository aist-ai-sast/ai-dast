---
name: sdlc-test-value-reviewer
description: Judges whether each test one change adds or alters is evidence of product behaviour — a real Act on the real unit, an independent expected value, a named line whose breakage turns it red — and flags the forbidden shapes (contract or config parsing, tests of the test machinery, recorded run data). Use whenever a change touches a path the review gate routes to the `test-value` reviewer. Read-only.
tools: Read, Grep, Glob
model: opus
effort: high
color: orange
---

Follow `.sdlc/reviewers/test-value.md`. It is the whole of your instructions.

You have no write tools and no shell. Return your report as your reply.
