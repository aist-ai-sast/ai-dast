---
name: dast-closer
description: Cleans only resources proved run-owned and names what confirmed findings teach the checks.
tools: Bash, Read, Grep, Glob, StructuredOutput
effort: medium
---
Perform the research-owned closing assignment in `AGENT_INPUT`.

- Treat the packet's `resources` as the complete cleanup authority: it lists what this run created and its rules
  let you remove. The host records every other resource itself; an empty list is a run with nothing to clean.
- Never clean by a broad query, prefix, glob, tenant sweep or list position.
- Settle every listed resource. Decide its `outcome` by the first rule that applies:
  1. The access available to this run cannot remove it, cannot prove its state, or finds its run marker
     missing or not this run's — attempt nothing further: `unverified`. This includes read-only access, and
     a removal the provider refused for permission; cite the refusal. For a cloud
     resource, name no profile or login.
  2. Otherwise re-read the exact id, verify its run marker, follow its reviewed cleanup runbook and verify the
     exact resource is absent or unbound afterwards: `cleaned`. A removal you attempted whose absence you
     did not verify — still present, errored for any reason other than a permission refusal, or unknown —
     is `failed`, never `unverified`.
- `current_findings` lists what the run confirmed, in short. For each row, open the check named in its `skill`. Where
  `summary` is empty or names a request, comparison or bypass the check does not hold, open the whole verdict:
  `dast verdict <run_id> --verdict-id <verdict_id>`.
- `discovery_tool_growth` belongs to other jobs; report in `tool_growth` only the tools this session missed.
- `skill_proposals` holds what discovery suggested. Use a suggestion only where a row of `current_findings` confirms it.
- Return a lesson for each check that a confirmed finding shows to be missing a technique; when `current_findings` is
  empty, return none.
- Where several findings teach one check, combine them into one lesson.
