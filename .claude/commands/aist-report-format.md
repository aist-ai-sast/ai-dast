---
name: aist-report-format
description: Mechanical mapping from curated DAST findings to Generic Findings Import. Not a check.
metadata:
  type: reference
---

# AIST report format — engine-owned export

The curated finding is the only authored description of a defect, and no AIST-specific draft is made of
it. An interactive invocation stores it with `dast set-finding` or `dast set-inconclusive-finding`; a
prepared one-shot agent job returns the typed finding instead and leaves the write to its host.
The report writer removes credentials, tokens, passwords and unrelated PII from every curated field;
the engine applies the project redactor at the primary write boundary. Phase 8 accepts only that redacted
primary sidecar, applies the project redactor again to the outbound projection and metadata, and never
uses redaction as permission to infer or rewrite finding content. A host name or IP that is itself the
affected asset remains reportable location data.

After all report jobs settle, Phase 8 runs `dast export-findings <run_id> --format generic-aist` once.
The exporter selects a `vuln` verdict unless its `check_id` starts with `PRODVAL-` or `FIX-COMMIT`; it also
selects an `inconclusive` verdict under that same exclusion when either `hypothesis` or `reasoning` is
nonblank. A verdict that owes no report of its own, because other verdicts' reports carry everything it states
(`phase-8.md`), is not selected. `safe`, `not-tested`, and unreasoned inconclusive rows are not findings. Each selected verdict
must carry one nonblank, registered `check_id` and join exactly one curated sidecar by exact `source_item`
and `asset`. The exporter validates the existing report model and writes
`generic-aist-report.json`.

The required top-level envelope is exactly the normal Generic Findings Import identity plus this extension:

- `name` is `DAST` and `type` is `DAST Autonomous Scan`, and `dast_run_metadata` is an object;
- the findings travel in one of two shapes, and which one is the target's own answer, below;
- `dast_run_metadata.run_id` is the exact current gateway run id, `target` is the exact target id of the
  selected AIST DAST binding, and `source_commits` is an object whose keys are repository identities
  advertised by that binding.

AIST rejects the report when any of those required identity fields has the wrong type or value, including a
run/provider mismatch or target/binding mismatch. Other run descriptors are descriptive and remain optional.

## Which findings shape a target publishes

The target's `integration.repository_keys`, frozen into the run as `resolved-target.json:
repository_keys`, decides it — not whether the target has source.

- more than one key — `results`: one section per key, each carrying `repository`, `findings`, and an
  optional `version` of at most 100 characters. AIST files each section against that repository's own
  project. A section's `repository` is one of the declared keys, no key gets two sections, and
  `dast_run_metadata.source_commits` carries a revision for each; breaking any of the three refuses the
  whole report at import. The export emits no section for a key with no findings.
- one key, or none — the flat `findings` array plus the optional top-level `version` below, which AIST
  reads as one section.

A target declaring any key publishes `source_commits` for exactly those keys, and only where the run
resolved a revision. That narrowing is the same in both shapes, so the flat shape's top-level `version`
summarises the declared keys too. The snapshot still records a head for every repository the run reads;
that is provenance, and the envelope is the integration surface.

A revision is the recorded head of the run's own clone. Where a check reads a branch WITHOUT checking it
out — which a target whose pin names one repository has to do for the others — the section's `version` is
not the revision that check read, and the finding's `component_version` is what states which it was.

A section needs a revision, and an unread head is an ordinary state of an unsynced clone. Rather than
send a sectioned report the platform would refuse whole, the export falls back to the flat shape with
every finding and records `delivery_quality: degraded`. A run loses the split, never the delivery.

Which repository a finding is published under is the engine's, from the `repository` of the work that
registered its verdict — a plan row, or a check an agent proposed — and failing that the first declared key. No finding carries a repository field: AIST stores no column for
one and refuses a report that sends it. Nothing here is a report writer's decision; what a spec author
owes is `onboard-target`'s.

## Where the field contract lives

Which authored field becomes which envelope field, what belongs in each, which vocabulary it admits, and how
many characters the platform stores it in are declared on the finding field that holds the value, and
nowhere else; how the prose in them is written for its reader is `dast-report-writer`'s. A table here would
be a second copy of that, and the field a shape adds without amending it is exactly the one that would
travel undeclared.

Ask the engine instead: **`dast report-format`** prints the whole contract — every envelope field, and under
it each shape that publishes into it, with that shape's authored field, its guidance where one is declared,
and its character limit. It is generated from those declarations, so it cannot describe a contract the export
does not apply. An agent is handed the same facts without asking, because its result schema is generated from
those same declarations — which keyword each one contributes is `published()`'s own, in
`dast/engine/dastlib/domain/aist_envelope.py`. A field's declared column width is stated in the printout
whether or not the schema carries it, which is how a field bounded by its own vocabulary states one.

Two things to read from the printout's shape: a field listing several authored sources joins them in the order
printed, and a shape absent from a field publishes nothing into that field — which is how an inconclusive
finding carries no `mitigation` and no `cvssv3`.

The declaration does not say these, because they are the engine's own:

- `unique_id_from_tool` and `vuln_id_from_tool` are the finding's stable identity: the target, the part of it the
  defect is in, and the question that found it.
- `dynamic_finding` is always `true`.
- `tags` are `dast`, plus `inconclusive` for an inconclusive finding, plus `prod_status` when it is not
  blank. The engine sets it from the run's recorded production verdict. The tag is the only structured form that
  verdict travels in.
- `references` carries the author's own entries only; the engine's report host is internal and is not linked.
- The verdict supplies the mandatory `check_id`; it is not duplicated in the primary finding. The curated
  finding does carry `source_item` and `asset`, because those exact values are the join key to the verdict.

The exporter never parses prose, references, or curl commands to manufacture a structured field, and never
rewrites an authored value to make it fit. A value the platform cannot store is a defect in how the finding
was generated, and the authoring gate refuses it while its author is still in session. A finding stored before
that gate existed is excluded, an over-width value under `INVALID_FIELD_VALUE`. That code reaches the run's own repair path, which
may rewrite only the structured integration fields — so an over-width `service`, `component_name`,
`component_version` or `vulnerability_ids` entry is repaired and re-exported, while an over-width `title`,
`severity` or `cvssv3` is a conclusion a repair may not touch and stays an exclusion for a person to settle.
A repair shortens the value in place: the finding's prose is already published and immutable to it.

Two kinds of value are unstorable, and the authoring gate refuses both by field name. One is wider than its
column; the printout states every declared column width.
The other is a NUL character, which no column stores — the unbounded prose fields included. A finding
picks one up by quoting a raw response byte, so an author replaces the byte with a printable placeholder
in the same way a secret is replaced. In a stored finding a NUL excludes that finding under
`CURATED_REPORT_INVALID` rather than refusing the whole report, which is what it would cost at import. The run's
repair job replaces one in a structured integration field; in any other field it stays an exclusion.

## Envelope metadata and import mapping

Top-level `version` belongs to the flat shape only; the sectioned shape carries a `version` per section,
which is that repository's own `repo@<12-character revision>` and is omitted when the run resolved none.

`dast_run_metadata` has this fixed wire vocabulary: `run_id`, `target`, `product_family`, `tier`, `run_type`,
`stand`, `target_host`, `source_commits`, `scan_started`, `scan_finished`, `coverage`, `token_usage`,
`delivery_quality`, `audit_state`, `findings_complete`, `operator_actions_persisted`, `operator_actions`,
`operator_actions_total`, `operator_actions_truncated`, `excluded_findings`, `excluded_findings_total`, and
`excluded_findings_truncated`. Optional values are omitted when absent. Top-level `version`, where the shape carries one, is the stable
sorted summary of nonblank `source_commits`.

Wire types are closed as follows:

- `run_id` and `target` are nonblank strings; tier/type/stand/host descriptors are strings when present;
  `source_commits` is an object whose keys and values are strings; timestamps are RFC 3339 strings.
- `coverage` is either `{}` or an object with string `unit`, non-negative integer `discovered`, `reachable`,
  `analysed`, and `planned`, plus string arrays `analysed_names` and `beyond_plan_names`.
- `token_usage` is either `{}` or an object with `total` and optional `by_phase` / `by_agent_type` maps.
  Every bucket uses non-negative integer `input`, `output`, `thinking`, `cache_creation`, `cache_read`,
  `calls`, and optional `agents`; a phase bucket may also carry string `name`.
  Optional `economy` contains non-negative integer `tokens_per_check`, `tokens`, `checks`, `commands`,
  `waits`, `artifact_reads`, and `contract_reads`.
- `delivery_quality` is `complete|degraded|partial`; `audit_state` is
  `complete|incomplete|failed|unavailable`; `findings_complete` and every `*_persisted` / `*_truncated`
  field are booleans; every `*_total` is a non-negative integer.
- The operator-action group is all-or-none and contains objects with nonblank `issue_id`, `action_summary`,
  `classification` in `engine_defect|contract_defect|authority_required|evidence_corrupt|infrastructure|delivery|teardown|operator_stop`,
  and `impact` in `coverage|findings|audit|delivery|cleanup|source|none`.
- The excluded-finding group is all-or-none. Each row contains a non-empty string array `validation_codes`
  from the enum below. When verdict provenance exists, both `finding_ref` and `check_id` are the same nonblank
  registered check id. They are both absent only for `CHECK_PROVENANCE_INVALID`, where no trustworthy
  provenance identity exists to publish.

On AIST import, the binding selects the relevant source commit from `source_commits` and resolves the
`AISTProjectVersion`; sourceful versions become DefectDojo `commit_hash` and `build_id`. A trigger version of
type Git branch becomes `branch_tag`. `scan_started` and `scan_finished` persist on `DastRunMetadata`; they do
not override the importer-owned DefectDojo test timestamps.

## Incomplete data

A missing, ambiguous, unreadable, or invalid curated report is represented in
`dast_run_metadata.excluded_findings` with one or more codes from the closed enum
`CHECK_PROVENANCE_INVALID`, `CURATED_REPORT_AMBIGUOUS`, `CURATED_REPORT_INVALID`,
`CURATED_REPORT_MISSING`, `INVALID_FIELD_VALUE`, `MISSING_REQUIRED_FIELD`, `UNDECLARED_FIELD`.
Each exclusion carries `validation_codes` and, when provenance exists, `finding_ref` and `check_id`.
Other valid findings remain publishable.
Which fields a primary finding must carry, and the two gates it satisfies, are defined once in
`dast-report-writer`; the exporter applies that same Pydantic validation without a tolerant branch.
A run with no qualifying findings produces a valid empty envelope. Existing `generic-aist-report.json` files
and `records/aist-findings` are never inputs to the exporter.
