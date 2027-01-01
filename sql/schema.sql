-- Every table here has exactly one module allowed to write it, and the assignment is
-- `history_store.TABLE_OWNERS` in `dast/engine/dastlib/`. A migration that adds a table gives it an owner
-- there in the same change: nothing mechanical compares the two, so this pointer is what raises the question
-- while an author is still here.

CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY, run_date TEXT, stand TEXT, run_type TEXT, type_basis TEXT,
  connection TEXT,
  prev_run_id TEXT, created_at TEXT, target TEXT);
-- Per-repo source heads for a run (one row per repo), so any org's repositories are recorded
-- without organization-specific columns. Legacy DBs keep the old src_* columns harmlessly.
CREATE TABLE IF NOT EXISTS run_source_heads (
  run_id TEXT, repo TEXT, head TEXT, PRIMARY KEY (run_id, repo));
CREATE TABLE IF NOT EXISTS endpoints (
  run_id TEXT, api TEXT, method TEXT, path TEXT, auth_required INTEGER, params_hash TEXT,
  PRIMARY KEY (run_id, api, method, path));
CREATE TABLE IF NOT EXISTS endpoint_changes (
  run_id TEXT, change_type TEXT, api TEXT, method TEXT, path TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS code_changes (
  run_id TEXT, repo TEXT, commit_sha TEXT, category TEXT, file TEXT, summary TEXT, test_recommendation TEXT);
CREATE TABLE IF NOT EXISTS mitigations (run_id TEXT, host TEXT, header TEXT, value TEXT);
CREATE TABLE IF NOT EXISTS mitigation_changes (
  run_id TEXT, host TEXT, header TEXT, change_type TEXT, old_value TEXT, new_value TEXT);
CREATE TABLE IF NOT EXISTS findings (
  finding_id TEXT PRIMARY KEY, title TEXT, severity TEXT, first_seen_run TEXT, prior_report TEXT, jira TEXT);
CREATE TABLE IF NOT EXISTS finding_status (
  finding_id TEXT, run_id TEXT, status TEXT, evidence TEXT, PRIMARY KEY (finding_id, run_id));
CREATE TABLE IF NOT EXISTS test_plan (run_id TEXT, item TEXT, decision TEXT, reason TEXT, skill TEXT);
CREATE TABLE IF NOT EXISTS run_context (
  run_id TEXT PRIMARY KEY, target_name TEXT, stand TEXT, run_type TEXT,
  tier TEXT, target_host TEXT, env_rules TEXT, component_type TEXT,
  source_pin_repo TEXT, source_pin_commit TEXT, source_pin_resolved_from TEXT,
  generated_at TEXT);
CREATE TABLE IF NOT EXISTS run_state_index (
  run_id TEXT PRIMARY KEY, target_name TEXT, phase TEXT, wave INTEGER,
  runbook_done INTEGER, change_analysis_done INTEGER, audit_done INTEGER, updated_at TEXT);
-- Canonical Phase-0 authority is outside the agent-visible run tree. The workflow service is its only writer.
CREATE TABLE IF NOT EXISTS workflow_launch_authority (
  run_id TEXT PRIMARY KEY, launch_json TEXT NOT NULL, recorded_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS plan_rows (
  run_id TEXT, section TEXT, row_id TEXT,
  check_id TEXT, item TEXT, skill TEXT, scope TEXT, rationale TEXT, status TEXT,
  source_run TEXT, source_date TEXT, last_tested TEXT, origin TEXT,
  PRIMARY KEY (run_id, section, row_id));
CREATE TABLE IF NOT EXISTS run_queue_items (
  run_id TEXT, queue TEXT, item TEXT,
  PRIMARY KEY (run_id, queue, item));
CREATE TABLE IF NOT EXISTS artifact_records (
  run_id TEXT, artifact_type TEXT, item TEXT, status TEXT, detail TEXT,
  PRIMARY KEY (run_id, artifact_type, item));
CREATE TABLE IF NOT EXISTS decision_traces (
  run_id TEXT, decision_key TEXT, verdict TEXT, summary TEXT, conclusion TEXT, step_count INTEGER,
  PRIMARY KEY (run_id, decision_key));

-- ground-truth activity (loaded from runs/<id>/activity.jsonl, written by the activity hook)
CREATE TABLE IF NOT EXISTS activity (
  run_id TEXT, seq INTEGER, ts TEXT, tool TEXT, command TEXT, exit_code TEXT,
  out_bytes INTEGER, out_sha1 TEXT, evidence_file TEXT,
  source TEXT NOT NULL DEFAULT '',
  failed INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (run_id, seq));

-- per (target x checklist-item) verdict with reasoning + evidence refs (agent-written via `check`)
CREATE TABLE IF NOT EXISTS check_results (
  run_id TEXT, target TEXT, item TEXT,
  status TEXT,
  hypothesis TEXT, reasoning TEXT,
  evidence_seqs TEXT,
  evidence_files TEXT,
  check_id TEXT,
  audited INTEGER DEFAULT 0,
  verdict_id TEXT NOT NULL,
  finding_key TEXT NOT NULL DEFAULT '',
  fixed_part TEXT NOT NULL DEFAULT '',
  audit_status TEXT NOT NULL DEFAULT '',
  asset TEXT NOT NULL DEFAULT '',              -- where the defect is, by name; perimeter coverage is counted by it
  PRIMARY KEY (run_id, verdict_id));

-- ---- triage layer (AppSec finding tracking; NOT wiped by reindex) ----
-- configurable status registry: the UI/CLI render filters + controls from this (add a row = new status everywhere)
CREATE TABLE IF NOT EXISTS triage_statuses (
  key TEXT PRIMARY KEY, label TEXT, color TEXT, ord INTEGER, open INTEGER, kind TEXT);
-- flat sec-team accounts for the Flask login (pbkdf2 hashes; no roles)
CREATE TABLE IF NOT EXISTS triage_users (
  username TEXT PRIMARY KEY, pw_hash TEXT, active INTEGER DEFAULT 1, created_at TEXT);
-- the human decision per finding (keyed by finding_uid; survives reindex)
CREATE TABLE IF NOT EXISTS triage (
  finding_id TEXT PRIMARY KEY, status TEXT, jira TEXT, dup_of TEXT, note TEXT,
  updated_by TEXT, updated_at TEXT);
-- canonical findings index, rebuilt by `triage refresh` from report files (dedup by program+title)
CREATE TABLE IF NOT EXISTS triage_findings (
  finding_uid TEXT PRIMARY KEY, program TEXT, severity TEXT, title TEXT,
  report_path TEXT, runs TEXT, verdict TEXT, prod TEXT, updated_at TEXT);
-- which of the board's one-shot migrations have finished. A migration re-keys a human decision when the
-- finding identity it hangs on moves; without a row here it re-runs on every `triage refresh` forever, and
-- its collision guard weakens as reports are retired. Distinct from `schema_migrations`, which
-- records applied SQL rather than a data migration the board performs.
CREATE TABLE IF NOT EXISTS triage_migrations (
  name TEXT PRIMARY KEY, completed_at TEXT);

-- ---- integration gateway (external services authorized to trigger a DAST run, e.g. AIST) ----
-- authorization is registered here, DAST-side, at `integrator register` time; the integrator
-- never self-declares its own allowed_cidrs/allowed_targets/autonomous_policy (see integrators.py)
CREATE TABLE IF NOT EXISTS integrators (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  allowed_cidrs TEXT NOT NULL,      -- JSON array of CIDR strings
  allowed_targets TEXT NOT NULL,    -- JSON array of target names
  token_public_id TEXT UNIQUE NOT NULL,
  token_secret_hash TEXT NOT NULL,  -- sha256 of the high-entropy secret; never the raw secret
  autonomous_policy TEXT NOT NULL,  -- JSON object, validated against POLICY_SCHEMA
  enabled INTEGER NOT NULL DEFAULT 1,
  expires_at TEXT,                  -- ISO8601 UTC, NULL = never
  created_at TEXT, updated_at TEXT);

-- Durable mirror of gateway.supervisor's in-memory `_ACTIVE` registry (see integration_gateway.py's
-- module docstring: the in-memory registry is only authoritative under one gunicorn worker). A
-- gunicorn worker restart mid-run must not strand `/status`/`/results`/`/stop` on a run that's
-- still alive (or already finished) on disk — `reconcile_on_startup` rebuilds `_ACTIVE` from this
-- table + the runner's terminal exit marker and stdout log file at gateway startup.
CREATE TABLE IF NOT EXISTS integration_runs (
  run_id TEXT PRIMARY KEY,
  integrator_public_id TEXT NOT NULL,
  integrator_id INTEGER,
  target TEXT NOT NULL,
  tier TEXT NOT NULL,
  depth TEXT NOT NULL,
  status TEXT NOT NULL,
  contract_version TEXT NOT NULL DEFAULT '2.0' CHECK (contract_version = '2.0'),
  idempotency_key TEXT,
  request_digest TEXT,
  correlation_id TEXT,
  capability_revision TEXT,
  trigger_json TEXT,
  parameters_json TEXT,
  selection_json TEXT,
  trigger_resolution_json TEXT,
  source_commits_before_json TEXT,
  source_commits_after_json TEXT,
  error_code TEXT,
  error_detail TEXT,
  terminal_result_json TEXT,
  stop_requested INTEGER NOT NULL DEFAULT 0,
  created_at TEXT, updated_at TEXT);

CREATE TABLE IF NOT EXISTS integration_run_events (
  run_id TEXT NOT NULL,
  event_id INTEGER NOT NULL,
  ts TEXT,
  level TEXT NOT NULL,
  code TEXT,
  message TEXT NOT NULL,
  correlation_id TEXT,
  PRIMARY KEY (run_id, event_id));

-- Perimeter asset pool as observed from OUTSIDE, run over run. The pool is dynamic: names
-- appear, vanish, and change what they expose while keeping the same name. Coverage itself is
-- derived from check_results (the NET-<asset>-<skill> verdicts); this table adds the two facts
-- those verdicts cannot carry — when an asset was last seen in the pool, and whether its
-- exposure fingerprint changed since, which makes an already-tested asset worth testing again.
CREATE TABLE IF NOT EXISTS perimeter_assets (
  target TEXT NOT NULL,
  asset TEXT NOT NULL,
  first_seen TEXT,
  last_seen TEXT,
  fingerprint TEXT,
  fingerprint_changed_at TEXT,
  exposure TEXT,
  PRIMARY KEY (target, asset));

-- Findings overturned by a later run. Reports are scanned from disk on every triage refresh, so a
-- retraction cannot live in the report file alone — without this row an overturned finding keeps
-- being presented as valid. Keyed by report path because that is what the board clusters on.
CREATE TABLE IF NOT EXISTS retracted_findings (
  report_path TEXT PRIMARY KEY,
  program TEXT,
  reason TEXT NOT NULL,
  retracted_by_run TEXT,
  retracted_at TEXT);

-- Checks a run identified but had no per-run budget to populate — chiefly agent-discovered leads,
-- which a stateless rotation cannot carry forward because nothing re-materialises them. Kept per
-- target; a later run with the same authority takes them into its waiting questions. `check_id`
-- identifies the row.
CREATE TABLE IF NOT EXISTS check_backlog (
  target TEXT NOT NULL,
  check_id TEXT NOT NULL,
  item TEXT, skill TEXT, scope TEXT, rationale TEXT, origin TEXT,
  source_run TEXT, created_at TEXT,
  PRIMARY KEY (target, check_id));
