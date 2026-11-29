ALTER TABLE integration_runs ADD COLUMN integrator_id INTEGER;
ALTER TABLE integration_runs ADD COLUMN contract_version TEXT NOT NULL DEFAULT '2.0';
ALTER TABLE integration_runs ADD COLUMN idempotency_key TEXT;
ALTER TABLE integration_runs ADD COLUMN request_digest TEXT;
ALTER TABLE integration_runs ADD COLUMN correlation_id TEXT;
ALTER TABLE integration_runs ADD COLUMN capability_revision TEXT;
ALTER TABLE integration_runs ADD COLUMN trigger_json TEXT;
ALTER TABLE integration_runs ADD COLUMN parameters_json TEXT;
ALTER TABLE integration_runs ADD COLUMN selection_json TEXT;
ALTER TABLE integration_runs ADD COLUMN trigger_resolution_json TEXT;
ALTER TABLE integration_runs ADD COLUMN source_commits_before_json TEXT;
ALTER TABLE integration_runs ADD COLUMN source_commits_after_json TEXT;
ALTER TABLE integration_runs ADD COLUMN error_code TEXT;
ALTER TABLE integration_runs ADD COLUMN error_detail TEXT;
ALTER TABLE integration_runs ADD COLUMN terminal_result_json TEXT;
ALTER TABLE integration_runs ADD COLUMN deadline_at TEXT;
ALTER TABLE integration_runs ADD COLUMN stop_requested INTEGER NOT NULL DEFAULT 0;
CREATE UNIQUE INDEX IF NOT EXISTS integration_runs_idempotency_v2
  ON integration_runs(integrator_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS integration_runs_active_v2
  ON integration_runs(status, updated_at);
CREATE TABLE IF NOT EXISTS integration_run_events (
  run_id TEXT NOT NULL,
  event_id INTEGER NOT NULL,
  ts TEXT,
  level TEXT NOT NULL,
  code TEXT,
  message TEXT NOT NULL,
  correlation_id TEXT,
  PRIMARY KEY (run_id, event_id));
