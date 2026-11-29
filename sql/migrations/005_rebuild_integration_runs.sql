CREATE TABLE integration_runs_current (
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
  created_at TEXT,
  updated_at TEXT
);

INSERT INTO integration_runs_current (
  run_id, integrator_public_id, integrator_id, target, tier, depth, status, contract_version,
  idempotency_key, request_digest, correlation_id, capability_revision, trigger_json,
  parameters_json, selection_json, trigger_resolution_json, source_commits_before_json,
  source_commits_after_json, error_code, error_detail, terminal_result_json, stop_requested,
  created_at, updated_at
)
SELECT
  run_id, integrator_public_id, integrator_id, target, tier, depth, status, contract_version,
  idempotency_key, request_digest, correlation_id, capability_revision, trigger_json,
  parameters_json, selection_json, trigger_resolution_json, source_commits_before_json,
  source_commits_after_json, error_code, error_detail, terminal_result_json, stop_requested,
  created_at, updated_at
FROM integration_runs;

DROP TABLE integration_runs;
ALTER TABLE integration_runs_current RENAME TO integration_runs;

CREATE UNIQUE INDEX integration_runs_idempotency_v2
  ON integration_runs(integrator_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
CREATE INDEX integration_runs_active_v2 ON integration_runs(status, updated_at);
