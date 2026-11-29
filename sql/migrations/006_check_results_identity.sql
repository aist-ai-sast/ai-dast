-- `check_results` is a projection table: `reindex` clears and rebuilds it from each run's
-- `check_results.json`, which is where a verdict's assigned identity lives. Recreating it empty is
-- therefore a schema change, not data loss, and the next `dast reindex` repopulates every column.
DROP TABLE IF EXISTS check_results;
CREATE TABLE check_results (
  run_id TEXT,
  target TEXT,
  item TEXT,
  status TEXT,
  hypothesis TEXT,
  reasoning TEXT,
  evidence_seqs TEXT,
  evidence_files TEXT,
  check_id TEXT,
  audited INTEGER DEFAULT 0,
  verdict_id TEXT NOT NULL,
  finding_key TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (run_id, verdict_id));
