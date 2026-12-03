CREATE TABLE IF NOT EXISTS integration_queue_reads (
  integrator_id INTEGER NOT NULL REFERENCES integrators(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL,
  read_id TEXT NOT NULL,
  payload TEXT NOT NULL,
  expires_at REAL NOT NULL,
  PRIMARY KEY (integrator_id, run_id, read_id));
CREATE INDEX IF NOT EXISTS integration_queue_reads_expiry ON integration_queue_reads(expires_at);
