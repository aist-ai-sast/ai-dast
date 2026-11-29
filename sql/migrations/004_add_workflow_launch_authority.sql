CREATE TABLE IF NOT EXISTS workflow_launch_authority (
  run_id TEXT PRIMARY KEY,
  launch_json TEXT NOT NULL,
  recorded_at TEXT NOT NULL
);
