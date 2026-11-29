CREATE TABLE integrator_target_access (
  integrator_id INTEGER NOT NULL REFERENCES integrators(id),
  target TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('granted', 'revoked')),
  publication_id TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (integrator_id, target)
);
