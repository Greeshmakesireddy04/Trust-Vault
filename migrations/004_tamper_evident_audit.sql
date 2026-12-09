-- Day 4: upgrade audit_logs for tamper-evident SHA-256 hash chaining without cascading FKs

CREATE TABLE audit_logs_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_user_id INTEGER,
  actor_email TEXT,
  action TEXT NOT NULL,
  document_id INTEGER,
  document_name TEXT,
  document_owner_id INTEGER,
  target_user_id INTEGER,
  target_email TEXT,
  details TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  prev_hash TEXT NOT NULL DEFAULT '',
  entry_hash TEXT NOT NULL DEFAULT ''
);

INSERT INTO audit_logs_new (
  id,
  actor_user_id,
  actor_email,
  action,
  document_id,
  document_name,
  document_owner_id,
  target_user_id,
  target_email,
  details,
  created_at,
  prev_hash,
  entry_hash
)
SELECT
  id,
  actor_user_id,
  actor_email,
  action,
  document_id,
  document_name,
  document_owner_id,
  target_user_id,
  target_email,
  details,
  created_at,
  '',
  ''
FROM audit_logs;

DROP TABLE audit_logs;
ALTER TABLE audit_logs_new RENAME TO audit_logs;

CREATE INDEX IF NOT EXISTS idx_audit_logs_actor ON audit_logs(actor_user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_doc_owner ON audit_logs(document_owner_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at);
