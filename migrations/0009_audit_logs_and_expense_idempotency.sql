CREATE TABLE IF NOT EXISTS activity_logs (
  id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  message TEXT NOT NULL,
  entity_id TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS activity_logs_created_at ON activity_logs(created_at DESC, id DESC);

ALTER TABLE expenses ADD COLUMN request_key TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS expenses_request_key ON expenses(request_key);

