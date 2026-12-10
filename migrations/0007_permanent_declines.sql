CREATE TABLE IF NOT EXISTS ignored_contributions (
  source_id TEXT NOT NULL,
  source_row_key TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (source_id, source_row_key)
);
