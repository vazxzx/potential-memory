PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sources (
  id TEXT PRIMARY KEY,
  sheet_id TEXT NOT NULL,
  gid TEXT NOT NULL,
  name TEXT NOT NULL,
  url TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  last_synced TEXT,
  sync_error TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contributions (
  id TEXT PRIMARY KEY,
  source_id TEXT REFERENCES sources(id),
  source_row_key TEXT,
  origin TEXT NOT NULL CHECK (origin IN ('sheet', 'manual')),
  name TEXT NOT NULL,
  amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
  date TEXT NOT NULL,
  purpose TEXT NOT NULL DEFAULT '',
  verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(source_id, source_row_key)
);
CREATE INDEX IF NOT EXISTS contributions_verified_date ON contributions(verified, date);

CREATE TABLE IF NOT EXISTS expenses (
  expense_no INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  date TEXT NOT NULL,
  description TEXT NOT NULL,
  department TEXT NOT NULL,
  required_amount_cents INTEGER NOT NULL CHECK (required_amount_cents > 0),
  paid_amount_cents INTEGER NOT NULL DEFAULT 0 CHECK (paid_amount_cents >= 0),
  bill_key TEXT,
  bill_name TEXT,
  bill_type TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS expenses_date ON expenses(date);

INSERT OR IGNORE INTO sources (id, sheet_id, gid, name, url, active, created_at)
VALUES (
  '1RJ8oBSFQfxENW27JOT3tzWVkrOifjAKBzLFVBQfTahA:205110995',
  '1RJ8oBSFQfxENW27JOT3tzWVkrOifjAKBzLFVBQfTahA',
  '205110995',
  'Council response sheet',
  'https://docs.google.com/spreadsheets/d/1RJ8oBSFQfxENW27JOT3tzWVkrOifjAKBzLFVBQfTahA/edit?gid=205110995#gid=205110995',
  1,
  datetime('now')
);
