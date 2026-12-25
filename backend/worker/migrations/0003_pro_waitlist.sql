CREATE TABLE IF NOT EXISTS pro_waitlist (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  fleet_tier TEXT NOT NULL,
  interests TEXT NOT NULL,
  models_note TEXT DEFAULT '',
  source TEXT DEFAULT 'benchmarks_page',
  created_at TEXT NOT NULL
);
