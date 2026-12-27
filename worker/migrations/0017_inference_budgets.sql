CREATE TABLE inference_budgets (
  secret_id TEXT PRIMARY KEY REFERENCES secrets(id) ON DELETE CASCADE,
  policy TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
  day TEXT NOT NULL DEFAULT '',
  daily_reserved INTEGER NOT NULL DEFAULT 0,
  month TEXT NOT NULL DEFAULT '',
  monthly_reserved INTEGER NOT NULL DEFAULT 0,
  requests INTEGER NOT NULL DEFAULT 0,
  estimated_input INTEGER NOT NULL DEFAULT 0,
  reserved_output INTEGER NOT NULL DEFAULT 0
);
