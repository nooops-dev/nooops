CREATE TABLE newsletter_subscriptions (
  email TEXT PRIMARY KEY,
  token_hash TEXT,
  token_expires INTEGER,
  requested_at INTEGER NOT NULL,
  confirmed_at INTEGER
);
CREATE INDEX idx_newsletter_pending ON newsletter_subscriptions(token_expires) WHERE confirmed_at IS NULL;
CREATE TABLE newsletter_rate_limits (bucket TEXT PRIMARY KEY, window_start INTEGER NOT NULL, count INTEGER NOT NULL);
