ALTER TABLE approval_pattern_grants ADD COLUMN scope TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_newsletter_token_hash ON newsletter_subscriptions(token_hash);
ALTER TABLE email_verification_codes ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0;
