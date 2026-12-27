-- Invites that NoOops emails for you. sent_to is the address the inviter typed; empty for links they share themselves.
ALTER TABLE invites ADD COLUMN sent_to TEXT;
ALTER TABLE invites ADD COLUMN sent_at INTEGER;
-- A cancelled invite stays in the list for 30 days, like an expired one. Cancelling also sets expires_at to that moment.
ALTER TABLE invites ADD COLUMN cancelled_at INTEGER;
