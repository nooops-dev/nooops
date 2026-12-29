-- Add optional per-device total call cap and usage counter
ALTER TABLE device_requests ADD COLUMN max_calls INTEGER;
ALTER TABLE devices ADD COLUMN max_calls INTEGER;
ALTER TABLE devices ADD COLUMN calls_used INTEGER NOT NULL DEFAULT 0;
