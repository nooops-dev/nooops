-- Add per-device policy presets, allowed services, daily call limits, and client metadata
ALTER TABLE device_requests ADD COLUMN policy_preset TEXT NOT NULL DEFAULT 'full';
ALTER TABLE device_requests ADD COLUMN allowed_services_json TEXT;
ALTER TABLE device_requests ADD COLUMN daily_call_limit INTEGER;
ALTER TABLE devices ADD COLUMN policy_preset TEXT NOT NULL DEFAULT 'full';
ALTER TABLE devices ADD COLUMN allowed_services_json TEXT;
ALTER TABLE devices ADD COLUMN daily_call_limit INTEGER;
ALTER TABLE devices ADD COLUMN daily_calls_used INTEGER NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN daily_calls_day TEXT;
ALTER TABLE devices ADD COLUMN storage_backend TEXT;
ALTER TABLE devices ADD COLUMN cli_version TEXT;
