-- 0025: 1-command phone-approved SSH host enrollment fields on device_requests
ALTER TABLE device_requests ADD COLUMN ssh_hostname TEXT;
ALTER TABLE device_requests ADD COLUMN ssh_port INTEGER;
ALTER TABLE device_requests ADD COLUMN ssh_allowed_users_json TEXT;
