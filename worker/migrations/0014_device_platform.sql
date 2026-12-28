-- Persist the detected OS / browser platform on device pairing requests and paired devices
ALTER TABLE device_requests ADD COLUMN os TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN os TEXT NOT NULL DEFAULT '';
