-- 0024: SSH Host lockdown kill switch (locked_at)
ALTER TABLE ssh_hosts ADD COLUMN locked_at INTEGER;
