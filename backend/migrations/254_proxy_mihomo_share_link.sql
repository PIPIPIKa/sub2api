-- Managed proxy protocols use the password field for the complete share URI.
-- Existing HTTP and SOCKS values don't need to be converted.
ALTER TABLE proxies ALTER COLUMN password TYPE VARCHAR(16384);
