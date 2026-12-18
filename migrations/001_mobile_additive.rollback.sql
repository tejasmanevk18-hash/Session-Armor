-- Rollback drops only SessionArmor mobile tables and new optional device columns.
-- Run only after stopping mobile traffic and backing up the database.

DROP TABLE IF EXISTS mobile_tunnel_peers;
DROP TABLE IF EXISTS mobile_incidents;
DROP TABLE IF EXISTS mobile_protection_sessions;
DROP TABLE IF EXISTS mobile_pairing_requests;
DROP TABLE IF EXISTS mobile_credentials;

ALTER TABLE devices DROP COLUMN IF EXISTS last_connection_at;
ALTER TABLE devices DROP COLUMN IF EXISTS device_type;
ALTER TABLE devices DROP COLUMN IF EXISTS platform;
