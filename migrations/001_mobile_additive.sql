-- SessionArmor additive Android/mobile migration.
-- Apply only to a backup/restored database. Existing tables and rows are preserved.

SET @sa_has_platform := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = 'devices' AND column_name = 'platform'
);
SET @sa_sql := IF(@sa_has_platform = 0,
    'ALTER TABLE devices ADD COLUMN platform VARCHAR(32) NOT NULL DEFAULT ''browser''',
    'SELECT 1');
PREPARE sa_stmt FROM @sa_sql; EXECUTE sa_stmt; DEALLOCATE PREPARE sa_stmt;

SET @sa_has_type := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = 'devices' AND column_name = 'device_type'
);
SET @sa_sql := IF(@sa_has_type = 0,
    'ALTER TABLE devices ADD COLUMN device_type VARCHAR(32) NOT NULL DEFAULT ''chrome''',
    'SELECT 1');
PREPARE sa_stmt FROM @sa_sql; EXECUTE sa_stmt; DEALLOCATE PREPARE sa_stmt;

SET @sa_has_last_connection := (
    SELECT COUNT(*) FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = 'devices' AND column_name = 'last_connection_at'
);
SET @sa_sql := IF(@sa_has_last_connection = 0,
    'ALTER TABLE devices ADD COLUMN last_connection_at VARCHAR(19) NULL',
    'SELECT 1');
PREPARE sa_stmt FROM @sa_sql; EXECUTE sa_stmt; DEALLOCATE PREPARE sa_stmt;

CREATE TABLE IF NOT EXISTS mobile_credentials (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    credential_uid VARCHAR(128) NOT NULL,
    user_id BIGINT UNSIGNED NOT NULL,
    device_id BIGINT UNSIGNED NULL,
    access_token_hash VARCHAR(255) NOT NULL,
    refresh_token_hash VARCHAR(255) NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    created_at VARCHAR(19) NOT NULL,
    expires_at VARCHAR(19) NOT NULL,
    last_seen_at VARCHAR(19) NULL,
    revoked_at VARCHAR(19) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_mobile_credentials_uid (credential_uid),
    UNIQUE KEY uq_mobile_credentials_access (access_token_hash),
    UNIQUE KEY uq_mobile_credentials_refresh (refresh_token_hash),
    KEY idx_mobile_credentials_user (user_id,status),
    CONSTRAINT fk_mobile_credentials_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_mobile_credentials_device FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS mobile_pairing_requests (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    request_uid VARCHAR(128) NOT NULL,
    user_id BIGINT UNSIGNED NOT NULL,
    code_hash VARCHAR(255) NOT NULL,
    public_key TEXT NULL,
    device_name VARCHAR(255) NULL,
    created_at VARCHAR(19) NOT NULL,
    expires_at VARCHAR(19) NOT NULL,
    used_at VARCHAR(19) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_mobile_pair_uid (request_uid),
    UNIQUE KEY uq_mobile_pair_code (code_hash),
    KEY idx_mobile_pair_user (user_id),
    CONSTRAINT fk_mobile_pair_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS mobile_protection_sessions (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id BIGINT UNSIGNED NOT NULL,
    device_id BIGINT UNSIGNED NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'disconnected',
    tunnel_status VARCHAR(16) NOT NULL DEFAULT 'off',
    connected_at VARCHAR(19) NULL,
    last_heartbeat_at VARCHAR(19) NULL,
    disconnected_at VARCHAR(19) NULL,
    disconnect_reason TEXT NULL,
    PRIMARY KEY (id),
    KEY idx_mobile_protection_user (user_id,status),
    CONSTRAINT fk_mobile_protection_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_mobile_protection_device FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS mobile_incidents (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    incident_uid VARCHAR(128) NOT NULL,
    user_id BIGINT UNSIGNED NOT NULL,
    device_id BIGINT UNSIGNED NULL,
    incident_type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    destination_host VARCHAR(255) NULL,
    detail TEXT NULL,
    created_at VARCHAR(19) NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_mobile_incident_uid (incident_uid),
    KEY idx_mobile_incident_user (user_id,created_at),
    CONSTRAINT fk_mobile_incident_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_mobile_incident_device FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS mobile_tunnel_peers (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    user_id BIGINT UNSIGNED NOT NULL,
    device_id BIGINT UNSIGNED NOT NULL,
    public_key TEXT NOT NULL,
    private_key_encrypted TEXT NULL,
    endpoint TEXT NULL,
    assigned_address VARCHAR(64) NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'pending',
    created_at VARCHAR(19) NOT NULL,
    revoked_at VARCHAR(19) NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uq_mobile_tunnel_device (user_id,device_id),
    CONSTRAINT fk_mobile_tunnel_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_mobile_tunnel_device FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
