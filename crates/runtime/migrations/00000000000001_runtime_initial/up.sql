CREATE TABLE IF NOT EXISTS authoring_journal (
    entry_key TEXT PRIMARY KEY,
    entry_value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS webhook_replay_guard (
    replay_key VARCHAR(191) PRIMARY KEY,
    lease_owner TEXT,
    expires_at BIGINT NOT NULL);

CREATE TABLE IF NOT EXISTS token_cache (
    cache_key VARCHAR(191) PRIMARY KEY,
    token_value TEXT NOT NULL,
    refresh_owner TEXT,
    refresh_until BIGINT NOT NULL DEFAULT 0,
    retry_at BIGINT NOT NULL DEFAULT 0,
    expires_at BIGINT NOT NULL);

CREATE INDEX IF NOT EXISTS webhook_replay_guard_expires_at_idx
    ON webhook_replay_guard (expires_at);
CREATE INDEX IF NOT EXISTS token_cache_expires_at_idx
    ON token_cache (expires_at);

CREATE TABLE IF NOT EXISTS vendor_cooldowns (
    bucket VARCHAR(191) PRIMARY KEY,
    until_ms BIGINT NOT NULL);
CREATE INDEX IF NOT EXISTS vendor_cooldowns_expiry ON vendor_cooldowns (until_ms);
