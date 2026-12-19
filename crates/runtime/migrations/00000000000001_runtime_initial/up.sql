CREATE TABLE IF NOT EXISTS authoring_journal (
    entry_key TEXT PRIMARY KEY,
    entry_value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS webhook_replay_guard (
    replay_key VARCHAR(191) PRIMARY KEY,
    expires_at BIGINT NOT NULL);

CREATE TABLE IF NOT EXISTS token_cache (
    cache_key VARCHAR(191) PRIMARY KEY,
    token_value TEXT NOT NULL,
    expires_at BIGINT NOT NULL);

CREATE INDEX IF NOT EXISTS webhook_replay_guard_expires_at_idx
    ON webhook_replay_guard (expires_at);
CREATE INDEX IF NOT EXISTS token_cache_expires_at_idx
    ON token_cache (expires_at);
