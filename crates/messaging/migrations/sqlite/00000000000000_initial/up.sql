CREATE TABLE IF NOT EXISTS channel_realm_mappings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    protocol TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    app_channel_id TEXT NOT NULL,
    arkret_realm_id TEXT NOT NULL,
    portal_alias TEXT,
    portal_strand_id TEXT,
    created_at BIGINT NOT NULL,
    UNIQUE(protocol, instance_id, app_channel_id),
    UNIQUE(arkret_realm_id, portal_strand_id));

CREATE TABLE IF NOT EXISTS message_mappings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    protocol TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    app_channel_id TEXT NOT NULL,
    app_message_id TEXT NOT NULL,
    part_index INTEGER NOT NULL CHECK (part_index>=0),
    media_caption BOOLEAN NOT NULL,
    reply_to_id TEXT,
    normalized_sender TEXT NOT NULL,
    arkret_event_id TEXT NOT NULL,
    arkret_realm_id TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    UNIQUE(protocol, instance_id, app_channel_id, arkret_event_id, part_index),
    UNIQUE(protocol, instance_id, app_channel_id, app_message_id, normalized_sender));

CREATE INDEX IF NOT EXISTS message_mappings_by_vendor_target
    ON message_mappings(protocol, instance_id, app_message_id, app_channel_id);
CREATE INDEX IF NOT EXISTS message_mappings_by_realm_target
    ON message_mappings(protocol, instance_id, arkret_realm_id, arkret_event_id);

CREATE TABLE IF NOT EXISTS user_mappings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    realm_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    external_user_id TEXT NOT NULL,
    arkret_actor_id TEXT NOT NULL UNIQUE,
    creation_ref TEXT,
    display_name TEXT,
    created_at BIGINT NOT NULL,
    UNIQUE(realm_id, protocol, instance_id, external_user_id));

CREATE TABLE IF NOT EXISTS prepared_ghost_provisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provision_key TEXT NOT NULL UNIQUE,
    request_json TEXT NOT NULL,
    created_at BIGINT NOT NULL);

CREATE TABLE IF NOT EXISTS outbound_intents (
    protocol TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    app_channel_id TEXT NOT NULL,
    event_id TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    attempt BIGINT NOT NULL DEFAULT 1,
    disposition TEXT NOT NULL DEFAULT 'sending'
    CHECK (disposition IN ('sending','retry','accepted','unmapped','rejected','authentication','unknown')),
    origin_realm TEXT NOT NULL,
    origin_sender TEXT NOT NULL,
    receipt TEXT,
    reply_to_id TEXT,
    CHECK ((disposition = 'accepted') = (receipt IS NOT NULL)),
    CHECK (attempt > 0),
    PRIMARY KEY (protocol, instance_id, app_channel_id, event_id)
);

CREATE VIEW IF NOT EXISTS unresolved_outbound_intents AS
SELECT i.protocol, i.instance_id, i.app_channel_id, i.event_id, i.created_at, i.attempt, i.disposition, i.origin_realm, i.origin_sender, i.receipt
FROM outbound_intents i
WHERE i.disposition NOT IN ('rejected','authentication','retry') AND NOT EXISTS (
    SELECT 1 FROM message_mappings m
    WHERE m.protocol = i.protocol AND m.instance_id = i.instance_id
      AND m.app_channel_id = i.app_channel_id AND m.arkret_event_id = i.event_id AND m.part_index=0
);

-- Local audit when the Service lacks an active Realm audit grant.
CREATE TABLE IF NOT EXISTS deployment_audit (
    audit_key TEXT PRIMARY KEY NOT NULL,
    realm_id TEXT NOT NULL,
    failed_ref TEXT NOT NULL,
    error_code TEXT NOT NULL,
    retriable BOOLEAN NOT NULL,
    created_at BIGINT NOT NULL
);
