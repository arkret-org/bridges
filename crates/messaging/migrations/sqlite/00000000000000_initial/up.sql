CREATE TABLE IF NOT EXISTS channel_realm_mappings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    app_channel_id TEXT NOT NULL UNIQUE,
    arkret_realm_id TEXT NOT NULL UNIQUE,
    portal_alias TEXT,
    portal_strand_id TEXT,
    created_at BIGINT NOT NULL);

CREATE TABLE IF NOT EXISTS message_mappings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    protocol TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    app_channel_id TEXT NOT NULL,
    app_message_id TEXT NOT NULL,
    normalized_sender TEXT NOT NULL,
    arkret_event_id TEXT NOT NULL,
    arkret_realm_id TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    UNIQUE(protocol, instance_id, app_channel_id, arkret_event_id),
    UNIQUE(protocol, instance_id, app_channel_id, app_message_id, normalized_sender));

CREATE TABLE IF NOT EXISTS user_mappings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    applet_id TEXT NOT NULL,
    realm_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    tenant TEXT NOT NULL,
    external_user_id TEXT NOT NULL,
    arkret_actor_id TEXT NOT NULL UNIQUE,
    creation_ref TEXT NOT NULL,
    display_name TEXT,
    created_at BIGINT NOT NULL,
    UNIQUE(applet_id, realm_id, protocol, tenant, external_user_id));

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
    PRIMARY KEY (protocol, instance_id, app_channel_id, event_id)
);

CREATE VIEW IF NOT EXISTS unresolved_outbound_intents AS
SELECT i.protocol, i.instance_id, i.app_channel_id, i.event_id, i.created_at
FROM outbound_intents i
WHERE NOT EXISTS (
    SELECT 1 FROM message_mappings m
    WHERE m.protocol = i.protocol AND m.instance_id = i.instance_id
      AND m.app_channel_id = i.app_channel_id AND m.arkret_event_id = i.event_id
);
