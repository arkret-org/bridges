# Arkret Bridges

[中文部署与运维指南](README.zh.md)

This workspace connects Arkret Realms to 14 messaging platforms. Each executable runs one Applet installation. The [runtime](crates/runtime) owns identity, delivery and storage. The [messaging layer](crates/messaging) maps external authors, messages and channels to Ghosts, Events and Portal Strands.

## Build and configure

Place `arkret-rust-sdk` beside this repository. Use the toolchain and dependency revisions in [CI](.github/workflows/ci.yml). SQLite is bundled. PostgreSQL builds require libpq.

```sh
cargo check --locked --workspace --all-targets
cp crates/discord/config/config.sample.yaml config.yaml
```

Choose the sample for your platform. Replace the example Service and Station identities, authenticated Service resolution, verification methods, signing key, Applet registration and vendor credentials. Copy the installed package’s Realm and handle claims into `applet_namespaces`. Configure the accepted gateway Bot for each Realm under `managed_actor_authoring.gateway_actors`. Supply the endpoint actions and an independent 32-byte key for encrypted local endpoint storage. Each Bot is identified by its Realm and creation-derived Bot ID. The Applet Service signs its creation and the endpoint proves possession of its own signing key. Samples intentionally cannot authenticate.

Set `bridge.tenant_id` to the stable upstream instance identifier. Give the Service access to the corresponding Ghost lookup namespace. Only use `bridge.ghost_creation_only_realms` for installations explicitly authorized to create without disclosure. A denied lookup stops publication.

```sh
cargo run --locked -p arkret-bridge-discord -- --config config.yaml
```

Expose only the required vendor callbacks. Keep operator endpoints private. Public Applet discovery is available through `describe`. Protected operations require authenticated requests.

Chat bridges do not execute Bot commands by default. Hosts that manage a command catalog and durable activation state can opt into `arkret-bridge-runtime/bot-commands` for matching and deduplication.

## Deployment

See [platform configuration](README.zh.md#结构), [container images](docs/container-images.md) and [release instructions](RELEASING.md). Before upgrading, drain pending deliveries and frozen uploads. Provision the current schema and preserve verified tenant and message mappings. Editing the bootstrap SQL does not migrate an existing database.

Replicas must share the replay database. The current `webhook_replay_guard` table requires a nullable `lease_owner TEXT` column. Startup checks access to this column. Verified deliveries acquire a 90-second lease and renew it every 30 seconds. A busy replica requests redelivery with HTTP 503. After a crash, retries can take over an expired lease. External side effects still require idempotent identifiers or receipt reconciliation.

## Listener configuration

Use distinct, nonzero ports for all enabled listeners. Set explicit ports when the defaults would exceed 65535.

Station and discovery routes use `bridge.admin_bind` and `bridge.admin_port`. Move health and metrics probes to loopback on `bridge.ops_port` (default `bridge.port + 2000`). Only a configured `BRIDGES_ADMIN_TOKEN` enables DID invalidation. Supply at least 32 random printable non-space ASCII characters and send the token as an Authorization Bearer credential. Keep this listener private.

For platform callbacks behind a reverse proxy, list the trusted proxy CIDRs in `bridge.webhook_rate_limit.trusted_proxies`. Ensure the edge proxy appends the actual peer or overwrites incoming forwarding headers. The limiter walks the chain from the right. See the [deployment guide](README.zh.md) for platform-specific settings.
