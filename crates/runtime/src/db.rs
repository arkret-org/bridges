//! Generic database access through Horme query leases. Defaults to sqlite; features can
//! switch to postgres.
//!
//! The core only owns the connection pool and a generic migration runner.
//! Domain-specific tables (e.g. the channel/realm/message/user mappings used
//! by the messaging layer) are defined and migrated by the layer that needs
//! them, via [`DatabaseManager::run_migrations`]. This keeps the core free of
//! any chat/messaging assumptions so it can back non-social bridges too.

use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use diesel::prelude::*;
use diesel_async::SimpleAsyncConnection;
#[cfg(feature = "sqlite")]
use diesel_async::sync_connection_wrapper::SyncConnectionWrapper;
use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};
#[cfg(any(feature = "sqlite", test))]
use horme::GetConnection;
use horme::pool::AsyncDieselConnectionManager;
use horme::pool::deadpool::Pool;
use horme::{OptionalExtension, RunQueryDsl};

use crate::cache::{TokenClaim, TokenStore};
use crate::config::DatabaseConfig;
use crate::error::{BridgeError, Result};
use crate::replay_guard::{ReplayGuardStore, ReplayGuardVerdict};

/// Runtime journal, webhook replay keys and vendor tokens for both SQL backends.
pub const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations");

/// Synchronous backend used for migrations and wrapped async execution.
#[cfg(feature = "sqlite")]
pub type DbConnection = diesel::SqliteConnection;
#[cfg(all(feature = "postgres", not(feature = "sqlite")))]
pub type DbConnection = diesel::PgConnection;

#[cfg(feature = "sqlite")]
type AsyncDbConnection = SyncConnectionWrapper<DbConnection>;
#[cfg(all(feature = "postgres", not(feature = "sqlite")))]
type AsyncDbConnection = diesel_async::AsyncPgConnection;
pub type DbPool = Pool<AsyncDbConnection>;
pub type DbConn = horme::Db<DbPool>;

/// Pool and executor for the SDK's synchronous persistence contracts.
pub struct DatabaseManager {
    pool: DbPool,
    runtime: &'static tokio::runtime::Runtime,
    #[cfg(all(feature = "postgres", not(feature = "sqlite")))]
    database_url: String,
}

static DATABASE_RUNTIME: OnceLock<std::io::Result<tokio::runtime::Runtime>> = OnceLock::new();

impl DatabaseManager {
    /// Build an async pool without leasing a connection.
    pub fn connect(cfg: &DatabaseConfig) -> Result<Self> {
        let runtime = DATABASE_RUNTIME
            .get_or_init(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_name("bridge-database")
                    .enable_all()
                    .build()
            })
            .as_ref()
            .map_err(|error| BridgeError::Database(error.to_string()))?;
        #[cfg(feature = "sqlite")]
        let url = {
            if cfg.url.contains("://") && !cfg.url.starts_with("sqlite://") {
                return Err(BridgeError::Config(
                    "expected a SQLite database path or sqlite:// URL".into(),
                ));
            }
            tracing::info!("database backend: SQLite");
            cfg.url
                .strip_prefix("sqlite://")
                .unwrap_or(&cfg.url)
                .to_owned()
        };
        #[cfg(all(feature = "postgres", not(feature = "sqlite")))]
        let url = {
            if !cfg.url.starts_with("postgres://") && !cfg.url.starts_with("postgresql://") {
                return Err(BridgeError::Config("expected a PostgreSQL URL".into()));
            }
            tracing::info!("database backend: PostgreSQL");
            cfg.url.clone()
        };
        let manager = AsyncDieselConnectionManager::<AsyncDbConnection>::new(url.clone());
        let budget = Duration::from_secs(5);
        let pool = Pool::builder(manager)
            .max_size(cfg.pool_size as usize)
            .wait_timeout(Some(budget))
            .create_timeout(Some(budget))
            .recycle_timeout(Some(budget))
            .runtime(deadpool::Runtime::Tokio1)
            .post_create(horme::pool::deadpool::Hook::async_fn(|conn: &mut AsyncDbConnection, _| Box::pin(async move {
                #[cfg(feature = "sqlite")]
                let sql = "PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;";
                #[cfg(all(feature = "postgres", not(feature = "sqlite")))]
                let sql = "SET statement_timeout = '30s'; SET lock_timeout = '5s'; SET idle_in_transaction_session_timeout = '60s';";
                conn.batch_execute(sql).await.map_err(|error| {
                    horme::pool::deadpool::HookError::Backend(diesel_async::pooled_connection::PoolError::QueryError(error))
                })?;
                Ok(())
            })))
            .build()
            .map_err(|error| BridgeError::Database(error.to_string()))?;
        Ok(Self {
            pool,
            runtime,
            #[cfg(all(feature = "postgres", not(feature = "sqlite")))]
            database_url: url,
        })
    }

    /// Each buffered query leases independently from this handle.
    pub fn queries(&self) -> DbConn {
        horme::Db::new(self.pool.clone())
    }

    /// Drive a synchronous persistence operation without nesting Tokio runtimes.
    /// Async bridge callers already dispatch these contracts via `run_blocking`.
    pub fn block_on<F: Future + Send>(&self, future: F) -> F::Output
    where
        F::Output: Send,
    {
        if crate::blocking::in_blocking_task() {
            self.runtime.block_on(future)
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                return tokio::task::block_in_place(|| self.runtime.block_on(future));
            }
            // Only synchronous hosts nested in a current-thread executor need isolation.
            std::thread::scope(|scope| {
                scope
                    .spawn(|| self.runtime.block_on(future))
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
        } else {
            self.runtime.block_on(future)
        }
    }

    /// Apply the caller's migrations on a deliberately scoped physical lease.
    pub fn run_migrations(&self, migrations: EmbeddedMigrations) -> Result<()> {
        #[cfg(feature = "sqlite")]
        {
            self.block_on(async {
                let mut db = self.queries();
                let mut lease = db.get_mut_conn().await?;
                lease
                    .spawn_blocking(move |connection| {
                        connection
                            .run_pending_migrations(migrations)
                            .map(|_| ())
                            .map_err(diesel::result::Error::QueryBuilderError)
                    })
                    .await?;
                Ok(())
            })
        }
        #[cfg(all(feature = "postgres", not(feature = "sqlite")))]
        {
            // libpq supports TCP options the async driver may reject on Windows.
            let url = bounded_postgres_url(&self.database_url)?;
            self.block_on(async {
                tokio::task::spawn_blocking(move || {
                    use diesel::Connection;
                    let mut connection = diesel::PgConnection::establish(&url)
                        .map_err(|error| BridgeError::Database(error.to_string()))?;
                    connection
                        .run_pending_migrations(migrations)
                        .map(|_| ())
                        .map_err(|error| BridgeError::Database(error.to_string()))
                })
                .await
                .map_err(|error| BridgeError::Database(error.to_string()))?
            })
        }
    }

    pub async fn cleanup_expired_runtime_rows(&self) -> Result<usize> {
        let mut db = self.queries();
        let now = now_ts();
        db.transaction(async |conn| {
            let mut deleted = diesel::delete(schema::webhook_replay_guard::table.filter(
                schema::webhook_replay_guard::expires_at.le(diesel::dsl::sql::<
                    diesel::sql_types::BigInt,
                >(delivery::CLOCK)),
            ))
            .execute(conn)
            .await?;
            deleted += diesel::delete(
                schema::token_cache::table
                    .filter(schema::token_cache::expires_at.le(now))
                    .filter(schema::token_cache::refresh_until.le(now))
                    .filter(schema::token_cache::retry_at.le(now)),
            )
            .execute(conn)
            .await?;
            deleted += diesel::delete(
                schema::vendor_cooldowns::table
                    .filter(schema::vendor_cooldowns::until_ms.le(now.saturating_mul(1000))),
            )
            .execute(conn)
            .await?;
            Ok::<_, horme::Error>(deleted)
        })
        .await
        .map_err(Into::into)
    }
}

#[cfg(all(test, feature = "postgres", not(feature = "sqlite")))]
mod wait_bound_tests {
    use super::*;

    #[test]
    fn postgres_sessions_bound_lock_wait_and_preserve_pool_capacity() {
        let database_url =
            std::env::var("BRIDGES_TEST_DATABASE_URL").expect("isolated test database required");
        let db = DatabaseManager::connect(&DatabaseConfig {
            url: database_url,
            pool_size: 2,
        })
        .unwrap();
        db.block_on(async {
        let mut first_db = db.queries();
        let mut second_db = db.queries();
        let mut first = first_db.get_mut_conn().await.unwrap();
        let mut second = second_db.get_mut_conn().await.unwrap();
        let bounded: bool = diesel::select(diesel::dsl::sql::<diesel::sql_types::Bool>(
            "current_setting('statement_timeout')::interval = interval '30 seconds' AND current_setting('lock_timeout')::interval = interval '5 seconds'",
        ))
        .get_result(&mut *second).await
        .unwrap();
        assert!(bounded);
        first
            .batch_execute("BEGIN; SELECT pg_advisory_xact_lock(876543210);")
            .await
            .unwrap();
        let start = std::time::Instant::now();
        let result = second.batch_execute("SELECT pg_advisory_xact_lock(876543210)").await;
        first.batch_execute("ROLLBACK").await.unwrap();
        assert!(result.is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(7));
        drop(second);
        assert!(second_db.get_mut_conn().await.is_ok());
        });
    }
}

#[cfg(all(feature = "postgres", not(feature = "sqlite")))]
fn bounded_postgres_url(raw: &str) -> Result<String> {
    let mut url = url::Url::parse(raw)
        .map_err(|_| BridgeError::Config("PostgreSQL database URL is invalid".into()))?;
    let pairs: Vec<_> = url
        .query_pairs()
        .filter(|(key, _)| {
            !matches!(
                key.as_ref(),
                "connect_timeout"
                    | "keepalives"
                    | "keepalives_idle"
                    | "keepalives_interval"
                    | "keepalives_count"
                    | "tcp_user_timeout"
            )
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    url.set_query(None);
    url.query_pairs_mut().extend_pairs(pairs).extend_pairs([
        ("connect_timeout", "5"),
        ("keepalives", "1"),
        ("keepalives_idle", "5"),
        ("keepalives_interval", "1"),
        ("keepalives_count", "3"),
        ("tcp_user_timeout", "5000"),
    ]);
    Ok(url.into())
}

mod schema {
    diesel::table! {
        /// Public-webhook replay guard window (bridge contract G-4): one row per
        /// accepted replay key, TTL-cleaned via `expires_at`.
        webhook_replay_guard (replay_key) {
            replay_key -> Text,
            lease_owner -> Nullable<Text>,
            expires_at -> BigInt,
        }
    }

    diesel::table! {
        vendor_cooldowns (bucket) {
            bucket -> Text,
            until_ms -> BigInt,
        }
    }
    diesel::table! {
        /// Vendor OAuth access-token cache, shared across replicas so
        /// "fetching a new token invalidates the old one" platforms (WeChat)
        /// stay consistent under horizontal scaling.
        token_cache (cache_key) {
            cache_key -> Text,
            token_value -> Text,
            refresh_owner -> Nullable<Text>,
            refresh_until -> BigInt,
            retry_at -> BigInt,
            expires_at -> BigInt,
        }
    }
}

fn now_ts() -> i64 {
    arkret_canonical::Timestamp::now().as_second()
}

/// Diesel-backed [`ReplayGuardStore`]: persists webhook replay keys so the
/// bounded replay/dedupe guard (bridge contract G-4) survives restarts and is
/// shared across horizontally scaled replicas.
pub struct DbReplayGuardStore {
    db: Arc<DatabaseManager>,
}

impl DbReplayGuardStore {
    /// Build the store. The `webhook_replay_guard` table is created by the
    /// runtime migrations, which [`crate::run_bridge`] applies at startup (via
    /// [`crate::DbAuthoringStore::new`]); standalone hosts and tests must run
    /// [`MIGRATIONS`] themselves.
    pub fn new(db: Arc<DatabaseManager>) -> Self {
        Self { db }
    }
}

mod delivery;
pub use delivery::{DeliveryClaim, DeliveryLease};

impl ReplayGuardStore for DbReplayGuardStore {
    fn contains(&self, key: &str) -> Result<bool> {
        self.db.block_on(async {
            use schema::webhook_replay_guard::dsl;

            let mut conn = self.db.queries();
            let seen = dsl::webhook_replay_guard
                .filter(dsl::replay_key.eq(key))
                .filter(dsl::lease_owner.is_null())
                .filter(
                    dsl::expires_at.gt(diesel::dsl::sql::<diesel::sql_types::BigInt>(
                        delivery::CLOCK,
                    )),
                )
                .select(dsl::replay_key)
                .first::<String>(&mut conn)
                .await
                .optional()?;
            Ok(seen.is_some())
        })
    }

    fn check_and_record(&self, key: &str, ttl_secs: i64) -> Result<ReplayGuardVerdict> {
        self.db.block_on(async {
            use schema::webhook_replay_guard::dsl;

            let mut conn = self.db.queries();
            let now = || diesel::dsl::sql::<diesel::sql_types::BigInt>(delivery::CLOCK);
            let expires_at = || now() + ttl_secs;
            let claim = diesel::insert_into(dsl::webhook_replay_guard)
                .values((dsl::replay_key.eq(key), dsl::expires_at.eq(expires_at())))
                .on_conflict(dsl::replay_key)
                .do_update()
                .set((
                    dsl::expires_at.eq(expires_at()),
                    dsl::lease_owner.eq(None::<String>),
                ));
            let changed =
                diesel::query_dsl::methods::FilterDsl::filter(claim, dsl::expires_at.le(now()))
                    .execute(&mut conn)
                    .await?;
            Ok(if changed == 1 {
                ReplayGuardVerdict::Fresh
            } else {
                ReplayGuardVerdict::Replay
            })
        })
    }
}

/// Diesel-backed [`TokenStore`]: persists vendor access tokens so replicas of
/// the same bridge share one token (required by "new token invalidates the old
/// one" vendors such as WeChat) and a restart does not force a refetch.
pub struct DbTokenStore {
    db: Arc<DatabaseManager>,
}

impl DbTokenStore {
    /// Build the store. The `token_cache` table is created by the runtime
    /// migrations, which [`crate::run_bridge`] applies at startup (via
    /// [`crate::DbAuthoringStore::new`]); standalone hosts and tests must run
    /// [`MIGRATIONS`] themselves.
    pub fn new(db: Arc<DatabaseManager>) -> Self {
        Self { db }
    }
}

mod vendor;

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn sqlite_refuses_foreign_urls_before_opening_a_file() {
        let cfg = DatabaseConfig {
            url: "postgres://user:password@host/db".into(),
            pool_size: 1,
        };
        assert!(matches!(
            DatabaseManager::connect(&cfg),
            Err(BridgeError::Config(_))
        ));
    }

    #[tokio::test]
    async fn synchronous_contract_uses_the_blocking_pool_thread() {
        let db = memory_db();
        crate::run_blocking(move || {
            let owner = std::thread::current().id();
            assert_eq!(owner, db.block_on(async { std::thread::current().id() }));
            Ok(())
        })
        .await
        .unwrap();
    }

    #[test]
    fn query_handles_release_a_single_connection_and_transaction_rolls_back() {
        let db = memory_db();
        db.block_on(async {
            let mut first = db.queries();
            let mut second = db.queries();
            diesel::sql_query("CREATE TABLE lease_probe (id INTEGER PRIMARY KEY)")
                .execute(&mut first)
                .await
                .unwrap();
            diesel::sql_query("INSERT INTO lease_probe VALUES (1)")
                .execute(&mut second)
                .await
                .unwrap();
            let result = first
                .transaction(async |conn| {
                    diesel::sql_query("INSERT INTO lease_probe VALUES (2)")
                        .execute(conn)
                        .await?;
                    Err::<(), _>(horme::Error::Query(
                        diesel::result::Error::RollbackTransaction,
                    ))
                })
                .await;
            assert!(result.is_err());
            let count: i64 = diesel::select(diesel::dsl::sql::<diesel::sql_types::BigInt>(
                "(SELECT COUNT(*) FROM lease_probe)",
            ))
            .get_result(&mut second)
            .await
            .unwrap();
            assert_eq!(count, 1);
        });
    }

    fn memory_db() -> Arc<DatabaseManager> {
        Arc::new(
            DatabaseManager::connect(&DatabaseConfig {
                url: "sqlite://:memory:".to_owned(),
                pool_size: 1,
            })
            .unwrap(),
        )
    }

    #[test]
    fn db_replay_guard_rejects_duplicate_and_expires() {
        let db = memory_db();
        db.run_migrations(MIGRATIONS).unwrap();
        let store = DbReplayGuardStore::new(db);
        assert!(!store.contains("k1").unwrap());
        assert_eq!(
            store.check_and_record("k1", 600).unwrap(),
            ReplayGuardVerdict::Fresh
        );
        assert!(store.contains("k1").unwrap());
        assert_eq!(
            store.check_and_record("k1", 600).unwrap(),
            ReplayGuardVerdict::Replay
        );
        // An already-expired row is purged on the next probe.
        assert_eq!(
            store.check_and_record("k2", -1).unwrap(),
            ReplayGuardVerdict::Fresh
        );
        assert!(!store.contains("k2").unwrap());
        assert_eq!(
            store.check_and_record("k2", 600).unwrap(),
            ReplayGuardVerdict::Fresh
        );
    }

    #[test]
    fn db_token_refresh_has_one_owner_and_a_shared_result() {
        let db = memory_db();
        db.run_migrations(MIGRATIONS).unwrap();
        let first = DbTokenStore::new(db.clone());
        let second = DbTokenStore::new(db);
        let TokenClaim::Refresh(owner) = first.claim("wechat").unwrap() else {
            panic!("expected lease")
        };
        assert!(matches!(second.claim("wechat").unwrap(), TokenClaim::Busy));
        first
            .finish("wechat", &owner, Some("token"), now_ts() + 100, 0)
            .unwrap();
        assert!(
            matches!(second.claim("wechat").unwrap(),TokenClaim::Fresh(value) if value=="token")
        );
    }
}
