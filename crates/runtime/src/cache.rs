//! A shared, persistent OAuth access-token cache with a vendor-provided,
//! per-fetch TTL.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::Result;
use crate::run_blocking;

/// One atomic decision by the backing store. Only the lease owner may refresh.
pub enum TokenClaim {
    Fresh(String),
    Busy,
    Refresh(String),
}

pub trait TokenStore: Send + Sync + 'static {
    fn claim(&self, key: &str) -> Result<TokenClaim>;
    /// Compare the lease owner and expiry before publishing. No token means
    /// the provider refused the refresh, optionally with a retry deadline.
    fn finish(
        &self,
        key: &str,
        owner: &str,
        token: Option<&str>,
        expires_at: i64,
        retry_at: i64,
    ) -> Result<()>;
}

/// A store-backed access-token cache with a server-provided, per-fetch TTL.
///
/// App bridges (Feishu/WeChat/DingTalk/Teams/Google Chat) obtain an OAuth-style
/// access token that is valid for a vendor-defined window (typically ~7200s).
/// The freshest token is read from the shared [`TokenStore`] on each use and
/// only re-fetched once it is within [`refresh_skew`](Self::with_skew) of
/// expiry, so every replica observes the token most recently fetched by any
/// replica.
///
/// Serialize refreshes for this cache. Replicas share the backing store.
pub struct TokenCache {
    refresh_lock: tokio::sync::Mutex<()>,
    store: Arc<dyn TokenStore>,
    /// The store key this cache reads/writes (unique per bridge + purpose,
    /// e.g. `wechat_access_token`).
    cache_key: String,
    /// How early before the reported expiry to consider the token stale.
    refresh_skew: Duration,
}

impl TokenCache {
    /// Create a cache over `store` under `cache_key` with the default 60s
    /// refresh skew.
    pub fn new(store: Arc<dyn TokenStore>, cache_key: impl Into<String>) -> Self {
        Self::with_skew(store, cache_key, Duration::from_secs(60))
    }

    pub fn with_skew(
        store: Arc<dyn TokenStore>,
        cache_key: impl Into<String>,
        refresh_skew: Duration,
    ) -> Self {
        Self {
            store,
            refresh_lock: tokio::sync::Mutex::new(()),
            cache_key: cache_key.into(),
            refresh_skew,
        }
    }

    /// Storage errors stop refresh. In particular, never issue an uncoordinated
    /// replacement token that could invalidate another replica's credential.
    pub async fn get_or_try_refresh<F, Fut>(&self, refresh: F) -> Result<String>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(String, Duration)>>,
    {
        let _guard = self.refresh_lock.lock().await;
        let skew = self.refresh_skew.as_secs().min(i64::MAX as u64) as i64;
        let owner = loop {
            let store = self.store.clone();
            let key = self.cache_key.clone();
            match run_blocking(move || store.claim(&key)).await? {
                TokenClaim::Fresh(token) => return Ok(token),
                TokenClaim::Busy => tokio::time::sleep(Duration::from_millis(250)).await,
                TokenClaim::Refresh(id) => break id,
            }
        };
        let now = unix_now();
        // The provider deadline is shorter than the persisted lease. If this
        // future is cancelled, leave the lease intact for crash recovery.
        let result = tokio::time::timeout(Duration::from_secs(40), refresh())
            .await
            .map_err(|_| crate::BridgeError::NotSent("vendor token request timed out".into()))?;
        let store = self.store.clone();
        let key = self.cache_key.clone();
        match result {
            Ok((value, ttl)) if !value.is_empty() && ttl.as_secs() > 0 => {
                let life = ttl.as_secs().min(i64::MAX as u64) as i64;
                let expiry = now.saturating_add(life - skew.min(life / 5));
                run_blocking(move || {
                    store.finish(&key, &owner, Some(&value), expiry, 0)?;
                    Ok(value)
                })
                .await
            }
            failure => {
                let error = failure.err().unwrap_or(crate::BridgeError::Authentication);
                let delay = match &error {
                    crate::BridgeError::RateLimited(Some(wait)) => {
                        wait.as_secs().min((i64::MAX - 1) as u64) as i64 + 1
                    }
                    _ => 1,
                };
                run_blocking(move || {
                    store.finish(&key, &owner, None, 0, unix_now().saturating_add(delay))
                })
                .await?;
                Err(error)
            }
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}
