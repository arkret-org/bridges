//! Utilities for isolating synchronous persistence work from async executors.

use crate::error::{BridgeError, Result};

tokio::task_local! { static BLOCKING_TASK: (); }

#[cfg(feature = "db")]
pub(crate) fn in_blocking_task() -> bool {
    BLOCKING_TASK.try_with(|_| ()).is_ok()
}

pub async fn run_blocking<T, F>(operation: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(move || BLOCKING_TASK.sync_scope((), operation))
        .await
        .map_err(|err| BridgeError::Runtime(format!("blocking task join failed: {err}")))?
}
