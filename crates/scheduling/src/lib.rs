//! Ordering and vendor backpressure without a database, HTTP host or identity store.
use std::time::Duration;

use tokio::time::Instant;

pub mod backoff;
pub mod queue;

/// Shared across all workers using one vendor credential.
#[derive(Default)]
pub struct VendorCooldown {
    cooldown: parking_lot::Mutex<Option<(Instant, Duration)>>,
}

impl VendorCooldown {
    pub fn remaining(&self) -> Duration {
        self.cooldown
            .lock()
            .as_ref()
            .map_or(Duration::ZERO, |(since, delay)| {
                delay.saturating_sub(since.elapsed())
            })
    }

    pub fn defer(&self, delay: Duration) {
        let mut pending = self.cooldown.lock();
        if pending
            .as_ref()
            .is_none_or(|(since, prior)| prior.saturating_sub(since.elapsed()) < delay)
        {
            *pending = Some((Instant::now(), delay));
        }
    }

    pub async fn wait(&self) {
        loop {
            let remaining = self.remaining();
            if remaining.is_zero() {
                return;
            }
            // Bound each timer, never the vendor's requested minimum.
            tokio::time::sleep(remaining.min(Duration::from_secs(3600))).await;
        }
    }
}
