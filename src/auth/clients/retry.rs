//! One mutable retry counter shared by nested fetch and payment attempts.

use super::response::words;
use crate::Result;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub(super) struct RetryBudget(Arc<Mutex<Option<u32>>>);

impl RetryBudget {
    pub(super) fn new(counter: Option<u32>) -> Self {
        Self(Arc::new(Mutex::new(counter)))
    }

    pub(super) fn enter(&self) -> Result<()> {
        let mut counter = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(counter) = &mut *counter {
            *counter = counter
                .checked_sub(1)
                .ok_or_else(|| words("Request failed after maximum number of retries."))?;
        }
        Ok(())
    }

    /// Whether the counter is set and has no attempt left, so the next
    /// [`Self::enter`] refuses.
    pub(super) fn spent(&self) -> bool {
        matches!(
            *self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            Some(0)
        )
    }

    pub(super) fn initialize(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert(3);
    }
}
