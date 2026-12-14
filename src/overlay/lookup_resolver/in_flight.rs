//! The discovery leader's in-flight registration guard (bsv-rs#1669).

use super::InFlightResult;
use crate::primitives::SeededHashMap;
use std::sync::Mutex;
use tokio::sync::watch;

/// A discovery leader's registration in `hosts_in_flight`, which removes the
/// service's entry when the leader's future ends: on the normal path after the
/// result has been broadcast, and on an unwind (a cancelled future) during
/// `Drop`. Without this a leader whose future was dropped mid-discovery left
/// its sender in the map, and every later caller for that service subscribed to
/// a sender that would never send and never close, so its discovery waited for
/// the resolver's lifetime (bsv-rs#1669).
///
/// The removal is same-channel checked, so a successor leader's registration is
/// never removed, as the reference removes an in-flight discovery only while
/// the map still holds that same one (`ts-stack@4d0ea63c8`
/// `LookupResolver.ts:2003-2004`: `if (this.hostsInFlight.get(key) !==
/// discovery) return; this.hostsInFlight.delete(key)`, abandoned when its last
/// subscriber releases, `:1645-1646`). JavaScript cannot drop a pending promise
/// mid-await, so the reference has no exact twin of the cancel path; this is the
/// Rust cancellation-safe form of the same intent, in the module's own guard
/// style (the SHIP broadcaster's in-flight discovery holds a `futures` mutex
/// guard across its fetch, `src/overlay/topic_broadcaster/cache.rs`).
pub(super) struct InFlightLead<'a> {
    in_flight: &'a Mutex<SeededHashMap<String, watch::Sender<InFlightResult>>>,
    service: String,
    tx: watch::Sender<InFlightResult>,
}

impl<'a> InFlightLead<'a> {
    /// Hold the registration the caller has just inserted under the map lock.
    /// The caller inserts (while it still holds the lock for the coalescing
    /// double-check); this only records what to remove, and never locks here,
    /// so it cannot deadlock against the caller's held guard.
    pub(super) fn holding(
        in_flight: &'a Mutex<SeededHashMap<String, watch::Sender<InFlightResult>>>,
        service: &str,
        tx: watch::Sender<InFlightResult>,
    ) -> Self {
        Self {
            in_flight,
            service: service.to_string(),
            tx,
        }
    }
}

impl Drop for InFlightLead<'_> {
    fn drop(&mut self) {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if in_flight
            .get(&self.service)
            .is_some_and(|registered| registered.same_channel(&self.tx))
        {
            in_flight.remove(&self.service);
        }
    }
}
