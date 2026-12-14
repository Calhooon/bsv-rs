//! The lookup resolver's in-flight discovery registration is freed on the
//! leader's drop by a guard, never by a statement after the awaited discovery
//! (bsv-rs#1669).
//!
//! A leader registers a `watch::Sender` in `hosts_in_flight` before it awaits
//! the discovery, and the entry must be removed when the leader's future ends,
//! the cancelled case included: a future dropped mid-discovery skips any
//! statement after the await, which left the sender in the map so every later
//! caller for that service waited on a result that never arrived. The machine:
//! the registration is an RAII guard (`InFlightLead`, `lookup_resolver/in_flight.rs`)
//! whose `Drop` removes the entry (same-channel checked), and the map is a plain
//! `Mutex` so that removal can run on drop. This file pins that shape at the
//! string level; no network.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;

const RESOLVER: &str = "src/overlay/lookup_resolver.rs";
const GUARD: &str = "src/overlay/lookup_resolver/in_flight.rs";

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The body of the `impl Drop for InFlightLead` block: from its header to the
/// next closing brace at column 0.
fn drop_body(src: &str) -> String {
    let start = src
        .find("impl Drop for InFlightLead")
        .expect("InFlightLead has a Drop impl");
    let rest = &src[start..];
    let end = rest.find("\n}\n").expect("the Drop impl closes") + start;
    src[start..end].to_owned()
}

#[test]
fn the_in_flight_map_is_a_plain_mutex_so_removal_can_run_on_drop_1669() {
    let src = read(RESOLVER);
    assert!(
        src.contains(
            "hosts_in_flight: Mutex<SeededHashMap<String, watch::Sender<InFlightResult>>>"
        ),
        "hosts_in_flight must be a plain `Mutex` so the guard's Drop can remove the entry; a \
         tokio async lock would force a statement after the await, which a cancel skips (#1669)"
    );
    assert!(
        !src.contains("hosts_in_flight.read(") && !src.contains("hosts_in_flight.write("),
        "the in-flight map must be reached only through the sync `.lock()`, never an async \
         `.read()`/`.write()` that would reintroduce a removal after the await (#1669)"
    );
}

#[test]
fn the_registration_is_an_raii_guard_removing_same_channel_1669() {
    let guard = read(GUARD);
    assert!(
        guard.contains("struct InFlightLead"),
        "the in-flight registration must be owned by the `InFlightLead` guard (#1669)"
    );
    assert!(
        guard.contains("impl Drop for InFlightLead"),
        "the `InFlightLead` guard must free its registration in `Drop` (#1669)"
    );
    let body = drop_body(&guard);
    assert!(
        body.contains("same_channel"),
        "the guard's Drop must remove the entry only when the map still holds its own sender \
         (same-channel checked), as the reference removes an in-flight discovery only while the \
         map holds that same one (ts-stack@4d0ea63c8 LookupResolver.ts:2003-2004) (#1669)"
    );
    assert!(
        body.contains("remove(&self.service)"),
        "the guard's Drop must remove the service's own registration (#1669)"
    );
}

#[test]
fn the_only_in_flight_removal_is_the_guards_drop_1669() {
    let guard = read(GUARD);
    let resolver = read(RESOLVER);
    // The entry is removed only inside the guard's Drop, keyed by the guard's
    // own `service` field; no function body removes it by a statement after the
    // awaited discovery.
    assert_eq!(
        guard.matches("remove(&self.service)").count(),
        1,
        "the in-flight registration must be removed in exactly one place, the guard's Drop; a \
         second removal is the statement-after-await shape the guard replaces (#1669)"
    );
    assert!(
        !resolver.contains("in_flight.remove(service)")
            && !guard.contains("in_flight.remove(service)"),
        "the leader must not remove its registration by a statement after the discovery await; \
         that is skipped on a cancel and leaves the service wedged (#1669)"
    );
}

#[test]
fn the_reader_catches_a_statement_removal_regression_1669() {
    // A tree that reverts to an async lock and a statement removal must fail the
    // pins above.
    let reverted =
        "    hosts_in_flight: RwLock<SeededHashMap<String, watch::Sender<InFlightResult>>>,\n\
                    // ...\n        let mut in_flight = self.hosts_in_flight.write().await;\n\
                    in_flight.remove(service);\n";
    assert!(reverted.contains("hosts_in_flight.write("));
    assert!(reverted.contains("in_flight.remove(service)"));
    assert!(!reverted.contains("impl Drop for InFlightLead"));
}
