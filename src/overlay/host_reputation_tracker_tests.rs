//! The unit tests of `host_reputation_tracker.rs`: recording, backoff, ranking, the JSON form, persistence and the rank change events.
#![cfg(test)]

use super::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_record_success() {
        let tracker = HostReputationTracker::new();
        tracker.record_success("host1", 100);
        tracker.record_success("host1", 200);

        let entry = tracker.snapshot("host1").unwrap();
        assert_eq!(entry.total_successes, 2);
        assert_eq!(entry.consecutive_failures, 0);
        assert!(entry.avg_latency_ms.is_some());
    }

    #[test]
    fn test_record_failure() {
        let tracker = HostReputationTracker::new();
        tracker.record_failure("host1", Some("test error"));

        let entry = tracker.snapshot("host1").unwrap();
        assert_eq!(entry.total_failures, 1);
        assert_eq!(entry.consecutive_failures, 1);
        assert_eq!(entry.last_error, Some("test error".to_string()));
    }

    #[test]
    fn test_backoff_after_failures() {
        let tracker = HostReputationTracker::new();

        // Fail enough times to trigger backoff (grace = 2)
        for _ in 0..5 {
            tracker.record_failure("host1", Some("test error"));
        }

        let entry = tracker.snapshot("host1").unwrap();
        assert!(entry.backoff_until > now_ms());
    }

    #[test]
    fn test_success_resets_backoff() {
        let tracker = HostReputationTracker::new();

        // Trigger backoff
        for _ in 0..5 {
            tracker.record_failure("host1", None);
        }

        let entry = tracker.snapshot("host1").unwrap();
        assert!(entry.backoff_until > 0);

        // Success should reset
        tracker.record_success("host1", 100);

        let entry = tracker.snapshot("host1").unwrap();
        assert_eq!(entry.backoff_until, 0);
        assert_eq!(entry.consecutive_failures, 0);
    }

    #[test]
    fn test_rank_hosts() {
        let tracker = HostReputationTracker::new();

        // Good host
        tracker.record_success("good", 50);
        tracker.record_success("good", 60);

        // Bad host
        for _ in 0..5 {
            tracker.record_failure("bad", None);
        }

        // New host (no records)

        let hosts = vec!["good".to_string(), "bad".to_string(), "new".to_string()];
        let ranked = tracker.rank_hosts(&hosts);

        assert_eq!(ranked.len(), 3);
        assert_eq!(ranked[0].entry.host, "good");
    }

    #[test]
    fn test_rank_hosts_deduplicates() {
        let tracker = HostReputationTracker::new();

        let hosts = vec![
            "host1".to_string(),
            "host2".to_string(),
            "host1".to_string(), // Duplicate
        ];
        let ranked = tracker.rank_hosts(&hosts);

        assert_eq!(ranked.len(), 2);
    }

    #[test]
    fn test_rank_hosts_filters_empty() {
        let tracker = HostReputationTracker::new();

        let hosts = vec![
            "host1".to_string(),
            String::new(), // Empty
            "host2".to_string(),
        ];
        let ranked = tracker.rank_hosts(&hosts);

        assert_eq!(ranked.len(), 2);
    }

    #[test]
    fn test_latency_ema() {
        let tracker = HostReputationTracker::new();

        tracker.record_success("host1", 100);
        let entry = tracker.snapshot("host1").unwrap();
        assert_eq!(entry.avg_latency_ms, Some(100.0));

        // Second measurement should update EMA
        tracker.record_success("host1", 200);
        let entry = tracker.snapshot("host1").unwrap();

        // EMA = 0.75 * 100 + 0.25 * 200 = 125
        assert!((entry.avg_latency_ms.unwrap() - 125.0).abs() < 0.1);
    }

    #[test]
    fn test_reset() {
        let tracker = HostReputationTracker::new();
        tracker.record_success("host1", 100);

        assert!(tracker.snapshot("host1").is_some());

        tracker.reset();

        assert!(tracker.snapshot("host1").is_none());
    }

    #[test]
    fn test_immediate_backoff_on_dns_error() {
        let tracker = HostReputationTracker::new();

        // DNS error should trigger immediate backoff
        tracker.record_failure("host1", Some("ERR_NAME_NOT_RESOLVED"));

        let entry = tracker.snapshot("host1").unwrap();
        assert!(entry.backoff_until > now_ms());
    }

    #[test]
    fn test_global_tracker() {
        let tracker = get_overlay_host_reputation_tracker();
        tracker.record_success("global_test", 100);

        let same_tracker = get_overlay_host_reputation_tracker();
        let entry = same_tracker.snapshot("global_test");
        assert!(entry.is_some());
    }

    #[test]
    fn test_has_storage() {
        let tracker = HostReputationTracker::new();
        assert!(!tracker.has_storage());
    }

    #[test]
    fn test_to_json() {
        let tracker = HostReputationTracker::new();
        tracker.record_success("host1", 100);

        let json = tracker.to_json();
        assert!(json.contains("host1"));
        assert!(json.contains("totalSuccesses"));
    }

    #[test]
    fn test_from_json_valid() {
        let tracker = HostReputationTracker::new();
        tracker.record_success("original", 50);

        let json = r#"{"imported":{"host":"imported","totalSuccesses":10,"totalFailures":0,"consecutiveFailures":0,"avgLatencyMs":100.0,"lastLatencyMs":100,"backoffUntil":0,"lastUpdatedAt":0,"lastError":null}}"#;
        let result = tracker.from_json(json);

        assert!(result);
        assert!(tracker.snapshot("imported").is_some());
        // Original data should be replaced
        assert!(tracker.snapshot("original").is_none());
    }

    #[test]
    fn test_from_json_invalid() {
        let tracker = HostReputationTracker::new();
        tracker.record_success("original", 50);

        let result = tracker.from_json("invalid json");

        assert!(!result);
        // Original data should be preserved
        assert!(tracker.snapshot("original").is_some());
    }

    #[test]
    fn test_serialization_roundtrip() {
        let tracker = HostReputationTracker::new();
        tracker.record_success("host1", 100);
        tracker.record_success("host1", 150);
        tracker.record_failure("host2", Some("test error"));

        let json = tracker.to_json();

        let tracker2 = HostReputationTracker::new();
        tracker2.from_json(&json);

        let entry1 = tracker2.snapshot("host1").unwrap();
        assert_eq!(entry1.total_successes, 2);

        let entry2 = tracker2.snapshot("host2").unwrap();
        assert_eq!(entry2.total_failures, 1);
        assert_eq!(entry2.last_error, Some("test error".to_string()));
    }

    /// Mock storage for testing persistence
    struct MockStorage {
        data: std::sync::Mutex<SeededHashMap<String, String>>,
    }

    impl MockStorage {
        fn new() -> Self {
            Self {
                data: std::sync::Mutex::new(SeededHashMap::default()),
            }
        }
    }

    impl ReputationStorage for MockStorage {
        fn get(&self, key: &str) -> Option<String> {
            self.data
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(key)
                .cloned()
        }

        fn set(&self, key: &str, value: &str) {
            self.data
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_string());
        }

        fn remove(&self, key: &str) {
            self.data
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(key);
        }
    }

    #[test]
    fn test_storage_persistence() {
        let storage = Box::new(MockStorage::new());
        let tracker = HostReputationTracker::with_storage(storage);

        assert!(tracker.has_storage());

        tracker.record_success("host1", 100);

        // Check that data was saved
        let entry = tracker.snapshot("host1").unwrap();
        assert_eq!(entry.total_successes, 1);
    }

    #[test]
    fn with_storage_keeps_the_default_config_and_loads_the_store_1328() {
        let storage = MockStorage::new();
        let json = r#"{"kept":{"host":"kept","totalSuccesses":2,"totalFailures":0,"consecutiveFailures":0,"avgLatencyMs":50.0,"lastLatencyMs":50,"backoffUntil":0,"lastUpdatedAt":0,"lastError":null}}"#;
        storage.set(REPUTATION_STORAGE_KEY, json);
        let tracker = HostReputationTracker::with_storage(Box::new(storage));
        assert_eq!(
            format!("{:?}", tracker.config),
            format!("{:?}", ReputationConfig::default())
        );
        assert!(tracker.has_storage());
        assert_eq!(tracker.snapshot("kept").map(|e| e.total_successes), Some(2));
    }

    #[test]
    fn test_storage_load_on_create() {
        // Create storage with pre-existing data
        let storage = MockStorage::new();
        let json = r#"{"preexisting":{"host":"preexisting","totalSuccesses":5,"totalFailures":0,"consecutiveFailures":0,"avgLatencyMs":50.0,"lastLatencyMs":50,"backoffUntil":0,"lastUpdatedAt":0,"lastError":null}}"#;
        storage.set(REPUTATION_STORAGE_KEY, json);

        // Create tracker with storage - should load existing data
        let tracker = HostReputationTracker::with_storage(Box::new(storage));

        let entry = tracker.snapshot("preexisting").unwrap();
        assert_eq!(entry.total_successes, 5);
    }

    #[test]
    fn test_storage_reset_clears_data() {
        let storage = Box::new(MockStorage::new());
        let tracker = HostReputationTracker::with_storage(storage);

        tracker.record_success("host1", 100);
        assert!(tracker.snapshot("host1").is_some());

        tracker.reset();
        assert!(tracker.snapshot("host1").is_none());
    }

    #[tokio::test]
    async fn test_subscribe_receives_rank_change() {
        let tracker = HostReputationTracker::new();
        let mut rx = tracker.subscribe();

        // Record a success which should change the rank from default
        tracker.record_success("host1", 100);

        // We should receive the rank change event
        let event = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("timed out waiting for event")
            .expect("channel closed");

        assert_eq!(event.host, "host1");
        assert!(event.reason.contains("success"));
    }

    #[tokio::test]
    async fn test_multiple_subscribers_reputation() {
        let tracker = HostReputationTracker::new();
        let mut rx1 = tracker.subscribe();
        let mut rx2 = tracker.subscribe();

        // Record a failure which should change the rank
        tracker.record_failure("host1", Some("timeout"));

        let timeout = std::time::Duration::from_secs(1);

        // Both subscribers should receive the same event
        let event1 = tokio::time::timeout(timeout, rx1.recv())
            .await
            .expect("rx1 timed out")
            .expect("rx1 channel closed");

        let event2 = tokio::time::timeout(timeout, rx2.recv())
            .await
            .expect("rx2 timed out")
            .expect("rx2 channel closed");

        assert_eq!(event1.host, event2.host);
        assert_eq!(event1.host, "host1");
        assert!((event1.old_rank - event2.old_rank).abs() < f64::EPSILON);
        assert!((event1.new_rank - event2.new_rank).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn test_rank_change_event_fields() {
        let tracker = HostReputationTracker::new();
        let mut rx = tracker.subscribe();

        // First record a success to establish a baseline
        tracker.record_success("host1", 100);
        let event1 = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("timed out")
            .expect("channel closed");

        assert_eq!(event1.host, "host1");
        // For a brand new host, old_rank is the default latency score (1500ms)
        // and new_rank should be based on the recorded latency (100ms) minus success bonus
        assert!(
            event1.old_rank > event1.new_rank,
            "success should improve rank"
        );
        assert!(event1.reason.contains("success"));
        assert!(event1.reason.contains("100ms"));

        // Now record a failure and check fields
        tracker.record_failure("host1", Some("connection refused"));
        let event2 = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .expect("timed out")
            .expect("channel closed");

        assert_eq!(event2.host, "host1");
        assert!(
            event2.new_rank > event2.old_rank,
            "failure should worsen rank"
        );
        assert!(event2.reason.contains("failure"));
        assert!(event2.reason.contains("connection refused"));
    }

    #[tokio::test]
    async fn test_unsubscribe_reputation() {
        let tracker = HostReputationTracker::new();

        // Subscribe and then immediately drop the receiver
        let rx = tracker.subscribe();
        drop(rx);

        // Recording should still work fine without panicking
        tracker.record_success("host1", 100);
        tracker.record_failure("host2", Some("error"));

        // Verify data is still recorded
        let entry1 = tracker.snapshot("host1").unwrap();
        assert_eq!(entry1.total_successes, 1);
        let entry2 = tracker.snapshot("host2").unwrap();
        assert_eq!(entry2.total_failures, 1);

        // Subscribe again after drop - should only get new events
        let mut rx2 = tracker.subscribe();
        tracker.record_success("host3", 50);

        let event = tokio::time::timeout(std::time::Duration::from_secs(1), rx2.recv())
            .await
            .expect("timed out")
            .expect("channel closed");

        assert_eq!(event.host, "host3");
    }

    /// A success that leaves the score where it was emits nothing: at 100ms
    /// the third success reads 50 before and after (the bonus is held at
    /// half the latency), so a difference read where there is none is caught
    /// (#1736: the mutants `-` to `+` and `-` to `/` of `emit_rank_change`).
    #[test]
    fn an_unmoved_score_emits_no_rank_change_1736() {
        let tracker = HostReputationTracker::new();
        let mut rx = tracker.subscribe();

        tracker.record_success("host1", 100);
        tracker.record_success("host1", 100);
        let moved = rx.try_recv().expect("the first success moves the score");
        assert_eq!((moved.old_rank, moved.new_rank), (1500.0, 70.0));
        let moved = rx.try_recv().expect("the second success moves the score");
        assert_eq!((moved.old_rank, moved.new_rank), (70.0, 50.0));

        tracker.record_success("host1", 100);
        assert!(
            rx.try_recv().is_none(),
            "a score of 50 kept at 50 emits nothing"
        );
    }

    /// The bound is strict: two scores exactly `f64::EPSILON` apart emit
    /// nothing and two scores further apart emit one event (#1736: the
    /// mutant `>` to `>=` of `emit_rank_change`).
    #[test]
    fn a_move_of_exactly_epsilon_emits_nothing_and_a_wider_one_emits_1736() {
        let tracker = HostReputationTracker::new();
        let mut rx = tracker.subscribe();

        let one = 1.0_f64;
        tracker.emit_rank_change("host1".into(), one + f64::EPSILON, one, format_args!("at"));
        assert!(
            rx.try_recv().is_none(),
            "a move of exactly EPSILON emits nothing"
        );

        let wider = one + 2.0 * f64::EPSILON;
        tracker.emit_rank_change("host1".into(), wider, one, format_args!("past"));
        let event = rx.try_recv().expect("a move past EPSILON emits one event");
        assert_eq!((event.old_rank, event.new_rank), (wider, one));
        assert_eq!(event.reason, "past");
        assert!(rx.try_recv().is_none(), "one event, not two");
    }
}
