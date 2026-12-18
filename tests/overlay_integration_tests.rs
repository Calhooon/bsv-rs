//! Overlay module integration tests.
//!
//! Tests full overlay workflows including lookup resolution, topic broadcasting,
//! host reputation tracking, transaction history traversal, and admin token handling.
//!
//! **Historical note:** the admin-token assertions in this file were written
//! against the legacy 4-field unsigned token, which the 5-field signed
//! [`create_signed_overlay_admin_token`] that matches @bsv/sdk 1.10.1
//! replaced. Since
//! #544 the decode refuses the legacy token as the reference's does, so they
//! build their tokens with the signed writer; parity assertions live in
//! `overlay_admin_token_ts_parity_tests.rs`.
//!
//! [`create_signed_overlay_admin_token`]: bsv_rs::overlay::create_signed_overlay_admin_token
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
#![cfg(feature = "overlay")]

use bsv_rs::overlay::{
    create_signed_overlay_admin_token, decode_overlay_admin_token, is_overlay_admin_token,
    is_ship_token, is_slap_token, AdmittanceInstructions, HostReputationTracker, LookupAnswer,
    LookupQuestion, LookupResolver, LookupResolverConfig, NetworkPreset, OutputListItem, Protocol,
    ReputationConfig, ReputationStorage, RequireAck, Steak, SyncHistorian, TaggedBEEF,
    TopicBroadcaster, TopicBroadcasterConfig,
};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

#[path = "support/pushdrop_lock_position_537.rs"]
mod lock_position;

// =================
// Network Preset Tests
// =================

#[test]
fn test_network_preset_slap_trackers() {
    // Mainnet has multiple trackers
    let mainnet_trackers = NetworkPreset::Mainnet.slap_trackers();
    assert!(mainnet_trackers.len() >= 3);
    for tracker in &mainnet_trackers {
        assert!(tracker.starts_with("https://"));
    }

    // Testnet has at least one tracker
    let testnet_trackers = NetworkPreset::Testnet.slap_trackers();
    assert_ne!(testnet_trackers, <[&str; 0]>::default());
    for tracker in &testnet_trackers {
        assert!(tracker.starts_with("https://"));
    }

    // Local uses HTTP
    let local_trackers = NetworkPreset::Local.slap_trackers();
    assert_eq!(local_trackers.len(), 1);
    assert!(local_trackers[0].starts_with("http://localhost"));
}

#[test]
fn test_network_preset_allow_http() {
    assert!(!NetworkPreset::Mainnet.allow_http());
    assert!(!NetworkPreset::Testnet.allow_http());
    assert!(NetworkPreset::Local.allow_http());
}

#[test]
fn test_network_preset_default_is_mainnet() {
    let preset: NetworkPreset = NetworkPreset::default();
    assert_eq!(preset, NetworkPreset::Mainnet);
}

// =================
// Protocol Tests
// =================

#[test]
fn test_protocol_parsing_case_insensitive() {
    assert_eq!(Protocol::parse("SHIP"), Some(Protocol::Ship));
    assert_eq!(Protocol::parse("ship"), Some(Protocol::Ship));
    assert_eq!(Protocol::parse("Ship"), Some(Protocol::Ship));
    assert_eq!(Protocol::parse("SLAP"), Some(Protocol::Slap));
    assert_eq!(Protocol::parse("slap"), Some(Protocol::Slap));
    assert_eq!(Protocol::parse("Slap"), Some(Protocol::Slap));
    assert_eq!(Protocol::parse("unknown"), None);
    assert_eq!(Protocol::parse(""), None);
}

#[test]
fn test_protocol_str_roundtrip() {
    let ship = Protocol::Ship;
    let slap = Protocol::Slap;

    assert_eq!(Protocol::parse(ship.as_str()), Some(Protocol::Ship));
    assert_eq!(Protocol::parse(slap.as_str()), Some(Protocol::Slap));
}

#[test]
fn test_protocol_display() {
    assert_eq!(format!("{}", Protocol::Ship), "SHIP");
    assert_eq!(format!("{}", Protocol::Slap), "SLAP");
}

// =================
// LookupQuestion Tests
// =================

#[test]
fn test_lookup_question_creation() {
    let query = serde_json::json!({
        "txid": "abc123",
        "outputIndex": 0
    });
    let question = LookupQuestion::new("ls_myservice", query.clone());

    assert_eq!(question.service, "ls_myservice");
    assert_eq!(question.query, query);
}

#[test]
fn test_lookup_question_from_string() {
    let question = LookupQuestion::new(String::from("ls_test"), serde_json::json!({}));
    assert_eq!(question.service, "ls_test");
}

// =================
// LookupAnswer Tests
// =================

#[test]
fn test_lookup_answer_output_list() {
    let outputs = vec![OutputListItem::new(vec![1, 2, 3, 4], 0).with_context(vec![0xAB])];

    let answer = LookupAnswer::OutputList { outputs };

    assert_eq!(
        answer.answer_type(),
        bsv_rs::overlay::LookupAnswerType::OutputList
    );

    if let LookupAnswer::OutputList { outputs: out } = answer {
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].beef, vec![1, 2, 3, 4]);
        assert_eq!(out[0].output_index, 0);
        assert_eq!(out[0].context, Some(vec![0xAB]));
    } else {
        panic!("Expected OutputList variant");
    }
}

#[test]
fn test_lookup_answer_freeform() {
    let result = serde_json::json!({
        "key": "value",
        "nested": {"a": 1}
    });

    let answer = LookupAnswer::Freeform { result };

    assert_eq!(
        answer.answer_type(),
        bsv_rs::overlay::LookupAnswerType::Freeform
    );

    if let LookupAnswer::Freeform { result: r } = answer {
        assert_eq!(r["key"], "value");
        assert_eq!(r["nested"]["a"], 1);
    } else {
        panic!("Expected Freeform variant");
    }
}

#[test]
fn test_lookup_answer_empty_output_list() {
    let answer = LookupAnswer::empty_output_list();
    if let LookupAnswer::OutputList { outputs } = answer {
        assert!(outputs.is_empty());
    } else {
        panic!("Expected empty OutputList");
    }
}

// =================
// TaggedBEEF Tests
// =================

#[test]
fn test_tagged_beef_creation() {
    let beef = vec![0x01, 0x00, 0xBE, 0xEF];
    let topics = vec!["tm_topic1".to_string(), "tm_topic2".to_string()];

    let tagged = TaggedBEEF::new(beef.clone(), topics.clone());

    assert_eq!(tagged.beef, beef);
    assert_eq!(tagged.topics, topics);
    assert!(tagged.off_chain_values.is_none());
}

#[test]
fn test_tagged_beef_with_off_chain_values() {
    let beef = vec![0x01, 0x00, 0xBE, 0xEF];
    let topics = vec!["tm_topic1".to_string()];
    let off_chain = vec![0xFF, 0xFE, 0xFD];

    let tagged = TaggedBEEF::with_off_chain_values(beef.clone(), topics.clone(), off_chain.clone());

    assert_eq!(tagged.beef, beef);
    assert_eq!(tagged.topics, topics);
    assert_eq!(tagged.off_chain_values, Some(off_chain));
}

// =================
// AdmittanceInstructions Tests
// =================

#[test]
fn test_admittance_instructions_empty() {
    let instructions = AdmittanceInstructions::default();

    assert_eq!(instructions.outputs_to_admit, <[u32; 0]>::default());
    assert_eq!(instructions.coins_to_retain, <[u32; 0]>::default());
    assert!(instructions.coins_removed.is_none());
    assert!(!instructions.has_activity());
}

#[test]
fn test_admittance_instructions_with_activity() {
    // With admits
    let instructions = AdmittanceInstructions {
        outputs_to_admit: vec![0, 1],
        coins_to_retain: vec![],
        coins_removed: None,
    };
    assert!(instructions.has_activity());

    // With retains only
    let instructions = AdmittanceInstructions {
        outputs_to_admit: vec![],
        coins_to_retain: vec![2],
        coins_removed: None,
    };
    assert!(instructions.has_activity());

    // With removals only
    let instructions = AdmittanceInstructions {
        outputs_to_admit: vec![],
        coins_to_retain: vec![],
        coins_removed: Some(vec![3]),
    };
    assert!(instructions.has_activity());

    // Empty removals vector still counts as no activity
    let instructions = AdmittanceInstructions {
        outputs_to_admit: vec![],
        coins_to_retain: vec![],
        coins_removed: Some(vec![]),
    };
    assert!(!instructions.has_activity());
}

// =================
// Steak (Acknowledgment Map) Tests
// =================

#[test]
fn test_steak_creation() {
    let mut steak: Steak = Steak::default();

    steak.insert(
        "tm_topic1".to_string(),
        AdmittanceInstructions {
            outputs_to_admit: vec![0],
            coins_to_retain: vec![],
            coins_removed: None,
        },
    );

    steak.insert(
        "tm_topic2".to_string(),
        AdmittanceInstructions {
            outputs_to_admit: vec![],
            coins_to_retain: vec![1],
            coins_removed: None,
        },
    );

    assert_eq!(steak.len(), 2);
    assert!(steak.get("tm_topic1").unwrap().has_activity());
    assert!(steak.get("tm_topic2").unwrap().has_activity());
}

// =================
// TopicBroadcaster Configuration Tests
// =================

#[test]
fn test_topic_broadcaster_valid_topics() {
    let result = TopicBroadcaster::new(
        vec!["tm_topic_one".to_string(), "tm_topic_two".to_string()],
        TopicBroadcasterConfig::default(),
    );
    assert!(result.is_ok());
    // A digit is a canonical topic name since #1077 (the head's
    // `OverlayNames.ts:16`); refused from #815 until then (the pin's `:171`).
    let result = TopicBroadcaster::new(
        vec!["tm_topic1".to_string()],
        TopicBroadcasterConfig::default(),
    );
    assert!(result.is_ok());
    // An upper-case letter is still none.
    let result = TopicBroadcaster::new(
        vec!["tm_Topic1".to_string()],
        TopicBroadcasterConfig::default(),
    );
    assert!(result.is_err());
}

#[test]
fn test_topic_broadcaster_invalid_topic_prefix() {
    let result = TopicBroadcaster::new(
        vec!["invalid_topic".to_string()],
        TopicBroadcasterConfig::default(),
    );
    match result {
        Err(e) => assert_eq!(
            e.to_string(),
            "overlay error: Broadcast topics must contain unique canonical tm_ topic names."
        ),
        Ok(_) => panic!("Expected error for invalid topic prefix"),
    }
}

#[test]
fn test_topic_broadcaster_empty_topics() {
    let result = TopicBroadcaster::new(vec![], TopicBroadcasterConfig::default());
    match result {
        Err(e) => assert_eq!(
            e.to_string(),
            "overlay error: Broadcast topics must be a bounded array of canonical topic names."
        ),
        Ok(_) => panic!("Expected error for empty topics"),
    }
}

#[test]
fn test_topic_broadcaster_mixed_valid_invalid() {
    let result = TopicBroadcaster::new(
        vec!["tm_valid".to_string(), "bad_topic".to_string()],
        TopicBroadcasterConfig::default(),
    );
    assert!(result.is_err());
}

#[test]
fn test_topic_broadcaster_config_defaults() {
    let config = TopicBroadcasterConfig::default();

    assert_eq!(config.network_preset, NetworkPreset::Mainnet);
    assert!(config.facilitator.is_none());
    assert!(config.resolver.is_none());
    assert!(matches!(
        config.require_ack_from_all_hosts,
        RequireAck::None
    ));
    assert!(matches!(config.require_ack_from_any_host, RequireAck::All));
    assert!(config.require_ack_from_specific_hosts.is_empty());
}

// =================
// RequireAck Tests
// =================

#[test]
fn test_require_ack_variants() {
    // Test each variant
    let none: RequireAck = RequireAck::None;
    let any: RequireAck = RequireAck::Any;
    let all: RequireAck = RequireAck::All;
    let some: RequireAck = RequireAck::Some(vec!["tm_specific".to_string()]);

    // Ensure they're distinct
    assert!(matches!(none, RequireAck::None));
    assert!(matches!(any, RequireAck::Any));
    assert!(matches!(all, RequireAck::All));
    if let RequireAck::Some(topics) = some {
        assert_eq!(topics, vec!["tm_specific"]);
    } else {
        panic!("Expected Some variant");
    }
}

#[test]
fn test_require_ack_default_is_none() {
    let default: RequireAck = RequireAck::default();
    assert!(matches!(default, RequireAck::None));
}

// =================
// LookupResolver Configuration Tests
// =================

#[test]
fn test_lookup_resolver_default_config() {
    let config = LookupResolverConfig::default();

    assert_eq!(config.network_preset, NetworkPreset::Mainnet);
    assert!(config.facilitator.is_none());
    assert!(config.slap_trackers.is_none());
    assert!(config.host_overrides.is_none());
    assert!(config.additional_hosts.is_none());
    assert!(config.hosts_cache_ttl_ms > 0);
    assert!(config.hosts_cache_max_entries > 0);
}

#[test]
fn test_lookup_resolver_config_custom_values() {
    let config = LookupResolverConfig::default()
        .with_network_preset(NetworkPreset::Testnet)
        .with_hosts_cache_ttl_ms(60_000)
        .with_hosts_cache_max_entries(64)
        .with_tx_memo_ttl_ms(120_000)
        .with_tx_memo_max_entries(2048);

    assert_eq!(config.network_preset, NetworkPreset::Testnet);
    assert_eq!(config.hosts_cache_ttl_ms, 60_000);
    assert_eq!(config.hosts_cache_max_entries, 64);
    assert_eq!(config.tx_memo_ttl_ms, 120_000);
    assert_eq!(config.tx_memo_max_entries, 2048);
}

#[test]
fn test_lookup_resolver_config_with_host_overrides() {
    let mut overrides = std::collections::HashMap::<String, Vec<String>>::new();
    overrides.insert(
        "ls_myservice".to_string(),
        vec!["https://custom.host.com".to_string()],
    );

    let config = LookupResolverConfig::default().with_host_overrides(Some(overrides.clone()));

    let host_overrides = config.host_overrides.unwrap();
    assert!(host_overrides.contains_key("ls_myservice"));
}

#[test]
fn test_lookup_resolver_config_with_additional_hosts() {
    let mut additional = std::collections::HashMap::<String, Vec<String>>::new();
    additional.insert(
        "ls_myservice".to_string(),
        vec!["https://extra.host.com".to_string()],
    );

    let config = LookupResolverConfig::default().with_additional_hosts(Some(additional.clone()));

    assert!(config.additional_hosts.is_some());
}

// =================
// HostReputationTracker Tests
// =================

#[test]
fn test_host_reputation_tracker_basic() {
    let tracker = HostReputationTracker::new();

    // Record success
    tracker.record_success("https://host1.com", 100);

    let entry = tracker.snapshot("https://host1.com").unwrap();
    assert_eq!(entry.total_successes, 1);
    assert_eq!(entry.total_failures, 0);
    assert_eq!(entry.consecutive_failures, 0);
    assert!(entry.avg_latency_ms.is_some());
}

#[test]
fn test_host_reputation_tracker_failure() {
    let tracker = HostReputationTracker::new();

    // Record failures
    tracker.record_failure("https://host1.com", Some("Connection timeout"));

    let entry1 = tracker.snapshot("https://host1.com").unwrap();
    assert_eq!(entry1.total_failures, 1);
    assert_eq!(entry1.consecutive_failures, 1);
    assert_eq!(entry1.last_error, Some("Connection timeout".to_string()));

    tracker.record_failure("https://host1.com", None);

    let entry2 = tracker.snapshot("https://host1.com").unwrap();
    assert_eq!(entry2.total_failures, 2);
    assert_eq!(entry2.consecutive_failures, 2);
    // last_error is overwritten on each failure - None overwrites the previous error
    assert_eq!(entry2.last_error, None);
}

#[test]
fn test_host_reputation_tracker_success_resets_consecutive_failures() {
    let tracker = HostReputationTracker::new();

    // Record failures then success
    tracker.record_failure("https://host1.com", Some("Error"));
    tracker.record_failure("https://host1.com", Some("Error"));
    let entry1 = tracker.snapshot("https://host1.com").unwrap();
    assert_eq!(entry1.consecutive_failures, 2);

    tracker.record_success("https://host1.com", 50);
    let entry2 = tracker.snapshot("https://host1.com").unwrap();
    assert_eq!(entry2.consecutive_failures, 0);
    assert_eq!(entry2.total_failures, 2); // Total stays
    assert_eq!(entry2.total_successes, 1);
}

#[test]
fn test_host_reputation_tracker_ranking() {
    let tracker = HostReputationTracker::new();

    // Host 1: Good latency
    tracker.record_success("https://fast-host.com", 50);
    tracker.record_success("https://fast-host.com", 60);

    // Host 2: Slow latency
    tracker.record_success("https://slow-host.com", 500);
    tracker.record_success("https://slow-host.com", 600);

    // Host 3: Failures
    tracker.record_failure("https://failing-host.com", Some("Error"));
    tracker.record_failure("https://failing-host.com", Some("Error"));
    tracker.record_failure("https://failing-host.com", Some("Error"));

    let hosts = vec![
        "https://fast-host.com".to_string(),
        "https://slow-host.com".to_string(),
        "https://failing-host.com".to_string(),
    ];

    let ranked = tracker.rank_hosts(&hosts);

    // Fast host should be ranked first (lowest score)
    assert_eq!(ranked[0].entry.host, "https://fast-host.com");
    // Failing host should be ranked last (highest score due to failures)
    assert_eq!(ranked[2].entry.host, "https://failing-host.com");
}

#[test]
fn test_host_reputation_tracker_config() {
    let config = ReputationConfig::default()
        .with_latency_smoothing(0.5)
        .with_grace_failures(3)
        .with_backoff_base_ms(2000)
        .with_backoff_max_ms(120_000)
        .with_default_latency_ms(2000.0)
        .with_failure_penalty_ms(500.0)
        .with_success_bonus_ms(50.0);

    let tracker = HostReputationTracker::with_config(config);

    // First success sets avg_latency_ms directly to the measured value
    tracker.record_success("https://host.com", 100);
    let entry1 = tracker.snapshot("https://host.com").unwrap();
    assert!((entry1.avg_latency_ms.unwrap() - 100.0).abs() < 0.1);

    // Second success uses EMA with smoothing factor
    tracker.record_success("https://host.com", 200);
    let entry2 = tracker.snapshot("https://host.com").unwrap();

    // With 0.5 smoothing:
    // new_avg = old_avg * (1 - 0.5) + new_latency * 0.5
    // = 100 * 0.5 + 200 * 0.5 = 150
    let expected_latency = 100.0 * 0.5 + 200.0 * 0.5;
    assert!((entry2.avg_latency_ms.unwrap() - expected_latency).abs() < 0.1);
}

#[test]
fn test_host_reputation_tracker_reset() {
    let tracker = HostReputationTracker::new();

    tracker.record_success("https://host1.com", 100);
    tracker.record_failure("https://host2.com", None);

    assert!(tracker.snapshot("https://host1.com").is_some());
    assert!(tracker.snapshot("https://host2.com").is_some());

    tracker.reset();

    assert!(tracker.snapshot("https://host1.com").is_none());
    assert!(tracker.snapshot("https://host2.com").is_none());
}

// =================
// HostReputationTracker Storage Tests
// =================

struct MockStorage {
    data: Arc<RwLock<HashMap<String, String>>>,
}

impl MockStorage {
    fn new() -> Self {
        Self {
            data: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

impl ReputationStorage for MockStorage {
    fn get(&self, key: &str) -> Option<String> {
        self.data.read().unwrap().get(key).cloned()
    }

    fn set(&self, key: &str, value: &str) {
        self.data
            .write()
            .unwrap()
            .insert(key.to_string(), value.to_string());
    }

    fn remove(&self, key: &str) {
        self.data.write().unwrap().remove(key);
    }
}

#[test]
fn test_host_reputation_tracker_with_storage() {
    let storage = MockStorage::new();
    let tracker = HostReputationTracker::with_storage(Box::new(storage));

    assert!(tracker.has_storage());

    // Record data
    tracker.record_success("https://host.com", 100);

    // Data should be persisted
    tracker.flush();
}

#[test]
fn test_host_reputation_tracker_json_export_import() {
    let tracker = HostReputationTracker::new();

    tracker.record_success("https://host1.com", 100);
    tracker.record_failure("https://host2.com", Some("Error"));

    // Export to JSON
    let json = tracker.to_json();
    assert_ne!(json, "");
    assert!(json.contains("https://host1.com"));
    assert!(json.contains("https://host2.com"));

    // Import into new tracker
    let tracker2 = HostReputationTracker::new();
    assert!(tracker2.from_json(&json));

    // Verify data was imported
    let entry1 = tracker2.snapshot("https://host1.com").unwrap();
    assert_eq!(entry1.total_successes, 1);

    let entry2 = tracker2.snapshot("https://host2.com").unwrap();
    assert_eq!(entry2.total_failures, 1);
}

#[test]
fn test_host_reputation_tracker_json_import_invalid() {
    let tracker = HostReputationTracker::new();

    // Invalid JSON should return false
    assert!(!tracker.from_json("not valid json"));
    assert!(!tracker.from_json("{invalid}"));
}

// =================
// SyncHistorian Tests
// =================

fn create_test_transaction(id_modifier: u8, source: Option<Transaction>) -> Transaction {
    let mut tx = Transaction::new();

    // Add an output
    tx.outputs_mut().push(TransactionOutput::new(
        1000 + u64::from(id_modifier),
        LockingScript::from_asm("OP_TRUE").unwrap(),
    ));

    // Add input with source transaction if provided
    if let Some(source_tx) = source {
        let mut input = TransactionInput::new(source_tx.txid(), 0);
        input.source_transaction = Some(Box::new(source_tx));
        tx.inputs_mut().push(input);
    }

    tx
}

#[test]
fn test_sync_historian_single_transaction() {
    let tx = create_test_transaction(1, None);

    let historian = SyncHistorian::<String, ()>::new(|tx, output_idx, _ctx| {
        Some(format!("{}:{}", tx.id(), output_idx))
    });

    let history = historian.build_history(&tx, None);

    assert_eq!(history.len(), 1);
    assert!(history[0].contains(":0"));
}

#[test]
fn test_sync_historian_chain_traversal() {
    // Create chain: tx1 <- tx2 <- tx3
    let tx1 = create_test_transaction(1, None);
    let tx2 = create_test_transaction(2, Some(tx1.clone()));
    let tx3 = create_test_transaction(3, Some(tx2.clone()));

    let historian =
        SyncHistorian::<String, ()>::new(|tx, _output_idx, _ctx| Some(tx.id()[..8].to_string()));

    let history = historian.build_history(&tx3, None);

    // History should be in chronological order (oldest first)
    assert_eq!(history.len(), 3);
    assert_eq!(history[0], tx1.id()[..8]);
    assert_eq!(history[1], tx2.id()[..8]);
    assert_eq!(history[2], tx3.id()[..8]);
}

#[test]
fn test_sync_historian_filtering() {
    let tx = create_test_transaction(1, None);

    // Only return values for outputs with value > 1500
    let historian = SyncHistorian::<u64, ()>::new(|tx, output_idx, _ctx| {
        let output = tx.outputs().get(output_idx as usize)?;
        let satoshis = output.satoshis?;
        if satoshis > 1500 {
            Some(satoshis)
        } else {
            None
        }
    });

    let history = historian.build_history(&tx, None);

    // tx has output with 1001 satoshis, should be filtered
    assert_eq!(history, <[u64; 0]>::default());
}

#[test]
fn test_sync_historian_with_context() {
    let tx = create_test_transaction(1, None);

    let historian = SyncHistorian::<String, String>::new(|_tx, _output_idx, ctx| {
        ctx.map(|c| format!("context: {c}"))
    });

    // With context
    let history_with_ctx = historian.build_history(&tx, Some(&"test_ctx".to_string()));
    assert_eq!(history_with_ctx.len(), 1);
    assert_eq!(history_with_ctx[0], "context: test_ctx");

    // Without context
    let history_without_ctx = historian.build_history(&tx, None);
    assert_eq!(history_without_ctx, <[std::string::String; 0]>::default());
}

#[test]
fn test_sync_historian_cycle_prevention() {
    let tx = create_test_transaction(1, None);

    // Create a historian that would process each output twice
    let historian = SyncHistorian::<u32, ()>::new(|_tx, output_idx, _ctx| Some(output_idx));

    // Even if we call build_history multiple times, cycles are prevented
    let history = historian.build_history(&tx, None);
    assert_eq!(history.len(), 1);
}

#[test]
fn test_sync_historian_with_debug() {
    let tx = create_test_transaction(1, None);

    let historian = SyncHistorian::<u32, ()>::new(|_tx, output_idx, _ctx| Some(output_idx))
        .with_debug(true)
        .with_version("v2");

    let history = historian.build_history(&tx, None);
    assert_eq!(history.len(), 1);
}

// =================
// Admin Token Tests
// =================

#[test]
fn test_create_and_decode_ship_token() {
    let private_key = PrivateKey::random();
    let public_key = private_key.public_key();

    let script = create_signed_overlay_admin_token(
        &private_key,
        Protocol::Ship,
        "https://myoverlay.example.com",
        "tm_my_topic",
    );

    let decoded = decode_overlay_admin_token(&script).unwrap();

    assert_eq!(decoded.protocol, Protocol::Ship);
    assert_eq!(
        decoded.identity_key.to_compressed(),
        public_key.to_compressed()
    );
    assert_eq!(decoded.domain, "https://myoverlay.example.com");
    assert_eq!(decoded.topic_or_service, "tm_my_topic");
}

#[test]
fn test_create_and_decode_slap_token() {
    let private_key = PrivateKey::random();

    let script = create_signed_overlay_admin_token(
        &private_key,
        Protocol::Slap,
        "https://lookup.example.com",
        "ls_my_service",
    );

    let decoded = decode_overlay_admin_token(&script).unwrap();

    assert_eq!(decoded.protocol, Protocol::Slap);
    assert_eq!(decoded.domain, "https://lookup.example.com");
    assert_eq!(decoded.topic_or_service, "ls_my_service");
}

#[test]
fn test_is_ship_token() {
    let private_key = PrivateKey::random();

    let ship_script = create_signed_overlay_admin_token(
        &private_key,
        Protocol::Ship,
        "https://example.com",
        "tm_test",
    );

    let slap_script = create_signed_overlay_admin_token(
        &private_key,
        Protocol::Slap,
        "https://example.com",
        "ls_test",
    );

    assert!(is_ship_token(&ship_script));
    assert!(!is_ship_token(&slap_script));
}

#[test]
fn test_is_slap_token() {
    let private_key = PrivateKey::random();

    let ship_script = create_signed_overlay_admin_token(
        &private_key,
        Protocol::Ship,
        "https://example.com",
        "tm_test",
    );

    let slap_script = create_signed_overlay_admin_token(
        &private_key,
        Protocol::Slap,
        "https://example.com",
        "ls_test",
    );

    assert!(is_slap_token(&slap_script));
    assert!(!is_slap_token(&ship_script));
}

#[test]
fn test_is_overlay_admin_token() {
    let private_key = PrivateKey::random();

    let admin_script = create_signed_overlay_admin_token(
        &private_key,
        Protocol::Ship,
        "https://example.com",
        "tm_test",
    );

    assert!(is_overlay_admin_token(&admin_script));

    // Empty script is not admin token
    let empty_script = LockingScript::new();
    assert!(!is_overlay_admin_token(&empty_script));
}

#[test]
fn test_admin_token_identity_key_hex() {
    let private_key = PrivateKey::random();
    let public_key = private_key.public_key();

    let script = create_signed_overlay_admin_token(
        &private_key,
        Protocol::Ship,
        "https://example.com",
        "tm_test",
    );

    let decoded = decode_overlay_admin_token(&script).unwrap();
    let hex = decoded.identity_key_hex();

    // Should be 66 hex characters (33 bytes compressed pubkey)
    assert_eq!(hex.len(), 66);

    // Should match original key
    assert_eq!(hex, bsv_rs::primitives::to_hex(&public_key.to_compressed()));
}

#[test]
fn test_decode_invalid_admin_token() {
    // Empty script
    let empty = LockingScript::new();
    assert!(decode_overlay_admin_token(&empty).is_err());

    // P2PKH script is not an admin token
    let p2pkh = LockingScript::from_hex("76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac");
    if let Ok(script) = p2pkh {
        assert!(decode_overlay_admin_token(&script).is_err());
    }
}

// =================
// HostResponse Tests
// =================

#[test]
fn test_host_response_success() {
    let mut steak: Steak = Steak::default();
    steak.insert(
        "tm_test".to_string(),
        AdmittanceInstructions {
            outputs_to_admit: vec![0],
            coins_to_retain: vec![],
            coins_removed: None,
        },
    );

    let response = bsv_rs::overlay::HostResponse::success("https://host.com".to_string(), steak);

    assert!(response.success);
    assert_eq!(response.host, "https://host.com");
    assert!(response.steak.is_some());
    assert!(response.error.is_none());
}

#[test]
fn test_host_response_failure() {
    let response = bsv_rs::overlay::HostResponse::failure(
        "https://host.com".to_string(),
        "Connection refused".to_string(),
    );

    assert!(!response.success);
    assert_eq!(response.host, "https://host.com");
    assert!(response.steak.is_none());
    assert_eq!(response.error, Some("Connection refused".to_string()));
}

// =================
// ServiceMetadata Tests
// =================

#[test]
fn test_service_metadata_default() {
    let metadata = bsv_rs::overlay::ServiceMetadata::default();

    assert_eq!(metadata.name, "");
    assert!(metadata.description.is_none());
    assert!(metadata.icon_url.is_none());
    assert!(metadata.version.is_none());
    assert!(metadata.info_url.is_none());
}

#[test]
fn test_service_metadata_creation() {
    let metadata = bsv_rs::overlay::ServiceMetadata {
        name: "My Service".to_string(),
        description: Some("A test service".to_string()),
        icon_url: Some("https://example.com/icon.png".to_string()),
        version: Some("1.0.0".to_string()),
        info_url: Some("https://example.com/docs".to_string()),
    };

    assert_eq!(metadata.name, "My Service");
    assert_eq!(metadata.description, Some("A test service".to_string()));
}

// =================
// JSON Serialization Tests
// =================

#[test]
fn test_lookup_question_json_roundtrip() {
    let question = LookupQuestion::new("ls_test", serde_json::json!({"key": "value"}));

    let json = serde_json::to_string(&question).unwrap();
    let decoded: LookupQuestion = serde_json::from_str(&json).unwrap();

    assert_eq!(decoded.service, question.service);
    assert_eq!(decoded.query, question.query);
}

#[test]
fn test_tagged_beef_json_roundtrip() {
    let tagged = TaggedBEEF::with_off_chain_values(
        vec![1, 2, 3],
        vec!["tm_test".to_string()],
        vec![4, 5, 6],
    );

    let json = serde_json::to_string(&tagged).unwrap();
    let decoded: TaggedBEEF = serde_json::from_str(&json).unwrap();

    assert_eq!(decoded.beef, tagged.beef);
    assert_eq!(decoded.topics, tagged.topics);
    assert_eq!(decoded.off_chain_values, tagged.off_chain_values);
}

#[test]
fn test_admittance_instructions_json_roundtrip() {
    let instructions = AdmittanceInstructions {
        outputs_to_admit: vec![0, 1],
        coins_to_retain: vec![2],
        coins_removed: Some(vec![3, 4]),
    };

    let json = serde_json::to_string(&instructions).unwrap();
    let decoded: AdmittanceInstructions = serde_json::from_str(&json).unwrap();

    assert_eq!(decoded.outputs_to_admit, instructions.outputs_to_admit);
    assert_eq!(decoded.coins_to_retain, instructions.coins_to_retain);
    assert_eq!(decoded.coins_removed, instructions.coins_removed);
}

#[test]
fn test_protocol_json_roundtrip() {
    let ship = Protocol::Ship;
    let slap = Protocol::Slap;

    let ship_json = serde_json::to_string(&ship).unwrap();
    let slap_json = serde_json::to_string(&slap).unwrap();

    assert_eq!(ship_json, "\"SHIP\"");
    assert_eq!(slap_json, "\"SLAP\"");

    let decoded_ship: Protocol = serde_json::from_str(&ship_json).unwrap();
    let decoded_slap: Protocol = serde_json::from_str(&slap_json).unwrap();

    assert_eq!(decoded_ship, Protocol::Ship);
    assert_eq!(decoded_slap, Protocol::Slap);
}

// =================
// Constants Tests
// =================

#[test]
fn test_overlay_constants() {
    // Verify constants have reasonable values (using const blocks for compile-time checks)
    const _: () = assert!(bsv_rs::overlay::MAX_TRACKER_WAIT_TIME_MS > 0);
    const _: () = assert!(bsv_rs::overlay::MAX_SHIP_QUERY_TIMEOUT_MS > 0);
    const _: () = assert!(bsv_rs::overlay::DEFAULT_HOSTS_CACHE_TTL_MS > 0);
    const _: () = assert!(bsv_rs::overlay::DEFAULT_HOSTS_CACHE_MAX_ENTRIES > 0);
    const _: () = assert!(bsv_rs::overlay::DEFAULT_TX_MEMO_TTL_MS > 0);
    const _: () = assert!(bsv_rs::overlay::DEFAULT_TX_MEMO_MAX_ENTRIES > 0);

    // TX memo TTL should be longer than hosts cache TTL
    const _: () = assert!(
        bsv_rs::overlay::DEFAULT_TX_MEMO_TTL_MS >= bsv_rs::overlay::DEFAULT_HOSTS_CACHE_TTL_MS
    );
}

// =================
// Type Alias Tests
// =================

#[test]
fn test_ship_broadcaster_alias() {
    // SHIPBroadcaster and SHIPCast are aliases for TopicBroadcaster
    let result = bsv_rs::overlay::SHIPBroadcaster::new(
        vec!["tm_test".to_string()],
        TopicBroadcasterConfig::default(),
    );
    assert!(result.is_ok());

    let result = bsv_rs::overlay::SHIPCast::new(
        vec!["tm_test".to_string()],
        TopicBroadcasterConfig::default(),
    );
    assert!(result.is_ok());
}

// =================
// Global Reputation Tracker Tests
// =================

#[test]
fn test_global_reputation_tracker() {
    // Get the global singleton
    let tracker1 = bsv_rs::overlay::get_overlay_host_reputation_tracker();
    let tracker2 = bsv_rs::overlay::get_overlay_host_reputation_tracker();

    // Should be the same instance (test by modifying and reading)
    let unique_host = format!("https://test-{}.example.com", rand::random());
    tracker1.record_success(&unique_host, 100);

    // Should see the change through the other reference
    let entry = tracker2.snapshot(&unique_host);
    assert!(entry.is_some());
    assert_eq!(entry.unwrap().total_successes, 1);
}

// =================
// LookupResolver::find_competent_hosts Tests
// =================

/// A tracker answering its scripted answer and recording each question;
/// a URL outside the script refused in words of its own. Nothing dialled.
struct ScriptedTracker {
    script: HashMap<String, LookupAnswer>,
    asked: Mutex<Vec<(String, String, serde_json::Value)>>,
}

#[async_trait::async_trait]
impl bsv_rs::overlay::OverlayLookupFacilitator for ScriptedTracker {
    async fn lookup(
        &self,
        url: &str,
        question: &LookupQuestion,
        _timeout_ms: Option<u64>,
    ) -> bsv_rs::Result<LookupAnswer> {
        self.asked.lock().unwrap().push((
            url.to_string(),
            question.service.clone(),
            question.query.clone(),
        ));
        self.script
            .get(url)
            .cloned()
            .ok_or_else(|| bsv_rs::Error::OverlayError(format!("unscripted: {url}")))
    }
}

/// `find_competent_hosts` is public and answers the hosts its trackers
/// name: until #815 this test built `LookupResolver::default()`, reached
/// the four Mainnet trackers under `http` and passed on `Ok` or `Err`
/// (rule 4). Here one scripted tracker names one host, signed by this
/// crate's writer, and the answer is asserted exactly, as
/// `tests/lookup_discovery_779.rs` does. The signature matches the Go
/// SDK's `FindCompetentHosts(ctx, service string) ([]string, error)`.
#[tokio::test]
async fn test_find_competent_hosts_public_api() {
    const TRACKER: &str = "https://tracker.public-api-815.invalid";
    const HOST: &str = "https://host.public-api-815.invalid";
    let advertisement = lock_position::output_of(create_signed_overlay_admin_token(
        &PrivateKey::random(),
        Protocol::Slap,
        HOST,
        "ls_test_service",
    ));
    let facilitator = Arc::new(ScriptedTracker {
        script: HashMap::from([(
            TRACKER.to_string(),
            LookupAnswer::OutputList {
                outputs: vec![advertisement],
            },
        )]),
        asked: Mutex::new(vec![]),
    });
    let resolver = LookupResolver::new(
        LookupResolverConfig::default()
            .with_facilitator(Some(facilitator.clone()))
            .with_slap_trackers(Some(vec![TRACKER.to_string()])),
    )
    .expect("a resolver");
    let hosts: Vec<String> = resolver
        .find_competent_hosts("ls_test_service")
        .await
        .unwrap();
    assert_eq!(hosts, [HOST]);
    assert_eq!(
        *facilitator.asked.lock().unwrap(),
        [(
            TRACKER.to_string(),
            "ls_slap".to_string(),
            serde_json::json!({ "service": "ls_test_service" })
        )]
    );
}

#[tokio::test]
async fn test_find_competent_hosts_with_custom_config() {
    // Verify find_competent_hosts works with custom LookupResolverConfig
    let config = LookupResolverConfig::default()
        .with_network_preset(NetworkPreset::Testnet)
        .with_slap_trackers(Some(
            vec!["https://nonexistent-tracker.invalid".to_string()],
        ));
    let resolver = LookupResolver::new(config).expect("a resolver");
    let result = resolver.find_competent_hosts("ls_custom_service").await;

    // With a non-existent tracker, the query will fail or return empty
    if let Ok(hosts) = result {
        // Tracker unreachable means no hosts discovered
        assert_eq!(hosts, <[std::string::String; 0]>::default());
    } else {
        // Also acceptable - tracker query failed
    }
}

// Random number for unique test data
mod rand {
    use std::time::{SystemTime, UNIX_EPOCH};

    pub(crate) fn random() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
    }
}
