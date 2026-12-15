#![cfg(test)]

use super::*;

#[cfg(feature = "http")]
#[test]
fn test_parse_json_output_list() {
    let json = serde_json::json!({
        "type": "output-list",
        "outputs": [
            {
                "beef": [1, 2, 3, 4],
                "outputIndex": 0,
            }
        ]
    });

    let body = serde_json::to_vec(&json).unwrap();
    let answer = super::answer_body::read_json_answer(&body, 4096).unwrap();
    match answer {
        LookupAnswer::OutputList { outputs } => {
            assert_eq!(outputs.len(), 1);
            assert_eq!(outputs[0].beef, vec![1, 2, 3, 4]);
            assert_eq!(outputs[0].output_index, 0);
        }
        _ => panic!("Expected OutputList"),
    }
}

#[cfg(feature = "http")]
#[test]
fn test_parse_json_freeform() {
    let json = serde_json::json!({
        "type": "freeform",
        "result": {"key": "value"}
    });

    let body = serde_json::to_vec(&json).unwrap();
    let answer = super::answer_body::read_json_answer(&body, 4096).unwrap();
    match answer {
        LookupAnswer::Freeform { result } => {
            assert_eq!(result["key"], "value");
        }
        _ => panic!("Expected Freeform"),
    }
}

#[cfg(feature = "http")]
#[test]
fn test_parse_json_missing_type_is_malformed() {
    let json = serde_json::json!({
        "outputs": []
    });

    let body = serde_json::to_vec(&json).unwrap();
    let err = super::answer_body::read_json_answer(&body, 4096).unwrap_err();
    assert!(
        err.to_string().contains("Malformed lookup response"),
        "{err}"
    );
}

#[cfg(feature = "http")]
#[test]
fn test_varint_encode() {
    assert_eq!(varint_encode(0), vec![0]);
    assert_eq!(varint_encode(252), vec![252]);
    assert_eq!(varint_encode(253), vec![0xfd, 253, 0]);
    assert_eq!(varint_encode(0x1234), vec![0xfd, 0x34, 0x12]);
    assert_eq!(
        varint_encode(0x1234_5678),
        vec![0xfe, 0x78, 0x56, 0x34, 0x12]
    );
}

#[test]
fn test_https_lookup_facilitator_rejects_http() {
    let facilitator = HttpsOverlayLookupFacilitator::new(false);
    assert!(!facilitator.allow_http);
}

#[test]
fn test_https_lookup_facilitator_allows_http_when_configured() {
    let facilitator = HttpsOverlayLookupFacilitator::new(true);
    assert!(facilitator.allow_http);
}

// src/overlay/facilitators.rs: the secure-path literal check refuses a
// non-public IP literal and passes a public literal or a named host
// (bsv-rs#1244).
#[cfg(feature = "http")]
#[test]
fn the_literal_check_refuses_a_non_public_ip_literal() {
    for refused in [
        "https://10.0.0.1/",
        "https://127.0.0.1:8080/",
        "https://[::1]/",
    ] {
        let err = crate::public_address::refuse_non_public_literal(refused).expect_err(refused);
        assert!(
            err.to_string().contains("non-public address"),
            "{refused}: {err}"
        );
    }
    for passed in [
        "https://8.8.8.8/",
        "https://[2606:4700::1111]/",
        "https://overlay.example/",
    ] {
        assert!(
            crate::public_address::refuse_non_public_literal(passed).is_ok(),
            "{passed}"
        );
    }
}

// src/overlay/facilitators.rs: a lookup to a private IP-literal host is refused
// before any request on the secure default (no network).
#[cfg(feature = "http")]
#[tokio::test]
async fn the_lookup_secure_default_refuses_a_private_ip_literal_host() {
    let facilitator = HttpsOverlayLookupFacilitator::new(false);
    let question = LookupQuestion::new("ls_test", serde_json::json!({}));
    let err = facilitator
        .lookup("https://10.0.0.1/", &question, None)
        .await
        .expect_err("a private literal host is refused");
    assert!(err.to_string().contains("non-public address"), "{err}");
}

// src/overlay/facilitators.rs: a broadcast to a private IP-literal host is
// refused before any request on the secure default (no network).
#[cfg(feature = "http")]
#[tokio::test]
async fn the_broadcast_secure_default_refuses_a_private_ip_literal_host() {
    let facilitator = HttpsOverlayBroadcastFacilitator::new(false);
    let tagged_beef = TaggedBEEF::new(vec![0x01], vec!["tm_test".to_string()]);
    let err = facilitator
        .send("https://192.168.1.1/", &tagged_beef)
        .await
        .expect_err("a private literal host is refused");
    assert!(err.to_string().contains("non-public address"), "{err}");
}
