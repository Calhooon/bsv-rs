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

    let answer = parse_json_lookup_answer(json, 4096).unwrap();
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

    let answer = parse_json_lookup_answer(json, 4096).unwrap();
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

    let err = parse_json_lookup_answer(json, 4096).unwrap_err();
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
        varint_encode(0x12345678),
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
