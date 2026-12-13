#![no_main]
use libfuzzer_sys::fuzz_target;

#[path = "support/wire_bounds_473.rs"]
mod bounds_473;
#[path = "support/wire_results_487.rs"]
mod results_487;
mod support;

fuzz_target!(|data: &[u8]| {
    bounds_473::exercise(data);
    // The JSON intake must also return on malformed or null remittances (#393).
    let _ = serde_json::from_slice::<bsv_rs::wallet::InternalizeOutput>(data);
    // A review result's JSON reads back as it was written, its empty txid
    // text as `None` (#843).
    if let Ok(parsed) = serde_json::from_slice::<bsv_rs::wallet::ReviewActionResult>(data) {
        let text = serde_json::to_string(&parsed).expect("a review result writes");
        assert_eq!(
            serde_json::from_str::<bsv_rs::wallet::ReviewActionResult>(&text)
                .expect("it reads back"),
            parsed
        );
    }

    // Fuzz wire protocol deserialization - should never panic
    let mut reader = bsv_rs::wallet::wire::WireReader::new(data);

    // Try reading various types (each may fail gracefully)
    let _ = reader.read_var_int();

    let mut reader = bsv_rs::wallet::wire::WireReader::new(data);
    let _ = reader.read_string();

    let mut reader = bsv_rs::wallet::wire::WireReader::new(data);
    let _ = reader.read_optional_string();

    let mut reader = bsv_rs::wallet::wire::WireReader::new(data);
    let _ = reader.read_counterparty();

    let mut reader = bsv_rs::wallet::wire::WireReader::new(data);
    let _ = reader.read_protocol_id();

    let mut reader = bsv_rs::wallet::wire::WireReader::new(data);
    let _ = reader.read_optional_protocol_id();

    let mut reader = bsv_rs::wallet::wire::WireReader::new(data);
    let _ = reader.read_string_map();

    let mut reader = bsv_rs::wallet::wire::WireReader::new(data);
    let _ = reader.read_optional_string_map();

    let mut reader = bsv_rs::wallet::wire::WireReader::new(data);
    let _ = reader.read_bytes(data.len().min(1024));

    // Encoded counterparties must be validated before their encoding is lost.
    if let Ok(encoded) = std::str::from_utf8(data) {
        let _ = bsv_rs::wallet::Counterparty::from_hex(encoded);
    }
});
