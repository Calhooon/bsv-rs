#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Fuzz Base58 decoding - should never panic
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = bsv_rs::primitives::from_base58(s);
        let _ = bsv_rs::primitives::from_base58_check(s);
        let _ = bsv_rs::primitives::from_hex(s);
        let _ = bsv_rs::primitives::from_base64(s);
    }

    // A WIF this crate's writer made of the input: its version and payload
    // reach the key reader past the checksum.
    if let Some((version, payload)) = data.split_first() {
        let wif = bsv_rs::primitives::to_base58_check(payload, &[*version]);
        if let Ok(key) = bsv_rs::primitives::PrivateKey::from_wif(&wif) {
            assert!(matches!(version, 0x80 | 0xef));
            assert!(payload.len() == 32 || (payload.len() == 33 && payload[32] == 1));
            assert_eq!(key.to_bytes().as_slice(), &payload[..32]);
        }
    }

    // Fuzz encoding roundtrips
    let encoded = bsv_rs::primitives::to_base58(data);
    if let Ok(decoded) = bsv_rs::primitives::from_base58(&encoded) {
        assert_eq!(decoded, data);
    }

    let hex = bsv_rs::primitives::to_hex(data);
    if let Ok(decoded) = bsv_rs::primitives::from_hex(&hex) {
        assert_eq!(decoded, data);
    }
});
