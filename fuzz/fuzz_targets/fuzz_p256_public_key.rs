#![no_main]
//! The P-256 public key reader: `P256PublicKey::from_bytes` on any bytes.
//! Never panics; an accepted key is 33 or 65 bytes under a tag `02`, `03` or
//! `04`, and writes a compressed and an uncompressed form that each read back
//! to the same key.
use bsv_rs::primitives::p256::P256PublicKey;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = P256PublicKey::from_bytes(data) {
        assert!(matches!(
            (data.len(), data[0]),
            (33, 0x02 | 0x03) | (65, 0x04)
        ));
        let compressed = key.to_compressed();
        let uncompressed = key.to_uncompressed();
        if data.len() == 33 {
            assert_eq!(data, compressed);
        } else {
            assert_eq!(data, uncompressed);
        }
        let again = P256PublicKey::from_bytes(&compressed).unwrap();
        assert_eq!(again.to_compressed(), compressed);
        let wide = P256PublicKey::from_bytes(&uncompressed).unwrap();
        assert_eq!(wide.to_compressed(), compressed);
    }
});
