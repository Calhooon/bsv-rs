//! Overlay admin token template for SHIP/SLAP advertisements.
//!
//! This module provides functionality for creating and decoding overlay
//! advertisement tokens that are used to announce SHIP topics and SLAP
//! services on the overlay network.

use crate::overlay::types::Protocol;
use crate::primitives::hash::sha256;
use crate::primitives::{PrivateKey, PublicKey};
use crate::script::templates::PushDrop;
use crate::script::LockingScript;
use crate::wallet::{Counterparty, KeyDeriver, Protocol as WalletProtocol, SecurityLevel};
use crate::Result;

/// BRC-43 protocol names for SHIP/SLAP key derivation.
///
/// These are the exact strings used by `@bsv/overlay-discovery-services`'s
/// `WalletAdvertiser.ts` as the `protocol[1]` component of
/// `wallet.getPublicKey({protocolID: [2, NAME], ...})` and matching
/// `wallet.createSignature(...)` calls. They are NOT the on-chain field-0
/// string (which is `"SHIP"` / `"SLAP"`); they are the key-derivation
/// namespace. The two happen to differ, and both matter — the on-chain
/// field-0 is what topic-manager validators read, the BRC-43 name is what
/// drives the BRC-42 child-key derivation used for the locking key and
/// signature.
const SHIP_BRC43_PROTOCOL_NAME: &str = "service host interconnect";
const SLAP_BRC43_PROTOCOL_NAME: &str = "service lookup availability";
const OVERLAY_ADMIN_KEY_ID: &str = "1";

/// Decoded admin token data.
///
/// Contains the parsed fields from an overlay advertisement token.
#[derive(Debug, Clone)]
pub struct OverlayAdminTokenData {
    /// Protocol (SHIP or SLAP).
    pub protocol: Protocol,
    /// Identity key of the service operator.
    pub identity_key: PublicKey,
    /// Domain where the service is hosted.
    pub domain: String,
    /// Topic (for SHIP) or service name (for SLAP).
    pub topic_or_service: String,
}

impl OverlayAdminTokenData {
    /// Get the identity key as a hex string.
    #[must_use]
    pub fn identity_key_hex(&self) -> String {
        crate::primitives::to_hex(&self.identity_key.to_compressed())
    }
}

/// Decodes a SHIP or SLAP advertisement from a locking script, as the
/// reference's static `OverlayAdminTokenTemplate.decode` does.
///
/// The reference's is `ts-stack@edf6e03` `OverlayAdminTokenTemplate.ts:159-197`,
/// `:237-239` (#544). It reads the canonical lock-before envelope of five fields
///
///   1. Protocol (`"SHIP"` or `"SLAP"`)
///   2. Identity key (a canonical 33-byte compressed public key)
///   3. Domain (an `https://`-family, `wss://` or `js8c+bsvauth+smf:` URI)
///   4. Topic (`tm_…`) or service (`ls_…`) name
///   5. Signature (canonical DER, 8 to 80 bytes)
///
/// each field judged in the reference's order and words. Like the
/// reference's, this decode checks the structure, not the author; a
/// consumer that trusts the advertisement uses
/// [`decode_and_verify_overlay_admin_token`]. The legacy 4-field unsigned
/// token, the identity key as the locking key and no signature, is
/// refused (`Unexpected PushDrop token field count`), as the reference
/// refuses it (until #544 it was decoded here).
///
/// # Arguments
///
/// * `script` - The locking script to decode
///
/// # Returns
///
/// The decoded token data, or `Error::OverlayError` in the reference's
/// words if the script is not a canonical advertisement.
///
/// # Errors
///
/// `Error::OverlayError` in the reference's words when the script is not a
/// canonical five-field advertisement or a field fails its check;
/// `Error::ScriptResourceLimit` when reading its chunks passes the PushDrop
/// decoder's chunk ceiling.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::overlay::overlay_admin_token_template::decode_overlay_admin_token;
/// use bsv_rs::script::LockingScript;
///
/// let script = LockingScript::from_hex("...")?;
/// let token = decode_overlay_admin_token(&script)?;
/// println!("Protocol: {}", token.protocol);
/// println!("Domain: {}", token.domain);
/// ```
pub fn decode_overlay_admin_token(script: &LockingScript) -> Result<OverlayAdminTokenData> {
    super::admin_token_validation::decode(script).map(|(data, _)| data)
}

/// Decodes and authenticates a SHIP or SLAP advertisement, as the
/// reference's `decodeAndVerifyOverlayAdvertisement` does.
///
/// The reference's is `ts-stack@edf6e03` `OverlayAdminTokenTemplate.ts:199-222`
/// (#544). It runs the static decode's checks, then checks the protocol
/// `expected` when given, the
/// signature by the identity key's child for `anyone` (protocol
/// `[2, 'service host interconnect' | 'service lookup availability']`, key
/// ID `1`) over the four data fields, and the locking key that child. The
/// reference's lookup resolver and SHIP broadcaster read an advertisement
/// through it (`LookupResolver.ts:2206`, `SHIPBroadcaster.ts:775`), as this
/// crate's do.
///
/// # Errors
///
/// `Error::OverlayError` in the reference's words when the script is not a
/// canonical five-field advertisement, a field fails its check, the protocol is
/// not `expected`, the signature does not verify or the locking key is not the
/// identity key's child; `Error::ScriptResourceLimit` when reading its chunks
/// passes the PushDrop decoder's chunk ceiling; the key derivation's error as it
/// came.
pub fn decode_and_verify_overlay_admin_token(
    script: &LockingScript,
    expected: Option<Protocol>,
) -> Result<OverlayAdminTokenData> {
    super::admin_token_validation::decode_and_verify(script, expected)
}

/// Create a TS-parity signed overlay admin token for SHIP/SLAP
/// advertisements.
///
/// This is the **current** spec function — produces bytes byte-exact to
/// `@bsv/sdk 1.10.1`'s `pushdrop.lock(fields, [2, protocol_name], '1',
/// 'anyone', forSelf=true, includeSignature=true, lockPosition='before')`,
/// which is what `@bsv/overlay-discovery-services/src/WalletAdvertiser.ts`
/// calls and what `nanostore.babbage.systems` / `overlay-us-1.bsvb.tech`
/// validators admit under `tm_ship` / `tm_slap`.
///
/// # PushDrop layout
///
/// Emits a 5-field PushDrop:
///
/// ```text
/// <locking_pubkey:33>   OP_CHECKSIG
/// <"SHIP"|"SLAP">       // field[0] — 4 UTF-8 bytes
/// <identity_key:33>     // field[1] — root pubkey compressed
/// <domain>              // field[2] — UTF-8
/// <topic_or_service>    // field[3] — UTF-8
/// <signature_der>       // field[4] — ECDSA DER over sha256(concat(fields[0..4]))
/// OP_2DROP OP_2DROP OP_DROP
/// ```
///
/// # Key derivation (BRC-42)
///
/// Both the **locking pubkey** and the **signing key** are BRC-42 children
/// of `root_key` for:
///
/// - `protocolID = (SecurityLevel::Counterparty, "service host interconnect")`
///   for SHIP, or `"service lookup availability"` for SLAP
/// - `keyID = "1"`
/// - `counterparty = Anyone`
/// - `forSelf = true` (locking pubkey side)
///
/// The signature is produced by the same child private key over
/// `sha256(concat(fields[0..4]))`. Deterministic-k (RFC 6979) means the
/// same inputs produce byte-identical bytes every run.
///
/// # Go SDK note
///
/// `github.com/bsv-blockchain/go-sdk/overlay/admin-token` uses
/// `counterparty=Self, forSelf=false` which produces a DIFFERENT signature
/// (though the same locking pubkey by BRC-42 symmetry). These Go-shaped
/// tokens are NOT what bsvb's TS validators admit. This function matches
/// TS; cross-SDK parity has been logged as a Go-side follow-up.
///
/// # Panics
///
/// Only by chance, for no particular `root_key`, `domain` or `topic_or_service`:
/// the protocol names, the security level and the key ID it derives under
/// are this module's constants, each valid (a unit test derives under both
/// protocols), so the one BRC-42 derivation refuses only a child scalar of
/// zero (`root + HMAC == n`, a chance of about one in 2^256). The signature
/// cannot fail: its signer's type returns no error.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::overlay::{create_signed_overlay_admin_token, Protocol};
/// use bsv_rs::primitives::PrivateKey;
///
/// let root = PrivateKey::random();
/// let script = create_signed_overlay_admin_token(
///     &root,
///     Protocol::Ship,
///     "https://my-overlay.example.com",
///     "tm_mytopic",
/// );
/// ```
#[allow(
    clippy::expect_used,
    reason = "#134: the BRC-42 derivation fails only on a zero child scalar, by chance; a Result here is a breaking change"
)]
#[must_use]
pub fn create_signed_overlay_admin_token(
    root_key: &PrivateKey,
    protocol: Protocol,
    domain: &str,
    topic_or_service: &str,
) -> LockingScript {
    let brc43_name = match protocol {
        Protocol::Ship => SHIP_BRC43_PROTOCOL_NAME,
        Protocol::Slap => SLAP_BRC43_PROTOCOL_NAME,
    };
    let wallet_protocol = WalletProtocol::new(SecurityLevel::Counterparty, brc43_name);
    let deriver = KeyDeriver::new(Some(root_key.clone()));

    // Signing key: BRC-42 derive(counterparty=Anyone). Invariant: the
    // protocol, its security level and the key ID are the module's valid
    // constants, so this refuses only a zero child scalar.
    let signing_priv = deriver
        .derive_private_key(
            &wallet_protocol,
            OVERLAY_ADMIN_KEY_ID,
            &Counterparty::Anyone,
        )
        .expect("BRC-42 derive_private_key is infallible for well-formed inputs");
    // Locking pubkey: the signing key's point, the one `derive_public_key`
    // answers for (counterparty=Anyone, forSelf=true), which derives the same
    // child and takes its public key. By BRC-42 symmetry this is the point the
    // TS wallet returns from `getPublicKey({counterparty: 'anyone', forSelf: true})`.
    let locking_pubkey = signing_priv.public_key();

    let identity_pubkey = root_key.public_key();
    let data_fields: Vec<Vec<u8>> = vec![
        protocol.as_str().as_bytes().to_vec(),
        identity_pubkey.to_compressed().to_vec(),
        domain.as_bytes().to_vec(),
        topic_or_service.as_bytes().to_vec(),
    ];

    // Signature preimage: concat(fields[0..4]) — matches
    // `pushdrop.lock`'s `fields.reduce((a, e) => [...a, ...e], [])`.
    let sign_data: Vec<u8> = data_fields.iter().flat_map(|f| f.iter().copied()).collect();
    let sig_der = signing_priv.sign_digest(&sha256(&sign_data)).to_der();

    let mut all_fields = data_fields;
    all_fields.push(sig_der);

    let pushdrop = PushDrop::new(locking_pubkey, all_fields);
    pushdrop.lock()
}

/// Check if a locking script is a valid overlay admin token.
///
/// Returns `true` if the script can be decoded as an overlay advertisement.
pub fn is_overlay_admin_token(script: &LockingScript) -> bool {
    decode_overlay_admin_token(script).is_ok()
}

/// Check if a locking script is a SHIP advertisement.
pub fn is_ship_token(script: &LockingScript) -> bool {
    decode_overlay_admin_token(script).is_ok_and(|t| t.protocol == Protocol::Ship)
}

/// Check if a locking script is a SLAP advertisement.
pub fn is_slap_token(script: &LockingScript) -> bool {
    decode_overlay_admin_token(script).is_ok_and(|t| t.protocol == Protocol::Slap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::PrivateKey;

    /// The writer's `expect` calls rest on these: the two protocols and the
    /// key ID it derives under are valid, at the security level it names,
    /// so a derivation under them fails only on a zero child scalar.
    #[test]
    fn the_writers_protocols_and_key_id_validate() {
        use crate::wallet::{validate_key_id, validate_protocol_name};
        validate_key_id(OVERLAY_ADMIN_KEY_ID).expect("the key ID validates");
        let deriver = KeyDeriver::new(Some(PrivateKey::random()));
        for name in [SHIP_BRC43_PROTOCOL_NAME, SLAP_BRC43_PROTOCOL_NAME] {
            validate_protocol_name(name).expect("the protocol name validates");
            let protocol = WalletProtocol::new(SecurityLevel::Counterparty, name);
            deriver
                .derive_public_key(&protocol, OVERLAY_ADMIN_KEY_ID, &Counterparty::Anyone, true)
                .expect("the public key derives");
            deriver
                .derive_private_key(&protocol, OVERLAY_ADMIN_KEY_ID, &Counterparty::Anyone)
                .expect("the private key derives");
        }
    }

    #[test]
    fn test_create_and_decode_ship_token() {
        let private_key = PrivateKey::random();
        let public_key = private_key.public_key();

        let script = create_signed_overlay_admin_token(
            &private_key,
            Protocol::Ship,
            "https://example.com",
            "tm_test_topic",
        );

        let decoded = decode_overlay_admin_token(&script).unwrap();

        assert_eq!(decoded.protocol, Protocol::Ship);
        assert_eq!(
            decoded.identity_key.to_compressed(),
            public_key.to_compressed()
        );
        assert_eq!(decoded.domain, "https://example.com");
        assert_eq!(decoded.topic_or_service, "tm_test_topic");
    }

    /// The new TS-parity function round-trips through the decoder for
    /// both protocols. Byte-exact match against the TS @bsv/sdk 1.10.1
    /// output is verified in a separate test-file (parity goldens) that
    /// pulls fixtures from the downstream workspace — this test just
    /// locks in the round-trip semantics.
    #[test]
    fn test_create_signed_and_decode_ship_token() {
        let root = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let identity_key = root.public_key();

        let script = create_signed_overlay_admin_token(
            &root,
            Protocol::Ship,
            "https://example.com",
            "tm_test_topic",
        );

        let decoded = decode_overlay_admin_token(&script).unwrap();
        assert_eq!(decoded.protocol, Protocol::Ship);
        assert_eq!(
            decoded.identity_key.to_compressed(),
            identity_key.to_compressed()
        );
        assert_eq!(decoded.domain, "https://example.com");
        assert_eq!(decoded.topic_or_service, "tm_test_topic");
        assert!(is_ship_token(&script));
        assert!(!is_slap_token(&script));
    }

    #[test]
    fn test_create_signed_and_decode_slap_token() {
        let root = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();

        let script = create_signed_overlay_admin_token(
            &root,
            Protocol::Slap,
            "https://overlay.example.com",
            "ls_myservice",
        );

        let decoded = decode_overlay_admin_token(&script).unwrap();
        assert_eq!(decoded.protocol, Protocol::Slap);
        assert_eq!(decoded.domain, "https://overlay.example.com");
        assert_eq!(decoded.topic_or_service, "ls_myservice");
        assert!(is_slap_token(&script));
    }

    /// Signing is deterministic (RFC 6979) — same inputs → same bytes.
    /// This is load-bearing for our cross-SDK byte-parity assertions.
    #[test]
    fn test_create_signed_overlay_admin_token_is_deterministic() {
        let root = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let a = create_signed_overlay_admin_token(
            &root,
            Protocol::Ship,
            "https://overlay.example.com",
            "tm_uhrp",
        );
        let b = create_signed_overlay_admin_token(
            &root,
            Protocol::Ship,
            "https://overlay.example.com",
            "tm_uhrp",
        );
        assert_eq!(a.to_hex(), b.to_hex());
    }

    /// The signed writer produces DIFFERENT bytes than the legacy
    /// unsigned 4-field token for the same inputs (that token built here
    /// with this crate's PushDrop writer). Catches any accidental
    /// regression if someone re-routes `create_signed` to the old shape.
    #[test]
    fn test_signed_and_unsigned_tokens_produce_different_bytes() {
        let root = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();
        let signed = create_signed_overlay_admin_token(
            &root,
            Protocol::Ship,
            "https://overlay.example.com",
            "tm_uhrp",
        );
        let identity_key = root.public_key();
        let fields = vec![
            Protocol::Ship.as_str().as_bytes().to_vec(),
            identity_key.to_compressed().to_vec(),
            b"https://overlay.example.com".to_vec(),
            b"tm_uhrp".to_vec(),
        ];
        let unsigned = PushDrop::new(identity_key, fields).lock();
        assert_ne!(
            signed.to_hex(),
            unsigned.to_hex(),
            "signed (5-field) and unsigned (4-field) variants must produce different bytes"
        );
    }

    #[test]
    fn test_create_and_decode_slap_token() {
        let private_key = PrivateKey::random();

        let script = create_signed_overlay_admin_token(
            &private_key,
            Protocol::Slap,
            "https://service.example.com",
            "ls_myservice",
        );

        let decoded = decode_overlay_admin_token(&script).unwrap();

        assert_eq!(decoded.protocol, Protocol::Slap);
        assert_eq!(decoded.domain, "https://service.example.com");
        assert_eq!(decoded.topic_or_service, "ls_myservice");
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

        let slap_script = create_signed_overlay_admin_token(
            &private_key,
            Protocol::Slap,
            "https://example.com",
            "ls_test",
        );

        let ship_script = create_signed_overlay_admin_token(
            &private_key,
            Protocol::Ship,
            "https://example.com",
            "tm_test",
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

        // A regular P2PKH script is not an admin token
        let regular_script =
            LockingScript::from_asm("OP_DUP OP_HASH160 0x14 OP_EQUALVERIFY OP_CHECKSIG");

        assert!(is_overlay_admin_token(&admin_script));
        assert!(regular_script.is_err() || !is_overlay_admin_token(&regular_script.unwrap()));
    }

    #[test]
    fn test_identity_key_hex() {
        let private_key = PrivateKey::random();

        let script = create_signed_overlay_admin_token(
            &private_key,
            Protocol::Ship,
            "https://example.com",
            "tm_test",
        );

        let decoded = decode_overlay_admin_token(&script).unwrap();
        let hex = decoded.identity_key_hex();

        // Should be 66 hex characters (33 bytes * 2)
        assert_eq!(hex.len(), 66);
    }

    #[test]
    fn test_decode_invalid_script() {
        // Empty script
        let script = LockingScript::new();
        assert!(decode_overlay_admin_token(&script).is_err());
    }

    #[test]
    fn test_decode_insufficient_fields() {
        // Create a PushDrop with only 2 fields (need 4)
        let private_key = PrivateKey::random();
        let public_key = private_key.public_key();

        let fields = vec![b"SHIP".to_vec(), b"domain".to_vec()];
        let pushdrop = PushDrop::new(public_key, fields);
        let script = pushdrop.lock();

        let result = decode_overlay_admin_token(&script);
        assert!(result.is_err());
    }

    #[test]
    fn test_decode_invalid_protocol() {
        let private_key = PrivateKey::random();
        let public_key = private_key.public_key();

        // Create with invalid protocol: five fields, the reference's
        // `assertProtocol` words (`OverlayAdminTokenTemplate.ts:51-55`; #544)
        let fields = vec![
            b"INVALID".to_vec(),
            public_key.to_compressed().to_vec(),
            b"https://example.com".to_vec(),
            b"tm_topic".to_vec(),
            vec![0x30; 8],
        ];
        let pushdrop = PushDrop::new(public_key, fields);
        let script = pushdrop.lock();

        let result = decode_overlay_admin_token(&script);
        assert_eq!(
            result.unwrap_err(),
            crate::Error::OverlayError("Advertisement protocol must be SHIP or SLAP".into())
        );
    }

    /// #1332: the locking key is the one derived signing key's point, where
    /// it was a second derivation that could be written to fail. Over sixteen
    /// keys and both protocols it is the key `derive_public_key` answers for
    /// (counterparty anyone, for self), and the signature field verifies under
    /// it over the digest of the four data fields.
    #[test]
    fn the_locking_key_is_the_derived_public_key_and_signs_the_fields_1332() {
        use crate::primitives::Signature;
        for seed in 1u8..=16 {
            let root = PrivateKey::from_bytes(&[seed; 32]).unwrap();
            let deriver = KeyDeriver::new(Some(root.clone()));
            for (protocol, name) in [
                (Protocol::Ship, SHIP_BRC43_PROTOCOL_NAME),
                (Protocol::Slap, SLAP_BRC43_PROTOCOL_NAME),
            ] {
                let script = create_signed_overlay_admin_token(
                    &root,
                    protocol,
                    "https://example.com",
                    "tm_test_topic",
                );
                let token = PushDrop::decode(&script).unwrap();
                let expected = deriver
                    .derive_public_key(
                        &WalletProtocol::new(SecurityLevel::Counterparty, name),
                        OVERLAY_ADMIN_KEY_ID,
                        &Counterparty::Anyone,
                        true,
                    )
                    .unwrap();
                assert_eq!(
                    token.locking_public_key.to_compressed(),
                    expected.to_compressed()
                );
                let data: Vec<u8> = token.fields[..4].concat();
                let signature = Signature::from_der(&token.fields[4]).unwrap();
                assert!(expected.verify(&sha256(&data), &signature));
            }
        }
    }
}
