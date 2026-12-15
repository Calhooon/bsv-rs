//! The `verify_nonce` opt-in for a host's own pre-#379 HMAC key encoding (#1503,
//! serves #1487).
//!
//! `verify_nonce_with_options` with
//! `NonceVerifyOptions::accepting_legacy_hmac_key_encoding` accepts a nonce
//! whose tag a host made under the superseded 32-byte BRC-56 HMAC key encoding
//! (the pre-#379 form), in addition to the current minimal-length encoding, for
//! a host verifying its own self-issued values during a one-way 0.8 to 0.9 move.
//! It is off by default; `verify_nonce` is unchanged.
//!
//! These tests build each nonce shape with this crate's own writers
//! (`create_nonce`, `derive_symmetric_key`, `sha256_hmac`, `to_base64`), with no
//! network and no default port, and an independent oracle computes the two key
//! encodings' tags directly, sharing no code with `verify_nonce`.

#![cfg(feature = "auth")]

use async_trait::async_trait;
use bsv_rs::auth::utils::{
    create_nonce, verify_nonce, verify_nonce_with_options, NonceVerifyOptions, NONCE_PROTOCOL,
};
use bsv_rs::primitives::hash::sha256_hmac;
use bsv_rs::primitives::{to_base64, PrivateKey, SymmetricKey};
use bsv_rs::wallet::wire::{WalletWire, WalletWireProcessor, WalletWireTransceiver};
use bsv_rs::wallet::*;
use bsv_rs::{Error, Result, WalletRefusalClass};
use std::sync::Mutex;

const NONCE_RANDOM_SIZE: usize = 16;

/// A deterministic wallet, so every run reads the same keys.
fn test_wallet() -> ProtoWallet {
    ProtoWallet::new(Some(
        PrivateKey::from_hex("0000000000000000000000000000000000000000000000000000000000000001")
            .unwrap(),
    ))
}

/// The nonce path's key id under the reference inputs, replicated here so the
/// oracle derives the same key the crate derives (`reference_key_id` in
/// `src/auth/utils/nonce.rs`): `toUTF8(bytes)` with a leading BOM dropped.
fn reference_key_id(random: &[u8]) -> String {
    let body = random.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(random);
    String::from_utf8_lossy(body).into_owned()
}

/// The symmetric key the nonce path derives for `random` under the reference
/// inputs (level 2, counterparty self), through the public deriver.
fn reference_key(wallet: &ProtoWallet, random: &[u8]) -> SymmetricKey {
    wallet
        .key_deriver()
        .derive_symmetric_key(
            &Protocol::new(SecurityLevel::Counterparty, NONCE_PROTOCOL),
            &reference_key_id(random),
            &Counterparty::Self_,
        )
        .expect("the deriver answers a key")
}

/// BRC-56's minimal-length serialization (leading zeros dropped, one kept for
/// zero), replicated here as the independent oracle (`minimal_length_key` in
/// `src/wallet/hmac_tag.rs`).
fn minimal_length_key(key: &[u8]) -> &[u8] {
    let omitted = key
        .iter()
        .take_while(|b| **b == 0)
        .count()
        .min(key.len() - 1);
    &key[omitted..]
}

/// A 16-byte random drawn deterministically from `seed`.
fn random_for(seed: u64) -> [u8; NONCE_RANDOM_SIZE] {
    let mut out = [0u8; NONCE_RANDOM_SIZE];
    out[..8].copy_from_slice(&seed.to_le_bytes());
    out[8..].copy_from_slice(&seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
    out
}

/// The first seed at or after `from` whose reference key opens with a zero byte
/// (the ~1-in-256 case where the two encodings differ), with its random bytes.
fn seed_with_leading_zero_key(wallet: &ProtoWallet, from: u64) -> (u64, [u8; NONCE_RANDOM_SIZE]) {
    for seed in from..from + 20_000 {
        let random = random_for(seed);
        if reference_key(wallet, &random).as_bytes()[0] == 0 {
            return (seed, random);
        }
    }
    panic!("no leading-zero key found; the search range is too small");
}

/// The first seed at or after `from` whose reference key does NOT open with a
/// zero byte (the common case, where the two encodings are identical).
fn seed_without_leading_zero_key(
    wallet: &ProtoWallet,
    from: u64,
) -> (u64, [u8; NONCE_RANDOM_SIZE]) {
    for seed in from..from + 20_000 {
        let random = random_for(seed);
        if reference_key(wallet, &random).as_bytes()[0] != 0 {
            return (seed, random);
        }
    }
    panic!("no non-leading-zero key found; the search range is too small");
}

/// A nonce whose tag is made under the full 32-byte key (the legacy, pre-#379
/// encoding), built from the random bytes and the derived key.
fn legacy_nonce(wallet: &ProtoWallet, random: &[u8]) -> String {
    let key = reference_key(wallet, random);
    let tag = sha256_hmac(key.as_bytes(), random);
    let mut bytes = Vec::with_capacity(48);
    bytes.extend_from_slice(random);
    bytes.extend_from_slice(&tag);
    to_base64(&bytes)
}

/// A nonce whose tag is made under the minimal-length key (the current, post-#379
/// encoding).
fn minimal_nonce(wallet: &ProtoWallet, random: &[u8]) -> String {
    let key = reference_key(wallet, random);
    let tag = sha256_hmac(minimal_length_key(key.as_bytes()), random);
    let mut bytes = Vec::with_capacity(48);
    bytes.extend_from_slice(random);
    bytes.extend_from_slice(&tag);
    to_base64(&bytes)
}

/// A 48-byte nonce whose tag matches neither encoding.
fn garbage_nonce(random: &[u8]) -> String {
    let mut bytes = Vec::with_capacity(48);
    bytes.extend_from_slice(random);
    bytes.extend_from_slice(&[0xAB; 32]);
    to_base64(&bytes)
}

/// The symmetric key the OLDER inputs derive (security level 1/App, the key id
/// the random bytes' base64, the given counterparty): the shape a 0.8 release
/// issued (`create_nonce` at `v0.8.17`), as opposed to [`reference_key`]'s
/// level-2 inputs. #1098 (the reference inputs) came after #379, so a nonce
/// made under the pre-#379 key encoding carries THESE inputs.
fn older_key(wallet: &ProtoWallet, random: &[u8], counterparty: &Counterparty) -> SymmetricKey {
    wallet
        .key_deriver()
        .derive_symmetric_key(
            &Protocol::new(SecurityLevel::App, NONCE_PROTOCOL),
            &to_base64(random),
            counterparty,
        )
        .expect("the deriver answers a key")
}

/// A nonce whose tag is made under the OLDER inputs' full 32-byte key (the
/// legacy, pre-#379 encoding): the real shape a 0.8 release issued.
fn older_legacy_nonce(wallet: &ProtoWallet, random: &[u8], counterparty: &Counterparty) -> String {
    let key = older_key(wallet, random, counterparty);
    let tag = sha256_hmac(key.as_bytes(), random);
    let mut bytes = Vec::with_capacity(48);
    bytes.extend_from_slice(random);
    bytes.extend_from_slice(&tag);
    to_base64(&bytes)
}

/// A nonce whose tag is made under the OLDER inputs' minimal-length key (the
/// current encoding over the older inputs), accepted by the default's Older form.
fn older_minimal_nonce(wallet: &ProtoWallet, random: &[u8], counterparty: &Counterparty) -> String {
    let key = older_key(wallet, random, counterparty);
    let tag = sha256_hmac(minimal_length_key(key.as_bytes()), random);
    let mut bytes = Vec::with_capacity(48);
    bytes.extend_from_slice(random);
    bytes.extend_from_slice(&tag);
    to_base64(&bytes)
}

/// The first seed at or after `from` whose OLDER-inputs key (for `counterparty`)
/// opens with a zero byte (the ~1-in-256 case where the two encodings differ).
fn seed_with_leading_zero_older_key(
    wallet: &ProtoWallet,
    counterparty: &Counterparty,
    from: u64,
) -> (u64, [u8; NONCE_RANDOM_SIZE]) {
    for seed in from..from + 20_000 {
        let random = random_for(seed);
        if older_key(wallet, &random, counterparty).as_bytes()[0] == 0 {
            return (seed, random);
        }
    }
    panic!("no leading-zero older key found; the search range is too small");
}

/// The nonce form the 0.8 line issued, recorded from the crate's OWN code at tag
/// `v0.8.17` (before #379), so the first-principles build below cannot agree
/// only with itself. For [`test_wallet`] (private key `...0001`) and these
/// random bytes, the `v0.8.17` `ProtoWallet::create_hmac` (security level App,
/// the key id the random bytes' base64, counterparty self, the 32-byte padded
/// key) produced the tag below; its derived key opens with a zero byte, so the
/// legacy and minimal encodings differ. Recorded by
/// `cargo test --no-default-features --features wallet --test fu1503_fixture_gen
/// -- --nocapture emit` on a `git archive v0.8.17` checkout (`random_for(116)`).
const FIXTURE_0_8_17_RANDOM: [u8; NONCE_RANDOM_SIZE] = [
    0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x84, 0x39, 0xc0, 0xad, 0x0d, 0x28, 0x23, 0xb1,
];
const FIXTURE_0_8_17_TAG: [u8; 32] = [
    0x5a, 0x6b, 0x4c, 0xdb, 0x23, 0x7e, 0x52, 0x74, 0x85, 0xa9, 0x11, 0x4d, 0x4e, 0xdc, 0xef, 0x95,
    0xb4, 0x0f, 0x75, 0x2e, 0x74, 0x19, 0xa3, 0xd3, 0xda, 0xf4, 0xd3, 0xb5, 0x37, 0xe9, 0x6a, 0x10,
];

fn on() -> NonceVerifyOptions {
    NonceVerifyOptions::new().accepting_legacy_hmac_key_encoding()
}

// 1 and 2: a self-issued nonce whose tag (an HMAC) was made under the earlier
// encoding, in the 1-in-256 leading-zero case, verifies with the opt-in ON and
// fails with it OFF (the default).
#[tokio::test]
async fn a_legacy_encoded_nonce_verifies_only_with_the_opt_in_1503() {
    let wallet = test_wallet();
    let (_, random) = seed_with_leading_zero_key(&wallet, 1);
    let nonce = legacy_nonce(&wallet, &random);

    assert_eq!(
        verify_nonce(&nonce, &wallet, None, Some("test.app")).await,
        Ok(false),
        "the default refuses a pre-#379 tag"
    );
    assert_eq!(
        verify_nonce_with_options(&nonce, &wallet, None, Some("test.app"), on()).await,
        Ok(true),
        "the opt-in accepts a host's own pre-#379 tag"
    );
}

// 5: each legacy acceptance is counted so a caller can read how many in-flight
// values used the earlier encoding.
#[tokio::test]
async fn each_legacy_acceptance_is_counted_1503() {
    let wallet = test_wallet();
    let (_, random) = seed_with_leading_zero_key(&wallet, 1);
    let nonce = legacy_nonce(&wallet, &random);

    assert_eq!(wallet.legacy_hmac_acceptances(), 0);
    assert_eq!(
        verify_nonce_with_options(&nonce, &wallet, None, Some("test.app"), on()).await,
        Ok(true)
    );
    assert_eq!(
        wallet.legacy_hmac_acceptances(),
        1,
        "the wallet counts the legacy acceptance"
    );
    // The default path never counts.
    let fresh = test_wallet();
    let _ = verify_nonce(&nonce, &fresh, None, Some("test.app")).await;
    assert_eq!(fresh.legacy_hmac_acceptances(), 0);
}

// 3: a value matching neither encoding is refused with the opt-in ON and OFF.
#[tokio::test]
async fn a_value_matching_neither_encoding_is_refused_either_way_1503() {
    let wallet = test_wallet();
    let (_, random) = seed_with_leading_zero_key(&wallet, 1);
    let nonce = garbage_nonce(&random);

    assert_eq!(
        verify_nonce(&nonce, &wallet, None, Some("test.app")).await,
        Ok(false)
    );
    assert_eq!(
        verify_nonce_with_options(&nonce, &wallet, None, Some("test.app"), on()).await,
        Ok(false)
    );
    assert_eq!(wallet.legacy_hmac_acceptances(), 0);
}

// 4: the common case (no leading-zero byte, where the two encodings are the
// same) verifies identically with the opt-in ON or OFF, and counts nothing.
#[tokio::test]
async fn the_common_case_verifies_identically_either_way_1503() {
    let wallet = test_wallet();
    let (_, random) = seed_without_leading_zero_key(&wallet, 1);
    let valid = minimal_nonce(&wallet, &random);
    let corrupt = garbage_nonce(&random);

    for (nonce, expected) in [(&valid, true), (&corrupt, false)] {
        assert_eq!(
            verify_nonce(nonce, &wallet, None, Some("test.app")).await,
            Ok(expected)
        );
        assert_eq!(
            verify_nonce_with_options(nonce, &wallet, None, Some("test.app"), on()).await,
            Ok(expected)
        );
    }
    assert_eq!(wallet.legacy_hmac_acceptances(), 0);
}

// 6: the default nonce path is unchanged by the addition. A nonce this crate
// issues verifies, and `verify_nonce` and `verify_nonce_with_options` with the
// default options answer identically.
#[tokio::test]
async fn the_default_path_is_unchanged_by_the_opt_in_1503() {
    let wallet = test_wallet();
    let issued = create_nonce(&wallet, None, Some("test.app")).await.unwrap();
    assert!(verify_nonce(&issued, &wallet, None, Some("test.app"))
        .await
        .unwrap());

    let (_, zero_random) = seed_with_leading_zero_key(&wallet, 1);
    let (_, plain_random) = seed_without_leading_zero_key(&wallet, 1);
    let cases = [
        issued.clone(),
        legacy_nonce(&wallet, &zero_random),
        minimal_nonce(&wallet, &plain_random),
        garbage_nonce(&zero_random),
    ];
    for nonce in &cases {
        let default = verify_nonce(nonce, &wallet, None, Some("test.app")).await;
        let with_default = verify_nonce_with_options(
            nonce,
            &wallet,
            None,
            Some("test.app"),
            NonceVerifyOptions::new(),
        )
        .await;
        assert_eq!(
            default, with_default,
            "the default options are verify_nonce"
        );
    }
    // The default options count no legacy acceptance.
    assert_eq!(wallet.legacy_hmac_acceptances(), 0);
}

// A generated property over a small alphabet of nonce shapes, compared with an
// independent oracle (the two encodings' tags computed directly here). The
// three code paths (`verify_nonce`, the default options, the opt-in) must agree
// with it.
#[tokio::test]
async fn the_opt_in_agrees_with_the_independent_oracle_1503() {
    let wallet = test_wallet();
    let mut leading_zero_seen = 0u32;
    let mut plain_seen = 0u32;
    let mut older_leading_zero_seen = 0u32;
    let mut older_plain_seen = 0u32;

    for seed in 1u64..=900 {
        let random = random_for(seed);
        let key = reference_key(&wallet, &random);
        let leading_zero = key.as_bytes()[0] == 0;
        if leading_zero {
            leading_zero_seen += 1;
        } else {
            plain_seen += 1;
        }
        // The same again over the OLDER inputs (#1098, the pre-#379 shape).
        let older_leading_zero =
            older_key(&wallet, &random, &Counterparty::Self_).as_bytes()[0] == 0;
        if older_leading_zero {
            older_leading_zero_seen += 1;
        } else {
            older_plain_seen += 1;
        }

        let minimal = minimal_nonce(&wallet, &random);
        let legacy = legacy_nonce(&wallet, &random);
        let older_minimal = older_minimal_nonce(&wallet, &random, &Counterparty::Self_);
        let older_legacy = older_legacy_nonce(&wallet, &random, &Counterparty::Self_);
        let garbage = garbage_nonce(&random);

        // Oracle verdicts: (off, on) for each shape, over both the reference and
        // the older (#1098, pre-#379) inputs.
        // A minimal-encoded tag: accepted both ways.
        // A legacy-encoded tag: accepted only with the opt-in, and only when
        // the encodings differ (a leading-zero key); otherwise it IS the
        // minimal tag and is accepted both ways.
        // A garbage tag: refused both ways.
        let cases: [(&str, bool, bool); 5] = [
            (&minimal, true, true),
            (&legacy, !leading_zero, true),
            (&older_minimal, true, true),
            (&older_legacy, !older_leading_zero, true),
            (&garbage, false, false),
        ];

        for (nonce, off, on_expected) in cases {
            let d = verify_nonce(nonce, &wallet, None, Some("test.app"))
                .await
                .unwrap();
            let od = verify_nonce_with_options(
                nonce,
                &wallet,
                None,
                Some("test.app"),
                NonceVerifyOptions::new(),
            )
            .await
            .unwrap();
            let oon = verify_nonce_with_options(nonce, &wallet, None, Some("test.app"), on())
                .await
                .unwrap();
            assert_eq!(
                d, off,
                "verify_nonce disagreed with the oracle at seed {seed}"
            );
            assert_eq!(od, off, "default options disagreed at seed {seed}");
            assert_eq!(oon, on_expected, "the opt-in disagreed at seed {seed}");
        }
    }

    assert!(
        leading_zero_seen > 0 && plain_seen > 0,
        "the alphabet reached both the reference leading-zero case ({leading_zero_seen}) and the common case ({plain_seen})"
    );
    assert!(
        older_leading_zero_seen > 0 && older_plain_seen > 0,
        "the alphabet reached both the older-inputs leading-zero case ({older_leading_zero_seen}) and the common case ({older_plain_seen})"
    );
}

/// A wallet whose `verify_hmac` answers a fixed result, delegating every other
/// call to an inner `ProtoWallet`. It exercises the opt-in's reading of the
/// wallet verifier's answer: a non-clean error and a plain not-valid.
struct StubHmacWallet {
    inner: ProtoWallet,
    verify: StubVerify,
    /// The originator the opt-in's legacy pass last handed `verify_hmac`.
    originator: Mutex<Option<String>>,
}

#[derive(Clone, Copy)]
enum StubVerify {
    /// An error that is neither a legacy-key refusal nor the verifier's
    /// "not valid": a key-derivation or transport error.
    NonCleanError,
    /// A plain not-valid answer.
    NotValid,
    /// A `WalletRefusal` of the `InvalidHmac` class: an HTTP JSON substrate's
    /// framing of the reference's rejected HMAC, a clean non-match.
    InvalidHmacRefusal,
}

macro_rules! stub_wallet {
    ($(($method:ident, $args:ty, $result:ty)),* $(,)?) => {
        #[async_trait]
        impl WalletInterface for StubHmacWallet {
            $(async fn $method(&self, args: $args, o: Option<&str>) -> Result<$result> {
                WalletInterface::$method(&self.inner, args, o).await
            })*

            async fn verify_hmac(
                &self,
                _args: VerifyHmacArgs,
                o: Option<&str>,
            ) -> Result<VerifyHmacResult> {
                *self.originator.lock().unwrap() = o.map(str::to_owned);
                match self.verify {
                    StubVerify::NonCleanError => {
                        Err(Error::WalletError("the signer is unreachable".to_string()))
                    }
                    StubVerify::NotValid => Ok(VerifyHmacResult { valid: false }),
                    StubVerify::InvalidHmacRefusal => Err(Error::WalletRefusal {
                        class: WalletRefusalClass::InvalidHmac,
                        message: "HMAC is not valid".to_string(),
                    }),
                }
            }
            async fn is_authenticated(&self, o: Option<&str>) -> Result<AuthenticatedResult> {
                WalletInterface::is_authenticated(&self.inner, o).await
            }
            async fn wait_for_authentication(&self, o: Option<&str>) -> Result<AuthenticatedResult> {
                WalletInterface::wait_for_authentication(&self.inner, o).await
            }
            async fn get_height(&self, o: Option<&str>) -> Result<GetHeightResult> {
                WalletInterface::get_height(&self.inner, o).await
            }
            async fn get_network(&self, o: Option<&str>) -> Result<GetNetworkResult> {
                WalletInterface::get_network(&self.inner, o).await
            }
            async fn get_version(&self, o: Option<&str>) -> Result<GetVersionResult> {
                WalletInterface::get_version(&self.inner, o).await
            }
        }
    };
}

stub_wallet! {
    (get_public_key, GetPublicKeyArgs, GetPublicKeyResult),
    (encrypt, EncryptArgs, EncryptResult),
    (decrypt, DecryptArgs, DecryptResult),
    (create_hmac, CreateHmacArgs, CreateHmacResult),
    (create_signature, CreateSignatureArgs, CreateSignatureResult),
    (verify_signature, VerifySignatureArgs, VerifySignatureResult),
    (
        reveal_counterparty_key_linkage,
        WalletRevealCounterpartyArgs,
        RevealCounterpartyKeyLinkageResult
    ),
    (
        reveal_specific_key_linkage,
        WalletRevealSpecificArgs,
        RevealSpecificKeyLinkageResult
    ),
    (create_action, CreateActionArgs, CreateActionResult),
    (sign_action, SignActionArgs, SignActionResult),
    (abort_action, AbortActionArgs, AbortActionResult),
    (list_actions, ListActionsArgs, ListActionsResult),
    (internalize_action, InternalizeActionArgs, InternalizeActionResult),
    (list_outputs, ListOutputsArgs, ListOutputsResult),
    (relinquish_output, RelinquishOutputArgs, RelinquishOutputResult),
    (acquire_certificate, AcquireCertificateArgs, WalletCertificate),
    (list_certificates, ListCertificatesArgs, ListCertificatesResult),
    (prove_certificate, ProveCertificateArgs, ProveCertificateResult),
    (
        relinquish_certificate,
        RelinquishCertificateArgs,
        RelinquishCertificateResult
    ),
    (
        discover_by_identity_key,
        DiscoverByIdentityKeyArgs,
        DiscoverCertificatesResult
    ),
    (
        discover_by_attributes,
        DiscoverByAttributesArgs,
        DiscoverCertificatesResult
    ),
    (get_header_for_height, GetHeaderArgs, GetHeaderResult),
}

// 7: a wallet under the strict HMAC policy refuses the legacy encoding whatever
// the opt-in, and the refusal is a clean non-match that counts nothing (the
// opt-in's strict-policy miss arm).
#[tokio::test]
async fn the_strict_policy_refuses_the_legacy_encoding_with_the_opt_in_1503() {
    let wallet = test_wallet().with_hmac_verify_policy(HmacVerifyPolicy::MinimalLengthOnly);
    let (_, random) = seed_with_leading_zero_key(&wallet, 1);
    let nonce = legacy_nonce(&wallet, &random);

    assert_eq!(
        verify_nonce_with_options(&nonce, &wallet, None, Some("test.app"), on()).await,
        Ok(false),
        "the strict policy refuses the legacy encoding with the opt-in on"
    );
    assert_eq!(
        wallet.legacy_hmac_acceptances(),
        0,
        "a strict refusal counts no legacy acceptance"
    );
}

// 8: the opt-in routes a current-encoding miss through the wallet's verify_hmac.
// A non-clean wallet error (neither a legacy-key refusal nor the verifier's
// "not valid") is returned as it came; a plain not-valid answer is a refusal.
#[tokio::test]
async fn the_opt_in_returns_a_non_clean_wallet_error_and_refuses_a_not_valid_1503() {
    let random = random_for(1);
    let nonce = garbage_nonce(&random);

    let erroring = StubHmacWallet {
        inner: test_wallet(),
        verify: StubVerify::NonCleanError,
        originator: Mutex::new(None),
    };
    assert_eq!(
        verify_nonce_with_options(&nonce, &erroring, None, Some("test.app"), on()).await,
        Err(Error::WalletError("the signer is unreachable".to_string())),
        "a non-clean wallet error is returned as it came"
    );

    let refusing = StubHmacWallet {
        inner: test_wallet(),
        verify: StubVerify::NotValid,
        originator: Mutex::new(None),
    };
    assert_eq!(
        verify_nonce_with_options(&nonce, &refusing, None, Some("test.app"), on()).await,
        Ok(false),
        "a plain not-valid answer is a refusal"
    );
    // The legacy pass hands verify_hmac the caller's originator.
    assert_eq!(
        refusing.originator.lock().unwrap().as_deref(),
        Some("test.app"),
        "the legacy pass forwards the originator to verify_hmac"
    );
}

// A nonce in the form the earlier line issued (the OLDER inputs, #1098, which
// came after #379, with the 32-byte key encoding), in the leading-zero case,
// verifies with the opt-in on and is refused by the default. This is the real
// pre-#379 shape, never the reference inputs.
#[tokio::test]
async fn a_nonce_issued_by_the_earlier_line_verifies_with_the_opt_in_1503() {
    let wallet = test_wallet();
    let (_, random) = seed_with_leading_zero_older_key(&wallet, &Counterparty::Self_, 1);
    let nonce = older_legacy_nonce(&wallet, &random, &Counterparty::Self_);

    assert_eq!(
        verify_nonce(&nonce, &wallet, None, Some("test.app")).await,
        Ok(false),
        "the default refuses the older-inputs pre-#379 tag"
    );
    assert_eq!(
        verify_nonce_with_options(&nonce, &wallet, None, Some("test.app"), on()).await,
        Ok(true),
        "the opt-in accepts the host's own older-inputs pre-#379 tag"
    );
    assert_eq!(wallet.legacy_hmac_acceptances(), 1);
}

// The 0.8 shape is pinned against a value the crate's OWN code at `v0.8.17`
// produced (the fixture above), so the first-principles build cannot agree
// only with itself. The recorded nonce verifies with the opt-in and is refused
// by the default.
#[tokio::test]
async fn an_older_input_form_nonce_matches_the_recorded_0_8_17_fixture_1503() {
    let wallet = test_wallet();
    let random = FIXTURE_0_8_17_RANDOM;
    // The older-inputs key opens with a zero byte, so the encodings differ.
    assert_eq!(
        older_key(&wallet, &random, &Counterparty::Self_).as_bytes()[0],
        0,
        "the fixture's derived key opens with a zero byte"
    );
    // First principles (this crate's deriver + the full 32-byte key) reproduces
    // the tag the v0.8.17 code wrote.
    let first_principles = sha256_hmac(
        older_key(&wallet, &random, &Counterparty::Self_).as_bytes(),
        &random,
    );
    assert_eq!(
        first_principles, FIXTURE_0_8_17_TAG,
        "the first-principles tag reproduces the recorded v0.8.17 tag"
    );
    // The built legacy nonce equals the one the recorded bytes make.
    let nonce = older_legacy_nonce(&wallet, &random, &Counterparty::Self_);
    let mut recorded = Vec::with_capacity(48);
    recorded.extend_from_slice(&random);
    recorded.extend_from_slice(&FIXTURE_0_8_17_TAG);
    assert_eq!(
        nonce,
        to_base64(&recorded),
        "the built nonce is the recorded one"
    );

    assert_eq!(
        verify_nonce(&nonce, &wallet, None, Some("test.app")).await,
        Ok(false),
        "the default refuses the recorded 0.8 nonce"
    );
    assert_eq!(
        verify_nonce_with_options(&nonce, &wallet, None, Some("test.app"), on()).await,
        Ok(true),
        "the opt-in accepts the recorded 0.8 nonce"
    );
    assert_eq!(wallet.legacy_hmac_acceptances(), 1);
}

// The legacy second chance hands verify_hmac the caller's
// counterparty. A nonce whose older-inputs tag was made for a peer verifies with
// the opt-in only when that peer is named.
#[tokio::test]
async fn a_legacy_encoded_nonce_for_a_counterparty_verifies_with_the_opt_in_1503() {
    let wallet = test_wallet();
    let peer_key =
        PrivateKey::from_hex("0000000000000000000000000000000000000000000000000000000000000002")
            .unwrap()
            .public_key();
    let other = Counterparty::Other(peer_key.clone());
    let (_, random) = seed_with_leading_zero_older_key(&wallet, &other, 1);
    let nonce = older_legacy_nonce(&wallet, &random, &other);

    assert_eq!(
        verify_nonce_with_options(&nonce, &wallet, Some(&peer_key), Some("test.app"), on()).await,
        Ok(true),
        "the opt-in verifies the peer's legacy nonce when the peer is named"
    );
    assert_eq!(
        verify_nonce_with_options(&nonce, &wallet, None, Some("test.app"), on()).await,
        Ok(false),
        "and refuses it when the counterparty is not the peer"
    );
}

// The getter reports whether the opt-in is on, both ways. No
// caller reads it; this pins it.
#[test]
fn the_options_say_whether_the_earlier_encoding_is_accepted_1503() {
    assert!(!NonceVerifyOptions::new().accepts_legacy_hmac_key_encoding());
    assert!(!NonceVerifyOptions::default().accepts_legacy_hmac_key_encoding());
    assert!(on().accepts_legacy_hmac_key_encoding());
}

// The opt-in accepts EVERY nonce the default accepts, even when the wallet's
// verify_hmac errors. A nonce valid under the default's older-inputs minimal
// form verifies with the opt-in on, because the legacy pass runs only AFTER
// both default forms, so an erroring verifier never pre-empts a default match.
// Red before this change, where the legacy pass ran inside the loop and the reference
// iteration's verify_hmac error returned before the older form.
#[tokio::test]
async fn the_opt_in_accepts_every_nonce_the_default_accepts_1503() {
    let wallet = StubHmacWallet {
        inner: test_wallet(),
        verify: StubVerify::NonCleanError,
        originator: Mutex::new(None),
    };
    // A nonce valid under the default's OLDER form (older inputs, minimal key).
    let random = random_for(1);
    let nonce = older_minimal_nonce(&test_wallet(), &random, &Counterparty::Self_);

    assert_eq!(
        verify_nonce(&nonce, &wallet, None, Some("test.app")).await,
        Ok(true),
        "the default accepts the older-inputs minimal nonce"
    );
    assert_eq!(
        verify_nonce_with_options(&nonce, &wallet, None, Some("test.app"), on()).await,
        Ok(true),
        "the opt-in accepts every nonce the default accepts, even with an erroring verifier"
    );
}

// A WalletRefusal of the InvalidHmac class (an HTTP JSON substrate's framing of
// the reference's rejected HMAC) is read as a clean miss too, so the opt-in
// refuses such a nonce rather than returning the refusal.
#[tokio::test]
async fn the_opt_in_reads_an_invalid_hmac_refusal_as_a_clean_miss_1503() {
    let random = random_for(1);
    let nonce = garbage_nonce(&random);
    let wallet = StubHmacWallet {
        inner: test_wallet(),
        verify: StubVerify::InvalidHmacRefusal,
        originator: Mutex::new(None),
    };
    assert_eq!(
        verify_nonce_with_options(&nonce, &wallet, None, Some("test.app"), on()).await,
        Ok(false),
        "an InvalidHmac refusal is a clean non-match, not an error"
    );
}

/// An in-process loopback: the transceiver's frames go to a processor over a
/// real `ProtoWallet`, so a `verify_hmac` miss comes back framed as the wire
/// frames it (code 1, `Wallet operation failed`), with no network.
struct LoopbackWire {
    processor: WalletWireProcessor<ProtoWallet>,
}

#[async_trait]
impl WalletWire for LoopbackWire {
    async fn transmit_to_wallet(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.processor.process_message(message).await
    }
}

/// A `WalletInterface` backed by the wire transceiver, so the nonce door can be
/// driven over the in-process wire. Each call delegates to the transceiver's
/// inherent method of the same name (its `get_header` is the trait's
/// `get_header_for_height`).
struct WireWallet(WalletWireTransceiver<LoopbackWire>);

macro_rules! wire_wallet {
    ($(($method:ident, $args:ty, $result:ty)),* $(,)?) => {
        #[async_trait]
        impl WalletInterface for WireWallet {
            $(async fn $method(&self, args: $args, o: Option<&str>) -> Result<$result> {
                self.0.$method(args, o).await
            })*
            async fn get_header_for_height(&self, args: GetHeaderArgs, o: Option<&str>) -> Result<GetHeaderResult> {
                self.0.get_header(args, o).await
            }
            // The five methods below answer unwrapped scalars on the transceiver
            // (`Result<bool>`, `Result<u64>`, `Result<Network>`, `Result<String>`),
            // not the trait's result records, and the nonce door never calls
            // them, so this loopback wallet does not wrap them.
            async fn is_authenticated(&self, _o: Option<&str>) -> Result<AuthenticatedResult> {
                unreachable!("the nonce door does not call is_authenticated")
            }
            async fn wait_for_authentication(&self, _o: Option<&str>) -> Result<AuthenticatedResult> {
                unreachable!("the nonce door does not call wait_for_authentication")
            }
            async fn get_height(&self, _o: Option<&str>) -> Result<GetHeightResult> {
                unreachable!("the nonce door does not call get_height")
            }
            async fn get_network(&self, _o: Option<&str>) -> Result<GetNetworkResult> {
                unreachable!("the nonce door does not call get_network")
            }
            async fn get_version(&self, _o: Option<&str>) -> Result<GetVersionResult> {
                unreachable!("the nonce door does not call get_version")
            }
        }
    };
}

wire_wallet! {
    (get_public_key, GetPublicKeyArgs, GetPublicKeyResult),
    (encrypt, EncryptArgs, EncryptResult),
    (decrypt, DecryptArgs, DecryptResult),
    (create_hmac, CreateHmacArgs, CreateHmacResult),
    (verify_hmac, VerifyHmacArgs, VerifyHmacResult),
    (create_signature, CreateSignatureArgs, CreateSignatureResult),
    (verify_signature, VerifySignatureArgs, VerifySignatureResult),
    (
        reveal_counterparty_key_linkage,
        WalletRevealCounterpartyArgs,
        RevealCounterpartyKeyLinkageResult
    ),
    (
        reveal_specific_key_linkage,
        WalletRevealSpecificArgs,
        RevealSpecificKeyLinkageResult
    ),
    (create_action, CreateActionArgs, CreateActionResult),
    (sign_action, SignActionArgs, SignActionResult),
    (abort_action, AbortActionArgs, AbortActionResult),
    (list_actions, ListActionsArgs, ListActionsResult),
    (internalize_action, InternalizeActionArgs, InternalizeActionResult),
    (list_outputs, ListOutputsArgs, ListOutputsResult),
    (relinquish_output, RelinquishOutputArgs, RelinquishOutputResult),
    (acquire_certificate, AcquireCertificateArgs, WalletCertificate),
    (list_certificates, ListCertificatesArgs, ListCertificatesResult),
    (prove_certificate, ProveCertificateArgs, ProveCertificateResult),
    (
        relinquish_certificate,
        RelinquishCertificateArgs,
        RelinquishCertificateResult
    ),
    (
        discover_by_identity_key,
        DiscoverByIdentityKeyArgs,
        DiscoverCertificatesResult
    ),
    (
        discover_by_attributes,
        DiscoverByAttributesArgs,
        DiscoverCertificatesResult
    ),
}

// The opt-in pinned once over a real in-process wire transceiver and processor.
// A non-matching nonce's verify_hmac miss comes back as the wire's own frame
// (code 1, `Wallet operation failed`), which is not a clean miss, so the opt-in
// returns it as an error where the default is false.
#[tokio::test]
async fn the_opt_in_over_the_wire_answers_a_non_match_as_its_error_1503() {
    let wire = WireWallet(WalletWireTransceiver::new(LoopbackWire {
        processor: WalletWireProcessor::new(test_wallet()),
    }));
    let random = random_for(1);
    let nonce = garbage_nonce(&random);

    assert_eq!(
        verify_nonce(&nonce, &wire, None, Some("test.app")).await,
        Ok(false),
        "the default refuses a non-matching nonce over the wire"
    );
    match verify_nonce_with_options(&nonce, &wire, None, Some("test.app"), on()).await {
        Err(Error::WalletError(m)) => assert!(
            m.starts_with("wallet error (code 1)"),
            "expected the wire's code-1 miss frame, got: {m}"
        ),
        other => panic!("expected a code-1 wallet error, got {other:?}"),
    }
}
