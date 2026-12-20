//! No secret leaves through `Debug` or an error's text (the API read of
//! 2026-11-10, C-DEBUG, and the fold of PR #851): a `{:?}` of a value that
//! holds secret material, or of a struct that holds one, in a dependent's log
//! line or a panic message, writes the secret to the log, and so does an
//! error that echoes its input. Each type that holds a secret names itself
//! and redacts; the public half (a public key, a share's index, a count, a
//! URL) may be shown. Each door that parses secret material is run on
//! malformed forms of a real secret, and its error may carry no more than
//! `WINDOW_BOUND` characters of it. The ECDH shared secret is one such
//! value since #843d6: every door that derives it returns `SharedSecret`,
//! never a `PublicKey`, whose `Debug` printed the point.
//!
//! Every secret here is derived at run time from a fixed test vector (the
//! BIP-39 and BIP-32 specifications' entropy and seed, the scalar 2, a
//! SHA-256 of a label), never a literal secret text, and compared against the
//! formatted output in every encoding the crate writes it in.
#![cfg(all(feature = "compat", feature = "wallet"))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use bsv_rs::compat::bip32::{ExtendedKey, Network};
use bsv_rs::compat::bip39::Mnemonic;
use bsv_rs::primitives::bsv::shamir::split_private_key_with;

/// The coordinate draws of a fixed split (BRC-140's procedure, #854).
const DRAWS: [[u8; 32]; 3] = [[0xa1; 32], [0xa2; 32], [0xa3; 32]];
use bsv_rs::primitives::bsv::{PointInFiniteField, Polynomial};
use bsv_rs::primitives::encoding::to_base58;
use bsv_rs::primitives::p256::P256PrivateKey;
use bsv_rs::primitives::{to_hex, PrivateKey, SymmetricKey};
use bsv_rs::wallet::{CachedKeyDeriver, KeyDeriver, ProtoWallet};
use bsv_rs::Error;

/// BIP-39's test vector entropy `7f` x 16 (`bip-0039` vectors, English).
fn mnemonic() -> Mnemonic {
    Mnemonic::from_entropy(&[0x7f; 16]).expect("BIP-39 vector")
}

/// The scalar 2 (a fixed, public test key; 1 is the wallet's "anyone").
fn private_key() -> PrivateKey {
    let mut bytes = [0u8; 32];
    bytes[31] = 2;
    PrivateKey::from_bytes(&bytes).expect("scalar 2")
}

/// BIP-32 test vector 1's seed, `000102...0f`.
fn master() -> ExtendedKey {
    let seed: Vec<u8> = (0u8..16).collect();
    ExtendedKey::new_master(&seed, Network::Mainnet).expect("BIP-32 vector 1")
}

/// Both `{:?}` and `{:#?}` of `value`.
fn both<T: std::fmt::Debug>(value: &T) -> [String; 2] {
    [format!("{value:?}"), format!("{value:#?}")]
}

/// Every secret in `out` replaced by `x`s, longest first, so a failure's
/// message never carries one.
fn masked(out: &str, secrets: &[String]) -> String {
    let mut sorted: Vec<&String> = secrets.iter().collect();
    sorted.sort_by_key(|s| std::cmp::Reverse(s.len()));
    sorted.into_iter().fold(out.to_owned(), |acc, s| {
        acc.replace(s.as_str(), &"x".repeat(s.len()))
    })
}

fn assert_hides(what: &str, outputs: &[String], secrets: &[String]) {
    for out in outputs {
        for secret in secrets {
            assert!(
                !secret.is_empty() && !out.contains(secret.as_str()),
                "{what}: Debug output carries secret text ({} chars): {}",
                secret.len(),
                masked(out, secrets)
            );
        }
    }
}

fn mnemonic_secrets(m: &Mnemonic) -> Vec<String> {
    let mut s: Vec<String> = m.words().to_vec();
    s.push(m.phrase());
    s.push(to_hex(&m.entropy()));
    s
}

fn private_key_secrets(k: &PrivateKey) -> Vec<String> {
    vec![k.to_hex(), k.to_hex().to_uppercase(), k.to_wif()]
}

fn extended_key_secrets(k: &ExtendedKey) -> Vec<String> {
    let mut s = vec![k.to_string(), to_hex(k.chain_code())];
    s.extend(private_key_secrets(&k.private_key().expect("private form")));
    s
}

#[test]
fn a_mnemonic_debug_prints_no_word_of_the_phrase() {
    let m = mnemonic();
    let outputs = both(&m);
    assert_hides("Mnemonic", &outputs, &mnemonic_secrets(&m));
    assert!(outputs[0].starts_with("Mnemonic("), "{}", outputs[0]);
    assert!(outputs[0].contains("12 words"), "{}", outputs[0]);
}

#[test]
fn a_private_key_debug_prints_no_scalar_or_wif() {
    let k = private_key();
    assert_hides("PrivateKey", &both(&k), &private_key_secrets(&k));
}

#[test]
fn an_extended_private_key_debug_prints_no_xprv_chain_code_or_key() {
    let k = master();
    assert_hides("ExtendedKey", &both(&k), &extended_key_secrets(&k));
    let child = k.derive_path("m/0'/1").expect("path");
    assert_hides(
        "ExtendedKey child",
        &both(&child),
        &extended_key_secrets(&child),
    );
}

#[test]
fn a_symmetric_key_debug_prints_no_key_bytes() {
    let key = SymmetricKey::from_bytes(&[0x5a; 32]).expect("32 bytes");
    assert_hides("SymmetricKey", &both(&key), &[to_hex(key.as_bytes())]);
}

#[test]
fn a_p256_private_key_debug_prints_no_scalar() {
    let key = P256PrivateKey::from_bytes(&[0x11; 32]).expect("scalar");
    assert_hides("P256PrivateKey", &both(&key), &[key.to_hex()]);
}

#[test]
fn the_key_derivers_and_proto_wallet_print_no_root_key() {
    let k = private_key();
    let secrets = private_key_secrets(&k);
    assert_hides(
        "KeyDeriver",
        &both(&KeyDeriver::new(Some(k.clone()))),
        &secrets,
    );
    assert_hides(
        "CachedKeyDeriver",
        &both(&CachedKeyDeriver::new(Some(k.clone()), None)),
        &secrets,
    );
    assert_hides("ProtoWallet", &both(&ProtoWallet::new(Some(k))), &secrets);
}

/// #92: after the cached deriver and the wallet have derived for a
/// counterparty, and so keep its shared secret, neither `Debug` prints the
/// root key, the kept secret (its compressed bytes or its x) or a key
/// derived from it.
#[test]
fn the_cached_deriver_and_proto_wallet_print_no_kept_secret_after_use_92() {
    use bsv_rs::wallet::{
        Counterparty, CreateSignatureArgs, KeyDeriverApi, Protocol, SecurityLevel,
    };
    let k = private_key();
    let bob = PrivateKey::from_bytes(&bsv_rs::primitives::sha256(b"secret_debug #92 bob"))
        .expect("scalar");
    let shared = k.derive_shared_secret(&bob.public_key()).expect("ecdh");
    let protocol = Protocol::new(SecurityLevel::Counterparty, "kept secret");
    let counterparty = Counterparty::Other(bob.public_key());
    let mut secrets = private_key_secrets(&k);
    secrets.push(to_hex(&shared.to_compressed()));
    secrets.push(to_hex(&shared.x()));
    let deriver = CachedKeyDeriver::new(Some(k.clone()), None);
    for key_id in ["1", "2"] {
        let private = deriver
            .derive_private_key(&protocol, key_id, &counterparty)
            .expect("derives");
        secrets.extend(private_key_secrets(&private));
        let symmetric = deriver
            .derive_symmetric_key(&protocol, key_id, &counterparty)
            .expect("derives");
        secrets.push(to_hex(symmetric.as_bytes()));
    }
    assert_hides("CachedKeyDeriver after use", &both(&deriver), &secrets);
    let wallet = ProtoWallet::new(Some(k));
    for key_id in ["1", "2"] {
        wallet
            .create_signature(CreateSignatureArgs {
                hash_to_directly_sign: Some([0x5a; 32]),
                protocol_id: protocol.clone(),
                key_id: key_id.to_owned(),
                counterparty: Some(counterparty.clone()),
                ..Default::default()
            })
            .expect("signs");
    }
    assert_hides("ProtoWallet after use", &both(&wallet), &secrets);
}

/// The y coordinate of a share in every text the crate writes a `BigNumber`
/// in, and the share's own backup string.
fn share_secrets(p: &PointInFiniteField) -> Vec<String> {
    let y_bytes = p.y.to_bytes_be(32);
    vec![
        p.y.to_hex(),
        p.y.to_dec_string(),
        to_base58(&p.y.to_bytes_be_min()),
        to_hex(&y_bytes),
        p.to_point_string(),
    ]
}

#[test]
fn shamir_shares_debug_prints_no_share_value() {
    let key = private_key();
    let shares = split_private_key_with(&key, 2, 3, &[[0x42; 32]], &[0x5e; 64], &DRAWS)
        .expect("fixed coefficient split");
    let mut secrets: Vec<String> = shares.points.iter().flat_map(share_secrets).collect();
    secrets.extend(shares.to_backup_format().expect("written"));
    secrets.extend(private_key_secrets(&key));

    assert_hides("KeyShares", &both(&shares), &secrets);
    for point in &shares.points {
        assert_hides("PointInFiniteField", &both(point), &share_secrets(point));
    }
    let polynomial = Polynomial::new(shares.points.clone(), shares.threshold);
    assert_hides("Polynomial", &both(&polynomial), &secrets);
}

/// A dependent's struct that derives `Debug` over the secrets.
#[derive(Debug)]
#[allow(dead_code)] // Read only through Debug.
struct Holder {
    mnemonic: Mnemonic,
    key: PrivateKey,
    xprv: ExtendedKey,
    shares: bsv_rs::primitives::bsv::KeyShares,
    wallet: ProtoWallet,
}

#[test]
fn a_struct_holding_the_secrets_prints_none_of_them() {
    let m = mnemonic();
    let key = private_key();
    let xprv = master();
    let shares =
        split_private_key_with(&key, 2, 3, &[[0x42; 32]], &[0x5e; 64], &DRAWS).expect("split");
    let mut secrets = mnemonic_secrets(&m);
    secrets.extend(private_key_secrets(&key));
    secrets.extend(extended_key_secrets(&xprv));
    secrets.extend(shares.points.iter().flat_map(share_secrets));
    let holder = Holder {
        mnemonic: m,
        key: key.clone(),
        xprv,
        shares,
        wallet: ProtoWallet::new(Some(key)),
    };
    assert_hides("Holder", &both(&holder), &secrets);
}

#[test]
fn an_unknown_mnemonic_word_is_named_by_its_position_not_echoed() {
    let m = mnemonic();
    let mut words = m.words().to_vec();
    // A mistyped word of the phrase is still most of the word.
    words[2] = format!("{}q", words[2]);
    let typo = words[2].clone();
    let err = Mnemonic::from_phrase(&words.join(" ")).expect_err("unknown word");
    assert!(matches!(err, Error::InvalidMnemonicWord(_)), "{err:?}");
    let outputs = [err.to_string(), format!("{err:?}"), format!("{err:#?}")];
    let mut secrets = mnemonic_secrets(&m);
    secrets.push(typo);
    assert_hides("InvalidMnemonicWord", &outputs, &secrets);
    assert_eq!(
        err.to_string(),
        "invalid word in mnemonic: word 3 of 12 is not in the English wordlist"
    );
}

// ---------------------------------------------------------------------------
// The doors that parse secret material: no error text carries the input.
// ---------------------------------------------------------------------------

/// The longest run of input characters an error's `Display` or `Debug` may
/// carry. Three: the one character and its position the cold read of #851
/// saw (`Invalid character 'z' at position 31`), and short coincidences of
/// an error's own words with the input (`er `, a length's digits), while no
/// four characters of a secret's text are allowed through, so no BIP-39 word
/// (each fixed by its first four letters), no base58 or hex run longer than
/// 18 bits, and no echo of the input as a whole.
const WINDOW_BOUND: usize = 3;

/// A fixed, public test scalar of full entropy (no literal secret text in
/// the tree): SHA-256 of the file's name.
fn door_key() -> PrivateKey {
    let bytes = bsv_rs::primitives::sha256(b"tests/secret_debug.rs doors");
    PrivateKey::from_bytes(&bytes).expect("a scalar below the order")
}

/// The malformed forms of a secret text: one character changed, one
/// dropped, one added (an out-of-alphabet and an in-alphabet one), a
/// separator moved (or two characters swapped where none is), the text
/// truncated and doubled.
fn text_mutants(s: &str, sep: Option<char>) -> Vec<(&'static str, String)> {
    let chars: Vec<char> = s.chars().collect();
    let mut mid = chars.len() / 2;
    while sep.is_some_and(|c| chars[mid] == c) {
        mid += 1;
    }
    let with = |f: &dyn Fn(&mut Vec<char>)| {
        let mut c = chars.clone();
        f(&mut c);
        c.into_iter().collect::<String>()
    };
    let changed = with(&|c| c[mid] = if c[mid] == '2' { '3' } else { '2' });
    let moved = match sep.and_then(|c| chars.iter().position(|x| *x == c)) {
        Some(p) if p + 1 < chars.len() => with(&|c| c.swap(p, p + 1)),
        _ => with(&|c| c.swap(mid, mid + 1)),
    };
    vec![
        ("changed", changed),
        (
            "dropped",
            with(&|c| {
                c.remove(mid);
            }),
        ),
        ("added out of alphabet", with(&|c| c.insert(mid, '~'))),
        ("added in alphabet", with(&|c| c.insert(mid, '2'))),
        ("separator moved", moved),
        ("truncated", chars[..chars.len() / 2].iter().collect()),
        ("doubled", format!("{s}{s}")),
    ]
}

/// The malformed forms of secret bytes.
fn byte_mutants(b: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let mid = b.len() / 2;
    let with = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut c = b.to_vec();
        f(&mut c);
        c
    };
    vec![
        ("changed", with(&|c| c[mid] ^= 0xff)),
        (
            "dropped",
            with(&|c| {
                c.remove(mid);
            }),
        ),
        ("added", with(&|c| c.insert(mid, 0x5a))),
        ("swapped", with(&|c| c.swap(mid, mid + 1))),
        ("truncated", b[..mid].to_vec()),
        ("doubled", [b, b].concat()),
        ("all ones", vec![0xff; b.len()]),
    ]
}

/// The first run of more than `WINDOW_BOUND` characters of `secret` found in
/// `out`, as a count and an offset (never the run itself).
fn shared_window(out: &str, secret: &str) -> Option<(usize, usize)> {
    if let Some(run) = secret.strip_prefix(DECIMAL) {
        return out.contains(run).then_some((run.len(), 0));
    }
    let s: Vec<char> = secret.chars().collect();
    let n = WINDOW_BOUND + 1;
    (0..s.len().saturating_sub(n - 1))
        .find(|&i| out.contains(&s[i..i + n].iter().collect::<String>()))
        .map(|i| (n, i))
}

/// The texts a byte secret is printed in: hex either case, and `{:?}`'s
/// decimal list as runs of three elements (`167, 24, 192`), since a window of
/// four characters of a decimal list (`192,`) is any error's length.
fn byte_texts(b: &[u8]) -> Vec<String> {
    let mut texts = vec![to_hex(b), to_hex(b).to_uppercase()];
    texts.extend(
        b.windows(3)
            .map(|w| format!("{DECIMAL}{}, {}, {}", w[0], w[1], w[2])),
    );
    texts
}

/// Marks a secret text matched whole, never by its windows: a run of a
/// decimal byte list.
const DECIMAL: char = '\u{1}';

/// One door's verdict on one input: the error's texts, or `None` when the
/// input parsed.
fn error_texts<T>(r: bsv_rs::Result<T>) -> Option<[String; 3]> {
    r.err()
        .map(|e| [e.to_string(), format!("{e:?}"), format!("{e:#?}")])
}

/// One door on one input: the door, the case, the error's texts (`None` when
/// the input parsed), the secret texts they must not carry.
type Row = (String, &'static str, Option<[String; 3]>, Vec<String>);

#[test]
fn no_door_that_parses_secret_material_echoes_its_input_in_an_error() {
    use bsv_rs::compat::bip39::Language;
    use bsv_rs::primitives::bsv::KeyShares;

    let key = door_key();
    let key_bytes = key.to_bytes();
    let wif = key.to_wif();
    let xprv = ExtendedKey::new_master(&key_bytes, Network::Mainnet)
        .expect("seed")
        .to_string();
    let shares =
        split_private_key_with(&key, 2, 3, &[[0x42; 32]], &[0x5e; 64], &DRAWS).expect("split");
    let backup = shares.to_backup_format().expect("written");
    let entropy = bsv_rs::primitives::sha256(b"tests/secret_debug.rs entropy");

    // (door, case, the error's texts, the secret texts it must not carry)
    let mut rows: Vec<Row> = Vec::new();
    let mut texts_of_key = byte_texts(&key_bytes);
    texts_of_key.push(wif.clone());

    for (case, m) in text_mutants(&to_hex(&key_bytes), None) {
        let mut secret = texts_of_key.clone();
        secret.push(m.clone());
        rows.push((
            "PrivateKey::from_hex".into(),
            case,
            error_texts(PrivateKey::from_hex(&m)),
            secret.clone(),
        ));
        rows.push((
            "P256PrivateKey::from_hex".into(),
            case,
            error_texts(P256PrivateKey::from_hex(&m)),
            secret,
        ));
    }
    for (case, m) in text_mutants(&wif, None) {
        let mut secret = texts_of_key.clone();
        secret.push(m.clone());
        rows.push((
            "PrivateKey::from_wif".into(),
            case,
            error_texts(PrivateKey::from_wif(&m)),
            secret,
        ));
    }
    for (case, m) in byte_mutants(&key_bytes) {
        let mut secret = texts_of_key.clone();
        secret.extend(byte_texts(&m));
        rows.push((
            "PrivateKey::from_bytes".into(),
            case,
            error_texts(PrivateKey::from_bytes(&m)),
            secret.clone(),
        ));
        rows.push((
            "P256PrivateKey::from_bytes".into(),
            case,
            error_texts(P256PrivateKey::from_bytes(&m)),
            secret.clone(),
        ));
        rows.push((
            "SymmetricKey::from_bytes".into(),
            case,
            error_texts(SymmetricKey::from_bytes(&m)),
            secret,
        ));
    }
    let mut texts_of_xprv = texts_of_key.clone();
    texts_of_xprv.push(xprv.clone());
    for (case, m) in text_mutants(&xprv, None) {
        let mut secret = texts_of_xprv.clone();
        secret.push(m.clone());
        rows.push((
            "ExtendedKey::from_string".into(),
            case,
            error_texts(ExtendedKey::from_string(&m)),
            secret,
        ));
    }
    for language in [
        Language::ChineseSimplified,
        Language::ChineseTraditional,
        Language::Czech,
        Language::English,
        Language::French,
        Language::Italian,
        Language::Japanese,
        Language::Korean,
        Language::Spanish,
    ] {
        let m = Mnemonic::from_entropy_with_language(&entropy[..16], language).expect("entropy");
        let phrase = m.phrase();
        let sep = phrase.chars().find(|c| c.is_whitespace());
        let mut secret = mnemonic_secrets(&m);
        secret.push(phrase.clone());
        for (case, t) in text_mutants(&phrase, sep) {
            let mut s = secret.clone();
            s.push(t.clone());
            let door = format!("Mnemonic::from_phrase_with_language({language:?})");
            rows.push((
                door,
                case,
                error_texts(Mnemonic::from_phrase_with_language(&t, language)),
                s.clone(),
            ));
            if language == Language::English {
                rows.push((
                    "Mnemonic::from_phrase".into(),
                    case,
                    error_texts(Mnemonic::from_phrase(&t)),
                    s.clone(),
                ));
                rows.push((
                    "Mnemonic::from_binary".into(),
                    case,
                    error_texts(Mnemonic::from_binary(t.as_bytes())),
                    s,
                ));
            }
        }
    }
    let mut texts_of_entropy = byte_texts(&entropy);
    texts_of_entropy.extend(byte_texts(&entropy[..16]));
    for (case, m) in byte_mutants(&entropy[..16]) {
        let mut secret = texts_of_entropy.clone();
        secret.extend(byte_texts(&m));
        rows.push((
            "Mnemonic::from_entropy".into(),
            case,
            error_texts(Mnemonic::from_entropy(&m)),
            secret.clone(),
        ));
        rows.push((
            "Mnemonic::from_entropy_with_language".into(),
            case,
            error_texts(Mnemonic::from_entropy_with_language(&m, Language::Japanese)),
            secret,
        ));
    }
    // A share's secret is its y; x, the threshold and the integrity are public.
    for point in &shares.points {
        let y = point
            .to_point_string()
            .split('.')
            .nth(1)
            .expect("y")
            .to_owned();
        let mut secret = share_secrets(point);
        secret.push(y);
        secret.extend(texts_of_key.clone());
        for (case, m) in text_mutants(&backup[0], Some('.')) {
            let all = [m, backup[1].clone()];
            rows.push((
                "KeyShares::from_backup_format".into(),
                case,
                error_texts(
                    KeyShares::from_backup_format(&all).and_then(|s| s.recover_private_key()),
                ),
                secret.clone(),
            ));
        }
        for (case, m) in text_mutants(&point.to_point_string(), Some('.')) {
            rows.push((
                "PointInFiniteField::from_string".into(),
                case,
                error_texts(PointInFiniteField::from_string(&m)),
                secret.clone(),
            ));
        }
    }
    // The legacy reader (#854) on a backup bsv-rs 0.8.5 wrote of the key 1
    // (`tests/shamir_backup_854.rs`' constant): a share's y is its secret.
    let legacy = [
        "2.GUibg2QL6Zip4QDpTAiPhM5zaMAxoXJBWFxVszov1Wch.2.GuMr",
        "4.CyX42Vhnhbgu336cu9nahbewE4EEv9kMYfxqv9oJ4JDj.2.GuMr",
    ];
    for share in legacy {
        let y = share.split('.').nth(1).expect("y").to_owned();
        let other = legacy.iter().find(|s| **s != share).expect("the other");
        for (case, m) in text_mutants(share, Some('.')) {
            let all = [m, other.to_string()];
            rows.push((
                "recover_private_key_from_legacy_backup".into(),
                case,
                error_texts(
                    bsv_rs::primitives::bsv::shamir::recover_private_key_from_legacy_backup(&all),
                ),
                vec![y.clone(), share.to_owned()],
            ));
        }
    }

    let mut bad = Vec::new();
    let mut refused = 0;
    for (door, case, errors, secrets) in &rows {
        let Some(errors) = errors else { continue };
        refused += 1;
        for text in errors {
            for secret in secrets {
                if let Some((n, at)) = shared_window(text, secret) {
                    bad.push(format!(
                        "{door} ({case}): its error carries {n} characters of the input (from offset {at} of a secret text of {} chars): {}",
                        secret.chars().count(),
                        masked(text, secrets)
                    ));
                }
            }
        }
    }
    bad.sort();
    bad.dedup();
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    assert!(
        refused * 2 > rows.len(),
        "most malformed inputs are refused: {refused} of {}",
        rows.len()
    );
}

// ---------------------------------------------------------------------------
// The service credentials: present or absent, never the value or its length.
// ---------------------------------------------------------------------------

/// A credential derived at run time (no literal in the tree), its length 64.
fn credential(label: &str) -> String {
    to_hex(&bsv_rs::primitives::sha256(label.as_bytes()))
}

/// `{:?}` and `{:#?}` of `value` carry no run of more than `WINDOW_BOUND`
/// characters of `secret`, nor its length, and say it is there.
fn assert_credential_hidden<T: std::fmt::Debug>(what: &str, value: &T, secret: &str) {
    for out in both(value) {
        assert!(
            shared_window(&out, secret).is_none(),
            "{what}: Debug carries the credential: {}",
            out.replace(secret, "xxxx")
        );
        assert!(!out.contains("64"), "{what}: Debug carries a length: {out}");
        assert!(out.contains("<redacted>"), "{what}: {out}");
        assert!(out.starts_with(what), "{what}: {out}");
    }
}

#[test]
#[allow(deprecated)] // ArcConfig, deprecated since 0.9.0 (#350)
fn an_arc_config_debug_prints_no_api_key() {
    use bsv_rs::transaction::ArcConfig;
    let key = credential("arc api key");
    let config = ArcConfig {
        api_key: Some(key.clone()),
        ..ArcConfig::default()
    };
    assert_credential_hidden("ArcConfig", &config, &key);
    assert!(format!("{config:?}").contains("https://arc.gorillapool.io"));
    let none = format!("{:?}", ArcConfig::default());
    assert!(none.contains("api_key: None"), "{none}");
}

#[test]
fn a_teranode_config_debug_prints_no_api_key() {
    use bsv_rs::transaction::TeranodeConfig;
    let key = credential("teranode api key");
    let config = TeranodeConfig::new("https://teranode.invalid")
        .with_api_key(Some(key.clone()))
        .with_timeout_ms(7);
    assert_credential_hidden("TeranodeConfig", &config, &key);
    assert_eq!(
        format!("{config:?}"),
        "TeranodeConfig { url: \"https://teranode.invalid\", api_key: Some(<redacted>), timeout_ms: 7 }"
    );
}

#[test]
fn a_whatsonchain_config_debug_prints_no_api_key() {
    use bsv_rs::transaction::WocBroadcastConfig;
    let key = credential("woc api key");
    let config = WocBroadcastConfig::default()
        .with_api_key(Some(key.clone()))
        .with_base_url(Some("https://woc.invalid".into()));
    assert_credential_hidden("WocBroadcastConfig", &config, &key);
    assert!(format!("{config:?}").contains("https://woc.invalid"));
}

#[test]
fn a_live_policy_config_debug_prints_no_api_key() {
    use bsv_rs::transaction::LivePolicyConfig;
    let key = credential("live policy api key");
    let config = LivePolicyConfig::default()
        .with_policy_url("https://policy.invalid/v1/policy".into())
        .with_api_key(Some(key.clone()));
    assert_credential_hidden("LivePolicyConfig", &config, &key);
    assert!(format!("{config:?}").contains("cache_ttl: 300s"));
}

#[test]
fn a_block_headers_service_config_debug_prints_no_auth_token() {
    use bsv_rs::transaction::BlockHeadersServiceConfig;
    let token = credential("headers auth token");
    let config = BlockHeadersServiceConfig::default().with_auth_token(Some(token.clone()));
    assert_credential_hidden("BlockHeadersServiceConfig", &config, &token);
    let none = format!("{:#?}", BlockHeadersServiceConfig::default());
    assert!(none.contains("auth_token: None"), "{none}");
}

/// The header names whose values are credentials by use, not by any list a
/// redaction could keep: the first fold's `Authorization` and the six the
/// second fold's class names (an invented one among them), each with a value
/// of its own, in three letter cases (`credential` of the name and the case).
#[cfg(feature = "auth")]
const SECRET_HEADERS: &[&str] = &[
    "Authorization",
    "Cookie",
    "Set-Cookie",
    "Proxy-Authorization",
    "X-API-Key",
    "X-Auth-Token",
    "X-Whatever-Secret",
    "X-Bsv-Topic",
];

/// Names whose values are public by their protocol, with a value each must
/// still print (`debug_redact::PUBLIC_HEADERS`).
#[cfg(feature = "auth")]
const PUBLIC_HEADERS: &[(&str, &str)] = &[
    ("Content-Type", "application/json"),
    ("content-length", "1234"),
    ("ACCEPT", "text/plain"),
    ("x-bsv-auth-identity-key", "visible-identity"),
    ("X-BSV-AUTH-NONCE", "visible-nonce"),
];

/// Every secret header in three cases (`(name, value)`), then the public.
#[cfg(feature = "auth")]
fn headers() -> (Vec<(String, String)>, Vec<String>) {
    let mut list = Vec::new();
    let mut values = Vec::new();
    for name in SECRET_HEADERS {
        for case in [name.to_string(), name.to_lowercase(), name.to_uppercase()] {
            let value = credential(&format!("header {case}"));
            list.push((case, value.clone()));
            values.push(value);
        }
    }
    for (name, value) in PUBLIC_HEADERS {
        list.push(((*name).into(), (*value).into()));
    }
    (list, values)
}

#[cfg(feature = "auth")]
#[test]
fn the_http_shapes_holding_headers_print_no_header_value_but_the_public_ones() {
    use bsv_rs::auth::transports::http::{HttpRequest, HttpResponse};
    use bsv_rs::auth::{AuthFetchOptions, Response};
    let (list, values) = headers();
    let query = credential("request search");
    let request = HttpRequest {
        request_id: [0; 32],
        method: "POST".into(),
        path: "/a".into(),
        search: format!("?api_key={query}"),
        headers: list.clone(),
        body: vec![],
    };
    let response = HttpResponse {
        request_id: [0; 32],
        status: 200,
        headers: list.clone(),
        body: vec![],
    };
    let options = AuthFetchOptions::default().with_headers(list.clone());
    let answer = Response::new(200, list.clone(), vec![]);
    let redacted = SECRET_HEADERS.len() * 3;
    let mut secrets = values;
    secrets.push(query);
    for (what, outs) in [
        ("HttpRequest", both(&request)),
        ("HttpResponse", both(&response)),
        ("AuthFetchOptions", both(&options)),
        ("Response", both(&answer)),
    ] {
        for out in outs {
            for value in &secrets {
                assert!(
                    shared_window(&out, value).is_none(),
                    "{what}: Debug carries a header value: {}",
                    masked(&out, &secrets)
                );
            }
            assert!(out.starts_with(what), "{what}: {out}");
            for (name, _) in &list {
                assert!(
                    out.contains(&format!("\"{name}\"")),
                    "{what}: {name}: {out}"
                );
            }
            for (_, value) in PUBLIC_HEADERS {
                assert!(
                    out.contains(&format!("\"{value}\"")),
                    "{what}: {value}: {out}"
                );
            }
            let search = usize::from(what == "HttpRequest");
            assert_eq!(
                out.matches("<redacted>").count(),
                redacted + search,
                "{what}: {out}"
            );
        }
    }
}

/// A URL carrying a credential as user info and in its query and fragment,
/// each part a credential of its own, and the parts that must still print.
fn credential_url(label: &str) -> (String, Vec<String>) {
    let user = credential(&format!("{label} user"));
    let pass = credential(&format!("{label} pass"));
    let key = credential(&format!("{label} query"));
    let frag = credential(&format!("{label} fragment"));
    (
        format!("https://{user}:{pass}@host.invalid:8443/v1/path?api_key={key}#{frag}"),
        vec![user, pass, key, frag],
    )
}

/// `{:?}` and `{:#?}` of `value` carry none of the URL's credentials and
/// still carry its scheme, host, port and path.
fn assert_url_hidden<T: std::fmt::Debug>(what: &str, value: &T, secrets: &[String]) {
    for out in both(value) {
        for secret in secrets {
            assert!(
                shared_window(&out, secret).is_none(),
                "{what}: Debug carries the URL's credential: {}",
                masked(&out, secrets)
            );
        }
        assert!(!out.contains("api_key="), "{what}: {out}");
        assert!(
            out.contains("\"https://<redacted>@host.invalid:8443/v1/path?<redacted>#<redacted>\""),
            "{what}: {out}"
        );
        assert!(out.starts_with(what), "{what}: {out}");
    }
}

#[test]
#[allow(deprecated)] // ArcConfig, deprecated since 0.9.0 (#350)
fn the_service_configurations_print_no_credential_in_their_url() {
    use bsv_rs::transaction::{
        ArcConfig, BlockHeadersServiceConfig, LivePolicyConfig, TeranodeConfig, WocBroadcastConfig,
    };
    let (url, secrets) = credential_url("arc");
    let arc = ArcConfig {
        url,
        ..ArcConfig::default()
    };
    assert_url_hidden("ArcConfig", &arc, &secrets);
    let (url, secrets) = credential_url("teranode");
    let teranode = TeranodeConfig::new(url)
        .with_api_key(None)
        .with_timeout_ms(7);
    assert_url_hidden("TeranodeConfig", &teranode, &secrets);
    let (url, secrets) = credential_url("woc");
    let woc = WocBroadcastConfig::default().with_base_url(Some(url));
    assert_url_hidden("WocBroadcastConfig", &woc, &secrets);
    let (url, secrets) = credential_url("policy");
    let policy = LivePolicyConfig::default().with_policy_url(url);
    assert_url_hidden("LivePolicyConfig", &policy, &secrets);
    let (url, secrets) = credential_url("headers");
    let headers = BlockHeadersServiceConfig::default().with_base_url(url);
    assert_url_hidden("BlockHeadersServiceConfig", &headers, &secrets);
    // Text that is no URL prints nothing of itself.
    let junk = credential("not a url");
    let teranode = TeranodeConfig::new(format!("{junk}@host"))
        .with_api_key(None)
        .with_timeout_ms(7);
    let out = format!("{teranode:?}");
    assert!(shared_window(&out, &junk).is_none(), "{out}");
    assert!(out.contains("url: <unparsed url>"), "{out}");
}

#[test]
fn an_acquire_certificate_args_prints_no_credential_in_its_certifier_url() {
    use bsv_rs::wallet::{AcquireCertificateArgs, AcquisitionProtocol};
    let (url, secrets) = credential_url("certifier");
    let args = AcquireCertificateArgs {
        certificate_type: "dHlwZQ==".into(),
        certifier: "02aa".into(),
        acquisition_protocol: AcquisitionProtocol::Issuance,
        fields: bsv_rs::SeededIndexMap::default(),
        serial_number: None,
        revocation_outpoint: None,
        signature: None,
        certifier_url: Some(url),
        keyring_revealer: None,
        keyring_for_subject: None,
        privileged: None,
        privileged_reason: None,
    };
    assert_url_hidden("AcquireCertificateArgs", &args, &secrets);
    assert!(format!("{args:?}").contains("certifier: \"02aa\""));
}

#[cfg(feature = "websocket")]
#[test]
fn the_websocket_options_print_no_credential_in_their_url() {
    use bsv_rs::auth::transports::WebSocketTransportOptions;
    let (url, secrets) = credential_url("websocket");
    let options = WebSocketTransportOptions::new(url).with_read_deadline_secs(Some(5));
    assert_url_hidden("WebSocketTransportOptions", &options, &secrets);
}

#[cfg(feature = "auth")]
#[test]
fn the_http_transport_redacts_its_base_url_in_debug_1624() {
    use bsv_rs::auth::SimplifiedFetchTransport;
    let (url, secrets) = credential_url("http transport");
    let transport = SimplifiedFetchTransport::new(&url);
    assert_url_hidden("SimplifiedFetchTransport", &transport, &secrets);
}

#[test]
fn the_whatsonchain_tracker_redacts_its_base_url_override_in_debug_1624() {
    use bsv_rs::transaction::{WhatsOnChainTracker, WocNetwork};
    let (url, secrets) = credential_url("whatsonchain");
    let tracker = WhatsOnChainTracker::with_base_url(&url, WocNetwork::Mainnet);
    assert_url_hidden("WhatsOnChainTracker", &tracker, &secrets);
}

#[test]
fn a_malformed_share_is_named_by_its_index_not_echoed() {
    use bsv_rs::primitives::bsv::KeyShares;
    let key = door_key();
    let shares =
        split_private_key_with(&key, 2, 3, &[[0x42; 32]], &[0x5e; 64], &DRAWS).expect("split");
    let backup = shares.to_backup_format().expect("written");
    let point = shares.points[1].to_point_string();
    // A share with a fifth part and a point with a third: the text carries y.
    let bad = [backup[0].clone(), format!("{}.{}", backup[1], backup[1])];
    let err = KeyShares::from_backup_format(&bad).expect_err("five parts");
    let mut secrets = share_secrets(&shares.points[1]);
    secrets.push(bad[1].clone());
    let outputs = [err.to_string(), format!("{err:?}"), format!("{err:#?}")];
    assert_hides("KeyShares::from_backup_format", &outputs, &secrets);
    // The reference's words (`ts-stack@edf6e03` `PrivateKey.ts:69-75`).
    assert_eq!(
        err.to_string(),
        "cryptographic operation failed: Invalid share format in share 1. Expected format: \"x.y.t.i\""
    );
    let err =
        PointInFiniteField::from_string(&format!("{point}.{point}")).expect_err("three parts");
    let outputs = [err.to_string(), format!("{err:?}"), format!("{err:#?}")];
    assert_hides(
        "PointInFiniteField::from_string",
        &outputs,
        &share_secrets(&shares.points[1]),
    );
    // The reference's words (`Polynomial.ts:32-45`).
    assert_eq!(
        err.to_string(),
        "invalid base58 string: Finite-field point must use a bounded canonical Base58 representation"
    );
}

// ---------------------------------------------------------------------------
// The ECDH shared secret (#843d6): every door that derives it returns a type
// whose `Debug` prints no secret.
// ---------------------------------------------------------------------------

/// A dependent's struct that derives `Debug` over a shared secret (generic,
/// so the test reads the same before and after the type changed).
#[derive(Debug)]
#[allow(dead_code)] // Read only through Debug.
struct HeldSecret<T> {
    shared: T,
}

/// The texts the shared secret is written in: its compressed hex and x's hex
/// (either case), and `byte_texts` of the 33 bytes.
fn shared_secret_texts(compressed: &[u8; 33], x: &[u8; 32]) -> Vec<String> {
    let mut texts = byte_texts(compressed);
    texts.push(to_hex(x));
    texts.push(to_hex(x).to_uppercase());
    texts
}

fn assert_no_shared_window(what: &str, outputs: &[String], secrets: &[String]) {
    for out in outputs {
        for secret in secrets {
            assert!(
                shared_window(out, secret).is_none(),
                "{what}: Debug carries a run of the shared secret {:?}",
                shared_window(out, secret)
            );
        }
    }
}

#[test]
fn the_ecdh_shared_secret_is_not_printed_by_debug_843d6() {
    use bsv_rs::wallet::{Counterparty, KeyDeriverApi};

    let alice = door_key();
    let bob = PrivateKey::from_bytes(&bsv_rs::primitives::sha256(b"tests/secret_debug.rs ecdh"))
        .expect("a scalar below the order");
    let deriver = KeyDeriver::new(Some(alice.clone()));
    let cached = CachedKeyDeriver::new(Some(alice.clone()), None);
    let other = Counterparty::Other(bob.public_key());

    let doors = [
        (
            "PrivateKey::derive_shared_secret",
            alice.derive_shared_secret(&bob.public_key()).expect("ecdh"),
        ),
        (
            "PublicKey::derive_shared_secret",
            bob.public_key().derive_shared_secret(&alice).expect("ecdh"),
        ),
        (
            "KeyDeriver::reveal_counterparty_secret",
            deriver.reveal_counterparty_secret(&other).expect("reveal"),
        ),
        (
            "KeyDeriverApi::reveal_counterparty_secret (KeyDeriver)",
            KeyDeriverApi::reveal_counterparty_secret(&deriver, &other).expect("reveal"),
        ),
        (
            "KeyDeriverApi::reveal_counterparty_secret (CachedKeyDeriver)",
            KeyDeriverApi::reveal_counterparty_secret(&cached, &other).expect("reveal"),
        ),
    ];
    let compressed = doors[0].1.to_compressed();
    let secrets = shared_secret_texts(&compressed, &doors[0].1.x());
    for (door, shared) in &doors {
        assert_eq!(shared.to_compressed(), compressed, "{door}: the same point");
        assert_no_shared_window(door, &both(shared), &secrets);
        let held = HeldSecret {
            shared: shared.clone(),
        };
        assert_no_shared_window(&format!("a struct holding {door}"), &both(&held), &secrets);
        // The exact text (#843d6's fold, the strength read's S7): a `Debug`
        // that wrote the point in a form the windows above do not read
        // (base64, y) is refused here.
        assert_eq!(format!("{shared:?}"), "SharedSecret { .. }", "{door}");
        assert_eq!(format!("{shared:#?}"), "SharedSecret { .. }", "{door}");
        assert_eq!(
            format!("{held:?}"),
            "HeldSecret { shared: SharedSecret { .. } }",
            "{door}"
        );
        assert_eq!(
            format!("{held:#?}"),
            "HeldSecret {\n    shared: SharedSecret { .. },\n}",
            "{door}"
        );
    }
}

/// A paid request's handed-back payment (#1060): the `x-bsv-payment`
/// header's text carries the signed payment transaction, so `Debug` of the
/// record, and of the error that holds it, writes it as `<redacted>`.
#[cfg(feature = "auth")]
#[test]
fn a_handed_back_payment_prints_no_header_1060() {
    let transaction = bsv_rs::primitives::to_base64(&[1, 2, 3, 4]);
    let header = format!(r#"{{"transaction":"{transaction}"}}"#);
    let record = bsv_rs::UnresolvedPayment::new(None, header, "gave up");
    let error = Error::PaymentUnresolved(Box::new(record.clone()));
    for shown in both(&record).into_iter().chain(both(&error)) {
        assert!(!shown.contains(&transaction), "{shown}");
        assert_eq!(shown.matches("<redacted>").count(), 1, "{shown}");
    }
}

// ---------------------------------------------------------------------------
// The holders (#1336): every public type implements `Debug`, so a type that
// holds a secret, a credential or an endpoint prints none of it.
// ---------------------------------------------------------------------------

/// The generator's state K and V are its secret: the exact text names the
/// hash alone, plain and pretty, so a `Debug` that printed either fails here.
#[test]
fn an_hmac_drbg_debug_prints_no_k_or_v_1336() {
    use bsv_rs::primitives::HmacDrbg;
    let entropy = bsv_rs::primitives::sha256(b"drbg entropy");
    let drbg = HmacDrbg::new(&entropy, b"drbg nonce", b"");
    assert_eq!(
        both(&drbg),
        [
            "HmacDrbg { hash_len: 32, use_sha512: false, .. }".to_owned(),
            "HmacDrbg {\n    hash_len: 32,\n    use_sha512: false,\n    ..\n}".to_owned(),
        ]
    );
}

/// The three broadcasters, the headers tracker and the live fee model print
/// their configuration through its redacting `Debug`: the credential as
/// `Some(<redacted>)`, the URL's user info, query and fragment redacted.
#[test]
#[allow(deprecated)] // ArcBroadcaster and ArcConfig, deprecated since 0.9.0 (#350)
fn the_services_holding_a_credential_print_none_of_it_1336() {
    use bsv_rs::transaction::{
        ArcBroadcaster, ArcConfig, BlockHeadersServiceConfig, BlockHeadersServiceTracker,
        LivePolicy, LivePolicyConfig, TeranodeBroadcaster, TeranodeConfig, WhatsOnChainBroadcaster,
        WocBroadcastConfig,
    };
    let key = credential("arc broadcaster key");
    let (url, secrets) = credential_url("arc broadcaster");
    let arc = ArcBroadcaster::with_config(ArcConfig {
        url,
        api_key: Some(key.clone()),
        ..ArcConfig::default()
    })
    .expect("an ARC configuration");
    assert_credential_hidden("ArcBroadcaster", &arc, &key);
    assert_url_hidden("ArcBroadcaster", &arc, &secrets);

    let key = credential("teranode broadcaster key");
    let (url, secrets) = credential_url("teranode broadcaster");
    let teranode =
        TeranodeBroadcaster::with_config(TeranodeConfig::new(url).with_api_key(Some(key.clone())))
            .expect("a Teranode configuration");
    assert_credential_hidden("TeranodeBroadcaster", &teranode, &key);
    assert_url_hidden("TeranodeBroadcaster", &teranode, &secrets);

    let key = credential("woc broadcaster key");
    let (url, secrets) = credential_url("woc broadcaster");
    let woc = WhatsOnChainBroadcaster::with_config(
        WocBroadcastConfig::default()
            .with_api_key(Some(key.clone()))
            .with_base_url(Some(url)),
    );
    assert_credential_hidden("WhatsOnChainBroadcaster", &woc, &key);
    assert_url_hidden("WhatsOnChainBroadcaster", &woc, &secrets);

    let token = credential("headers tracker token");
    let (url, secrets) = credential_url("headers tracker");
    let tracker = BlockHeadersServiceTracker::with_config(
        BlockHeadersServiceConfig::default()
            .with_base_url(url)
            .with_auth_token(Some(token.clone())),
    )
    .expect("a headers service configuration");
    assert_credential_hidden("BlockHeadersServiceTracker", &tracker, &token);
    assert_url_hidden("BlockHeadersServiceTracker", &tracker, &secrets);

    let key = credential("live policy key");
    let (url, secrets) = credential_url("live policy");
    let policy = LivePolicy::with_config(
        LivePolicyConfig::default()
            .with_policy_url(url)
            .with_api_key(Some(key.clone())),
    )
    .expect("a live policy configuration");
    assert_credential_hidden("LivePolicy", &policy, &key);
    assert_url_hidden("LivePolicy", &policy, &secrets);
}

/// The two HTTP wallet substrates refuse an endpoint carrying a credential
/// at construction, and print the one they hold as an origin and nothing of
/// their client.
#[cfg(feature = "http")]
#[test]
fn the_http_wallet_substrates_print_their_origin_and_no_client_1336() {
    use bsv_rs::wallet::substrates::{HttpWalletJson, HttpWalletWire};
    let url = Some("https://wallet.invalid:8443".to_owned());
    let json = HttpWalletJson::new(None, url.clone()).expect("a JSON wallet endpoint");
    assert_eq!(
        format!("{json:?}"),
        "HttpWalletJson { base_url: \"https://wallet.invalid:8443\", originator: None, deadline: None, .. }"
    );
    let wire = HttpWalletWire::new(None, url).expect("a wire wallet endpoint");
    assert_eq!(
        format!("{wire:?}"),
        "HttpWalletWire { base_url: \"https://wallet.invalid:8443\", originator: None, deadline: None, .. }"
    );
}

/// The uploader's configuration holds its URL as given and prints it
/// redacted; the uploader refuses one carrying a credential and prints the
/// origin it holds and nothing of its client.
#[cfg(feature = "storage")]
#[test]
fn the_storage_uploader_prints_no_credential_in_its_url_1336() {
    use bsv_rs::storage::{StorageUploader, StorageUploaderConfig};
    let (url, secrets) = credential_url("storage uploader");
    assert_url_hidden(
        "StorageUploaderConfig",
        &StorageUploaderConfig::new(url),
        &secrets,
    );
    let uploader = StorageUploader::new(StorageUploaderConfig::new("https://storage.invalid"))
        .expect("a storage endpoint");
    let shown = format!("{uploader:?}");
    assert!(
        shown.starts_with("StorageUploader { base_url: \"https://storage.invalid\", ")
            && shown.ends_with(", .. }"),
        "{shown}"
    );
}

// ---------------------------------------------------------------------------
// The readers of outside bytes and the spend's parameters (#1336): each
// prints where it stands, its indexes and its counts, never a byte it holds.
// ---------------------------------------------------------------------------

/// A pattern no count, index or offset of these cases spells.
const PATTERN: [u8; 8] = [0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce];

/// `{:?}` and `{:#?}` of `value` carry the pattern in none of the forms a
/// derived `Debug` would write it: hex either case, the byte list's decimal
/// (plain and pretty) and the bytes' `0x` hex.
fn assert_no_pattern<T: std::fmt::Debug>(what: &str, value: &T) {
    let hex = to_hex(&PATTERN);
    let decimal: Vec<String> = PATTERN.iter().map(u8::to_string).collect();
    for out in both(value) {
        assert!(out.starts_with(what), "{what}: {out}");
        let flat: String = out.chars().filter(|c| !c.is_whitespace()).collect();
        for form in [
            hex.clone(),
            hex.to_uppercase(),
            decimal[..4].join(","),
            "0xde".to_owned(),
        ] {
            assert!(
                !flat.contains(&form) && !out.contains(&form),
                "{what}: Debug carries the bytes ({form}): {out}"
            );
        }
    }
}

/// `{:?}` and `{:#?}` of `value` carry each of `shown` (a field's name, or a
/// field and its value), so a `fmt` that writes the type's name alone fails.
fn assert_names<T: std::fmt::Debug>(what: &str, value: &T, shown: &[&str]) {
    let plain = format!("{value:?}");
    for name in shown {
        assert!(plain.contains(name), "{what}: no {name}: {plain}");
    }
    let pretty = format!("{value:#?}");
    for name in shown {
        let field = name.split(':').next().unwrap_or(name);
        assert!(pretty.contains(field), "{what}: no {field}: {pretty}");
    }
}

/// A locking script that pushes the pattern and an unlocking script that
/// pushes it too, so a `Debug` printing either script, or a stack holding
/// them, prints the pattern.
fn pattern_scripts() -> (
    bsv_rs::script::LockingScript,
    bsv_rs::script::UnlockingScript,
) {
    let mut push = vec![PATTERN.len() as u8];
    push.extend_from_slice(&PATTERN);
    let mut lock = push.clone();
    lock.push(0x87); // OP_EQUAL
    (
        bsv_rs::script::LockingScript::from_binary(&lock).expect("a locking script"),
        bsv_rs::script::UnlockingScript::from_binary(&push).expect("an unlocking script"),
    )
}

/// `SpendParams`, `TxSpendParams` and the `Spend` built from them print
/// their indexes, counts and budgets under every field name a caller looks
/// for, and no byte of a script, an input or an output.
#[test]
fn the_spend_and_its_parameters_print_no_script_byte_1336() {
    use bsv_rs::primitives::bsv::sighash::TxSighashCache;
    use bsv_rs::primitives::bsv::{TxInput, TxOutput};
    use bsv_rs::script::{Spend, SpendParams, TxSpendParams};
    let (locking_script, unlocking_script) = pattern_scripts();
    let other = TxInput {
        txid: [7; 32],
        output_index: 1,
        script: PATTERN.to_vec(),
        sequence: 0xffff_ffff,
    };
    let output = TxOutput {
        satoshis: 5,
        script: PATTERN.to_vec(),
    };
    let params = SpendParams {
        source_txid: [9; 32],
        source_output_index: 0,
        source_satoshis: 10,
        locking_script: locking_script.clone(),
        transaction_version: 1,
        other_inputs: vec![other.clone()],
        outputs: vec![output.clone()],
        input_index: 1,
        unlocking_script: unlocking_script.clone(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    };
    assert_no_pattern("SpendParams", &params);
    let shown = format!("{params:?}");
    for name in [
        "source_txid",
        "source_output_index",
        "locking_script: <10 bytes>",
        "other_inputs: <1 inputs>",
        "outputs: <1 outputs>",
        "input_index: 1",
        "unlocking_script: <9 bytes>",
        "memory_limit",
        "work_limit",
    ] {
        assert!(shown.contains(name), "{name}: {shown}");
    }

    // One step: the unlocking script's push is on the stack, then the verdict.
    let mut spend = Spend::new(params);
    spend.step().expect("a step");
    assert_no_pattern("Spend", &spend);
    assert_names("Spend", &spend, &["program_counter: 1", "stack_depth: 1"]);
    assert!(spend.validate().expect("a verdict"), "the pattern spends");
    assert_no_pattern("Spend", &spend);
    assert_names("Spend", &spend, &["input_index: 1", "work_spent"]);

    let mut this = other.clone();
    this.script = unlocking_script.to_binary();
    let tx = TxSighashCache::new(1, vec![other, this], vec![output], 0);
    let params = TxSpendParams {
        transaction: std::sync::Arc::new(tx),
        input_index: 1,
        source_satoshis: 10,
        locking_script,
        unlocking_script,
        memory_limit: None,
        work_limit: None,
    };
    assert_no_pattern("TxSpendParams", &params);
    let shown = format!("{params:?}");
    for name in [
        "transaction: TxSighashCache { version: 1, inputs: <2 inputs>, outputs: <1 outputs>",
        "input_index: 1",
        "locking_script: <10 bytes>",
        "unlocking_script: <9 bytes>",
    ] {
        assert!(shown.contains(name), "{name}: {shown}");
    }
}

/// A megabyte script of one-byte push opcodes (`OP_1`, a million chunks once
/// parsed) is printed by its byte length, and the `{:?}` parses nothing: the
/// script's chunk list is still unbuilt after it, so a bounded read of it
/// declines at the bound's first chunk rather than judging a held list of a
/// million (whose header memory would be the figure attempted).
#[test]
fn the_spend_parameters_print_a_script_by_its_length_and_parse_nothing_1336() {
    use bsv_rs::script::{LockingScript, ScriptChunk, SpendParams, UnlockingScript};
    const LEN: usize = 1 << 20;
    let params = SpendParams {
        source_txid: [9; 32],
        source_output_index: 0,
        source_satoshis: 10,
        locking_script: LockingScript::from_binary(&vec![0x51; LEN]).expect("a script"),
        transaction_version: 1,
        other_inputs: Vec::new(),
        outputs: Vec::new(),
        input_index: 0,
        unlocking_script: UnlockingScript::from_binary(&[0x51]).expect("a script"),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    };
    let shown = format!("{params:?} {params:#?}");
    assert!(
        shown.contains(&format!("locking_script: <{LEN} bytes>")),
        "{shown}"
    );
    let unit = size_of::<ScriptChunk>();
    match params.locking_script.as_script().chunks_bounded(Some(unit)) {
        Err(Error::ScriptResourceLimit(limit)) => assert!(
            limit.attempted <= 2 * unit as u64,
            "the Debug parsed the script: a held list of {} header bytes judged",
            limit.attempted
        ),
        other => panic!("a megabyte script within one chunk's budget: {other:?}"),
    }
}

/// A script held as chunks (a million `OP_1`, never serialized) is printed by
/// its chunk count, and printing the parameters, plain and pretty, leaves the
/// script as it was: its own `{:?}`, which shows whether its bytes are built,
/// is the same before and after. The bytes are built only by the cache's fill,
/// so an unchanged script is one the `{:?}` did not serialize.
#[test]
fn the_spend_parameters_print_a_chunk_held_script_by_its_count_and_change_nothing_1336() {
    use bsv_rs::script::{op::OP_1, LockingScript, ScriptChunk, SpendParams, UnlockingScript};
    const COUNT: usize = 1 << 20;
    let chunks = vec![ScriptChunk::new_opcode(OP_1); COUNT];
    let params = SpendParams {
        source_txid: [9; 32],
        source_output_index: 0,
        source_satoshis: 10,
        locking_script: LockingScript::from_chunks(chunks),
        transaction_version: 1,
        other_inputs: Vec::new(),
        outputs: Vec::new(),
        input_index: 0,
        unlocking_script: UnlockingScript::from_chunks(vec![ScriptChunk::new_opcode(OP_1)]),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    };
    let before = (
        format!("{:?}", params.locking_script),
        format!("{:?}", params.unlocking_script),
    );
    let shown = format!("{params:?} {params:#?}");
    let after = (
        format!("{:?}", params.locking_script),
        format!("{:?}", params.unlocking_script),
    );
    assert!(
        shown.contains(&format!("locking_script: <{COUNT} chunks>")),
        "the chunk count: {}",
        &shown[..shown.len().min(400)]
    );
    assert!(shown.contains("unlocking_script: <1 chunks>"), "{shown}");
    assert!(before == after, "printing the parameters changed a script");
}

/// The wallet wire's reader and writer print where they stand: a position
/// and what remains, or a length.
#[test]
fn the_wire_reader_and_writer_print_no_frame_byte_1336() {
    use bsv_rs::wallet::wire::{WireReader, WireWriter};
    let mut reader = WireReader::new(&PATTERN);
    assert_no_pattern("WireReader", &reader);
    assert_eq!(
        format!("{reader:?}"),
        "WireReader { position: 0, remaining: 8, .. }"
    );
    reader.read_bytes(2).expect("two bytes");
    assert_eq!(
        format!("{reader:?}"),
        "WireReader { position: 2, remaining: 6, .. }"
    );
    let mut writer = WireWriter::new();
    writer.write_bytes(&PATTERN);
    assert_no_pattern("WireWriter", &writer);
    assert_eq!(format!("{writer:?}"), "WireWriter { len: 8, .. }");
}

/// The BEEF readers fed a BEEF whose transaction carries the pattern in an
/// output script print an offset, a count or a verdict, never a byte read.
#[test]
fn the_beef_stream_readers_print_no_byte_read_1336() {
    use bsv_rs::script::LockingScript;
    use bsv_rs::transaction::beef_stream::{
        BeefDecoder, BeefStream, Hash32, Progress, StreamVerifier,
    };
    use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput};
    let mut tx = Transaction::new();
    // An input spending the pattern's txid, so a fixed-width field read carries it too.
    // (A txid's text is its bytes reversed.)
    let reversed: Vec<u8> = PATTERN.iter().rev().copied().collect();
    let source = to_hex(&reversed).repeat(4).parse().expect("a txid");
    tx.add_input(TransactionInput::new(source, 0))
        .expect("an input");
    let mut script = vec![PATTERN.len() as u8];
    script.extend_from_slice(&PATTERN);
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_binary(&script).expect("a script"),
    ))
    .expect("an output");
    let beef = tx.to_beef(true).expect("a BEEF");
    assert!(
        beef.windows(PATTERN.len()).any(|w| w == PATTERN),
        "the BEEF carries the pattern"
    );

    // Fed a byte at a time and printed after each, so no field read is missed.
    let mut decoder = BeefDecoder::new();
    for at in 0..beef.len() {
        let mut input = &beef[at..=at];
        while !input.is_empty() {
            if decoder.next(&mut input).is_err() {
                break;
            }
            assert_no_pattern("BeefDecoder", &decoder);
            assert_names("BeefDecoder", &decoder, &["field_at", "refused: false"]);
        }
    }
    assert!(decoder.offset() > 0, "the decoder read");

    let mut stream = BeefStream::new(&beef[..]);
    let read = stream.by_ref().count();
    assert!(read > 0, "the stream read");
    assert_no_pattern("BeefStream", &stream);
    assert_names(
        "BeefStream",
        &stream,
        &["decoder: BeefDecoder {", "buffered", "ended"],
    );

    let headers: std::collections::HashMap<u64, Hash32> = std::collections::HashMap::new();
    // Printed after each step before its verdict: the verdict names an input's
    // missing source by its txid, an answer and no byte of the stream.
    let mut verifier = StreamVerifier::new(&beef[..], &headers, None);
    let mut stepped = 0;
    while verifier.step().expect("a step") == Progress::Stepped {
        stepped += 1;
        assert_no_pattern("StreamVerifier", &verifier);
        assert_names(
            "StreamVerifier",
            &verifier,
            &["source: BeefStream {", "verdict: None"],
        );
    }
    assert!(stepped > 0, "the verifier stepped");
}

/// The topic broadcaster's per-host requirements print each host's URL with
/// its user info, query and fragment redacted.
#[cfg(feature = "overlay")]
#[test]
fn the_topic_broadcaster_config_prints_no_credential_in_a_host_1336() {
    use bsv_rs::overlay::{RequireAck, TopicBroadcasterConfig};
    let (url, secrets) = credential_url("topic broadcaster");
    assert_url_hidden(
        "TopicBroadcasterConfig",
        &TopicBroadcasterConfig::default()
            .with_require_ack_from_specific_hosts([(url, RequireAck::All)]),
        &secrets,
    );
}

// ---------------------------------------------------------------------------
// Every hand-written `Debug` of #1336 names its type and each field it prints,
// and prints nothing of a wallet's key, a host's credential or a client: a
// `fmt` that wrote nothing, or dropped a field, fails here.
// ---------------------------------------------------------------------------

/// `{:?}` and `{:#?}` of `value` open with `what {`, name each of `fields`,
/// and carry none of `absent`.
fn assert_shows<T: std::fmt::Debug>(what: &str, value: &T, fields: &[&str], absent: &[String]) {
    for out in both(value) {
        assert!(out.starts_with(&format!("{what} {{")), "{what}: {out}");
        for field in fields {
            assert!(
                out.contains(&format!("{field}: ")),
                "{what}: no field {field}: {out}"
            );
        }
        for secret in absent {
            assert!(
                !out.contains(secret.as_str()) && !out.contains(&secret.to_uppercase()),
                "{what}: Debug carries a value it holds"
            );
        }
    }
}

/// The wallet's key-related content prints its length, never its bytes
/// (#1669): the six key-argument types' `plaintext`, `ciphertext` and `data`,
/// and the two single-field results, print `<N bytes>`, so a `{:?}` in a log
/// line or a panic never writes the caller's cryptographic content. The
/// `Default` fills the rest; the content is a run of one distinctive byte,
/// absent from every form.
#[test]
fn the_wallet_key_content_prints_lengths_not_bytes_1669() {
    use bsv_rs::wallet::{
        CreateHmacArgs, CreateSignatureArgs, DecryptArgs, DecryptResult, EncryptArgs,
        EncryptResult, VerifyHmacArgs, VerifySignatureArgs,
    };
    // Twenty bytes of `0xDE`; its decimal form `222` must appear in no `Debug`.
    let content = vec![0xDEu8; 20];
    let sentinel = "222";
    let shapes: Vec<(&str, [String; 2])> = vec![
        (
            "EncryptArgs.plaintext",
            both(&EncryptArgs {
                plaintext: content.clone(),
                ..Default::default()
            }),
        ),
        (
            "DecryptArgs.ciphertext",
            both(&DecryptArgs {
                ciphertext: content.clone(),
                ..Default::default()
            }),
        ),
        (
            "CreateHmacArgs.data",
            both(&CreateHmacArgs {
                data: content.clone(),
                ..Default::default()
            }),
        ),
        (
            "VerifyHmacArgs.data",
            both(&VerifyHmacArgs {
                data: content.clone(),
                ..Default::default()
            }),
        ),
        (
            "CreateSignatureArgs.data",
            both(&CreateSignatureArgs {
                data: Some(content.clone()),
                ..Default::default()
            }),
        ),
        (
            "VerifySignatureArgs.data",
            both(&VerifySignatureArgs {
                data: Some(content.clone()),
                ..Default::default()
            }),
        ),
        (
            "EncryptResult.ciphertext",
            both(&EncryptResult {
                ciphertext: content.clone(),
            }),
        ),
        (
            "DecryptResult.plaintext",
            both(&DecryptResult { plaintext: content }),
        ),
    ];
    for (label, outputs) in &shapes {
        for shown in outputs {
            assert!(shown.contains("<20 bytes>"), "{label}: no length: {shown}");
            assert!(
                !shown.contains(sentinel),
                "{label}: content leaked: {shown}"
            );
        }
    }
}

/// A wallet over a root key derived from a label, and the key's hex.
fn keyed_wallet(label: &str) -> (ProtoWallet, Vec<String>) {
    let key = PrivateKey::from_bytes(&bsv_rs::primitives::sha256(label.as_bytes()))
        .expect("a private key");
    let hex = key.to_hex();
    (ProtoWallet::new(Some(key)), vec![hex])
}

/// The holders generic over a wallet or a transport print their settings and
/// nothing of the wallet's key.
#[cfg(feature = "auth")]
#[tokio::test]
async fn the_auth_holders_name_their_fields_and_no_key_1336() {
    use bsv_rs::auth::transports::MockTransport;
    use bsv_rs::auth::{AuthFetch, Peer, PeerOptions};
    let (wallet, key) = keyed_wallet("auth holders");
    let fetch = AuthFetch::new(wallet.clone(), None, None)
        .with_originator(Some("debug.invalid".to_owned()));
    assert_shows(
        "AuthFetch",
        &fetch,
        &["originator", "response_timeout_ms", "max_response_bytes"],
        &key,
    );
    let options = PeerOptions::new(wallet, MockTransport::new());
    assert_shows(
        "PeerOptions",
        &options,
        &[
            "certificates_to_request",
            "auto_persist_last_session",
            "originator",
        ],
        &key,
    );
    let peer = Peer::new(options);
    assert_shows("Peer", &peer, &["originator"], &key);
}

/// The overlay's facilitators, historians, broadcaster, tracker and resolver
/// print their settings; the resolver and its configuration print nothing of
/// a host override's credential.
#[cfg(feature = "overlay")]
#[test]
fn the_overlay_holders_name_their_fields_and_no_host_credential_1336() {
    use bsv_rs::overlay::{
        Historian, HistorianConfig, HostReputationTracker, HttpsOverlayBroadcastFacilitator,
        HttpsOverlayLookupFacilitator, InterpreterFn, LookupResolver, LookupResolverConfig,
        SyncHistorian, TopicBroadcaster, TopicBroadcasterConfig,
    };
    assert_shows(
        "HttpsOverlayLookupFacilitator",
        &HttpsOverlayLookupFacilitator::new(false),
        &["allow_http", "beef_parse_budget"],
        &[],
    );
    assert_shows(
        "HttpsOverlayBroadcastFacilitator",
        &HttpsOverlayBroadcastFacilitator::new(false),
        &["allow_http", "timeout_ms"],
        &[],
    );
    let config = || {
        HistorianConfig::<u32, ()>::default().with_interpreter_version(Some("v-debug".to_owned()))
    };
    assert_shows(
        "HistorianConfig",
        &config(),
        &["debug", "interpreter_version"],
        &[],
    );
    let interpreter: InterpreterFn<u32, ()> = Box::new(|_, _, _| Box::pin(async { None }));
    assert_shows(
        "Historian",
        &Historian::new(interpreter, config()),
        &["debug", "interpreter_version"],
        &[],
    );
    let sync: SyncHistorian<u32, ()> = SyncHistorian::new(|_, _, _| None);
    assert_shows(
        "SyncHistorian",
        &sync,
        &["debug", "interpreter_version"],
        &[],
    );
    let broadcaster = TopicBroadcaster::new(
        vec!["tm_debug".to_owned()],
        TopicBroadcasterConfig::default(),
    )
    .expect("a broadcaster");
    assert_shows(
        "TopicBroadcaster",
        &broadcaster,
        &["topics", "network_preset"],
        &[],
    );
    assert_shows(
        "HostReputationTracker",
        &HostReputationTracker::new(),
        &["config"],
        &[],
    );
    let (url, secrets) = credential_url("lookup resolver");
    let overrides = std::collections::HashMap::from([("ls_debug".to_owned(), vec![url])]);
    let config = LookupResolverConfig::default().with_host_overrides(Some(overrides));
    assert_shows(
        "LookupResolverConfig",
        &config,
        &[
            "network_preset",
            "hosts_cache_ttl_ms",
            "hosts_cache_max_entries",
            "tx_memo_ttl_ms",
            "tx_memo_max_entries",
            "limits",
            "beef_parse_budget",
        ],
        &secrets,
    );
    // The resolver refuses a host carrying a credential, so it is built over
    // a clean one and prints none of it either.
    let clean = std::collections::HashMap::from([(
        "ls_debug".to_owned(),
        vec!["https://lookup.invalid".to_owned()],
    )]);
    let resolver =
        LookupResolver::new(LookupResolverConfig::default().with_host_overrides(Some(clean)))
            .expect("a resolver");
    assert_shows(
        "LookupResolver",
        &resolver,
        &["network_preset", "limits"],
        &["lookup.invalid".to_owned()],
    );
}

/// The downloader and its configuration print their settings.
#[cfg(feature = "storage")]
#[test]
fn the_storage_downloader_names_its_fields_1336() {
    use bsv_rs::storage::{StorageDownloader, StorageDownloaderConfig};
    let config = StorageDownloaderConfig::default();
    assert_shows(
        "StorageDownloaderConfig",
        &config,
        &[
            "network_preset",
            "timeout_ms",
            "allow_http",
            "beef_parse_budget",
        ],
        &[],
    );
    assert_shows(
        "StorageDownloader",
        &StorageDownloader::new(config),
        &["timeout_ms", "idle_timeout_ms", "allow_http"],
        &[],
    );
}

/// The identity client and the contacts manager print their configuration
/// and nothing of the wallet's key.
#[cfg(feature = "identity")]
#[test]
fn the_identity_holders_name_their_config_and_no_key_1336() {
    use bsv_rs::identity::{
        ContactsManager, ContactsManagerConfig, IdentityClient, IdentityClientConfig,
    };
    let (wallet, key) = keyed_wallet("identity holders");
    assert_shows(
        "IdentityClient",
        &IdentityClient::new(wallet.clone(), IdentityClientConfig::default()),
        &["config"],
        &key,
    );
    assert_shows(
        "ContactsManager",
        &ContactsManager::new(wallet, ContactsManagerConfig::default()),
        &["config"],
        &key,
    );
}

/// The global store prints its configuration and network, nothing of the
/// wallet's key.
#[cfg(feature = "kvstore")]
#[test]
fn the_global_kv_store_names_its_fields_and_no_key_1336() {
    use bsv_rs::kvstore::{GlobalKVStore, KVStoreConfig};
    let (wallet, key) = keyed_wallet("global kv store");
    assert_shows(
        "GlobalKVStore",
        &GlobalKVStore::new(wallet, KVStoreConfig::new()),
        &["config", "network_preset"],
        &key,
    );
}

/// The registry client and its configuration print their settings, nothing
/// of the wallet's key.
#[cfg(feature = "registry")]
#[test]
fn the_registry_client_names_its_fields_and_no_key_1336() {
    use bsv_rs::registry::{RegistryClient, RegistryClientConfig};
    let (wallet, key) = keyed_wallet("registry client");
    let config = RegistryClientConfig::new();
    assert_shows(
        "RegistryClientConfig",
        &config,
        &[
            "network_preset",
            "originator",
            "accept_delayed_broadcast",
            "beef_parse_budget",
        ],
        &[],
    );
    assert_shows(
        "RegistryClient",
        &RegistryClient::new(wallet, config),
        &["config"],
        &key,
    );
}

/// A wire that answers nothing: the transceiver's stand-in, never called.
struct SilentWire;

#[async_trait::async_trait]
impl bsv_rs::wallet::wire::WalletWire for SilentWire {
    async fn transmit_to_wallet(&self, _message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(Vec::new())
    }
}

/// The wallet client and the wire's two ends print their settings or their
/// name alone, nothing of the wallet's key.
#[test]
fn the_wallet_holders_name_their_fields_and_no_key_1336() {
    use bsv_rs::wallet::wire::{WalletWireProcessor, WalletWireTransceiver};
    use bsv_rs::wallet::WalletClient;
    let (wallet, key) = keyed_wallet("wallet holders");
    let client = WalletClient::with_substrate(
        std::sync::Arc::new(wallet.clone()),
        Some("debug.invalid".to_owned()),
    );
    assert_shows(
        "WalletClient",
        &client,
        &["substrate_type", "originator"],
        &key,
    );
    assert_shows(
        "WalletWireProcessor",
        &WalletWireProcessor::new(wallet),
        &[],
        &key,
    );
    assert_shows(
        "WalletWireTransceiver",
        &WalletWireTransceiver::new(SilentWire),
        &[],
        &[],
    );
}

/// The headers over a closure and the asynchronous verifier print their name
/// and, the verifier, its decoder and its verdict.
#[test]
fn the_stream_holders_name_their_fields_1336() {
    use bsv_rs::transaction::beef_stream::{AsyncStreamVerifier, HeadersFn};
    assert_shows(
        "HeadersFn",
        &HeadersFn(|_: u64, _: &[u8; 32]| true),
        &[],
        &[],
    );
    assert_shows(
        "AsyncStreamVerifier",
        &AsyncStreamVerifier::new(None),
        &["decoder", "verdict"],
        &[],
    );
}

/// A value held by a type that prints it: a key-value entry's value (a local
/// store's decrypted text), a general message's payload (a serialized
/// request, its header values and query among its bytes), a payment read
/// from a multipart request and the field values a certificate request
/// carries print their length or `<redacted>`, never themselves.
#[cfg(all(feature = "kvstore", feature = "auth"))]
#[test]
fn a_holder_prints_its_content_as_a_length_or_redacted_1671() {
    use bsv_rs::auth::{
        build_multipart_payment, parse_multipart_payment, AuthMessage, MessageType,
    };
    use bsv_rs::kvstore::KVStoreEntry;
    use bsv_rs::wallet::{AcquireCertificateArgs, AcquisitionProtocol};

    let entry = KVStoreEntry::new("k", "SECRET-VALUE", "02aa", "kvstore");
    let entry = KVStoreEntry {
        history: Some(vec!["SECRET-OLD".into()]),
        ..entry
    };
    let out = format!("{entry:?}");
    assert!(!out.contains("SECRET"), "{out}");
    assert!(out.contains("value: <12 bytes>"), "{out}");
    assert!(out.contains("history: Some([<10 bytes>])"), "{out}");

    let mut message = AuthMessage::new(
        MessageType::General,
        PrivateKey::from_bytes(&[2; 32]).unwrap().public_key(),
    );
    message.payload = Some(b"GET /p?api_key=SECRET authorization: Bearer SECRET".to_vec());
    let out = format!("{message:?}");
    assert!(
        !out.contains("SECRET") && !out.contains("83, 69, 67"),
        "{out}"
    );
    assert!(out.contains("payload: Some(<50 bytes>)"), "{out}");

    let (content_type, body) =
        build_multipart_payment("{\"token\":\"SECRET\"}", None, 4096, "b0undary").unwrap();
    let payment = parse_multipart_payment(&body, &content_type, 4096, 4096)
        .unwrap()
        .unwrap();
    let out = format!("{payment:?}");
    assert!(!out.contains("SECRET"), "{out}");
    assert!(out.contains("payment_json: <18 bytes>"), "{out}");

    let mut fields = bsv_rs::primitives::SeededIndexMap::default();
    fields.insert("email".to_string(), "SECRET@example.com".to_string());
    let args = AcquireCertificateArgs {
        certificate_type: "dHlwZQ==".into(),
        certifier: "02aa".into(),
        acquisition_protocol: AcquisitionProtocol::Issuance,
        fields,
        serial_number: None,
        revocation_outpoint: None,
        signature: None,
        certifier_url: None,
        keyring_revealer: None,
        keyring_for_subject: None,
        privileged: None,
        privileged_reason: None,
    };
    let out = format!("{args:?}");
    assert!(!out.contains("SECRET"), "{out}");
    assert!(out.contains("fields: {\"email\": <redacted>}"), "{out}");
}

/// A message read from a peer's JSON keeps its `certificates` and
/// `requestedCertificates` members' text as sent, any member of a
/// certificate among it (a `decryptedFields` one too): its `Debug` prints
/// each text's length as `<N bytes>`, never the text. A multipart payment's
/// body part prints its length the same way.
#[cfg(feature = "auth")]
#[test]
fn a_message_prints_its_carried_texts_as_lengths_1671() {
    use bsv_rs::auth::{
        build_multipart_payment, parse_multipart_payment, AuthMessage, Certificate,
        VerifiableCertificate,
    };

    let sender = PrivateKey::from_bytes(&[2; 32]).unwrap().public_key();
    let certifier = PrivateKey::from_bytes(&[3; 32]).unwrap().public_key();
    let certificate = VerifiableCertificate::new(
        Certificate::new([3; 32], [9; 32], sender.clone(), certifier),
        std::iter::empty(),
    );
    let mut certificate = serde_json::to_value(&certificate).unwrap();
    certificate["decryptedFields"] = serde_json::json!({"email": "MARKER-1671@example.com"});
    let text = serde_json::json!({
        "version": "0.1",
        "messageType": "certificateResponse",
        "identityKey": sender.to_hex(),
        "certificates": [certificate],
    })
    .to_string();
    let message: AuthMessage = serde_json::from_str(&text).unwrap();
    assert!(message.certificates_text.is_some());
    for out in [format!("{message:?}"), format!("{message:#?}")] {
        assert!(!out.contains("MARKER"), "{out}");
        assert!(out.contains("bytes>"), "{out}");
    }
    let raw = message.certificates_text.as_ref().unwrap().get().len();
    assert!(
        format!("{message:?}").contains(&format!("certificates_text: Some(<{raw} bytes>)")),
        "{message:?}"
    );

    let (content_type, body) = build_multipart_payment(
        "{\"token\":\"t\"}",
        Some((b"MARKER-1671-BODY".as_slice(), "text/plain")),
        4096,
        "b0undary",
    )
    .unwrap();
    let payment = parse_multipart_payment(&body, &content_type, 4096, 4096)
        .unwrap()
        .unwrap();
    let out = format!("{payment:?}");
    assert!(
        !out.contains("MARKER") && !out.contains("77, 65, 82"),
        "{out}"
    );
    assert!(out.contains("body: Some(<16 bytes>)"), "{out}");
}

/// A contact's own content (its name, notes and metadata), which the
/// contacts manager encrypts on chain, prints as `<N bytes>`, and its tags as
/// a count, never their text.
#[cfg(feature = "identity")]
#[test]
fn a_contact_prints_its_notes_tags_and_metadata_as_lengths_1671() {
    let contact = bsv_rs::identity::Contact::new("Alice", "02aa")
        .with_notes("SECRET-NOTE")
        .with_tags(["SECRET-TAG"])
        .with_badge_label("SECRET-LABEL")
        .with_metadata(serde_json::json!({"k": "SECRET"}));
    for out in [format!("{contact:?}"), format!("{contact:#?}")] {
        assert!(!out.contains("SECRET"), "{out}");
    }
    let out = format!("{contact:?}");
    assert!(out.contains("badge_label: <12 bytes>"), "{out}");
    assert!(out.contains("notes: Some(<11 bytes>)"), "{out}");
    assert!(out.contains("tags: <1 items>"), "{out}");
    assert!(out.contains("metadata: Some(<14 bytes>)"), "{out}");
    assert!(out.contains("name: <5 bytes>"), "{out}");
}

/// The payment an answer carries (#1496): the `x-bsv-payment` text holds the
/// signed payment transaction and its derivation parts, so `Debug` of the
/// record, and of the `Response` that carries it, prints the transaction id
/// and writes the text as `<redacted>`, none of its parts.
#[cfg(feature = "auth")]
#[test]
fn a_presented_payment_prints_its_txid_and_none_of_its_header_1496() {
    use bsv_rs::auth::{PresentedPayment, Response};
    let transaction = credential("presented payment transaction");
    let suffix = credential("presented payment derivation suffix");
    let prefix = credential("presented payment derivation prefix");
    let header = format!(
        r#"{{"derivationPrefix":"{prefix}","derivationSuffix":"{suffix}","transaction":"{transaction}"}}"#
    );
    let id = to_hex(&bsv_rs::primitives::sha256(b"presented payment txid"));
    let txid = bsv_rs::transaction::Txid::from_hex(&id).unwrap();
    let record = PresentedPayment::new(Some(txid), header.clone());
    let answer = Response::new(200, [], vec![]).with_payment(Some(record.clone()));
    let secrets = [header, transaction, suffix, prefix];
    for (what, outs) in [
        ("PresentedPayment", both(&record)),
        ("Response", both(&answer)),
    ] {
        for out in outs {
            for secret in &secrets {
                assert!(
                    shared_window(&out, secret).is_none(),
                    "{what}: Debug carries the payment text: {}",
                    masked(&out, &secrets)
                );
            }
            assert!(out.contains(&txid.to_string()), "{what}: no txid: {out}");
            assert_eq!(out.matches("<redacted>").count(), 1, "{what}: {out}");
        }
    }
}

/// The other places the `x-bsv-payment` text reaches inside this crate
/// (#1496): the record handed back on giving up and the error holding it
/// print their message on `Display`, the paid request's packet (the header
/// among its own) and the auth message carrying that packet as its payload
/// print it on `Debug` as `<redacted>` and `<N bytes>`; none carries a window
/// of the text, its transaction or its derivation parts. Its serializations
/// (the packet's payload, the message's JSON) are the wire, which carries the
/// text to the server on purpose.
#[cfg(feature = "auth")]
#[test]
fn the_places_a_payment_text_reaches_print_none_of_it_1496() {
    use bsv_rs::auth::transports::HttpRequest;
    use bsv_rs::auth::{AuthMessage, MessageType};
    let transaction = credential("reached payment transaction");
    let suffix = credential("reached payment derivation suffix");
    let prefix = credential("reached payment derivation prefix");
    let header = format!(
        r#"{{"derivationPrefix":"{prefix}","derivationSuffix":"{suffix}","transaction":"{transaction}"}}"#
    );
    let record = bsv_rs::UnresolvedPayment::new(None, header.clone(), "gave up");
    let error = Error::PaymentUnresolved(Box::new(record.clone()));
    let packet = HttpRequest {
        request_id: [7; 32],
        method: "POST".into(),
        path: "/paid".into(),
        search: String::new(),
        headers: vec![("x-bsv-payment".into(), header.clone())],
        body: Vec::new(),
    };
    let mut message = AuthMessage::new(
        MessageType::General,
        PrivateKey::from_bytes(&[2; 32]).unwrap().public_key(),
    );
    message.payload = Some(packet.to_payload());
    // The key names are no secret (`tion` is in `authentication`): the
    // parts are judged by window and the whole text by its presence.
    let secrets = [transaction, suffix, prefix];
    let [packet_plain, packet_pretty] = both(&packet);
    let [message_plain, message_pretty] = both(&message);
    for (what, out) in [
        ("UnresolvedPayment Display", record.to_string()),
        ("Error Display", error.to_string()),
        ("HttpRequest", packet_plain),
        ("HttpRequest pretty", packet_pretty),
        ("AuthMessage", message_plain),
        ("AuthMessage pretty", message_pretty),
    ] {
        assert!(!out.contains(&header), "{what} carries the payment text");
        for secret in &secrets {
            assert!(
                shared_window(&out, secret).is_none(),
                "{what} carries the payment text: {}",
                masked(&out, &secrets)
            );
        }
    }
    assert_eq!(record.to_string(), "gave up");
    assert_eq!(error.to_string(), "authentication error: gave up");
}
