//! The five key templates' unlocking scripts, byte for byte, through both
//! doors each offers.
//!
//! `P2PK`, `P2PKH`, `PushDrop`, `RPuzzle` and `Multisig` each sign an input
//! two ways: `unlock(..)` gives a `ScriptTemplateUnlock` whose `sign` computes
//! the input's sighash from a `SigningContext`, and `sign_with_sighash(..)`
//! signs a sighash the caller computed. Their signing and pushing steps are
//! written once (#1328); these cells hold what each door writes to what it
//! wrote before that change.
//!
//! The cells: for every template, key, scope and input, both doors equal an
//! oracle written here in its plainest form (the signature's DER and scope
//! byte, then the compressed public key where the lock does not hold it,
//! each behind the opcode that is its length; `OP_0` then the signatures for
//! a multisig; for an R-puzzle the signature's `r` the one its `k` makes and
//! the signature valid for the key); every answer's digest, pinned, the same
//! on the code before the change and after it; the estimate of each
//! template's unlocking length; and a context the sighash cannot be computed
//! for, refused by every template's `unlock` with the context's own error.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::primitives::{sha256, to_hex, BigNumber};
use bsv_rs::script::template::compute_sighash_scope;
use bsv_rs::script::templates::{Multisig, PushDrop, RPuzzle, P2PK, P2PKH};
use bsv_rs::script::{Script, ScriptTemplateUnlock, SignOutputs, SigningContext, UnlockingScript};

fn key(seed: u8) -> PrivateKey {
    let mut b = [0u8; 32];
    b[31] = seed;
    b[0] = 0x21;
    PrivateKey::from_bytes(&b).unwrap()
}

/// A push of `data` by the opcode that is its length (every push here is 1
/// to 75 bytes).
fn push(data: &[u8]) -> Vec<u8> {
    assert!((1..=75).contains(&data.len()));
    let mut out = vec![data.len() as u8];
    out.extend_from_slice(data);
    out
}

/// A transaction of two inputs and two outputs, written byte by byte.
fn raw_tx() -> Vec<u8> {
    let mut tx = 1u32.to_le_bytes().to_vec();
    tx.push(2);
    for (fill, vout) in [(0xa1u8, 0u32), (0xb2, 3)] {
        tx.extend_from_slice(&[fill; 32]);
        tx.extend_from_slice(&vout.to_le_bytes());
        tx.push(0);
        tx.extend_from_slice(&0xffff_fffeu32.to_le_bytes());
    }
    tx.push(2);
    for (sats, script) in [(1_000u64, vec![0x51u8]), (2_500, vec![0x52, 0x87])] {
        tx.extend_from_slice(&sats.to_le_bytes());
        tx.push(script.len() as u8);
        tx.extend_from_slice(&script);
    }
    tx.extend_from_slice(&7u32.to_le_bytes());
    tx
}

/// The signature in the form CHECKSIG reads: DER, then the scope's low byte.
fn checksig(key: &PrivateKey, sighash: &[u8; 32], scope: u32) -> Vec<u8> {
    let mut sig = key.sign(sighash).unwrap().to_der();
    sig.push(scope as u8);
    sig
}

fn scopes() -> Vec<(SignOutputs, bool)> {
    let mut out = Vec::new();
    for outputs in [SignOutputs::All, SignOutputs::None, SignOutputs::Single] {
        for anyone_can_pay in [false, true] {
            out.push((outputs, anyone_can_pay));
        }
    }
    out
}

fn bytes(script: &UnlockingScript) -> Vec<u8> {
    script.to_binary()
}

/// Every cell's answer as one line, for the digest.
fn walk(mut each: impl FnMut(&str, Vec<u8>)) {
    let raw = raw_tx();
    let locking = Script::from_binary(&[0x76, 0xa9, 0x88, 0xac]).unwrap();
    let k = BigNumber::from_hex("1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988")
        .unwrap();
    for seed in [1u8, 2, 3] {
        let signer = key(seed);
        let others = [key(seed + 10), key(seed + 20)];
        for (outputs, acp) in scopes() {
            let scope = compute_sighash_scope(outputs, acp);
            for input in [0usize, 1] {
                let context = SigningContext::new(&raw, input, 5_000 + input as u64, &locking);
                let sighash = context.compute_sighash(scope).unwrap();
                let label = format!("{seed}/{scope:#x}/{input}");
                let sig = checksig(&signer, &sighash, scope);
                let pubkey = signer.public_key().to_compressed();

                // P2PK and PushDrop: the signature alone.
                let alone = push(&sig);
                let p2pk_a = P2PK::unlock(&signer, outputs, acp).sign(&context).unwrap();
                let p2pk_b = P2PK::sign_with_sighash(&signer, &sighash, outputs, acp).unwrap();
                assert_eq!(bytes(&p2pk_a), alone, "P2PK unlock {label}");
                assert_eq!(bytes(&p2pk_b), alone, "P2PK sign_with_sighash {label}");
                let pd_a = PushDrop::unlock(&signer, outputs, acp)
                    .sign(&context)
                    .unwrap();
                let pd_b = PushDrop::sign_with_sighash(&signer, &sighash, outputs, acp).unwrap();
                assert_eq!(bytes(&pd_a), alone, "PushDrop unlock {label}");
                assert_eq!(bytes(&pd_b), alone, "PushDrop sign_with_sighash {label}");

                // P2PKH: the signature, then the compressed public key.
                let mut with_key = push(&sig);
                with_key.extend(push(&pubkey));
                let pkh_a = P2PKH::unlock(&signer, outputs, acp).sign(&context).unwrap();
                let pkh_b = P2PKH::sign_with_sighash(&signer, &sighash, outputs, acp).unwrap();
                assert_eq!(bytes(&pkh_a), with_key, "P2PKH unlock {label}");
                assert_eq!(bytes(&pkh_b), with_key, "P2PKH sign_with_sighash {label}");

                // RPuzzle: a signature whose r is k's, valid for the key,
                // then the compressed public key; the two doors agree.
                let rp_a = RPuzzle::unlock(&k, &signer, outputs, acp)
                    .sign(&context)
                    .unwrap();
                let rp_b = RPuzzle::sign_with_sighash(&k, &signer, &sighash, outputs, acp).unwrap();
                assert_eq!(bytes(&rp_a), bytes(&rp_b), "RPuzzle doors {label}");
                let chunks = rp_a.chunks();
                assert_eq!(chunks.len(), 2, "RPuzzle {label}");
                let rp_sig = chunks[0].data.clone().unwrap();
                assert_eq!(*rp_sig.last().unwrap(), scope as u8, "RPuzzle {label}");
                let parsed =
                    bsv_rs::primitives::ec::Signature::from_der(&rp_sig[..rp_sig.len() - 1])
                        .unwrap();
                assert_eq!(*parsed.r(), RPuzzle::compute_r_from_k(&k).unwrap());
                assert!(signer.public_key().verify(&sighash, &parsed), "{label}");
                assert_eq!(chunks[1].data.clone().unwrap(), pubkey, "RPuzzle {label}");

                // Multisig: OP_0, then each signer's signature in order.
                let signers = [signer.clone(), others[0].clone(), others[1].clone()];
                let mut multi = vec![0x00];
                for s in &signers {
                    multi.extend(push(&checksig(s, &sighash, scope)));
                }
                let ms_a = Multisig::unlock(&signers, outputs, acp)
                    .sign(&context)
                    .unwrap();
                let ms_b = Multisig::sign_with_sighash(&signers, &sighash, outputs, acp).unwrap();
                assert_eq!(bytes(&ms_a), multi, "Multisig unlock {label}");
                assert_eq!(bytes(&ms_b), multi, "Multisig sign_with_sighash {label}");

                for (name, script) in [
                    ("p2pk", p2pk_a),
                    ("pushdrop", pd_a),
                    ("p2pkh", pkh_a),
                    ("rpuzzle", rp_a),
                    ("multisig", ms_a),
                ] {
                    each(&format!("{name} {label}"), bytes(&script));
                }
            }
        }
    }
}

#[test]
fn each_templates_two_doors_write_the_oracles_unlocking_bytes_1328() {
    let mut cells = 0;
    walk(|_, _| cells += 1);
    assert_eq!(cells, 3 * 6 * 2 * 5);
}

#[test]
fn the_unlocking_bytes_digest_is_the_one_written_before_the_lift_1328() {
    let mut all = String::new();
    walk(|label, script| {
        all.push_str(label);
        all.push(' ');
        all.push_str(&to_hex(&script));
        all.push('\n');
    });
    assert_eq!(
        to_hex(&sha256(all.as_bytes())),
        "03b0dbffbe0d520d645aace830169b7329ce67eae0a5ff3a83429229511fa8ab",
        "the unlocking scripts changed"
    );
}

#[test]
fn each_templates_estimate_is_its_unlocking_length_bound_1328() {
    let signer = key(4);
    let k = BigNumber::from_hex("05").unwrap();
    let all = SignOutputs::All;
    assert_eq!(P2PK::unlock(&signer, all, false).estimate_length(), 74);
    assert_eq!(PushDrop::unlock(&signer, all, false).estimate_length(), 73);
    assert_eq!(P2PKH::unlock(&signer, all, true).estimate_length(), 108);
    assert_eq!(
        RPuzzle::unlock(&k, &signer, all, false).estimate_length(),
        108
    );
    for m in 0..4 {
        let signers: Vec<PrivateKey> = (0..m).map(|i| key(30 + i)).collect();
        assert_eq!(
            Multisig::unlock(&signers, all, false).estimate_length(),
            1 + usize::from(m) * 74
        );
    }
}

#[test]
fn a_context_with_no_such_input_is_refused_with_its_own_error_by_every_template_1328() {
    let raw = raw_tx();
    let locking = Script::from_binary(&[0xac]).unwrap();
    let context = SigningContext::new(&raw, 2, 1, &locking);
    let signer = key(5);
    let k = BigNumber::from_hex("05").unwrap();
    for (outputs, acp) in scopes() {
        let scope = compute_sighash_scope(outputs, acp);
        let expected = context.compute_sighash(scope).unwrap_err();
        let unlocks: [(&str, ScriptTemplateUnlock); 5] = [
            ("P2PK", P2PK::unlock(&signer, outputs, acp)),
            ("PushDrop", PushDrop::unlock(&signer, outputs, acp)),
            ("P2PKH", P2PKH::unlock(&signer, outputs, acp)),
            ("RPuzzle", RPuzzle::unlock(&k, &signer, outputs, acp)),
            (
                "Multisig",
                Multisig::unlock(std::slice::from_ref(&signer), outputs, acp),
            ),
        ];
        for (name, unlock) in unlocks {
            assert_eq!(
                unlock.sign(&context).unwrap_err(),
                expected,
                "{name} {scope:#x}"
            );
        }
    }
}
