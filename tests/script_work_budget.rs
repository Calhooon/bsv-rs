//! R404-H1 / bsv-stack-lean #75 B: one input must stop inside its script.
//! Phantom outpoints and a deterministic throwaway key; nothing broadcast.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
use bsv_rs::primitives::bsv::sighash::{
    build_sighash_preimage_original, compute_sighash_dispatched_for_signing, SighashParams,
    TxInput, TxOutput, TxSighashCache, SIGHASH_ALL, SIGHASH_CHRONICLE, SIGHASH_FORKID,
};
use bsv_rs::primitives::bsv::tx_signature::TransactionSignature;
use bsv_rs::primitives::{sha256d, PrivateKey, Writer};
use bsv_rs::script::{
    LockingScript, NotJudgedCause, Script, ScriptResource, Spend, SpendParams, TxSpendParams,
    UnlockingScript,
};
use bsv_rs::transaction::beef_stream::{StreamVerifier, Verdict};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

struct Fixture {
    transaction: Arc<TxSighashCache>,
    locking: LockingScript,
    unlocking: UnlockingScript,
    parent: Vec<u8>,
    raw: Vec<u8>,
    work: u64,
    pushes: u64,
}
impl Fixture {
    fn spend(&self, work_limit: Option<u64>) -> Spend {
        Spend::with_transaction(TxSpendParams {
            transaction: self.transaction.clone(),
            input_index: 0,
            source_satoshis: 1000,
            locking_script: self.locking.clone(),
            unlocking_script: self.unlocking.clone(),
            memory_limit: None,
            work_limit,
        })
        .unwrap()
    }
    fn beef(&self) -> (Vec<u8>, HashMap<u64, [u8; 32]>) {
        let root = sha256d(&self.parent);
        let mut w = Writer::new();
        w.write_u32_le(0xefbe_0002)
            .write_var_int(1)
            .write_var_int(800_000)
            .write_bytes(&[1, 1, 0, 2])
            .write_bytes(&root)
            .write_var_int(2)
            .write_bytes(&[1, 0])
            .write_bytes(&self.parent)
            .write_u8(0)
            .write_bytes(&self.raw);
        (w.into_bytes(), HashMap::from([(800_000, root)]))
    }
}
fn witness(n: usize, scope: u32) -> Fixture {
    let key = PrivateKey::from_hex(&format!("{:064x}", 42)).unwrap();
    let pubkey = key.public_key().to_compressed();
    let mut lock = Script::new();
    for _ in 0..n {
        lock.write_opcode(0x76)
            .write_bin(&pubkey)
            .write_opcode(0xad);
    }
    lock.write_opcode(0x75).write_opcode(0x51);
    let locking = lock.to_binary();
    let mut parent = Writer::new();
    parent
        .write_i32_le(2)
        .write_var_int(1)
        .write_bytes(&[0xaa; 32])
        .write_u32_le(0)
        .write_var_bytes(&[])
        .write_u32_le(u32::MAX)
        .write_var_int(1)
        .write_u64_le(1000)
        .write_var_bytes(&locking)
        .write_u32_le(0);
    let parent = parent.into_bytes();
    let prev = sha256d(&parent);
    let inputs = vec![TxInput {
        txid: prev,
        output_index: 0,
        script: vec![],
        sequence: u32::MAX,
    }];
    // The serialized subject is 1 MB plus its ~73-byte unlocking script.
    let outputs = vec![TxOutput {
        satoshis: 100,
        script: vec![0; 1_000_000 - 64],
    }];
    let params = SighashParams {
        version: 2,
        inputs: &inputs,
        outputs: &outputs,
        locktime: 0,
        input_index: 0,
        subscript: &locking,
        satoshis: 1000,
        scope,
    };
    // Per check: the preimage with its 32-byte second hash, three visited
    // opcodes, and the scriptCode base read once (the locking script, every
    // signature carrying SIGHASH_FORKID so no scan). Then the unlocking push
    // and the trailing OP_DROP OP_1: three more units.
    let work = (build_sighash_preimage_original(&params).len() as u64 + 32) * n as u64
        + locking.len() as u64 * n as u64
        + 3 * n as u64
        + 3;
    let digest = compute_sighash_dispatched_for_signing(&params);
    let sig = TransactionSignature::new(key.sign(&digest).unwrap(), scope).to_checksig_format();
    // Every element written onto the stack is charged its bytes: the unlocking
    // signature push, then per check the OP_DUP of the signature, the push of
    // the 33-byte key and the one-byte TRUE that OP_CHECKSIGVERIFY pushes before
    // it pops it, and the trailing OP_1.
    let pushes = sig.len() as u64 * (n as u64 + 1) + pubkey.len() as u64 * n as u64 + n as u64 + 1;
    let work = work + pushes;
    let mut unlock = Script::new();
    unlock.write_bin(&sig);
    let mut raw = Writer::new();
    raw.write_i32_le(2)
        .write_var_int(1)
        .write_bytes(&prev)
        .write_u32_le(0)
        .write_var_bytes(&unlock.to_binary())
        .write_u32_le(u32::MAX)
        .write_var_int(1)
        .write_u64_le(100)
        .write_var_bytes(&outputs[0].script)
        .write_u32_le(0);
    Fixture {
        transaction: Arc::new(TxSighashCache::new(2, inputs, outputs, 0)),
        locking: LockingScript::from_binary(&locking).unwrap(),
        unlocking: UnlockingScript::from_binary(&unlock.to_binary()).unwrap(),
        parent,
        raw: raw.into_bytes(),
        work,
        pushes,
    }
}

const ORIGINAL: u32 = SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_CHRONICLE;
const BUDGET: u64 = 10_000_000;

#[test]
fn r404_h1_one_input_declines_inside_its_script() {
    let fixture = witness(10_000, ORIGINAL);
    let mut spend = fixture.spend(Some(BUDGET));
    let start = Instant::now();
    let error = spend.validate().expect_err("decline within this input");
    let resource = error.resource_limit.unwrap();
    println!(
        "R404-H1 n=10000 tx_bytes={} locking_bytes={} elapsed_ms={:.3} resource={resource:?}",
        fixture.raw.len(),
        fixture.locking.to_binary().len(),
        start.elapsed().as_secs_f64() * 1000.0
    );
    assert_eq!(resource.resource, ScriptResource::Work);
    assert_eq!(resource.limit, BUDGET);
    assert_eq!(resource.work_spent, Some(spend.work_spent()));
    assert!(spend.work_spent() <= BUDGET);
    assert!(resource.attempted > BUDGET);
    // Re-entering a declined evaluation cannot skip the refused hash.
    assert_eq!(spend.step().unwrap_err().resource_limit, Some(resource));
}

#[test]
fn original_digest_at_and_above_its_work_keeps_the_verdict() {
    let fixture = witness(16, ORIGINAL);
    assert!(fixture.spend(None).validate().unwrap());
    let mut bounded = fixture.spend(Some(fixture.work));
    assert!(bounded.validate().unwrap());
    assert_eq!(bounded.work_spent(), fixture.work);
    assert!(fixture.spend(Some(fixture.work + 1)).validate().unwrap());
    let error = fixture
        .spend(Some(fixture.work - 1))
        .validate()
        .unwrap_err();
    assert_eq!(error.resource_limit.unwrap().resource, ScriptResource::Work);
    // A wrong digest remains invalid under None and a generous budget.
    let wrong = Fixture {
        transaction: Arc::new(TxSighashCache::new(
            2,
            fixture.transaction.inputs().to_vec(),
            fixture.transaction.outputs().to_vec(),
            1,
        )),
        ..fixture
    };
    for limit in [None, Some(wrong.work + 1)] {
        let error = wrong.spend(limit).validate().unwrap_err();
        assert!(!error.is_resource_limit());
    }
}

fn simple(lock: Script, unlock: Script, limit: Option<u64>) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0xaa; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_script(lock),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(unlock),
        input_sequence: u32::MAX,
        lock_time: 0,
        memory_limit: None,
        work_limit: limit,
    })
}

#[test]
fn hash_bytes_are_reserved_before_the_hash_and_zero_before_an_opcode() {
    for (op, second, result) in [
        (0xa6, 0, 20),
        (0xa7, 0, 20),
        (0xa8, 0, 32),
        (0xa9, 32, 20),
        (0xaa, 32, 32),
    ] {
        let mut unlock = Script::new();
        unlock.write_bin(&[7; 64]);
        let mut lock = Script::new();
        lock.write_opcode(op);
        // Two opcode steps and the 64-byte unlocking push, then the hash input
        // (with its intermediate for the double hashes), then the pushed digest.
        let before_hash = 2 + 64;
        let hashed = 64 + second;
        let total = before_hash + hashed + result;
        let mut exact = simple(lock.clone(), unlock.clone(), Some(total));
        assert!(exact.validate().unwrap());
        assert_eq!(exact.work_spent(), total);
        // One below the hash's own reservation: its input bytes do not commit.
        let mut low = simple(lock.clone(), unlock.clone(), Some(before_hash + hashed - 1));
        let error = low.validate().unwrap_err().resource_limit.unwrap();
        assert_eq!(error.work_spent, Some(before_hash));
        assert_eq!(error.attempted, before_hash + hashed);
        let mut zero = simple(lock, unlock, Some(0));
        assert_eq!(
            zero.step().unwrap_err().resource_limit.unwrap().work_spent,
            Some(0)
        );
        exact.reset();
        assert_eq!(exact.work_spent(), 0);
        assert!(exact.validate().unwrap());
    }
    // A skipped HASH256 does not hash, but visited branch opcodes cost units,
    // and OP_1 pushes its one byte.
    let lock = Script::from_asm("0 OP_IF OP_HASH256 OP_ENDIF OP_1").unwrap();
    let mut spend = simple(lock, Script::new(), Some(6));
    assert!(spend.validate().unwrap());
    assert_eq!(spend.work_spent(), 6);
}

#[test]
fn checks_inside_one_multisig_propagate_a_work_decline() {
    let key = PrivateKey::from_hex(&format!("{:064x}", 42)).unwrap();
    let wrong = PrivateKey::from_hex(&format!("{:064x}", 43)).unwrap();
    let mut lock = Script::new();
    lock.write_opcode(0x51)
        .write_bin(&key.public_key().to_compressed())
        .write_bin(&wrong.public_key().to_compressed())
        .write_opcode(0x52)
        .write_opcode(0xae);
    let input = TxInput {
        txid: [0xaa; 32],
        output_index: 0,
        script: vec![],
        sequence: u32::MAX,
    };
    let tx = Arc::new(TxSighashCache::new(2, vec![input], vec![], 0));
    let digest = tx.sighash_dispatched_for_signing(0, &lock.to_binary(), 1000, ORIGINAL);
    let sig = TransactionSignature::new(key.sign(&digest).unwrap(), ORIGINAL).to_checksig_format();
    let mut unlock = Script::new();
    unlock.write_opcode(0).write_bin(&sig);
    let bytes = build_sighash_preimage_original(&SighashParams {
        version: 2,
        inputs: tx.inputs(),
        outputs: tx.outputs(),
        locktime: 0,
        input_index: 0,
        subscript: &lock.to_binary(),
        satoshis: 1000,
        scope: ORIGINAL,
    })
    .len() as u64
        + 32;
    // Seven opcodes and their operand pushes (the empty dummy, the signature,
    // OP_1 and OP_2 one byte each, the two 33-byte keys), the scriptCode base
    // built once (the locking script, the one signature carrying SIGHASH_FORKID
    // so no scan), one failed check (wrong key), then the correct key; the
    // pushed result on completion.
    let base = lock.to_binary().len() as u64;
    let pushed = sig.len() as u64 + 2 + 2 * 33;
    // Each check is charged at least the signature-check floor (the fixed bytes
    // of a BIP-143 preimage and its second-hash input); this original digest's
    // preimage is below that, so both checks are charged the floor, not `bytes`.
    let per_check = bytes.max(156 + 32);
    let through_first = 7 + pushed + base + per_check;
    let mut low = simple(
        lock.clone(),
        unlock.clone(),
        Some(through_first + per_check - 1),
    );
    let resource = low.validate().unwrap_err().resource_limit.unwrap();
    assert_eq!(resource.resource, ScriptResource::Work);
    assert_eq!(resource.work_spent, Some(through_first));
    assert_eq!(resource.attempted, through_first + per_check);
    assert!(simple(lock, unlock, Some(through_first + per_check + 1))
        .validate()
        .unwrap());
}

#[test]
fn stream_names_the_decline_at_input_zero_and_preserves_its_cursor() {
    let fixture = witness(10_000, ORIGINAL);
    let (beef, headers) = fixture.beef();
    let mut reader = StreamVerifier::new(beef.as_slice(), headers, None);
    reader.set_work_limit(Some(BUDGET));
    let start = Instant::now();
    let verdict = reader.run().unwrap();
    println!(
        "STREAM R404-H1 elapsed_ms={:.3} {verdict:?}",
        start.elapsed().as_secs_f64() * 1000.0
    );
    match verdict {
        Verdict::NotJudged {
            input: 0,
            cause:
                NotJudgedCause::WorkBudgetExceeded {
                    input: 0,
                    budget,
                    work_done,
                },
            ..
        } => {
            assert_eq!(budget, BUDGET);
            assert!(work_done <= BUDGET);
        }
        other => panic!("expected a named local decline: {other:?}"),
    }
    // Exact same bytes, ample budget: the script and proof both succeed.
    let control = witness(16, ORIGINAL);
    let (beef, headers) = control.beef();
    let mut reader = StreamVerifier::new(beef.as_slice(), headers.clone(), None);
    reader.set_work_limit(Some(control.work));
    reader.step().unwrap();
    reader.step().unwrap();
    let cursor = reader.cursor();
    let encoded = cursor.to_binary();
    let decoded = bsv_rs::transaction::Cursor::from_binary(&encoded).unwrap();
    assert_eq!(decoded.to_binary(), encoded);
    let mut resumed = StreamVerifier::resume(decoded, &beef[cursor.offset() as usize..], headers);
    resumed.set_work_limit(Some(control.work));
    assert!(resumed.run().unwrap().is_valid());
}

#[test]
#[ignore = "native full-work control, run explicitly in release"]
fn native_original_digest_measurements() {
    for n in [1_000, 10_000] {
        let fixture = witness(n, ORIGINAL);
        let mut spend = fixture.spend(Some(fixture.work + 1));
        let start = Instant::now();
        assert!(spend.validate().unwrap());
        assert_eq!(spend.work_spent(), fixture.work);
        println!(
            "CONTROL n={n} tx_bytes={} locking_bytes={} work={} elapsed_ms={:.3} ms_per_unit={:.9}",
            fixture.raw.len(),
            fixture.locking.to_binary().len(),
            fixture.work,
            start.elapsed().as_secs_f64() * 1000.0,
            start.elapsed().as_secs_f64() * 1000.0 / fixture.work as f64
        );
    }
}

#[test]
fn forkid_charges_missing_midstates_once_and_fixed_preimages_each_check() {
    let fixture = witness(4, SIGHASH_ALL | SIGHASH_FORKID);
    let script = fixture.locking.to_binary();
    // ALL, one input: prevouts 36 + sequence 4 + output 8/5/script,
    // with the 32-byte second hash of each; four BIP-143 preimages.
    let preimage = 156 + 1 + script.len() as u64 + 32;
    // Each of the four checks reads the scriptCode base once (the locking
    // script, every signature carrying SIGHASH_FORKID so no scan).
    let base = 4 * script.len() as u64;
    let expected = 15
        + 4 * preimage
        + base
        + 36
        + 32
        + 4
        + 32
        + 8
        + 5
        + fixture.transaction.outputs()[0].script.len() as u64
        + 32
        + fixture.pushes;
    let mut spend = fixture.spend(Some(expected));
    assert!(spend.validate().unwrap());
    assert_eq!(spend.work_spent(), expected);
    // Same Arc: every ALL midstate is now covered; only the preimages, the
    // scriptCode base reads and the stack writes cost.
    let warm = 15 + 4 * preimage + base + fixture.pushes;
    let mut spend = fixture.spend(Some(warm));
    assert!(spend.validate().unwrap());
    assert_eq!(spend.work_spent(), warm);
}

struct Chunk(Option<Vec<u8>>);
impl bsv_rs::transaction::beef_stream::AsyncByteSource for Chunk {
    fn next_chunk(
        &mut self,
    ) -> impl std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> {
        std::future::ready(Ok(self.0.take()))
    }
}
#[tokio::test]
async fn asynchronous_reader_names_the_same_resource_decline() {
    use bsv_rs::transaction::{AsyncStreamVerifier, MockChainTracker};
    let fixture = witness(16, ORIGINAL);
    let (beef, headers) = fixture.beef();
    let mut tracker = MockChainTracker::new(800_000);
    for (height, mut hash) in headers {
        hash.reverse();
        tracker.add_root(height as u32, bsv_rs::primitives::to_hex(&hash));
    }
    let mut reader = AsyncStreamVerifier::new(None);
    reader.set_work_limit(Some(10_000));
    let verdict = reader.run(&mut Chunk(Some(beef)), &tracker).await.unwrap();
    assert!(
        matches!(verdict, Verdict::NotJudged { input: 0, cause: NotJudgedCause::WorkBudgetExceeded { input: 0, budget: 10_000, work_done }, .. } if work_done <= 10_000)
    );
}

#[tokio::test]
async fn whole_transaction_charges_the_existing_signature_work_378() {
    use bsv_rs::transaction::{MerklePath, MockChainTracker, Transaction};
    use bsv_rs::Error;

    let fixture = witness(16, ORIGINAL);
    let mut parent = Transaction::from_binary(&fixture.parent).unwrap();
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), 800_000));
    let mut tracker = MockChainTracker::new(800_100);
    tracker.add_root(800_000, parent.id());
    let mut tx = Transaction::from_binary(&fixture.raw).unwrap();
    tx.inputs_mut()[0].source_transaction = Some(Box::new(parent));
    let mut spend = fixture.spend(Some(10_000));
    let limit = spend.validate().unwrap_err().resource_limit.unwrap();
    assert_eq!(
        tx.verify_with_work_budget(&tracker, None, None, Some(10_000))
            .await,
        Err(Error::TransactionNotJudged {
            txid: Box::new(tx.txid()),
            input_index: 0,
            cause: NotJudgedCause::WorkBudgetExceeded {
                input: 0,
                budget: 10_000,
                work_done: limit.work_spent.unwrap(),
            },
        })
    );
    for budget in [None, Some(fixture.work), Some(fixture.work + 1)] {
        assert!(tx
            .verify_with_work_budget(&tracker, None, None, budget)
            .await
            .unwrap());
    }
}

/// Spends of input 0 of one transaction of two inputs, whose signature checks
/// read the BIP-143 midstates the transaction's cache keeps (#1826).
struct Signed {
    inputs: Vec<TxInput>,
    outputs: Vec<TxOutput>,
    lock: Script,
    unlock: Script,
}
impl Signed {
    /// One check a scope, run in the order of `scopes`: `OP_CHECKSIGVERIFY` for
    /// each, or one `OP_CHECKMULTISIG` whose first key is not the first signature's.
    fn new(scopes: &[u32], multisig: bool) -> Self {
        let key = PrivateKey::from_hex(&format!("{:064x}", 42)).unwrap();
        let input = |byte: u8| TxInput {
            txid: [byte; 32],
            output_index: 0,
            script: vec![],
            sequence: u32::MAX,
        };
        let inputs = vec![input(0xaa), input(0xbb)];
        let outputs = vec![TxOutput {
            satoshis: 100,
            script: vec![0x51; 40],
        }];
        let pubkey = key.public_key().to_compressed();
        let mut lock = Script::new();
        if multisig {
            let other = PrivateKey::from_hex(&format!("{:064x}", 43)).unwrap();
            let count = 0x50 + u8::try_from(scopes.len()).unwrap();
            lock.write_opcode(count);
            for _ in scopes {
                lock.write_bin(&pubkey);
            }
            lock.write_bin(&other.public_key().to_compressed())
                .write_opcode(count + 1)
                .write_opcode(0xae);
        } else {
            for _ in scopes {
                lock.write_bin(&pubkey).write_opcode(0xad);
            }
            lock.write_opcode(0x51);
        }
        let code = lock.to_binary();
        let mut unlock = Script::new();
        if multisig {
            unlock.write_opcode(0);
        }
        // The last signature pushed is the first one checked.
        for &scope in scopes.iter().rev() {
            let digest = compute_sighash_dispatched_for_signing(&SighashParams {
                version: 2,
                inputs: &inputs,
                outputs: &outputs,
                locktime: 0,
                input_index: 0,
                subscript: &code,
                satoshis: 1000,
                scope,
            });
            let sig = TransactionSignature::new(key.sign(&digest).unwrap(), scope);
            unlock.write_bin(&sig.to_checksig_format());
        }
        Self {
            inputs,
            outputs,
            lock,
            unlock,
        }
    }
    fn cache(&self) -> Arc<TxSighashCache> {
        Arc::new(TxSighashCache::new(
            2,
            self.inputs.clone(),
            self.outputs.clone(),
            0,
        ))
    }
    /// The spend that owns its transaction.
    fn owned(&self, limit: u64) -> Spend {
        Spend::new(SpendParams {
            source_txid: self.inputs[0].txid,
            source_output_index: 0,
            source_satoshis: 1000,
            locking_script: LockingScript::from_script(self.lock.clone()),
            transaction_version: 2,
            other_inputs: self.inputs[1..].to_vec(),
            outputs: self.outputs.clone(),
            input_index: 0,
            unlocking_script: UnlockingScript::from_script(self.unlock.clone()),
            input_sequence: u32::MAX,
            lock_time: 0,
            memory_limit: None,
            work_limit: Some(limit),
        })
    }
    /// The spend that shares it.
    fn shared(&self, transaction: &Arc<TxSighashCache>, limit: u64) -> Spend {
        Spend::with_transaction(TxSpendParams {
            transaction: transaction.clone(),
            input_index: 0,
            source_satoshis: 1000,
            locking_script: LockingScript::from_script(self.lock.clone()),
            unlocking_script: UnlockingScript::from_script(self.unlock.clone()),
            memory_limit: None,
            work_limit: Some(limit),
        })
        .unwrap()
    }
}

/// A run's whole answer and the work it was charged.
fn answer(spend: &mut Spend) -> (String, u64) {
    let verdict = format!("{:?}", spend.validate());
    (verdict, spend.work_spent())
}

/// Whether two runs after a `reset`, the second of them after a run cut short
/// at `cut` steps, answer and are charged as the first.
fn runs_again_as_first(mut spend: Spend, cut: usize, case: &str) -> (String, u64) {
    let first = answer(&mut spend);
    spend.reset();
    assert_eq!(answer(&mut spend), first, "{case}: the second run");
    spend.reset();
    for _ in 0..cut {
        drop(spend.step());
    }
    spend.reset();
    assert_eq!(answer(&mut spend), first, "{case}: after a run cut short");
    first
}

#[test]
fn a_run_after_a_reset_is_charged_as_the_first_1826() {
    let bases = [0x41, 0x42, 0x43, 0xc1, 0xc2, 0xc3, ORIGINAL];
    let mut cases: Vec<(Vec<u32>, bool)> = Vec::new();
    for scope in bases {
        cases.extend([(vec![scope], false), (vec![scope], true)]);
    }
    // Checks that read some midstates, then all: each is paid for once a run,
    // and in the first case each by a check of its own.
    cases.extend([
        (vec![0x42, 0xc1, 0x41], false),
        (vec![0x42, 0x41, 0xc1, 0x41], false),
        (vec![0x43, 0x41], true),
    ]);
    for (scopes, multisig) in cases {
        let signed = Signed::new(&scopes, multisig);
        let case = format!("scopes {scopes:x?}, multisig {multisig}");
        // The signatures, a key and its `OP_CHECKSIGVERIFY`: the first check alone.
        let cut = scopes.len() + 2;
        let (verdict, work) = runs_again_as_first(signed.owned(u64::MAX), cut, &case);
        assert_eq!(verdict, "Ok(true)", "{case}");
        // The first run's figure, one below it, and limits closer together than
        // any signature check's charge: a decline falls on each of them.
        for limit in (0..work - 1).step_by(97).chain([work - 1, work]) {
            let case = format!("{case}, limit {limit} of {work}");
            let (verdict, _) = runs_again_as_first(signed.owned(limit), cut, &case);
            assert_eq!(verdict == "Ok(true)", limit == work, "{case}: {verdict}");
            let shared = signed.shared(&signed.cache(), limit);
            assert_eq!(runs_again_as_first(shared, cut, &case).0, verdict, "{case}");
        }
    }
}

/// A spend pays again for the midstates it paid for and no others: those
/// another spend of the transaction computed first stay free to it, and those
/// another computed after its own charge do not become free.
#[test]
fn a_run_after_a_reset_pays_for_its_own_midstates_alone_1826() {
    let signed = Signed::new(&[0x41], false);
    let cold = answer(&mut signed.owned(u64::MAX)).1;

    // `SIGHASH_NONE` computes `hashPrevouts` alone; the check pays the rest.
    let partly = signed.cache();
    partly.sighash_dispatched_for_signing(1, &[], 1, 0x42);
    let work = runs_again_as_first(signed.shared(&partly, u64::MAX), 3, "partly warm").1;
    assert_eq!(work, cold - (2 * 36 + 32));
    // The transaction's cache is whole now: a new spend of it pays for none.
    let warm = runs_again_as_first(signed.shared(&partly, u64::MAX), 3, "warm").1;
    assert_eq!(warm, work - (2 * 4 + 32) - (8 + 1 + 40 + 32));

    // The charge declines, another spend fills the cache, and the run after
    // the reset is refused as the first was.
    let filled = signed.cache();
    let mut spend = signed.shared(&filled, warm);
    let first = answer(&mut spend);
    assert!(first.0.contains("Work"), "{first:?}");
    assert_eq!(answer(&mut signed.shared(&filled, u64::MAX)).1, cold);
    spend.reset();
    assert_eq!(answer(&mut spend), first);
}
