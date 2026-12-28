//! A configured work budget charges `OP_ROLL` the stack slots it shifts and
//! `OP_IFDUP` the bytes it scans, each before that work (#1899,
//! GHSA-v4c8-52m8-cg7j). Without a budget nothing is charged and every answer
//! is as it was.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::script::{LockingScript, Script, ScriptResource, Spend, SpendParams, UnlockingScript};

const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;
const OP_IFDUP: u8 = 0x73;
const OP_DROP: u8 = 0x75;
const OP_PICK: u8 = 0x79;
const OP_ROLL: u8 = 0x7a;

fn spend(lock: Script, unlock: Script, version: i32, work_limit: Option<u64>) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0; 32],
        source_output_index: 0,
        source_satoshis: 1,
        locking_script: LockingScript::from_script(lock),
        transaction_version: version,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(unlock),
        input_sequence: u32::MAX,
        lock_time: 0,
        memory_limit: None,
        work_limit,
    })
}

/// `under` empty elements below one of `[7]`, then `under` as a two-byte
/// number and `opcode`, which reaches the bottom element, then `OP_1`.
fn reach_the_bottom(under: u16, opcode: u8) -> Script {
    let mut lock = Script::new();
    lock.write_bin(&[7]);
    for _ in 0..under {
        lock.write_opcode(OP_0);
    }
    lock.write_bin(&under.to_le_bytes());
    lock.write_opcode(opcode).write_opcode(OP_1);
    lock
}

/// `lock` costs `total` units, and at one unit less it is declined at the
/// step whose charge is `last` units beside its own one, with none of the
/// `last` spent: `after` units would follow it.
fn declined_before(lock: &Script, total: u64, last: u64, after: u64) {
    let mut exact = spend(lock.clone(), Script::new(), 2, Some(total));
    assert!(exact.validate().unwrap());
    assert_eq!(exact.work_spent(), total);

    let budget = total - after - 1;
    let mut low = spend(lock.clone(), Script::new(), 2, Some(budget));
    let error = low.validate().unwrap_err();
    let resource = error.resource_limit.unwrap();
    assert_eq!(resource.resource, ScriptResource::Work);
    assert_eq!(resource.limit, budget);
    assert_eq!(resource.attempted, budget + 1);
    assert_eq!(resource.work_spent, Some(budget + 1 - last));
    // The declined work is not reached by stepping again.
    assert_eq!(low.step().unwrap_err().resource_limit, Some(resource));

    let mut free = spend(lock.clone(), Script::new(), 2, None);
    assert!(free.validate().unwrap());
    assert_eq!(free.work_spent(), 0);
}

#[test]
fn op_roll_is_charged_the_slots_it_shifts_before_it_shifts_them_1899() {
    let under = 1000;
    let steps = 1 + u64::from(under) + 3;
    declined_before(
        &reach_the_bottom(under, OP_ROLL),
        steps + u64::from(under),
        u64::from(under),
        1,
    );
    // A pick of the same depth shifts nothing and keeps its one unit.
    let mut pick = spend(
        reach_the_bottom(under, OP_PICK),
        Script::new(),
        2,
        Some(steps),
    );
    assert!(pick.validate().unwrap());
    assert_eq!(pick.work_spent(), steps);
}

#[test]
fn op_ifdup_is_charged_the_bytes_it_scans_before_it_scans_them_1899() {
    let len = 5000;
    // A false element stays alone; a true one is doubled. Both are scanned.
    let mut truthy = vec![0; len];
    truthy[len - 1] = 1;
    for element in [vec![0; len], truthy] {
        let mut lock = Script::new();
        lock.write_bin(&element)
            .write_opcode(OP_IFDUP)
            .write_opcode(OP_DROP)
            .write_opcode(OP_1);
        declined_before(&lock, 4 + len as u64, len as u64, 2);
    }
}

#[test]
fn a_deep_roll_and_a_long_scan_repeated_are_bounded_by_the_budget_1899() {
    let budget = 1_000_000;
    let mut rolls = Script::new();
    for _ in 0..2000 {
        rolls.write_opcode(OP_0);
    }
    for _ in 0..2000 {
        rolls
            .write_bin(&1999u16.to_le_bytes())
            .write_opcode(OP_ROLL);
    }
    rolls.write_opcode(OP_1);
    let mut scans = Script::new();
    scans.write_bin(&vec![0; 100_000]);
    for _ in 0..200 {
        scans.write_opcode(OP_IFDUP);
    }
    scans.write_opcode(OP_1);
    for lock in [rolls, scans] {
        assert!(spend(lock.clone(), Script::new(), 2, None)
            .validate()
            .unwrap());
        let error = spend(lock, Script::new(), 2, Some(budget))
            .validate()
            .unwrap_err();
        assert_eq!(error.resource_limit.unwrap().resource, ScriptResource::Work);
    }
}

/// Every spend of the three shared files answers under a budget of 1,000,000
/// what it answers under none, in the same words, and the charges of all of
/// them together stand where the two charges put them.
#[test]
fn the_shared_vectors_keep_their_answers_and_their_charges_1899() {
    let mut charges = Vec::new();
    for file in ["spend_valid", "script_valid", "script_invalid"] {
        let text = std::fs::read_to_string(format!("tests/vectors/{file}.json")).unwrap();
        let vectors: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap();
        let mut total = 0;
        for vector in &vectors {
            let script = |name: &str| Script::from_hex(vector[name].as_str().unwrap());
            let (Ok(unlock), Ok(lock)) = (script("scriptSig"), script("scriptPubKey")) else {
                continue;
            };
            for version in [1, 2] {
                let free = spend(lock.clone(), unlock.clone(), version, None).validate();
                let mut held = spend(lock.clone(), unlock.clone(), version, Some(1_000_000));
                assert_eq!(
                    format!("{:?}", held.validate()),
                    format!("{free:?}"),
                    "{file}: {vector}"
                );
                total += held.work_spent();
            }
        }
        charges.push((file, total));
    }
    assert_eq!(
        charges,
        [
            ("spend_valid", 657_002),
            ("script_valid", 485_218),
            ("script_invalid", 153_458)
        ]
    );
}
