//! The one memory budget holds at every step (GHSA-752g-c73c-cpq3): each place
//! that copies, grows or lists what the stacks hold is charged before it
//! allocates, or has released what it held before, so the heap of a run stays
//! within the budget and a stated [`SLACK`]. The named scripts each reach one
//! place; the generated ones reach every opcode family that copies or grows.
//!
//! The heap is read by `dhat::Alloc`, one profiler at a time (`serial`).
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::sync::{Mutex, MutexGuard};

use bsv_rs::script::op::{
    OP_0, OP_0NOTEQUAL, OP_1, OP_16, OP_1ADD, OP_1SUB, OP_2, OP_2DIV, OP_2DUP, OP_2MUL, OP_2OVER,
    OP_2ROT, OP_2SWAP, OP_3DUP, OP_ABS, OP_ADD, OP_AND, OP_BIN2NUM, OP_CAT, OP_CHECKMULTISIG,
    OP_CHECKSIG, OP_DIV, OP_DROP, OP_DUP, OP_EQUAL, OP_FROMALTSTACK, OP_HASH160, OP_IFDUP,
    OP_INVERT, OP_LSHIFT, OP_MOD, OP_MUL, OP_NEGATE, OP_NIP, OP_NOP, OP_NOP4, OP_NOP5, OP_NOP6,
    OP_NOP7, OP_NOP8, OP_NOT, OP_NUM2BIN, OP_NUMEQUAL, OP_OR, OP_OVER, OP_PICK, OP_ROLL, OP_ROT,
    OP_RSHIFT, OP_SHA256, OP_SIZE, OP_SPLIT, OP_SUB, OP_SWAP, OP_TOALTSTACK, OP_TUCK, OP_WITHIN,
    OP_XOR,
};
use bsv_rs::script::{
    LockingScript, ProtocolEra, ScriptFlags, ScriptResource, ScriptResourceLimit, Spend,
    SpendParams, UnlockingScript,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The budget of a caller who sets none.
const DEFAULT: usize = 32_000_000;

/// What a run may hold past its budget: 64 KiB, under which the two stacks'
/// slots are counted as none (`RESERVATION_FLOOR`). The few hundred bytes of the
/// run's own fields and its error's text, and the scripts' own bytes, a few
/// kilobytes here, are the caller's or of no script's choosing, and fit in it.
const SLACK: usize = 64 * 1024;

fn serial() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// How a script is run.
#[derive(Clone, Copy, Debug, Default)]
struct Mode {
    /// Under the block word after Chronicle, or in the default mode.
    word: bool,
    /// Its chunks read before the run, which then runs from the chunk list.
    parsed: bool,
    memory_limit: Option<usize>,
    work_limit: Option<u64>,
}

/// What a run answered: valid or invalid, or its decline; the work it spent and
/// the most heap it held.
struct Ran {
    answer: Result<bool, Option<ScriptResourceLimit>>,
    work: u64,
    peak: usize,
}

/// A spend of `locking_script` alone, at version 2.
fn spend_of(locking_script: LockingScript, mode: Mode) -> Spend {
    let mut spend = Spend::new(SpendParams {
        source_txid: [0; 32],
        source_output_index: 0,
        source_satoshis: 1,
        locking_script,
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::new(),
        input_sequence: u32::MAX,
        lock_time: 0,
        memory_limit: mode.memory_limit,
        work_limit: mode.work_limit,
    });
    if mode.word {
        spend.set_flags(ScriptFlags::block(ProtocolEra::PostChronicle));
    }
    spend
}

fn run(lock: &[u8], mode: Mode) -> Ran {
    let locking_script = LockingScript::from_binary(lock).unwrap();
    if mode.parsed {
        assert!(!locking_script.as_script().chunks().is_empty());
    }
    let profiler = dhat::Profiler::builder().testing().build();
    let mut spend = spend_of(locking_script, mode);
    let answer = spend.validate();
    let peak = dhat::HeapStats::get().max_bytes;
    drop(profiler);
    Ran {
        answer: answer.map_err(|error| error.resource_limit),
        work: spend.work_spent(),
        peak,
    }
}

/// A push of `n` as four bytes.
fn count(script: &mut Vec<u8>, n: usize) {
    script.push(4);
    script.extend(u32::try_from(n).unwrap().to_le_bytes());
}

/// `OP_1 <n> OP_NUM2BIN`: `n` bytes, the number 1 padded.
fn padded(script: &mut Vec<u8>, n: usize) {
    script.push(OP_1);
    count(script, n);
    script.push(OP_NUM2BIN);
}

/// `n` bytes whose last is a digit, so that the number is as long as its bytes.
fn number(script: &mut Vec<u8>, n: usize) {
    padded(script, n - 1);
    script.extend([OP_1, OP_CAT]);
}

/// `lock` holds no more than the default budget and the slack.
fn held(name: &str, lock: &[u8], mode: Mode) -> Ran {
    let ran = run(lock, mode);
    println!("{name}: {} bytes, {:?}", ran.peak, ran.answer);
    assert!(
        ran.peak <= DEFAULT + SLACK,
        "{name} held {} bytes under {DEFAULT}: {:?}",
        ran.peak,
        ran.answer
    );
    ran
}

const WORD: Mode = Mode {
    word: true,
    parsed: false,
    memory_limit: None,
    work_limit: None,
};
const PLAIN: Mode = Mode {
    word: false,
    ..WORD
};

/// `OP_SUBSTR` reads its length while its offset, 21,120,000 bytes, is held.
#[test]
fn a_substring_counts_its_offset_while_its_length_is_read_752g() {
    let _one = serial();
    let mut lock = vec![OP_1];
    padded(&mut lock, 21_120_000);
    padded(&mut lock, 10_560_000);
    lock.push(OP_NOP4);
    let limit = held("OP_SUBSTR", &lock, WORD).answer.unwrap_err();
    assert_eq!(limit.unwrap().resource, ScriptResource::Stack);
}

/// The keys and the signatures of a multisig are popped into two lists, whose
/// own bytes are asked first: a budget that holds the stacks and a list is
/// enough, one a byte short of it declines.
#[test]
fn a_multisig_is_declined_for_its_lists_to_the_byte_752g() {
    let _one = serial();
    const TRIPLES: usize = 2_000;
    let chunk = size_of::<bsv_rs::script::ScriptChunk>();
    let slot = size_of::<Vec<u8>>();
    // 6,004 empty elements, then `signatures` of `keys`
    let under = |signatures: usize, keys: usize, memory_limit: usize| {
        let mut lock = vec![OP_0; 4];
        lock.extend(vec![OP_3DUP; TRIPLES - keys / 3]);
        count(&mut lock, signatures);
        // the keys: a triple, and a copy of it for each of the others
        lock.extend([OP_0; 3]);
        lock.extend(vec![OP_3DUP; keys / 3 - 1]);
        count(&mut lock, keys);
        lock.push(OP_CHECKMULTISIG);
        let mode = Mode {
            memory_limit: Some(memory_limit),
            ..PLAIN
        };
        run(&lock, mode).answer
    };
    let headers = (4 + TRIPLES + 2 + 3) * chunk;
    // every element with its overhead, the signature count's four bytes among
    // them, and the list of all 6,000 keys
    let listed = headers + (4 + 3 * TRIPLES + 1) * 32 + 4 + 6_000 * slot;
    assert_eq!(under(0, 6_000, listed), Ok(true));
    let limit = under(0, 6_000, listed - 1).unwrap_err().expect("a decline");
    assert_eq!(limit.attempted, listed as u64);
    // The signatures' list beside the keys' and the slots the stack keeps: on
    // 64-bit pointers alone is it more than the keys' list asked. The figure is
    // past what the stack asks as it grows.
    if slot == 24 {
        let limit = under(3_000, 3_000, 390_000)
            .unwrap_err()
            .expect("a decline");
        let both = usize::try_from(limit.attempted).unwrap();
        assert!(both > headers + 6_004 * slot + 6_000 * slot, "{both}");
        assert_eq!(
            under(3_000, 3_000, both - 1),
            Err(Some(limit_of(limit, both - 1)))
        );
        // held, the empty key is a verdict
        assert_eq!(under(3_000, 3_000, both), Err(None));
    }
}

/// `limit` under a budget of `bytes`.
fn limit_of(limit: ScriptResourceLimit, bytes: usize) -> ScriptResourceLimit {
    ScriptResourceLimit::new(limit.resource, bytes as u64, limit.attempted)
}

/// A script that lists 524,289 empty keys over a long element is held to the
/// budget as its stack grows.
#[test]
fn a_multisig_of_many_keys_is_held_to_the_budget_752g() {
    let _one = serial();
    let mut lock = Vec::new();
    padded(&mut lock, 9_629_344);
    lock.extend([OP_0; 4]);
    lock.extend(vec![OP_3DUP; 174_763]);
    // 0 of 524,289
    lock.extend([OP_0, 3, 0x01, 0x00, 0x08, OP_CHECKMULTISIG]);
    let limit = held("OP_CHECKMULTISIG", &lock, PLAIN).answer.unwrap_err();
    assert_eq!(limit.unwrap().resource, ScriptResource::Stack);
}

/// A script whose chunks were read before the run is run from one list of them.
#[test]
fn a_run_holds_one_list_of_its_chunks_752g() {
    let _one = serial();
    let mut lock = vec![OP_NOP; 990_000];
    lock.push(OP_1);
    let mode = Mode {
        parsed: true,
        ..PLAIN
    };
    assert_eq!(held("the chunk list", &lock, mode).answer, Ok(true));
}

/// `mode` with a work limit one unit short of what `lock` spends.
fn one_short(lock: &[u8], mode: Mode) -> Mode {
    let whole = Mode {
        work_limit: Some(u64::MAX),
        ..mode
    };
    let spent = run(lock, whole).work;
    Mode {
        work_limit: Some(spent - 1),
        ..mode
    }
}

/// A push the work limit refuses: its element is released before the error
/// copies the stacks.
#[test]
fn a_refused_push_is_released_before_the_stacks_are_copied_752g() {
    let _one = serial();
    let mut lock = Vec::new();
    padded(&mut lock, 15_840_000);
    padded(&mut lock, 15_840_000);
    let mode = one_short(&lock, PLAIN);
    let limit = held("OP_NUM2BIN", &lock, mode).answer.unwrap_err();
    assert_eq!(limit.unwrap().resource, ScriptResource::Work);
}

/// `OP_SPLIT` refused its last push has released its data before the error copies
/// the stacks.
#[test]
fn a_split_refused_a_push_releases_its_data_before_the_stacks_are_copied_752g() {
    let _one = serial();
    let mut lock = Vec::new();
    padded(&mut lock, 15_990_000);
    count(&mut lock, 15_989_999);
    lock.push(OP_SPLIT);
    let mode = one_short(&lock, PLAIN);
    let limit = held("OP_SPLIT", &lock, mode).answer.unwrap_err();
    assert_eq!(limit.unwrap().resource, ScriptResource::Work);
}

/// A numeric shift holds its count once while the value is read.
#[test]
fn a_numeric_shift_holds_its_count_once_752g() {
    let _one = serial();
    for (name, opcode) in [("OP_LSHIFTNUM", OP_NOP7), ("OP_RSHIFTNUM", OP_NOP8)] {
        let mut lock = Vec::new();
        padded(&mut lock, 9_140_000);
        number(&mut lock, 9_140_000);
        lock.push(opcode);
        // the count does not fit an int: a verdict, reached inside the budget
        assert_eq!(held(name, &lock, WORD).answer, Err(None));
    }
}

/// `OP_CAT` is judged for its two operands and its result together, before the
/// result is made: two elements of 7,900,000 bytes are joined, two of 8,100,000
/// declined for the figure that says so.
#[test]
fn a_cat_is_judged_for_its_operands_and_its_result_752g() {
    let _one = serial();
    let joined = |n: usize| {
        let mut lock = Vec::new();
        padded(&mut lock, n);
        lock.extend([OP_DUP, OP_CAT]);
        lock
    };
    assert_eq!(held("OP_CAT", &joined(7_900_000), PLAIN).answer, Ok(true));
    let over = held("OP_CAT past it", &joined(8_100_000), PLAIN);
    let limit = over.answer.unwrap_err().expect("a decline");
    let headers = 5 * size_of::<bsv_rs::script::ScriptChunk>() as u64;
    assert_eq!(limit.resource, ScriptResource::Stack);
    assert_eq!(limit.attempted, 4 * 8_100_000 + headers);
    assert!(over.peak < 17_000_000, "{} bytes", over.peak);
}

/// A run after `reset` starts from an empty budget: a script that holds 31,000,000
/// bytes, lets them go and then stacks 60,003 empty elements is valid at every
/// run, in either mode, from its bytes and from its chunks, and no run holds more
/// than the budget and the slack.
#[test]
fn a_run_after_a_reset_answers_as_the_first_752g() {
    let _one = serial();
    let mut lock = Vec::new();
    padded(&mut lock, 31_000_000);
    lock.extend([OP_DROP, OP_0, OP_0, OP_0]);
    lock.extend(vec![OP_3DUP; 20_000]);
    lock.push(OP_1);
    for (word, parsed) in [(false, false), (false, true), (true, false), (true, true)] {
        let mode = Mode {
            word,
            parsed,
            ..PLAIN
        };
        let locking_script = LockingScript::from_binary(&lock).unwrap();
        if parsed {
            assert!(!locking_script.as_script().chunks().is_empty());
        }
        let profiler = dhat::Profiler::builder().testing().build();
        let mut spend = spend_of(locking_script, mode);
        for at in 0..3 {
            let answer = spend.validate().map_err(|error| error.message);
            assert_eq!(answer, Ok(true), "run {at}, {mode:?}");
            spend.reset();
        }
        let peak = dhat::HeapStats::get().max_bytes;
        drop(profiler);
        assert!(peak <= DEFAULT + SLACK, "{peak} bytes, {mode:?}");
    }
}

/// `lock`, of `chunks` instructions, is declined at the read or the result that
/// holds `working` bytes off the stacks, both of them empty by then; the figure
/// names every byte the step holds, so a charge left out moves it.
fn declined_holding(name: &str, lock: &[u8], chunks: usize, working: usize) {
    let limit = held(name, lock, PLAIN).answer.unwrap_err();
    let limit = limit.expect("a decline");
    let headers = chunks * size_of::<bsv_rs::script::ScriptChunk>();
    assert_eq!(limit.resource, ScriptResource::Stack, "{name}");
    assert_eq!(limit.attempted, (headers + working) as u64, "{name}");
}

/// What the read of a number of `n` bytes holds: its bytes, and the room it asks.
const fn read(n: usize) -> usize {
    n + n + n / 2 + 8
}

/// `OP_SPLIT` counts its data while its position is read.
#[test]
fn a_split_counts_its_data_while_its_position_is_read_752g() {
    let _one = serial();
    const DATA: usize = 10_000_000;
    const POSITION: usize = 10_000_000;
    let mut lock = Vec::new();
    padded(&mut lock, DATA);
    padded(&mut lock, POSITION);
    lock.push(OP_SPLIT);
    declined_holding("OP_SPLIT", &lock, 7, DATA + read(POSITION));
}

/// A numeric shift counts its value while its result is made.
#[test]
fn a_numeric_shift_counts_its_value_while_its_result_is_made_752g() {
    let _one = serial();
    const VALUE: usize = 12_000_000;
    // a shift by one bit: the count's one byte, and twice the result's room
    for (name, opcode, room) in [
        ("OP_LSHIFTNUM", OP_NOP7, 2 * (VALUE + 1) + 16),
        ("OP_RSHIFTNUM", OP_NOP8, 2 * VALUE + 16),
    ] {
        let mut lock = Vec::new();
        number(&mut lock, VALUE);
        lock.extend([OP_1, opcode]);
        declined_holding(name, &lock, 7, VALUE + 1 + room);
    }
}

/// A numeric shift counts its count's bytes while its value is read.
#[test]
fn a_numeric_shift_counts_its_count_while_its_value_is_read_752g() {
    let _one = serial();
    const VALUE: usize = 10_000_000;
    const COUNT: usize = 8_000_000;
    for (name, opcode) in [("OP_LSHIFTNUM", OP_NOP7), ("OP_RSHIFTNUM", OP_NOP8)] {
        let mut lock = Vec::new();
        padded(&mut lock, VALUE);
        padded(&mut lock, COUNT);
        lock.push(opcode);
        declined_holding(name, &lock, 7, COUNT + read(VALUE));
    }
}

/// `OP_WITHIN` counts the two bounds it has read while it reads the value.
#[test]
fn a_within_counts_the_numbers_it_has_read_752g() {
    let _one = serial();
    const VALUE: usize = 9_000_000;
    const BOUND: usize = 5_000_000;
    let mut lock = Vec::new();
    for n in [VALUE, BOUND, BOUND] {
        number(&mut lock, n);
    }
    lock.push(OP_WITHIN);
    declined_holding("OP_WITHIN", &lock, 16, 2 * BOUND + read(VALUE));
}

/// A bitwise shift counts its element while its count is read.
#[test]
fn a_bitwise_shift_counts_its_element_while_its_count_is_read_752g() {
    let _one = serial();
    const ELEMENT: usize = 10_000_000;
    const COUNT: usize = 10_000_000;
    for (name, opcode) in [("OP_LSHIFT", OP_LSHIFT), ("OP_RSHIFT", OP_RSHIFT)] {
        let mut lock = Vec::new();
        padded(&mut lock, ELEMENT);
        padded(&mut lock, COUNT);
        lock.push(opcode);
        declined_holding(name, &lock, 7, ELEMENT + read(COUNT));
    }
}

/// The generator's own sequence (xorshift), from a fixed seed.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % n as u64).unwrap()
    }
    fn of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())]
    }
}

/// How many families [`family`] knows.
const FAMILIES: usize = 13;

/// One family's operands and its opcode, sized for a budget of `limit` bytes.
fn family(which: usize, limit: usize, dice: &mut Dice, script: &mut Vec<u8>) {
    // an element of a sixteenth to four fifths of the budget, over `parts`
    let size = |dice: &mut Dice, parts: usize| limit / 64 * (4 + dice.below(48)) / parts + 1;
    // an operand read as a number, padded or as long as its bytes
    let operand = |dice: &mut Dice, script: &mut Vec<u8>, n: usize| {
        if dice.below(2) == 0 {
            padded(script, n);
        } else {
            number(script, n.max(2));
        }
    };
    match which {
        // copies of what the stack holds
        0 => {
            for _ in 0..4 {
                let n = size(dice, 5);
                padded(script, n);
            }
            script.push(dice.of(&[
                OP_DUP, OP_2DUP, OP_3DUP, OP_OVER, OP_2OVER, OP_TUCK, OP_IFDUP,
            ]));
        }
        1 => {
            for _ in 0..3 {
                let n = size(dice, 3);
                padded(script, n);
            }
            script.extend([dice.of(&[OP_1, OP_2]), dice.of(&[OP_PICK, OP_ROLL])]);
        }
        // moves, between the stacks and within one
        2 => {
            for _ in 0..6 {
                let n = size(dice, 6);
                padded(script, n);
            }
            script.extend([
                OP_TOALTSTACK,
                dice.of(&[OP_2SWAP, OP_ROT, OP_SWAP, OP_NIP]),
                OP_FROMALTSTACK,
                dice.of(&[OP_2ROT, OP_DROP]),
            ]);
        }
        // an element grown
        3 => {
            for _ in 0..2 {
                let n = size(dice, 2);
                padded(script, n);
            }
            script.push(OP_CAT);
        }
        4 => {
            let n = size(dice, 1);
            padded(script, n / 2);
            count(script, n);
            script.push(OP_NUM2BIN);
        }
        // an element cut
        5 => {
            let n = size(dice, 1);
            padded(script, n);
            count(script, dice.below(n));
            script.push(dice.of(&[OP_SPLIT, OP_NOP5, OP_NOP6]));
        }
        6 => {
            let n = size(dice, 1);
            padded(script, n);
            script.push(OP_1);
            count(script, dice.below(n));
            script.push(OP_NOP4);
        }
        // the splice operands themselves long
        7 => {
            script.push(OP_1);
            for _ in 0..2 {
                let n = size(dice, 1);
                operand(dice, script, n);
            }
            script.push(dice.of(&[OP_NOP4, OP_NOP5, OP_NOP6, OP_SPLIT]));
        }
        // numbers
        8 => {
            let n = size(dice, 2);
            operand(dice, script, n);
            script.push(dice.of(&[
                OP_1ADD,
                OP_1SUB,
                OP_2MUL,
                OP_2DIV,
                OP_NEGATE,
                OP_ABS,
                OP_NOT,
                OP_0NOTEQUAL,
                OP_BIN2NUM,
                OP_SIZE,
            ]));
        }
        9 => {
            for _ in 0..3 {
                let n = size(dice, 6);
                operand(dice, script, n);
            }
            script.push(dice.of(&[
                OP_ADD,
                OP_SUB,
                OP_NUMEQUAL,
                OP_WITHIN,
                OP_MUL,
                OP_DIV,
                OP_MOD,
                OP_NOP7,
                OP_NOP8,
            ]));
        }
        // shifts by a short count and by a long one
        10 => {
            let n = size(dice, 2);
            operand(dice, script, n);
            if dice.below(2) == 0 {
                count(script, dice.below(n * 8));
            } else {
                operand(dice, script, n);
            }
            script.push(dice.of(&[OP_LSHIFT, OP_RSHIFT, OP_NOP7, OP_NOP8]));
        }
        // bytes read whole
        11 => {
            let n = size(dice, 2);
            padded(script, n);
            script.push(OP_DUP);
            script.push(dice.of(&[
                OP_AND, OP_OR, OP_XOR, OP_EQUAL, OP_INVERT, OP_SHA256, OP_HASH160,
            ]));
        }
        // the signature checks: long elements, or many
        _ => {
            if dice.below(2) == 0 {
                script.push(OP_0);
                let n = size(dice, 1);
                padded(script, n);
                script.extend([OP_1, OP_1, OP_1, OP_CHECKMULTISIG]);
                if dice.below(3) == 0 {
                    script.truncate(script.len() - 4);
                    script.extend([OP_1, OP_CHECKSIG]);
                }
            } else {
                let triples = limit / 640 * (1 + dice.below(8)) / 8;
                script.extend([OP_0; 4]);
                script.extend(vec![OP_3DUP; triples]);
                let keys = triples * dice.below(4);
                count(script, keys * dice.below(2));
                count(script, keys);
                if dice.below(2) == 0 {
                    count(script, size(dice, 2));
                    script.push(OP_NUM2BIN);
                }
                script.push(OP_CHECKMULTISIG);
            }
        }
    }
}

/// `scripts` generated scripts of every family under `memory_limit`, each held
/// to it and the slack; the highest peak. Each opens with an element that stays,
/// on either stack or on neither, runs one family's opcode in either mode, from
/// its bytes or from its chunks, and a third of them another family's; a third run under a
/// work limit that refuses its last charge or one half way.
fn generated(scripts: usize, memory_limit: Option<usize>, seed: u64) -> usize {
    let limit = memory_limit.unwrap_or(DEFAULT);
    let mut dice = Dice(seed);
    let (mut highest, mut declined) = (0, 0);
    for index in 0..scripts {
        let mut lock = Vec::new();
        let stays = dice.below(4);
        if stays > 0 {
            padded(&mut lock, limit / 64 * (1 + dice.below(28)));
        }
        if stays == 2 {
            lock.push(OP_TOALTSTACK);
        }
        family(index % FAMILIES, limit, &mut dice, &mut lock);
        if dice.below(2) == 0 {
            lock.push(OP_TOALTSTACK);
        }
        if dice.below(3) == 0 {
            let next = dice.below(FAMILIES);
            family(next, limit, &mut dice, &mut lock);
        }
        lock.push(OP_16);
        let mut mode = Mode {
            word: dice.below(2) == 0,
            parsed: dice.below(2) == 0,
            memory_limit,
            work_limit: None,
        };
        if index / FAMILIES % 3 == 2 {
            let spent = one_short(&lock, mode).work_limit.unwrap();
            mode.work_limit = Some(if dice.below(2) == 0 { spent } else { spent / 2 });
        }
        let ran = run(&lock, mode);
        assert!(
            ran.peak <= limit + SLACK,
            "script {index}, {mode:?}, held {} bytes under {limit}: {:?}, {}",
            ran.peak,
            ran.answer,
            bsv_rs::primitives::to_hex(&lock[..lock.len().min(200)]),
        );
        highest = highest.max(ran.peak);
        declined += usize::from(matches!(ran.answer, Err(Some(_))));
    }
    println!(
        "{scripts} scripts under {memory_limit:?}: {highest} bytes at most, {declined} declined"
    );
    // the sizes reach the budget and stay inside it, both
    assert!(declined > scripts / 10 && declined < scripts, "{declined}");
    highest
}

/// No generated script holds more than a caller's figure and the slack.
#[test]
fn no_generated_script_holds_more_than_a_callers_budget_752g() {
    let _one = serial();
    assert!(generated(520, Some(1_000_000), 0x7521) > 900_000);
}

/// Nor, where a caller sets none, more than the default budget and the slack.
#[test]
fn no_generated_script_holds_more_than_the_default_budget_752g() {
    let _one = serial();
    assert!(generated(39, None, 0x7522) > 28_000_000);
}
