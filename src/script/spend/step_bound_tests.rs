#![cfg(test)]

//! The step count of `Spend::count_step` (#601): no run of a generated script
//! takes more steps than the bound, in any mode and from either program, the
//! run that comes closest takes exactly the bound and is judged as before, and
//! the step past it, which a test alone can reach by writing the count, is
//! refused in its own words with no resource limit. Beside it the stop of a
//! walk that takes more reads than its script has bytes
//! (`chunk_budget::WalkStop::Stalled`).

use super::super::{Spend, SpendParams};
use crate::script::chunk_budget::{
    bound_at, ceiling_at, parse_chunks_within, walk_ceiling, walk_stop, WalkStop,
    DEFAULT_CHUNK_HEADER_LIMIT,
};
use crate::script::cursor::STALL_FROM;
use crate::script::evaluation_error::{ScriptResource, ScriptResourceLimit};
use crate::script::flags::{ProtocolEra, ScriptFlags};
use crate::script::op::{
    OP_0, OP_1, OP_CODESEPARATOR, OP_DROP, OP_DUP, OP_ELSE, OP_ENDIF, OP_IF, OP_NOP, OP_NOTIF,
    OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4, OP_RETURN,
};
use crate::script::{LockingScript, Script, ScriptChunk, UnlockingScript};

/// The words `Spend::count_step` refuses in.
const PAST_BOUND: &str = "The interpreter took more steps than";
/// The words a stalled walk is reported in.
const STALLED: &str = "A walk of the script took more reads than its";

/// The budget that is none, `usize::MAX`, as a decline states it at the
/// target's width (`docs/RULES.md`, rule 6).
#[cfg(target_pointer_width = "64")]
const NO_BUDGET: u64 = 18_446_744_073_709_551_615;
#[cfg(target_pointer_width = "32")]
const NO_BUDGET: u64 = 4_294_967_295;
#[cfg(not(any(target_pointer_width = "64", target_pointer_width = "32")))]
compile_error!("the step bound's tests state the figures of 64-bit and 32-bit targets alone");
const _: () = assert!(NO_BUDGET == usize::MAX as u64);

/// The modes a script is run in: the default mode at versions 1 and 2, and
/// the block and the standard word of each era.
const MODES: usize = 6;

fn spend_of(unlocking: Script, locking: Script, mode: usize) -> Spend {
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 0,
        locking_script: LockingScript::from_script(locking),
        transaction_version: if mode == 0 { 1 } else { 2 },
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(unlocking),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    match mode {
        2 => spend.set_flags(ScriptFlags::block(ProtocolEra::PostGenesis)),
        3 => spend.set_flags(ScriptFlags::standard(ProtocolEra::PostGenesis)),
        4 => spend.set_flags(ScriptFlags::block(ProtocolEra::PostChronicle)),
        5 => spend.set_flags(ScriptFlags::standard(ProtocolEra::PostChronicle)),
        _ => {}
    }
    spend
}

/// Steps `spend` to its end or its error, as a caller of the public `step`
/// does, and answers the steps that ran an instruction and the bound. No step
/// of it may be refused by the count.
fn steps_of(mut spend: Spend) -> (usize, usize) {
    let bound = spend.step_bound();
    let mut steps = 0usize;
    loop {
        match spend.step() {
            Ok(true) => steps += 1,
            Ok(false) => break,
            Err(error) => {
                assert!(
                    !error.message.starts_with(PAST_BOUND) && !error.message.starts_with(STALLED),
                    "a generated script reached the guard: {}",
                    error.message
                );
                break;
            }
        }
        assert!(steps <= bound, "{steps} steps past the bound {bound}");
    }
    assert_eq!(spend.steps_left, bound - steps, "the count is the steps");
    (steps, bound)
}

/// `validate` on the same scripts never answers in the guard's words.
fn validate_is_not_refused_by_the_count(mut spend: Spend) {
    if let Err(error) = spend.validate() {
        assert!(
            !error.message.starts_with(PAST_BOUND) && !error.message.starts_with(STALLED),
            "validate reached the guard: {}",
            error.message
        );
    }
}

/// The largest ratio of steps to bound seen, and the scripts run.
#[derive(Default)]
struct Seen {
    runs: usize,
    largest: f64,
}

impl Seen {
    /// Runs one pair of scripts in every mode, read from its bytes (the
    /// in-place program where the build has it, the chunk list otherwise) and
    /// from a chunk list held.
    fn run(&mut self, unlocking: &[u8], locking: &[u8]) {
        for mode in 0..MODES {
            let from_bytes = |bytes: &[u8]| Script::from_binary(bytes).unwrap();
            let from_chunks =
                |bytes: &[u8]| Script::from_chunks(from_bytes(bytes).chunks().to_vec());
            self.count(steps_of(spend_of(
                from_bytes(unlocking),
                from_bytes(locking),
                mode,
            )));
            self.count(steps_of(spend_of(
                from_chunks(unlocking),
                from_chunks(locking),
                mode,
            )));
            validate_is_not_refused_by_the_count(spend_of(
                from_bytes(unlocking),
                from_bytes(locking),
                mode,
            ));
        }
    }

    fn count(&mut self, (steps, bound): (usize, usize)) {
        self.runs += 1;
        if bound > 0 {
            #[allow(clippy::cast_precision_loss)]
            let ratio = steps as f64 / bound as f64;
            self.largest = self.largest.max(ratio);
        }
    }
}

/// A small generator, seeded: the same scripts on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64)).unwrap()
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

/// One instruction of the class `class` appended to `out`: every class of
/// opcode the interpreter has, the pushes in each of their forms.
fn instruction(rng: &mut Rng, class: usize, out: &mut Vec<u8>) {
    match class {
        // The one-byte pushes: OP_0, OP_1NEGATE, OP_1 to OP_16.
        0 => out.push([0x00, 0x4f, 0x51, 0x52, 0x53, 0x60][rng.below(6)]),
        // A direct push.
        1 => {
            let len = rng.below(6) + 1;
            out.push(u8::try_from(len).unwrap());
            out.extend((0..len).map(|_| rng.byte()));
        }
        // OP_PUSHDATA1, 2 and 4, whole.
        2 => {
            let len = rng.below(5);
            match rng.below(3) {
                0 => out.extend([OP_PUSHDATA1, u8::try_from(len).unwrap()]),
                1 => out.extend([OP_PUSHDATA2, u8::try_from(len).unwrap(), 0]),
                _ => out.extend([OP_PUSHDATA4, u8::try_from(len).unwrap(), 0, 0, 0]),
            }
            out.extend((0..len).map(|_| rng.byte()));
        }
        // The conditionals, OP_VERIF and OP_VERNOTIF among them.
        3 => out.push(0x63 + u8::try_from(rng.below(6)).unwrap()),
        // Flow: OP_NOP, OP_VERIFY, OP_RETURN, OP_VER.
        4 => out.push([OP_NOP, 0x69, OP_RETURN, 0x62][rng.below(4)]),
        // The stack opcodes, 0x6b to 0x7d.
        5 => out.push(0x6b + u8::try_from(rng.below(0x13)).unwrap()),
        // Splice and bitwise, 0x7e to 0x8a.
        6 => out.push(0x7e + u8::try_from(rng.below(0x0d)).unwrap()),
        // Arithmetic, 0x8b to 0xa5.
        7 => out.push(0x8b + u8::try_from(rng.below(0x1b)).unwrap()),
        // The hashes, OP_CODESEPARATOR and the signature checks, 0xa6 to 0xaf.
        8 => out.push(0xa6 + u8::try_from(rng.below(0x0a)).unwrap()),
        // The NOPs and the Chronicle opcodes among them, 0xb0 to 0xb9.
        9 => out.push(0xb0 + u8::try_from(rng.below(0x0a)).unwrap()),
        // An undefined opcode, 0xba to 0xff.
        10 => out.push(0xba + u8::try_from(rng.below(0x46)).unwrap()),
        // Any byte at all, a push cut short by the script's end among them.
        _ => out.push(rng.byte()),
    }
}

/// A script of fewer than `below` instructions drawn from `classes`.
fn script_of(rng: &mut Rng, classes: &[usize], below: usize) -> Vec<u8> {
    let len = rng.below(below);
    let mut out = Vec::new();
    for _ in 0..len {
        let class = classes[rng.below(classes.len())];
        instruction(rng, class, &mut out);
    }
    out
}

#[test]
fn no_generated_script_takes_more_steps_than_the_bound_601() {
    let mut rng = Rng(0x0601_5eed_0bad_c0de);
    let mut seen = Seen::default();
    let every: Vec<usize> = (0..12).collect();
    // Each class alone, then every class together, then the classes a run
    // most often survives (pushes, NOPs, the stack, the conditionals).
    for _ in 0..40 {
        for class in 0..12 {
            let unlocking = script_of(&mut rng, &[0, 1, 2], 4);
            let locking = script_of(&mut rng, &[class], 26);
            seen.run(&unlocking, &locking);
        }
    }
    for _ in 0..400 {
        let unlocking = script_of(&mut rng, &every, 8);
        let locking = script_of(&mut rng, &every, 40);
        seen.run(&unlocking, &locking);
    }
    for _ in 0..400 {
        let unlocking = script_of(&mut rng, &[0, 1, 2], 8);
        let locking = script_of(&mut rng, &[0, 0, 1, 2, 3, 4, 5, 9], 60);
        seen.run(&unlocking, &locking);
    }
    println!(
        "step bound: {} runs of generated scripts, the largest ratio of steps to bound {:.4}",
        seen.runs, seen.largest
    );
    assert!(seen.runs >= 15_000, "{} runs", seen.runs);
    assert!(seen.largest <= 1.0, "a run past the bound");
    assert!(seen.largest > 0.99, "no run came near the bound");
}

/// The scripts built to come closest to the bound: each takes exactly as many
/// steps as it has instructions, never one more.
#[test]
fn the_scripts_closest_to_the_bound_take_exactly_their_instructions_601() {
    let run = |unlocking: &[u8], locking: &[u8], expect: usize| {
        for mode in 1..MODES {
            let from = |bytes: &[u8]| Script::from_binary(bytes).unwrap();
            let (steps, bound) = steps_of(spend_of(from(unlocking), from(locking), mode));
            assert_eq!(steps, expect, "mode {mode}");
            assert!(steps <= bound);
            validate_is_not_refused_by_the_count(spend_of(from(unlocking), from(locking), mode));
        }
    };
    // Pushes of one byte alone: one step a byte, the bound itself.
    run(&[OP_1; 300], &[OP_1; 700], 1000);
    // OP_CODESEPARATOR alone.
    run(&[OP_1], &[OP_CODESEPARATOR; 999], 1000);
    // An empty unlocking script.
    run(&[], &[OP_1; 1000], 1000);
    // Nested conditionals whose branches are not taken: every instruction of
    // them is still one step.
    let mut nested = vec![OP_0];
    nested.extend([OP_IF; 100]);
    nested.extend([OP_DUP, OP_DROP, OP_NOP, OP_CODESEPARATOR].repeat(50));
    nested.extend([OP_ELSE, OP_ENDIF].repeat(50));
    nested.extend([OP_ENDIF; 50]);
    nested.push(OP_1);
    run(&[], &nested, nested.len());
    // OP_NOTIF taken, its OP_ELSE branch not.
    let taken = [OP_0, OP_NOTIF, OP_1, OP_ELSE, OP_DUP, OP_DUP, OP_ENDIF];
    run(&[], &taken, taken.len());
    // A long script: 200,000 one-byte instructions and their drops.
    let long = [OP_1, OP_DROP].repeat(100_000);
    run(&[OP_1], &long, long.len() + 1);
    // A top-level OP_RETURN ends its script in one step.
    run(&[OP_1], &[OP_1, OP_RETURN, OP_DUP, OP_DUP, OP_DUP], 3);
}

/// A chunk list built by hand may hold more chunks than the bytes it writes
/// (nothing is written after an `OP_RETURN` that carries data), and each chunk
/// is a step: so the bound of a chunk program is its list's length, which this
/// run takes exactly, past the script's length in bytes.
#[test]
fn a_held_chunk_list_longer_than_its_bytes_is_bounded_by_its_length_601() {
    let mut chunks = vec![
        ScriptChunk::new_opcode(OP_0),
        ScriptChunk::new_opcode(OP_IF),
        // Its data read as opcodes: the bytes after it hold no push cut short.
        ScriptChunk::new(OP_RETURN, Some(vec![OP_NOP, OP_NOP, OP_NOP])),
    ];
    chunks.extend((0..40).map(|_| ScriptChunk::new_opcode(OP_NOP)));
    chunks.push(ScriptChunk::new_opcode(OP_ENDIF));
    chunks.push(ScriptChunk::new_opcode(OP_1));
    let locking = Script::from_chunks(chunks.clone());
    let bytes = locking.to_binary().len();
    assert!(
        bytes < chunks.len(),
        "{bytes} bytes, {} chunks",
        chunks.len()
    );
    for mode in 1..MODES {
        let (steps, bound) = steps_of(spend_of(Script::new(), locking.clone(), mode));
        assert_eq!((steps, bound), (chunks.len(), chunks.len()), "mode {mode}");
        assert!(spend_of(Script::new(), locking.clone(), mode)
            .validate()
            .is_ok());
    }
}

/// The step past the bound, reached here by writing the count: refused in the
/// guard's words, with no resource limit, by `step` and by `validate`; and a
/// `reset` gives the run its whole count again.
#[test]
fn the_step_past_the_bound_is_refused_with_no_resource_limit_601() {
    let spend = || {
        spend_of(
            Script::from_binary(&[OP_1]).unwrap(),
            Script::from_binary(&[OP_DROP, OP_1, OP_NOP]).unwrap(),
            1,
        )
    };
    assert_eq!(spend().step_bound(), 4);
    assert!(spend().validate().unwrap());

    let mut short = spend();
    short.steps_left = 2;
    assert!(short.step().unwrap());
    assert!(short.step().unwrap());
    let error = short.step().unwrap_err();
    assert_eq!(
        error.message,
        "The interpreter took more steps than the 4 instructions its scripts hold: a defect of the interpreter, not a verdict on the script."
    );
    assert_eq!(error.resource_limit, None);

    let mut short = spend();
    short.steps_left = 3;
    let error = short.validate().unwrap_err();
    assert!(error.message.starts_with(PAST_BOUND), "{}", error.message);
    assert_eq!(error.resource_limit, None);
    assert_eq!(short.stack.len(), 1, "it holds what four steps made");

    short.reset();
    assert_eq!(short.steps_left, 4);
    assert!(short.validate().unwrap());
    assert_eq!(short.steps_left, 0, "the run took exactly the bound");
}

/// A walk that stalled when the `Spend` was built is reported by `validate`
/// and by `step` in the stall's words, with no resource limit.
#[test]
fn a_walk_stalled_at_construction_is_refused_by_validate_and_by_step_601() {
    let mut spend = spend_of(
        Script::from_binary(&[OP_1]).unwrap(),
        Script::from_binary(&[OP_1]).unwrap(),
        1,
    );
    spend.construction_stop = Some(WalkStop::Stalled(7));
    let words = "A walk of the script took more reads than its 7 bytes: a defect of the interpreter, not a verdict on the script.";
    for error in [spend.validate().unwrap_err(), spend.step().unwrap_err()] {
        assert_eq!(error.message, words);
        assert_eq!(error.resource_limit, None);
    }
}

/// A walk's charge is held to one read for each byte of its script, and a
/// refusal is read back as what it is: the budget's decline or the
/// allocator's, against the budget as before, or, past the script's length and
/// inside the budget, a walk that did not advance. The stop is a parse error
/// at the crate's doors, never the decline of a budget.
#[test]
fn a_walk_past_one_read_a_byte_is_stopped_and_a_decline_reads_as_before_601() {
    let limit = |limit: u64, attempted: u64| ScriptResourceLimit {
        resource: ScriptResource::ElementSize,
        limit,
        attempted,
        work_spent: None,
    };
    // Ten bytes at 32 a read: the script's length is the ceiling under a
    // roomy budget, the budget under a tight one.
    assert_eq!(walk_ceiling(10, 32, usize::MAX), 320);
    assert_eq!(walk_ceiling(10, 32, 100), 100);
    assert_eq!(walk_ceiling(0, 32, usize::MAX), 0);
    assert_eq!(
        walk_ceiling(usize::MAX, 32, usize::MAX),
        NO_BUDGET.saturating_mul(32)
    );
    // The eleventh read of ten bytes, inside the budget: stalled.
    assert_eq!(
        walk_stop(limit(320, 352), usize::MAX, 10),
        WalkStop::Stalled(10)
    );
    assert_eq!(walk_stop(limit(320, 352), 352, 10), WalkStop::Stalled(10));
    // Past the budget: the budget's decline, whichever the ceiling was.
    assert_eq!(
        walk_stop(limit(320, 352), 351, 9),
        WalkStop::Limit(limit(351, 352))
    );
    assert_eq!(
        walk_stop(limit(100, 128), 100, 3),
        WalkStop::Limit(limit(100, 128))
    );
    // A charge of exactly one read a byte is no stall: the allocator's,
    // stated against the budget at the target's width.
    assert_eq!(
        walk_stop(limit(320, 320), usize::MAX, 10),
        WalkStop::Limit(limit(NO_BUDGET, 320))
    );
    // Inside both: the allocator's refusal, stated against the budget.
    assert_eq!(
        walk_stop(limit(320, 64), usize::MAX, 1),
        WalkStop::Limit(limit(NO_BUDGET, 64))
    );
    // A stall past a ceiling no 32-bit `usize` can state (2^28 bytes at 16 a
    // read) is a stall at every width, never a decline against `usize::MAX`.
    assert_eq!(
        walk_stop(limit(1 << 32, (1 << 32) + 16), usize::MAX, 1 << 28),
        WalkStop::Stalled(1 << 28)
    );

    let error = WalkStop::Stalled(5).into_error();
    assert!(!error.is_decline());
    assert_eq!(
        error,
        crate::Error::ScriptParseError(WalkStop::stalled_words(5))
    );
    assert!(WalkStop::stalled_words(5).starts_with(STALLED));
    assert!(WalkStop::Limit(limit(1, 2)).into_error().is_decline());
}

/// No walk of a generated script is stopped: the chunk parse under no budget
/// answers a whole list, and under a budget that is the script's own charge
/// too, with one chunk at most for each byte.
#[test]
fn no_walk_of_a_generated_script_is_stopped_601() {
    let mut rng = Rng(0x0601_0000_cafe_f00d);
    let every: Vec<usize> = (0..12).collect();
    let unit = core::mem::size_of::<ScriptChunk>();
    for _ in 0..4000 {
        let bytes = script_of(&mut rng, &every, 60);
        for fold in [true, false] {
            let (chunks, stop) = parse_chunks_within(&bytes, fold, usize::MAX);
            assert_eq!(stop, None);
            assert!(chunks.len() <= bytes.len());
            // The in-place walk's charge: the same count, never stopped.
            #[cfg(feature = "a8-read-in-place")]
            if fold {
                assert_eq!(
                    super::super::program::charge_bytes_headers(&bytes, unit, usize::MAX),
                    Ok(chunks.len() * unit)
                );
            }
            let (again, stop) = parse_chunks_within(&bytes, fold, chunks.len() * unit);
            assert_eq!((again.len(), stop), (chunks.len(), None));
            if let Some(tight) = (chunks.len() * unit).checked_sub(1) {
                let (_, stop) = parse_chunks_within(&bytes, fold, tight);
                assert!(matches!(stop, Some(WalkStop::Limit(l)) if l.limit == tight as u64));
            }
        }
    }
}

/// Each walk is stopped by its own bound when the cursor does not advance
/// (`cursor::STALL_FROM`, the unit tests' planted defect): the chunk parse
/// under no budget and under the default one, with the fold and without, the
/// in-place program's header walk, the bounded door and a `Spend`, each after
/// one read for each byte of the script and in the stall's words with no
/// resource limit. The same script's honest walk charges as before.
#[test]
fn a_walk_that_does_not_advance_is_stopped_at_its_length_by_every_door_601() {
    #[cfg(feature = "a8-read-in-place")]
    let unit = core::mem::size_of::<ScriptChunk>();
    let bytes = [OP_1, OP_NOP, OP_NOP];
    for fold in [true, false] {
        let (chunks, stop) = parse_chunks_within(&bytes, fold, usize::MAX);
        assert_eq!((chunks.len(), stop), (3, None));
    }
    #[cfg(feature = "a8-read-in-place")]
    assert_eq!(
        super::super::program::charge_bytes_headers(&bytes, unit, usize::MAX),
        Ok(3 * unit)
    );

    STALL_FROM.with(|s| s.set(1));
    for fold in [true, false] {
        for budget in [DEFAULT_CHUNK_HEADER_LIMIT, usize::MAX] {
            let (chunks, stop) = parse_chunks_within(&bytes, fold, budget);
            assert_eq!((chunks.len(), stop), (3, Some(WalkStop::Stalled(3))));
        }
    }
    #[cfg(feature = "a8-read-in-place")]
    for budget in [DEFAULT_CHUNK_HEADER_LIMIT, usize::MAX] {
        assert_eq!(
            super::super::program::charge_bytes_headers(&bytes, unit, budget),
            Err(WalkStop::Stalled(3))
        );
    }
    assert_eq!(
        Script::from_binary(&bytes)
            .unwrap()
            .chunks_bounded(None)
            .unwrap_err(),
        crate::Error::ScriptParseError(WalkStop::stalled_words(3))
    );
    for mode in 0..MODES {
        let locking = Script::from_binary(&bytes).unwrap();
        let mut spend = spend_of(Script::from_binary(&[OP_1]).unwrap(), locking, mode);
        let error = spend.validate().unwrap_err();
        assert!(error.message.starts_with(STALLED), "{}", error.message);
        assert_eq!(error.resource_limit, None);
    }
    STALL_FROM.with(|s| s.set(usize::MAX));
}

/// The walk's bound at a 32-bit width, as a function of the lengths alone (no
/// script of 2^28 bytes is built): under no budget, a script of 2^28 bytes at
/// 16 a read has the ceiling 2^32, past that width's `usize::MAX`, so a read
/// past its length still crosses it and is read as a stall; a budget the
/// width can state still bounds it.
#[test]
fn the_walk_bound_does_not_saturate_into_no_bound_on_a_32_bit_width_601() {
    let none = u64::from(u32::MAX);
    let ceiling = ceiling_at(1 << 28, 16, none, none);
    assert_eq!(ceiling, 1 << 32);
    assert_eq!(ceiling_at(none, 64, none, none), none * 64);
    assert_eq!(bound_at(none, none), u64::MAX);
    let stalled = ceiling + 16;
    assert!(stalled > ceiling && stalled <= bound_at(none, none));
    assert_eq!(ceiling_at(1 << 28, 16, none - 1, none), none - 1);
    assert_eq!(bound_at(none - 1, none), none - 1);
    // The target's own width is the same arithmetic.
    let wide = usize::MAX as u64;
    assert_eq!(
        walk_ceiling(10, 32, usize::MAX),
        ceiling_at(10, 32, wide, wide)
    );
    assert_eq!(walk_ceiling(10, 32, 100), ceiling_at(10, 32, 100, wide));
}
