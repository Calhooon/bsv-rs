#![cfg(test)]

//! No step a caller's budget admitted before the switch to this crate's
//! engine is declined after it (#1520). The first engine charged a product
//! 6 times its operands' bytes and a divide 12, and built no table; the
//! transform is charged 7 times a product's operands (a divide's own
//! multiple) and its tables beside them, so under a
//! caller's `memory_limit` the step takes the transform only where the
//! budget holds that whole charge, and otherwise the rungs below it, charged
//! their own multiple (`step_charge`).

use super::{declined, run_mem, then_true, widest};
use crate::primitives::number::{
    Int, Rungs, DIV_NEWTON_THRESHOLD_BYTES, MUL_NTT_THRESHOLD_BYTES, NTT_TABLE_BYTES, TRANSFORMS,
};
use crate::script::evaluation_error::ScriptResource;
use crate::script::op::{OP_ADD, OP_DIV, OP_EQUAL, OP_MOD, OP_MUL};
use crate::script::Script;

use super::super::{
    charge_of, reserve_step, rungs_charge, step_charge, ALLOCATOR_CEILING, ASKED, RESERVATION_FLOOR,
};

/// `opcode`'s step on `operands` through the interpreter at every edge of
/// its charge, read from `step_charge`, the function the step charges by:
/// at its whole charge (the transform's, where it can reach it) it runs;
/// where that charge is the transform's, one byte under it the step runs on
/// the rungs below the transform; at their charge it runs, and one byte
/// under it it is declined, the decline naming that budget and that charge
/// beside the operands in hand; where that charge is under the reservation
/// floor the step is not charged and runs one byte under it as well (a
/// product at the 32-bit threshold, which the first engine did not charge
/// either). Answers the two charges, whole and the rungs'.
pub(super) fn at_every_edge(opcode: u8, operands: &[Vec<u8>; 2]) -> (u64, u64) {
    let views = [operands[0].as_slice(), operands[1].as_slice()];
    let (whole, _) = step_charge(opcode, &views, u64::MAX);
    let (table_free, _) = step_charge(opcode, &views, 0);
    let in_hand = (operands[0].len() + operands[1].len()) as u64;
    let lock = then_true(opcode);
    let budget = |bytes: u64| Some(usize::try_from(bytes).unwrap());
    if whole > table_free {
        // the transform exactly where the budget holds its whole charge
        assert_eq!(step_charge(opcode, &views, whole).1, Rungs::Every);
        assert_eq!(
            step_charge(opcode, &views, whole - 1),
            (table_free, Rungs::TableFree)
        );
    }
    let runs: &[u64] = if whole > table_free {
        &[whole, whole - 1, table_free]
    } else {
        &[table_free]
    };
    for &fits in runs {
        let verdict = run_mem(operands, &lock, budget(fits));
        assert_eq!(
            verdict.map_err(|e| e.message),
            Ok(true),
            "{opcode:#x} under {fits}"
        );
    }
    let under = run_mem(operands, &lock, budget(table_free - 1));
    if table_free < RESERVATION_FLOOR {
        assert_eq!(under.map_err(|e| e.message), Ok(true), "{opcode:#x}");
        return (whole, table_free);
    }
    let (_, over) = declined(under);
    assert_eq!(
        (over.resource, over.limit, over.attempted),
        (ScriptResource::Stack, table_free - 1, table_free + in_hand),
        "{opcode:#x} on {in_hand} bytes"
    );
    (whole, table_free)
}

/// The first engine's charge of `opcode`'s step on operands of `total`
/// bytes, the oracle: 6 times them for a product, 12 for a divide, 2 for
/// the rest, no table.
fn former_charge(opcode: u8, total: u64) -> u64 {
    total
        * match opcode {
            OP_MUL => 6,
            OP_DIV | OP_MOD => 12,
            _ => 2,
        }
}

/// Whether a step charged `charge` runs under `budget`: a step under the
/// reservation floor is not charged.
fn admitted(charge: u64, budget: u64) -> bool {
    charge < RESERVATION_FLOOR || charge <= budget
}

/// The transforms this thread has taken so far.
fn transforms() -> u64 {
    TRANSFORMS.with(std::cell::Cell::get)
}

/// A product of two operands of 65,536 bytes under a `memory_limit` of
/// 1,000,000 bytes, the case a consumer's test holds: the first engine
/// charged it 786,432 bytes and it verified; the transform's whole charge
/// (917,504 bytes and the tables beside them) does not fit, so the step runs
/// on the rungs below the transform, charged five times its operands, and
/// verifies, building no table.
#[test]
fn a_product_of_two_65536_byte_operands_under_a_1000000_byte_limit_verifies_1520() {
    let operands = [widest(65_536), widest(65_536)];
    let before = transforms();
    let verdict = run_mem(&operands, &then_true(OP_MUL), Some(1_000_000));
    assert_eq!(verdict.map_err(|e| e.message), Ok(true));
    assert_eq!(transforms(), before, "no table built under the limit");
    // with no limit the same step takes the transform, as before #1520
    let verdict = run_mem(&operands, &then_true(OP_MUL), None);
    assert_eq!(verdict.map_err(|e| e.message), Ok(true));
    assert!(transforms() > before, "the transform taken with no limit");
}

/// The lengths on both sides of each rung's threshold: the transform's
/// (a product's shorter operand) and the top rung's (a divide's divisor and
/// quotient), each at a limb and a byte either side.
fn lengths() -> Vec<usize> {
    let limb = size_of::<usize>();
    let (t, d) = (MUL_NTT_THRESHOLD_BYTES, DIV_NEWTON_THRESHOLD_BYTES);
    let mut out = vec![1, 4_000, 9_000];
    for edge in [t - limb, t, d - limb, d, 2 * d] {
        out.extend([edge - 1, edge, edge + 1]);
    }
    out.extend([65_536, 3 * d]);
    out
}

/// The budgets on both sides of every charge of the step: the first
/// engine's, the transform's whole one, the rungs' own, and the floor.
fn budgets(opcode: u8, operands: &[&[u8]]) -> Vec<u64> {
    let total: u64 = operands.iter().map(|o| o.len() as u64).sum();
    let mut out = vec![0, RESERVATION_FLOOR, u64::MAX];
    let tables = NTT_TABLE_BYTES as u64;
    let charges = [
        former_charge(opcode, total),
        step_charge(opcode, operands, u64::MAX).0,
        step_charge(opcode, operands, 0).0,
        total * 7 + tables,
        total * 6 + tables,
        total * 12 + tables,
    ];
    for charge in charges {
        out.extend([charge.saturating_sub(1), charge, charge.saturating_add(1)]);
    }
    out
}

/// The table with the first engine's charge as its oracle: for every
/// opcode the transform changed, every pair of lengths of the grid and
/// every budget on either side of every charge, a step the first engine's
/// charge admitted is admitted by `step_charge`, the function the step
/// charges by; and where the transform is chosen its whole charge fits.
#[test]
fn no_step_a_budget_admitted_before_the_switch_is_declined_after_it_1520() {
    let lengths = lengths();
    let numbers: Vec<Vec<u8>> = lengths.iter().map(|&len| widest(len)).collect();
    let mut cases = 0u64;
    let mut rungs_seen = [0u64; 2];
    for opcode in [OP_MUL, OP_DIV, OP_MOD, OP_ADD] {
        for a in &numbers {
            for b in &numbers {
                let operands: [&[u8]; 2] = [a, b];
                let total = (a.len() + b.len()) as u64;
                for budget in budgets(opcode, &operands) {
                    let before = admitted(former_charge(opcode, total), budget);
                    let (charge, rungs) = step_charge(opcode, &operands, budget);
                    assert!(
                        !before || admitted(charge, budget),
                        "{opcode:#x} on {} and {} bytes under {budget}: admitted before, \
                         charged {charge} now",
                        a.len(),
                        b.len()
                    );
                    if rungs == Rungs::Every {
                        assert!(charge <= budget, "the transform's charge passes the budget");
                        rungs_seen[0] += 1;
                    } else {
                        assert!(charge <= former_charge(opcode, total));
                        rungs_seen[1] += 1;
                    }
                    cases += 1;
                }
            }
        }
    }
    // the grid reaches both choices
    assert!(rungs_seen[0] > 0 && rungs_seen[1] > 0, "{rungs_seen:?}");
    assert!(cases > 10_000, "{cases}");
}

/// The rungs' multiples the step charges, at or under the first engine's:
/// a product 5 times its operands (6 before), a divide 6 on 64-bit pointers
/// and 12 on 32-bit ones (12 before); the transform's own whole charge where
/// it fits.
#[test]
fn the_rungs_below_the_transform_are_charged_at_or_under_the_former_figure_1520() {
    let (a, b) = (widest(65_536), widest(65_536));
    let tables = NTT_TABLE_BYTES as u64;
    assert_eq!(
        step_charge(OP_MUL, &[&a, &b], 0),
        (5 * 131_072, Rungs::TableFree)
    );
    assert_eq!(
        step_charge(OP_MUL, &[&a, &b], u64::MAX),
        (7 * 131_072 + tables, Rungs::Every)
    );
    let div = if cfg!(target_pointer_width = "64") {
        6
    } else {
        12
    };
    let (dividend, divisor) = (widest(4 * DIV_NEWTON_THRESHOLD_BYTES), widest(65_536));
    let total = (dividend.len() + divisor.len()) as u64;
    for opcode in [OP_DIV, OP_MOD] {
        assert_eq!(
            step_charge(opcode, &[&dividend, &divisor], 0),
            (div * total, Rungs::TableFree)
        );
        let whole = div * total + tables;
        assert_eq!(
            step_charge(opcode, &[&dividend, &divisor], whole),
            (whole, Rungs::Every)
        );
        assert_eq!(
            step_charge(opcode, &[&dividend, &divisor], whole - 1),
            (div * total, Rungs::TableFree)
        );
    }
}

/// A product and a divide on the rungs below the transform answer as the
/// transform does, byte for byte, at lengths past every rung's threshold
/// (the divide held to `num-bigint`'s by the unit tests' held doors as
/// well), and build no table.
#[test]
fn the_rungs_below_the_transform_answer_as_the_transform_does_1520() {
    let t = MUL_NTT_THRESHOLD_BYTES;
    let d = DIV_NEWTON_THRESHOLD_BYTES;
    let int = |seed: u8, len: usize| {
        let bytes: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed))
            .chain([0x3f])
            .collect();
        Int::from_script_bytes(&bytes)
    };
    for (la, lb) in [(t, t), (t + 7, 2 * t), (3 * t, 3 * t), (d, 2 * d)] {
        let (a, b) = (int(1, la), int(2, lb));
        let before = transforms();
        let free = a.try_mul(&b, Rungs::TableFree).unwrap();
        assert_eq!(transforms(), before, "{la} x {lb}: a table built");
        let every = a.try_mul(&b, Rungs::Every).unwrap();
        assert!(
            transforms() > before,
            "{la} x {lb}: the transform not taken"
        );
        assert_eq!(
            free.to_script_bytes(),
            every.to_script_bytes(),
            "{la} x {lb}"
        );
        // a square
        let free = a.try_mul(&a, Rungs::TableFree).unwrap();
        let every = a.try_mul(&a, Rungs::Every).unwrap();
        assert_eq!(
            free.to_script_bytes(),
            every.to_script_bytes(),
            "{la} squared"
        );
    }
    for (la, lb) in [(2 * d, d), (3 * d + 5, d + 9), (5 * d, 2 * d)] {
        let (a, b) = (int(3, la), int(4, lb));
        let before = transforms();
        let q = a
            .try_clone()
            .unwrap()
            .try_div(b.try_clone().unwrap(), Rungs::TableFree);
        let r = a
            .try_clone()
            .unwrap()
            .try_rem(b.try_clone().unwrap(), Rungs::TableFree);
        assert_eq!(transforms(), before, "{la} by {lb}: a table built");
        let (q, r) = (q.unwrap(), r.unwrap());
        let q_every = a
            .try_clone()
            .unwrap()
            .try_div(b.try_clone().unwrap(), Rungs::Every);
        let r_every = a.try_rem(b, Rungs::Every);
        assert!(
            transforms() > before,
            "{la} by {lb}: the top rung not taken"
        );
        assert_eq!(q.to_script_bytes(), q_every.unwrap().to_script_bytes());
        assert_eq!(r.to_script_bytes(), r_every.unwrap().to_script_bytes());
    }
}

/// Through the interpreter: a product and a divide past every threshold
/// under a limit that holds the rungs below the transform and not the
/// transform's whole charge leave on the stack the bytes the transform
/// leaves with no limit (`OP_EQUAL` against them), and take no table.
#[test]
fn a_step_on_the_rungs_below_the_transform_pushes_what_the_transform_pushes_1520() {
    let d = DIV_NEWTON_THRESHOLD_BYTES;
    for (opcode, la, lb) in [(OP_MUL, 65_536, 65_536), (OP_MUL, 9_000, 40_000)]
        .into_iter()
        .chain([(OP_DIV, 3 * d, d), (OP_MOD, 3 * d, d)])
    {
        let (a, b) = (widest(la), widest(lb));
        let expected = {
            let (x, y) = (Int::from_script_bytes(&a), Int::from_script_bytes(&b));
            x.try_binary(y, opcode, Rungs::Every)
                .unwrap()
                .to_script_bytes()
        };
        let (free, _) = step_charge(opcode, &[&a, &b], 0);
        let mut lock = Script::new();
        lock.write_opcode(opcode)
            .write_bin(&expected)
            .write_opcode(OP_EQUAL);
        let before = transforms();
        // the budget holds the step and its result's push
        let limit = usize::try_from(free).unwrap() + 4 * (la + lb);
        let verdict = run_mem(&[a, b], &lock, Some(limit));
        assert_eq!(verdict.map_err(|e| e.message), Ok(true), "{opcode:#x}");
        assert_eq!(transforms(), before, "{opcode:#x}: a table built");
    }
}

/// `operands` under `lock` and a `memory_limit` of `limit`, the unit tests'
/// allocator refusing more than `ceiling` bytes: the verdict, and every room
/// the step asked of it in turn.
fn asked_under_ceiling(
    ceiling: usize,
    operands: &[Vec<u8>; 2],
    lock: &Script,
    limit: Option<usize>,
) -> (Result<bool, String>, Vec<usize>) {
    ALLOCATOR_CEILING.with(|c| c.set(ceiling));
    ASKED.with(|a| a.borrow_mut().clear());
    let verdict = run_mem(operands, lock, limit).map_err(|e| e.message);
    ALLOCATOR_CEILING.with(|c| c.set(usize::MAX));
    (verdict, ASKED.with(std::cell::RefCell::take))
}

/// Where the allocator refuses the transform's whole room, the step asks
/// the rungs below the transform's smaller room in its place and runs on
/// them, pushing the transform's bytes; the first room is not held beside
/// the second (no double charge), and where the whole room is granted the
/// second is never asked (#1520). Each step runs under the allocator
/// ceiling `fallback_ceiling` sets for its opcode, a ceiling under which the
/// first engine ran it on either pointer width (`the_fallbacks_figures_on_
/// either_pointer_width_1520` holds the figures on this host). `OP_MUL` of
/// two `widest(40_000)`: the first engine reserved 480,000 bytes and ran
/// under 1,000,000; the transform's whole room is 2,132,864 on 64-bit
/// pointers and 1,346,432 on 32-bit ones (7 times the operands' 80,000 and
/// the tables), the rungs' 400,000. `OP_DIV` and `OP_MOD` of a dividend of
/// three times the top rung's threshold by one of it: 2,359,296 bytes whole
/// on either width, the rungs' 786,432 on 64-bit pointers and 1,572,864 on
/// 32-bit ones (a divide's multiple 12 there, the first engine's), so the
/// ceiling is 2,000,000, under which the first engine's 1,572,864 ran. Each
/// under no `memory_limit`, under 3,000,000, and under the whole charge
/// itself (the whole charge and the rungs' room together would pass it).
#[test]
fn a_step_whose_transform_room_the_allocator_refuses_runs_on_the_rungs_below_it_1520() {
    let d = DIV_NEWTON_THRESHOLD_BYTES;
    for (opcode, la, lb) in [
        (OP_MUL, 40_000, 40_000),
        (OP_DIV, 3 * d, d),
        (OP_MOD, 3 * d, d),
    ] {
        let operands = [widest(la), widest(lb)];
        let views = [operands[0].as_slice(), operands[1].as_slice()];
        let (whole, rungs) = step_charge(opcode, &views, u64::MAX);
        let (below, _) = step_charge(opcode, &views, 0);
        assert_eq!(rungs, Rungs::Every);
        if cfg!(target_pointer_width = "64") {
            let figures = if opcode == OP_MUL {
                (2_132_864, 400_000)
            } else {
                (2_359_296, 786_432)
            };
            assert_eq!((whole, below), figures, "{opcode:#x}");
        }
        assert!(whole > below);
        let expected = {
            let (x, y) = (
                Int::from_script_bytes(views[0]),
                Int::from_script_bytes(views[1]),
            );
            x.try_binary(y, opcode, Rungs::Every)
                .unwrap()
                .to_script_bytes()
        };
        let mut lock = Script::new();
        lock.write_opcode(opcode)
            .write_bin(&expected)
            .write_opcode(OP_EQUAL);
        let room = |bytes: u64| usize::try_from(bytes).unwrap();
        // after the step's rooms, each operand's read asks its own (its
        // digits, half again and 8 bytes) where that passes the floor
        let reads: Vec<usize> = [la, lb]
            .iter()
            .map(|&len| len + len / 2 + 8)
            .filter(|&r| r as u64 >= RESERVATION_FLOOR)
            .collect();
        let then_reads = |step: &[u64]| -> Vec<usize> {
            step.iter()
                .map(|&b| room(b))
                .chain(reads.iter().copied())
                .collect()
        };
        for limit in [None, Some(3_000_000), Some(room(whole))] {
            // the whole room refused, the rungs' granted: runs, no table
            let before = transforms();
            let ceiling = fallback_ceiling(opcode);
            let (verdict, asked) = asked_under_ceiling(ceiling, &operands, &lock, limit);
            assert_eq!(verdict, Ok(true), "{opcode:#x} under {limit:?}");
            assert_eq!(
                asked,
                then_reads(&[whole, below]),
                "{opcode:#x} under {limit:?}"
            );
            assert_eq!(transforms(), before, "{opcode:#x}: a table built");
            // the whole room granted: the transform, the rungs' never asked
            let (verdict, asked) = asked_under_ceiling(usize::MAX, &operands, &lock, limit);
            assert_eq!(verdict, Ok(true), "{opcode:#x} under {limit:?}");
            assert_eq!(asked, then_reads(&[whole]), "{opcode:#x} under {limit:?}");
            assert!(
                transforms() > before,
                "{opcode:#x}: the transform not taken"
            );
        }
        // both refused: the decline names the rungs' room, asked last
        let (verdict, asked) = asked_under_ceiling(below as usize - 1, &operands, &lock, None);
        assert_eq!(asked, [room(whole), room(below)]);
        let message = verdict.expect_err("a decline");
        assert!(
            message.contains(&format!("the allocator refused the {below} bytes")),
            "{message}"
        );
    }
}

/// The allocator ceiling under which `a_step_whose_transform_room_the_
/// allocator_refuses_runs_on_the_rungs_below_it_1520` runs `opcode`'s step:
/// past the rungs' room and under the transform's whole one on either
/// pointer width, and at or past the first engine's reservation.
fn fallback_ceiling(opcode: u8) -> usize {
    if opcode == OP_MUL {
        1_000_000
    } else {
        2_000_000
    }
}

/// Every figure the 32-bit run of the three tests the 32-bit pointer width
/// once failed reads, asserted through the functions the step charges and
/// reserves by, with the 32-bit target's figures as parameters (its tables
/// 786,432 bytes, a divide's multiple 12, a product's threshold 2,048
/// bytes), so a 32-bit surprise is red on a 64-bit host first (#1520).
/// - The fallback (`a_step_whose_transform_room_the_allocator_refuses_runs_
///   on_the_rungs_below_it_1520`): under its ceiling the whole room is
///   refused and the rungs' granted on both widths; the first engine's room
///   (6 times a product, 12 a divide) is granted there too.
/// - The tables' edge (`the_tables_are_charged_from_the_first_length_that_
///   reaches_the_transform_514`): its operands' rungs' charge is past the
///   reservation floor on both widths, so the decline one byte under it is
///   reached. With a longer operand of 9,000 bytes it was 55,220 bytes on
///   32-bit pointers, under the floor, uncharged, and the step ran, as the
///   first engine ran it under every budget under 66,264 bytes.
/// - The padded products (`padded_514`): at the 32-bit threshold every
///   product's rungs' charge is under the floor, so the step is uncharged and
///   runs under any budget (`at_every_edge`'s answer there); the first engine
///   charged the largest 73,728 bytes, so it declined under that where this
///   engine runs. Every padded divide is past the floor on both widths.
#[test]
fn the_fallbacks_figures_on_either_pointer_width_1520() {
    const LIMB_32: u64 = 4;
    const TABLES_32: u64 = 786_432;
    const DIV_32: u64 = 12;
    let floor = RESERVATION_FLOOR;
    // the fallback, by `charge_of` and `reserve_step`
    let d = DIV_NEWTON_THRESHOLD_BYTES as u64;
    assert_eq!(
        d, 32_768,
        "the top rung's threshold is one figure on both widths"
    );
    let widths = [
        (NTT_TABLE_BYTES as u64, super::super::STEP_PEAK_DIV),
        (TABLES_32, DIV_32),
    ];
    for (tables, div) in widths {
        for (opcode, total) in [(OP_MUL, 80_000), (OP_DIV, 4 * d), (OP_MOD, 4 * d)] {
            let (whole, rungs) = charge_of(opcode, total, tables, u64::MAX, div);
            let below = rungs_charge(opcode, total, div);
            let ceiling = fallback_ceiling(opcode) as u64;
            assert_eq!(rungs, Rungs::Every);
            assert!(below <= ceiling && ceiling < whole, "{opcode:#x} at {div}");
            assert!(former_charge(opcode, total) <= ceiling, "{opcode:#x}");
            let mut asked = Vec::new();
            let taken = reserve_step(whole, rungs, below, |room| {
                asked.push(room);
                room <= ceiling
            });
            assert_eq!(taken, Ok(Rungs::TableFree), "{opcode:#x} at {div}");
            assert_eq!(asked, [whole, below], "{opcode:#x} at {div}");
        }
    }
    assert_eq!(
        charge_of(OP_DIV, 4 * d, TABLES_32, u64::MAX, DIV_32),
        (2_359_296, Rungs::Every)
    );
    assert_eq!(rungs_charge(OP_DIV, 4 * d, DIV_32), 1_572_864);
    assert_eq!(
        charge_of(OP_MUL, 80_000, TABLES_32, u64::MAX, DIV_32),
        (1_346_432, Rungs::Every)
    );
    // the tables' edge: the shorter operand at the 32-bit threshold's last
    // rung and one byte past it, the longer one of 16,000 bytes
    let last_32 = (2_048 / LIMB_32 - 1) * LIMB_32;
    for shorter in [last_32, last_32 + 1] {
        assert!(rungs_charge(OP_MUL, shorter + 16_000, DIV_32) >= floor);
        assert!(rungs_charge(OP_MUL, shorter + 9_000, DIV_32) < floor);
    }
    assert_eq!(rungs_charge(OP_MUL, last_32 + 9_000, DIV_32), 55_220);
    assert_eq!(former_charge(OP_MUL, last_32 + 9_000), 66_264);
    // the padded shapes at the 32-bit thresholds: every product under the
    // floor, every divide past it
    let m = 2_048_u64;
    for (a, b) in [(m, m), (m + 8, 2 * m - 8)] {
        for total in [a + b + 34, 2 * (a + b)] {
            assert!(rungs_charge(OP_MUL, total, DIV_32) < floor, "{total}");
        }
    }
    assert_eq!(former_charge(OP_MUL, 2 * (3 * m)), 73_728);
    for total in [3 * d + 17, 6 * d] {
        assert!(rungs_charge(OP_DIV, total, DIV_32) >= floor);
    }
}

/// On 32-bit pointers one allocation holds at most `isize::MAX` bytes,
/// 2,147,483,647, and the transform's tables are 786,432 bytes, a divide's
/// multiple 12: the read's figures, through the functions the step charges
/// and reserves by. A product of two 178,956,970-byte operands is charged
/// 2,506,184,012 bytes whole (the first engine's 6 times them was
/// 2,147,483,640, under the bound), a divide of 119,304,647 by 59,652,323
/// bytes 2,148,270,072 (the first engine's 12 times them 2,147,483,640):
/// each past what one allocation holds, so the reservation of the whole is
/// refused as a capacity overflow, and the rungs' room (1,789,569,700 and
/// 2,147,483,640 bytes) is asked in its place, under the bound: the step
/// runs, under no `memory_limit` and under 3,000,000,000.
#[test]
fn on_32_bit_pointers_a_whole_room_past_one_allocation_falls_back_to_the_rungs_1520() {
    const TABLES: u64 = 786_432;
    const DIV: u64 = 12;
    let one_allocation = u64::from(i32::MAX.unsigned_abs());
    #[cfg(target_pointer_width = "32")]
    assert_eq!(
        (
            NTT_TABLE_BYTES as u64,
            super::super::STEP_PEAK_DIV,
            isize::MAX as u64
        ),
        (TABLES, DIV, one_allocation)
    );
    let product = 2 * 178_956_970;
    let divide = 119_304_647 + 59_652_323;
    for (opcode, total, whole, below) in [
        (OP_MUL, product, 2_506_184_012, 1_789_569_700),
        (OP_DIV, divide, 2_148_270_072, 2_147_483_640),
        (OP_MOD, divide, 2_148_270_072, 2_147_483_640),
    ] {
        assert_eq!(rungs_charge(opcode, total, DIV), below);
        for budget in [u64::MAX, 3_000_000_000] {
            assert_eq!(
                charge_of(opcode, total, TABLES, budget, DIV),
                (whole, Rungs::Every)
            );
            let mut asked = Vec::new();
            let rungs = reserve_step(whole, Rungs::Every, below, |room| {
                asked.push(room);
                room <= one_allocation
            });
            assert_eq!(rungs, Ok(Rungs::TableFree), "{opcode:#x} under {budget}");
            assert_eq!(asked, [whole, below], "{opcode:#x} under {budget}");
        }
    }
    // a room on the rungs below the transform refused is a decline at once,
    // and one granted asks nothing more
    let mut asked = Vec::new();
    let refuse = |room| {
        asked.push(room);
        false
    };
    assert_eq!(
        reserve_step(past_floor(), Rungs::TableFree, 0, refuse),
        Err(past_floor())
    );
    assert_eq!(asked, [past_floor()]);
}

/// A room past the reservation floor.
fn past_floor() -> u64 {
    RESERVATION_FLOOR * 2
}

/// The rungs' room is asked of the allocator from the reservation floor up,
/// at the edge `reserve_step`'s comparison decides (#1520): where the
/// transform's whole room is refused, a rungs' room one byte under the floor
/// is taken with nothing more asked; at the floor and one byte over it the
/// room is asked, its refusal the `Err` and its grant the rungs. The whole
/// room is a divide's of four times the top rung's threshold, 2,359,296
/// bytes on either width's figures (6 times the operands and 1,572,864 bytes
/// of tables on 64-bit pointers, 12 times them and 786,432 on 32-bit ones).
#[test]
fn the_rungs_room_is_asked_from_the_floor_up_at_its_edge_1520() {
    let total = 4 * DIV_NEWTON_THRESHOLD_BYTES as u64;
    let tables = NTT_TABLE_BYTES as u64;
    let (whole, _) = charge_of(OP_DIV, total, tables, u64::MAX, super::super::STEP_PEAK_DIV);
    let (on_32, _) = charge_of(OP_DIV, total, 786_432, u64::MAX, 12);
    let (on_64, _) = charge_of(OP_DIV, total, 1_572_864, u64::MAX, 6);
    assert_eq!((whole, on_32, on_64), (2_359_296, 2_359_296, 2_359_296));
    let floor = RESERVATION_FLOOR;
    assert_eq!(floor, 65_536);
    for grant in [false, true] {
        let asked_answer = |below| {
            if grant {
                Ok(Rungs::TableFree)
            } else {
                Err(below)
            }
        };
        for (below, answer, asked) in [
            (floor - 1, Ok(Rungs::TableFree), vec![whole]),
            (floor, asked_answer(floor), vec![whole, floor]),
            (floor + 1, asked_answer(floor + 1), vec![whole, floor + 1]),
        ] {
            let mut seen = Vec::new();
            let rungs = reserve_step(whole, Rungs::Every, below, |room| {
                seen.push(room);
                grant && room == below
            });
            assert_eq!(rungs, answer, "{below}, granted {grant}");
            assert_eq!(seen, asked, "{below}, granted {grant}");
        }
    }
}
