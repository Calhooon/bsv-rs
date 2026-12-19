//! The held set in a cursor (bsv-rs#240): the entries written to and read
//! from a cursor's bytes ([`write_held`], [`read_held`]), moved from
//! `deferred.rs` (#91). The bytes read are the caller's; what they rebuild
//! is built through the index's door ([`super::door`]).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::{bounded_capacity, Reader, Writer};

use super::deferred::{Deferred, HeldInput, HeldOutput, HeldSpends, HeldTx};
use super::door::{Boxed, Ledger, One, Set};
use super::{Hash32, MAX_MONEY};

/// The held entries in a cursor (BSC4, after the outputs named): their
/// count, then by offset each one's offset, txid, wire length and inputs
/// (offset, outpoint, sequence), and a byte saying whether its spends
/// follow (version, lock time, each unlocking script, the outputs: offset,
/// value, locking script).
pub(super) fn write_held(w: &mut Writer, deferred: &Deferred) {
    w.write_var_int(deferred.held.len() as u64);
    for tx in deferred.held.values() {
        w.write_u64_le(tx.offset);
        w.write_bytes(&tx.txid);
        w.write_var_int(tx.wire_len);
        w.write_var_int(tx.inputs.len() as u64);
        for input in tx.inputs.iter() {
            w.write_u64_le(input.at);
            w.write_bytes(&input.prev);
            w.write_u32_le(input.vout);
            w.write_u32_le(input.sequence);
        }
        match &tx.spends {
            None => {
                w.write_u8(0);
            }
            Some(spends) => {
                w.write_u8(1);
                w.write_u32_le(spends.version);
                w.write_u32_le(spends.lock_time);
                for script in spends.unlocking.iter() {
                    w.write_var_bytes(script);
                }
                w.write_var_int(spends.outputs.len() as u64);
                for output in spends.outputs.iter() {
                    w.write_u64_le(output.at);
                    w.write_u64_le(output.satoshis);
                    w.write_var_bytes(&output.script);
                }
            }
        }
    }
}

/// A count of at least one item of at least `min` bytes each, bounded by
/// the bytes left.
fn count(r: &mut Reader<'_>, min: usize) -> Result<usize, &'static str> {
    let n = r.read_var_int().map_err(|_| "bytes cut short")?;
    let n = crate::primitives::to_index(n).map_err(|_| "a count past the bytes")?;
    if n == 0 {
        return Err("an empty list");
    }
    if n > r.remaining() / min {
        return Err("a count past the bytes");
    }
    Ok(n)
}

/// A BSC4 cursor's held entries into `index`'s deferred set, each held on
/// the txids of `known` it does not hold (`pos` the frame's: every entry was
/// read before it). `Err` names what is not a cursor.
pub(super) fn read_held(
    r: &mut Reader<'_>,
    ledger: &mut Ledger,
    deferred: &mut Deferred,
    spends: bool,
    pos: u64,
    known: impl Fn(&Hash32) -> bool,
) -> Result<(), &'static str> {
    let n = count(r, 8 + 32 + 1 + 1 + 48 + 1)?;
    let mut previous: Option<u64> = None;
    for _ in 0..n {
        let offset = r.read_u64_le().map_err(underflow)?;
        if previous.is_some_and(|p| p >= offset) {
            return Err("held transactions out of order");
        }
        if offset >= pos {
            return Err("a held transaction after its frame");
        }
        previous = Some(offset);
        let txid = hash(r)?;
        let wire_len = r.read_var_int().map_err(underflow)?;
        if offset.checked_add(wire_len).is_none_or(|end| end > pos) {
            return Err("a held transaction past its frame");
        }
        let (n_inputs, inputs) = read_held_inputs(r)?;
        let held_spends = read_held_spends(r, ledger, spends, n_inputs)?;
        let inputs = Boxed::build(ledger, inputs.len(), inputs).map_err(unbounded)?;
        let mut missing = Set::with_room(ledger, inputs.len()).map_err(unbounded)?;
        for prev in inputs.iter().map(|input| input.prev) {
            if !known(&prev) {
                missing.put(ledger, prev).map_err(unbounded)?;
            }
        }
        // One that waits on nothing was released by the step that took the
        // cursor and is folded in, one per step, before the next element.
        let held = HeldTx::read_back(offset, txid, wire_len, inputs, held_spends);
        let put = deferred.hold(ledger, held, &missing);
        ledger.release(missing);
        put.map_err(|(over, _)| unbounded(over))?;
    }
    Ok(())
}

/// A cursor is read with no bound (one is set after `resume`), so no ask
/// of its door is refused; answered as bytes that are no cursor if one were.
fn unbounded(_: super::door::Over) -> &'static str {
    "a held set past the reader's bound"
}

/// The refusal of a held set the bytes end inside.
fn underflow(_: crate::Error) -> &'static str {
    "bytes cut short"
}

/// A 32-byte hash of the held set.
fn hash(r: &mut Reader<'_>) -> Result<Hash32, &'static str> {
    let mut h = [0u8; 32];
    h.copy_from_slice(r.read_bytes(32).map_err(underflow)?);
    Ok(h)
}

/// A held transaction's inputs, with their count.
pub(super) fn read_held_inputs(
    r: &mut Reader<'_>,
) -> Result<(usize, Vec<HeldInput>), &'static str> {
    let n_inputs = count(r, 48)?;
    let mut inputs = Vec::with_capacity(bounded_capacity(n_inputs, r.remaining(), 48));
    for _ in 0..n_inputs {
        inputs.push(HeldInput {
            at: r.read_u64_le().map_err(underflow)?,
            prev: hash(r)?,
            vout: r.read_u32_le().map_err(underflow)?,
            sequence: r.read_u32_le().map_err(underflow)?,
        });
    }
    Ok((n_inputs, inputs))
}

/// What a held transaction keeps for its spend checks, behind its presence byte: present
/// exactly when the index checks spends.
pub(super) fn read_held_spends(
    r: &mut Reader<'_>,
    ledger: &mut Ledger,
    spends: bool,
    n_inputs: usize,
) -> Result<Option<One<HeldSpends>>, &'static str> {
    let held_spends = match r.read_u8().map_err(underflow)? {
        0 if !spends => None,
        1 if spends => {
            let version = r.read_u32_le().map_err(underflow)?;
            let lock_time = r.read_u32_le().map_err(underflow)?;
            let mut unlocking = Vec::with_capacity(bounded_capacity(n_inputs, r.remaining(), 1));
            for _ in 0..n_inputs {
                let script = r.read_counted_bytes().map_err(underflow)?;
                unlocking.push(Boxed::of(ledger, script).map_err(unbounded)?);
            }
            let n_outputs = count(r, 17)?;
            let mut outputs = Vec::with_capacity(bounded_capacity(n_outputs, r.remaining(), 17));
            let mut total = 0u64;
            for _ in 0..n_outputs {
                let at = r.read_u64_le().map_err(underflow)?;
                let satoshis = r.read_u64_le().map_err(underflow)?;
                // The fold's sums hold under MoneyRange, as the decoder
                // checked it of the bytes this entry was held from.
                if satoshis > MAX_MONEY || satoshis > MAX_MONEY - total {
                    return Err("an output value outside MoneyRange");
                }
                total += satoshis;
                let script = r.read_counted_bytes().map_err(underflow)?;
                let script = Boxed::of(ledger, script).map_err(unbounded)?;
                outputs.push(HeldOutput {
                    at,
                    satoshis,
                    script,
                });
            }
            let unlocking = Boxed::build(ledger, unlocking.len(), unlocking).map_err(unbounded)?;
            let outputs = Boxed::build(ledger, outputs.len(), outputs).map_err(unbounded)?;
            let spends = HeldSpends {
                version,
                lock_time,
                unlocking,
                outputs,
            };
            Some(One::build(ledger, spends).map_err(unbounded)?)
        }
        _ => return Err("a held transaction's spends byte"),
    };
    Ok(held_spends)
}
