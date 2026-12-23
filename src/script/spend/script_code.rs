//! The scriptCode a signature check commits to, built from the script's bytes
//! as bitcoin-sv v1.2.3 builds it (#654): `CScript scriptCode{pbegincodehash,
//! pend}`, the executing script's bytes from the last executed
//! `OP_CODESEPARATOR` to its end; inside the unlocking script under
//! `SCRIPT_CHRONICLE`, the locking script's bytes appended (`scriptCode +=
//! *checksigData`); then `CleanupScriptCode`'s `FindAndDelete` for every
//! signature without `SIGHASH_FORKID` (`interpreter.cpp:1470-1484`,
//! `1566-1579`, `255-263`; `script.h:201-224`). The bytes are read with
//! `GetOp` alone: no top-level `OP_RETURN` folds the rest into one chunk, so
//! nothing after it is dropped (the chunk serializer's stop, `Script::to_binary`
//! over concatenated chunks, dropped the locking script behind a data-carrying
//! `OP_RETURN` until #654). The sibling's Lean states the same rule
//! (`lean/BsvScript/Ops/Crypto.lean` `scriptCodeOf`, `Sighash.lean`
//! `findAndDelete`).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::evaluation_error::{ExecutionContext, ScriptEvaluationError, ScriptResource};
use crate::script::op::{OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4};
use crate::script::{Script, ScriptFlags};

use super::crypto::has_forkid_bit;
use super::SpendRun;

/// The fixed bytes a signature preimage carries beside the scriptCode: BIP143's
/// version, its three precomputed hashes, the outpoint, amount, sequence,
/// locktime and sighash type (`primitives/bsv/sighash.rs`), a few hundred at
/// most. Added to the scriptCode-derived figure so the budget the sig check is
/// asked for covers the whole preimage, not the scriptCode alone.
const SIGHASH_PREIMAGE_OVERHEAD: u64 = 512;

impl SpendRun<'_> {
    /// The scriptCode base: the active script's bytes from the byte after the
    /// last executed `OP_CODESEPARATOR`, with the locking script appended
    /// inside the unlocking script under a word carrying `CHRONICLE` (and in
    /// the default mode at every version), before any `FindAndDelete`. The
    /// chunk path derives the offset from the chunk index, the Bytes path keeps
    /// it directly (`program.rs`, design row 17). One copy.
    fn script_code_base(&self) -> Vec<u8> {
        let (bytes, offset) = self.active_script_code_base();
        let mut code = bytes.get(offset..).unwrap_or_default().to_vec();
        let appends = self
            .flags
            .is_none_or(|word| word.contains(ScriptFlags::CHRONICLE));
        if self.context == ExecutionContext::UnlockingScript && appends {
            code.extend_from_slice(&self.locking_code_bytes());
        }
        code
    }

    /// The peak memory a signature check over `sigs` holds off the stacks,
    /// bounded by the active script's length (and the locking script it
    /// appends), computed without an allocation so the budget is asked before
    /// the first copy. The scriptCode tail lives three times over at the peak:
    /// the base copy [`script_code_base`](Self::script_code_base) slices, the
    /// bytes [`verify_signature`](Self::verify_signature) re-serialises to hash,
    /// and the preimage that embeds them. Beside them, the whole active script
    /// that base copy is sliced from (its prefix before an executed
    /// `OP_CODESEPARATOR`, zero without one), the push [`find_and_delete`] scans
    /// away for each signature, and the preimage's fixed header
    /// ([`SIGHASH_PREIMAGE_OVERHEAD`]).
    fn script_code_memory<S: AsRef<[u8]>>(&self, sigs: &[S]) -> u64 {
        let appends = self
            .flags
            .is_none_or(|word| word.contains(ScriptFlags::CHRONICLE));
        let mut base = self.active_script_code_base_len() as u64;
        if self.context == ExecutionContext::UnlockingScript && appends {
            base = base.saturating_add(self.locking_code_bytes_len() as u64);
        }
        let prefix = self.active_script_code_prefix_len() as u64;
        let pushes: u64 = sigs
            .iter()
            .map(|sig| (sig.as_ref().len() as u64).saturating_add(5))
            .sum();
        base.saturating_mul(3)
            .saturating_add(prefix)
            .saturating_add(pushes)
            .saturating_add(SIGHASH_PREIMAGE_OVERHEAD)
    }

    /// The scriptCode of the signature check executing now, with the push of
    /// each signature in `sigs` that lacks `SIGHASH_FORKID` deleted, in order.
    ///
    /// The locking script is appended inside the unlocking script under a word
    /// carrying `CHRONICLE`, as the node appends it (a word without it, a
    /// pre-Chronicle one, signs the unlocking script's bytes alone), and in the
    /// default mode at every version, as the reference's `Spend` appends it
    /// (`Spend.ts:1688-1690`). The node's `CleanupScriptCode` also deletes a
    /// FORKID signature's push under a word without `SIGHASH_FORKID`
    /// (`interpreter.cpp:260-261`); no such word runs here (`ScriptFlags::check`).
    ///
    /// Building the scriptCode reads the base once, then runs one
    /// `FindAndDelete` pass over it per signature without `SIGHASH_FORKID` (an
    /// empty signature among them). Both are whole-base reads, so a configured
    /// `work_limit` charges the base length once plus one scan per such
    /// signature, before either runs, keeping the budget a bound on the whole
    /// check, as the module contract ("one unit per opcode plus bytes hashed")
    /// requires. A signature carrying the bit is kept and its digest is charged
    /// by `verify_signature`; the base read is this check's, whether or not any
    /// digest follows. Without a budget the charge is a no-op and the default
    /// mode is unchanged.
    pub(super) fn script_code<S: AsRef<[u8]>>(
        &mut self,
        sigs: &[S],
    ) -> Result<Script, ScriptEvaluationError> {
        // A signature check builds its scriptCode and the preimage it hashes
        // from the script's own bytes — transients several times the script's
        // length, held beside the live stacks. Ask the memory budget for their
        // peak before the first copy, as every stack element and step is asked
        // (GHSA-752g-c73c-cpq3, the one budget): a script whose scriptCode would
        // pass the budget is declined, never held and then judged.
        self.memory_room(ScriptResource::Stack, self.script_code_memory(sigs))?;
        let code = self.script_code_base();
        if self.work_limit.is_some() {
            let scans = sigs
                .iter()
                .filter(|sig| !has_forkid_bit(sig.as_ref()))
                .count() as u64;
            let reads = scans.saturating_add(1); // one base build, then one scan per signature
            self.charge_work((code.len() as u64).saturating_mul(reads))?;
        }
        Ok(Script::from_binary(&delete_non_forkid_sig_pushes(code, sigs)).unwrap_or_default())
    }

    /// The scriptCode `script_code` builds, without the work charge, for the
    /// differential's byte comparison (`script_code_bytes_for_test`).
    #[cfg(feature = "internal-test-doors")]
    pub(super) fn script_code_unbudgeted(&self, sigs: &[&[u8]]) -> Script {
        Script::from_binary(&delete_non_forkid_sig_pushes(self.script_code_base(), sigs))
            .unwrap_or_default()
    }
}

/// `CleanupScriptCode`'s `FindAndDelete` for the push of each signature without
/// `SIGHASH_FORKID`, in order (`interpreter.cpp:255-263`).
/// A push is longer than what it pushes, so a signature as long as the code is
/// in no push of it, and none is built to look for it.
fn delete_non_forkid_sig_pushes<S: AsRef<[u8]>>(mut code: Vec<u8>, sigs: &[S]) -> Vec<u8> {
    for sig in sigs.iter().map(AsRef::as_ref) {
        if !has_forkid_bit(sig) && sig.len() < code.len() {
            code = find_and_delete(&code, &push_of(sig));
        }
    }
    code
}

/// `CScript() << vchSig` (`script.h:104-130`): the minimal push of `data`,
/// `OP_0` for an empty one.
#[allow(
    clippy::cast_possible_truncation,
    reason = "push length chosen by size"
)]
fn push_of(data: &[u8]) -> Vec<u8> {
    let len = data.len();
    let mut push = Vec::with_capacity(len + 5);
    if len < OP_PUSHDATA1 as usize {
        push.push(len as u8);
    } else if len <= 0xff {
        push.extend_from_slice(&[OP_PUSHDATA1, len as u8]);
    } else if len <= 0xffff {
        push.push(OP_PUSHDATA2);
        push.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        push.push(OP_PUSHDATA4);
        push.extend_from_slice(&(len as u32).to_le_bytes());
    }
    push.extend_from_slice(data);
    push
}

/// `CScript::GetOp2` (`script.h:164-198`): the position after the instruction
/// at `pc`, or `None` where the read fails (the end, or a push cut short).
fn next_op(script: &[u8], pc: usize) -> Option<usize> {
    let op = *script.get(pc)?;
    let mut pc = pc + 1;
    let size = if op < OP_PUSHDATA1 {
        op as usize
    } else if op == OP_PUSHDATA1 {
        let n = *script.get(pc)? as usize;
        pc += 1;
        n
    } else if op == OP_PUSHDATA2 {
        let n = u16::from_le_bytes(script.get(pc..pc + 2)?.try_into().ok()?) as usize;
        pc += 2;
        n
    } else if op == OP_PUSHDATA4 {
        let n = u32::from_le_bytes(script.get(pc..pc + 4)?.try_into().ok()?) as usize;
        pc += 4;
        n
    } else {
        0
    };
    if script.len() - pc < size {
        return None;
    }
    Some(pc + size)
}

/// `CScript::FindAndDelete` (`script.h:201-224`): every copy of `b` the walk
/// meets at an instruction boundary removed, consecutive copies included, in
/// one pass; the bytes after a read that fails are kept as they are.
pub(super) fn find_and_delete(script: &[u8], b: &[u8]) -> Vec<u8> {
    if b.is_empty() {
        return script.to_vec();
    }
    let mut result = Vec::with_capacity(script.len());
    let mut found = false;
    let (mut pc, mut pc2) = (0usize, 0usize);
    // Every step advances a byte at least, so the walk ends within one step
    // more than the script has bytes, and a copy of `b` (one byte at least)
    // repeats at most that many times: the two bounds end a walk that does
    // not advance, and never cut short one that does (#681).
    for _ in 0..=script.len() {
        result.extend_from_slice(script.get(pc2..pc).unwrap_or_default());
        for _ in 0..script.len() {
            if script.get(pc..pc + b.len()) != Some(b) {
                break;
            }
            pc += b.len();
            found = true;
        }
        pc2 = pc;
        match next_op(script, pc) {
            Some(next) => pc = next,
            None => break,
        }
    }
    if !found {
        return script.to_vec();
    }
    result.extend_from_slice(script.get(pc2..).unwrap_or_default());
    result
}

#[cfg(test)]
#[path = "script_code_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "scriptcode_work_1793_tests.rs"]
mod scriptcode_work_1793_tests;
