//! The node's pay-to-script-hash step, for the default mode's input core.
//!
//! bitcoin-sv v1.2.2 `src/script/interpreter.cpp:2380-2420`: under
//! `SCRIPT_VERIFY_P2SH` without `SCRIPT_UTXO_AFTER_GENESIS`, a coin whose
//! locking script is `OP_HASH160 <20 bytes> OP_EQUAL` (`IsP2SH`) is spent
//! only when, after both scripts succeed, the unlocking script is push-only
//! and its last push, read as a script, succeeds on the stack the other
//! pushes leave. Once Genesis is active a transaction creating such an output
//! is refused (`src/validation.cpp:611-622`, `bad-txns-vout-p2sh`), so a coin
//! of that shape was created before Genesis: the default mode, which knows no
//! coin's height, takes the shape for the era and runs the step for every
//! coin of it. A word carries `UTXO_AFTER_GENESIS` ([`ScriptFlags::check`]),
//! for which the node takes no such step, so the core asks for none under one.
//!
//! The step runs the last push as the locking script of a second run of
//! the same input, under the caller's mode, with the other pushes as its
//! unlocking script: the signature checks inside it sign the redeem script
//! as their scriptCode, as the node's do. It only refuses: an input it is
//! asked of has already been judged valid by the first evaluation. It judges
//! the redeem script by the default mode's post-Genesis rules (the Chronicle
//! opcodes off); a door that proves the coin below the chain's Genesis height
//! runs it again inside the evaluation of that era (`spend/pre_genesis.rs`).
//!
//! [`ScriptFlags::check`]: super::ScriptFlags::check
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::borrow::Cow;
use std::ops::Range;

use super::op::{OP_1NEGATE, OP_EQUAL, OP_HASH160, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4};
use super::spend::{LentInput, SpendRun};
use super::ScriptEvaluationError;

/// The node's `IsP2SH`: exactly 23 bytes, `a9 14 <20 bytes> 87`.
pub(crate) fn is_p2sh_shape(locking: &[u8]) -> bool {
    matches!(locking, [OP_HASH160, 0x14, .., OP_EQUAL] if locking.len() == 23)
}

/// Judges `input` by a run set by `configure` (the caller's mode), then, when
/// it succeeds, `redeem_step` is asked (the default mode; a word carries
/// `UTXO_AFTER_GENESIS`, no step) and the coin is of the shape, by the step's
/// own run: set by `configure` too, then held to a push-only unlocking script
/// at every version (`SCRIPT_ERR_SIG_PUSHONLY`) and to the opcodes of a coin
/// from before Chronicle (a coin from before Genesis is one), within the work
/// the earlier run left of the budget. The verdict is the last run's, the
/// work the two together; `Err` when the index names no input.
///
/// The step reads its two scripts out of the unlocking script lent, after the
/// earlier run and its stacks are gone, so it holds no copy of a push (#91).
pub(crate) fn judge(
    input: &LentInput<'_>,
    redeem_step: bool,
    configure: impl Fn(&mut SpendRun<'_>),
) -> crate::Result<(Result<bool, ScriptEvaluationError>, u64)> {
    let (verdict, work) = {
        let mut run = SpendRun::lent(input)?;
        configure(&mut run);
        (run.validate(), run.work_spent())
    };
    if !matches!(verdict, Ok(true)) || !redeem_step || !is_p2sh_shape(input.locking) {
        return Ok((verdict, work));
    }
    // An unlocking script that is not push-only, or whose pushes cannot be
    // read, is kept whole: the step's push-only rule refuses the one, and its
    // walk reaches the bad push of the other.
    let (unlocking, locking) = match last_push(input.unlocking) {
        Some((at, top)) => (input.unlocking.get(..at).unwrap_or_default(), top),
        None => (input.unlocking, Cow::Borrowed(input.locking)),
    };
    let step = LentInput {
        unlocking,
        locking: &locking,
        work_limit: input.work_limit.map(|limit| limit.saturating_sub(work)),
        ..*input
    };
    let mut run = SpendRun::lent(&step)?;
    configure(&mut run);
    run.set_require_push_only(true);
    run.set_utxo_after_chronicle(false);
    let verdict = run.validate();
    Ok((verdict, work.saturating_add(run.work_spent())))
}

/// Where the element a push leaves on the stack lies: bytes of the script,
/// or a small number's one byte.
enum Top {
    Bytes(Range<usize>),
    Byte(u8),
}

/// The offset of the last push of a push-only `script` and the element it
/// leaves on the stack, or `None` for an empty script, an opcode that pushes
/// nothing (`OP_RESERVED` or any above `OP_16`) or a push cut short. The
/// element is lent from the script, but a small number's one byte, which the
/// script does not hold.
fn last_push(script: &[u8]) -> Option<(usize, Cow<'_, [u8]>)> {
    let mut at = 0usize;
    let mut last = None;
    while let Some(&op) = script.get(at) {
        let (header, len) = match op {
            0x00..=0x4b => (1, usize::from(op)),
            OP_PUSHDATA1 => (2, usize::from(*script.get(at + 1)?)),
            OP_PUSHDATA2 => (3, usize::from(u16::from_le_bytes(array(script, at + 1)?))),
            OP_PUSHDATA4 => (
                5,
                usize::try_from(u32::from_le_bytes(array(script, at + 1)?)).ok()?,
            ),
            OP_1NEGATE | 0x51..=0x60 => {
                let byte = if op == OP_1NEGATE { 0x81 } else { op - 0x50 };
                last = Some((at, Top::Byte(byte)));
                at += 1;
                continue;
            }
            _ => return None,
        };
        let start = at.checked_add(header)?;
        let end = start.checked_add(len)?;
        script.get(start..end)?;
        last = Some((at, Top::Bytes(start..end)));
        at = end;
    }
    let (at, top) = last?;
    Some(match top {
        Top::Bytes(range) => (at, Cow::Borrowed(script.get(range)?)),
        Top::Byte(byte) => (at, Cow::Owned(vec![byte])),
    })
}

/// `N` bytes of `script` from `at`, or `None` past its end.
fn array<const N: usize>(script: &[u8], at: usize) -> Option<[u8; N]> {
    script.get(at..at.checked_add(N)?)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shape_is_the_nodes_is_p2sh() {
        let mut p2sh = vec![OP_HASH160, 0x14];
        p2sh.extend([7u8; 20]);
        p2sh.push(OP_EQUAL);
        assert!(is_p2sh_shape(&p2sh));
        assert!(!is_p2sh_shape(&p2sh[..22]));
        let mut longer = p2sh.clone();
        longer.push(0x51);
        assert!(!is_p2sh_shape(&longer));
        let mut other = p2sh.clone();
        other[1] = 0x15;
        assert!(!is_p2sh_shape(&other));
        // `a9 14 ... 87` of another length is not the shape: the node's
        // `IsP2SH` reads exactly 23 bytes.
        for len in [3usize, 22, 24, 25] {
            let mut near = vec![7u8; len];
            near[0] = OP_HASH160;
            near[1] = 0x14;
            near[len - 1] = OP_EQUAL;
            assert!(!is_p2sh_shape(&near), "{len} bytes");
        }
    }

    #[test]
    fn the_last_push_is_the_top_of_the_stack() {
        let last_push = |script| last_push(script).map(|(at, top)| (at, top.into_owned()));
        assert_eq!(last_push(&[]), None);
        assert_eq!(last_push(&[0x00]), Some((0, Vec::new())));
        assert_eq!(last_push(&[0x51, 0x4f]), Some((1, vec![0x81])));
        assert_eq!(last_push(&[0x00, 0x60]), Some((1, vec![16])));
        assert_eq!(last_push(&[0x02, 1, 2, 0x4c, 1, 9]), Some((3, vec![9])));
        assert_eq!(last_push(&[0x4d, 1, 0, 9]), Some((0, vec![9])));
        assert_eq!(last_push(&[0x4e, 1, 0, 0, 0, 9]), Some((0, vec![9])));
        // Cut short, a non-push, OP_RESERVED: no step input; kept whole.
        assert_eq!(last_push(&[0x02, 1]), None);
        assert_eq!(last_push(&[0x4e, 0xff, 0xff, 0xff, 0xff]), None);
        assert_eq!(last_push(&[0x51, 0x76]), None);
        assert_eq!(last_push(&[0x50]), None);
    }

    /// The core's two runs, their scripts lent, judge as two runs composed by
    /// hand of scripts built from chunks: the same verdict, the same words and
    /// the same work, for a redeem script that passes, one that leaves false,
    /// one that fails at an opcode, one that fails on the stack the other
    /// pushes leave, and a coin whose hash names another script, refused by
    /// the earlier run (#91).
    #[test]
    fn the_redeem_step_judges_the_same_after_a_first_run_from_chunks_91() {
        use std::sync::Arc;

        use crate::primitives::bsv::sighash::{TxInput, TxSighashCache};
        use crate::script::op::{OP_0, OP_1, OP_DROP, OP_IF, OP_VERIFY};
        use crate::script::{LockingScript, Script, Spend, TxSpendParams, UnlockingScript};

        // The pushes before the redeem push, the redeem script, the script the
        // coin's hash names, and the verdict (`Err(())` for a refusal).
        type Case = (
            &'static [u8],
            &'static [u8],
            &'static [u8],
            Result<bool, ()>,
        );

        let transaction = |unlocking: &[u8]| {
            let ours = TxInput {
                txid: Default::default(),
                output_index: 0,
                script: unlocking.to_vec(),
                sequence: 0xffff_ffff,
            };
            Arc::new(TxSighashCache::new(2, vec![ours], Vec::new(), 0))
        };
        let lent = |unlocking: &[u8], locking: &[u8]| {
            let input = LentInput {
                transaction: &transaction(unlocking),
                input_index: 0,
                source_satoshis: 1000,
                locking,
                unlocking,
                memory_limit: None,
                work_limit: Some(1_000_000),
            };
            let (verdict, work) = judge(&input, true, |_| {}).unwrap();
            (verdict.map_err(|e| e.message), work)
        };
        let from_chunks = |unlocking: &[u8], locking: &[u8]| {
            let script = |bytes: &[u8]| {
                Script::from_chunks(Script::from_binary(bytes).unwrap().chunks().to_vec())
            };
            Spend::with_transaction(TxSpendParams {
                transaction: transaction(unlocking),
                input_index: 0,
                source_satoshis: 1000,
                locking_script: LockingScript::from_script(script(locking)),
                unlocking_script: UnlockingScript::from_script(script(unlocking)),
                memory_limit: None,
                work_limit: Some(1_000_000),
            })
            .unwrap()
        };
        let cases: [Case; 5] = [
            (&[OP_1], &[OP_1, OP_DROP], &[OP_1, OP_DROP], Ok(true)),
            (&[OP_1], &[OP_DROP, OP_0], &[OP_DROP, OP_0], Err(())),
            (
                &[OP_1],
                &[OP_DROP, OP_0, OP_VERIFY],
                &[OP_DROP, OP_0, OP_VERIFY],
                Err(()),
            ),
            (&[OP_0], &[OP_IF], &[OP_IF], Err(())),
            (&[OP_1], &[OP_1, OP_DROP], &[OP_0], Err(())),
        ];
        for (pushes, redeem, hashed, expect) in cases {
            let mut hash = vec![OP_HASH160, 0x14];
            hash.extend(crate::primitives::hash::hash160(hashed));
            hash.push(OP_EQUAL);
            let mut unlocking = pushes.to_vec();
            unlocking.push(u8::try_from(redeem.len()).unwrap());
            unlocking.extend(redeem);
            let at = format!("{unlocking:02x?}");
            let mut first = from_chunks(&unlocking, &hash);
            let mut verdict = first.validate();
            let mut work = first.work_spent();
            if verdict.is_ok() {
                let mut step = from_chunks(pushes, redeem);
                step.set_require_push_only(true);
                step.set_utxo_after_chronicle(false);
                verdict = step.validate();
                work += step.work_spent();
            }
            let by_chunks = (verdict.map_err(|e| e.message), work);
            assert_eq!(lent(&unlocking, &hash), by_chunks, "{at}");
            assert_eq!(by_chunks.0.map_err(|_| ()), expect, "{at}");
        }
    }
}
