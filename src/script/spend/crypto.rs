//! The crypto opcodes: the hashes, `OP_CODESEPARATOR`, `OP_CHECKSIG` and
//! `OP_CHECKMULTISIG`; the signature and public key encoding rules, the
//! scriptCode a signature commits to, and the sighash dispatch it is verified
//! against.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::primitives::{bsv::sighash::SIGHASH_FORKID, hash160, ripemd160, sha1, sha256, sha256d};
use crate::script::evaluation_error::{ScriptEvaluationError, ScriptResource};
use crate::script::op::{opcode_to_name, OP_CHECKMULTISIGVERIFY, OP_CHECKSIGVERIFY};

use super::limits::MAX_MULTISIG_KEY_COUNT;
use super::stack::slot_bytes;
use super::SpendRun;

/// A count `OP_CHECKMULTISIG` reads from the stack and the elements it
/// counted, popped from the last pushed.
type Counted = Result<(usize, Vec<Vec<u8>>), ScriptEvaluationError>;

/// The least work a single signature check is charged for its own verification,
/// whatever digest its scope dispatches to. A real FORKID signature check feeds
/// a BIP-143 preimage to the hash: its 156 fixed bytes (the version, the three
/// sub-hash roots, the outpoint, the amount, the sequence, the lock time and the
/// hash type) and the 32-byte input to the preimage's second SHA-256 — 188 bytes
/// no real check goes below. The out-of-range `SIGHASH_SINGLE` and Chronicle
/// original-digest paths return a constant digest without serialising anything
/// (`primitives::bsv::sighash`, the zero branch of `hashing_work`), so their
/// hash cost is zero while the signature verification that follows runs all the
/// same. Beside this fixed part a check is charged the length of the scriptCode
/// it reads (`charge_a_check` takes the larger): the sighash dispatch walks the
/// scriptCode whatever digest it builds, so a constant or original digest over a
/// long scriptCode is charged for that read, not just the fixed floor. Flooring
/// each check this way keeps its charge standing for the work it does. It bounds
/// a count and the bytes a check reads, never wall-clock or total computation.
const MIN_SIGNATURE_CHECK_WORK: u64 = 156 + 32;

/// Whether a signature's hash type carries `SIGHASH_FORKID`; an empty
/// signature has no hash type (`GetHashType`, interpreter.cpp:246-252).
#[allow(clippy::cast_possible_truncation, reason = "sighash flag byte mask")]
pub(super) fn has_forkid_bit(sig: &[u8]) -> bool {
    sig.last().is_some_and(|t| t & (SIGHASH_FORKID as u8) != 0)
}

/// Validates DER signature encoding (simplified check).
pub(super) fn is_valid_signature_encoding(sig: &[u8]) -> bool {
    if sig.len() < 9 || sig.len() > 73 {
        return false;
    }

    // Nine bytes or more, so the frame's first four are there.
    let &[sequence, length, r_tag, r_len, ..] = sig else {
        return false;
    };

    // Sequence tag
    if sequence != 0x30 {
        return false;
    }

    // Length check
    if length as usize != sig.len() - 3 {
        return false;
    }

    // R value
    if r_tag != 0x02 {
        return false;
    }

    let r_len = r_len as usize;
    if r_len == 0 || 5 + r_len >= sig.len() {
        return false;
    }

    // S value: its tag and length, both inside `sig` since `5 + r_len` is.
    let s_offset = 4 + r_len;
    let Some(&[s_tag, s_len]) = sig.get(s_offset..s_offset + 2) else {
        return false;
    };
    if s_tag != 0x02 {
        return false;
    }

    let s_len = s_len as usize;
    if s_len == 0 {
        return false;
    }

    // Check total length
    if r_len + s_len + 7 != sig.len() {
        return false;
    }

    der_integers_are_minimal(sig, r_len, s_offset, s_len)
}

/// The last four checks of [`is_valid_signature_encoding`]: R not negative, R
/// not excessively padded, S not negative, S not excessively padded. Each
/// refuses with the one answer `false`, so their order is no verdict. Called
/// once the frame's lengths are judged, so both integers are inside `sig`.
/// Marked `#[inline]`, as the two ASM reader helpers are, so the crate's code
/// units are split as before the stretch was lifted out.
#[inline]
fn der_integers_are_minimal(sig: &[u8], r_len: usize, s_offset: usize, s_len: usize) -> bool {
    let s_value_offset = s_offset + 2;
    let (Some(r), Some(s)) = (
        sig.get(4..4 + r_len),
        sig.get(s_value_offset..s_value_offset + s_len),
    ) else {
        return false;
    };
    der_integer_is_minimal(r) && der_integer_is_minimal(s)
}

/// One integer of a DER signature, its bytes alone: not empty, not negative,
/// and not excessively padded (a leading zero byte only before a byte whose
/// high bit is set).
#[inline]
fn der_integer_is_minimal(integer: &[u8]) -> bool {
    match integer {
        [] => false,
        [first, ..] if first & 0x80 != 0 => false,
        [0x00, second, ..] if second & 0x80 == 0 => false,
        _ => true,
    }
}

impl SpendRun<'_> {
    pub(super) fn op_ripemd160(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error("OP_RIPEMD160 requires at least one item to be on the stack."));
        }
        let buf = self.pop_stack()?;
        self.charge_work(buf.len() as u64)?;
        let hash = ripemd160(&buf);
        self.push_stack(hash.to_vec())?;
        Ok(())
    }

    pub(super) fn op_sha1(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error("OP_SHA1 requires at least one item to be on the stack."));
        }
        let buf = self.pop_stack()?;
        self.charge_work(buf.len() as u64)?;
        let hash = sha1(&buf);
        self.push_stack(hash.to_vec())?;
        Ok(())
    }

    pub(super) fn op_sha256(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error("OP_SHA256 requires at least one item to be on the stack."));
        }
        let buf = self.pop_stack()?;
        self.charge_work(buf.len() as u64)?;
        let hash = sha256(&buf);
        self.push_stack(hash.to_vec())?;
        Ok(())
    }

    pub(super) fn op_hash160(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error("OP_HASH160 requires at least one item to be on the stack."));
        }
        let buf = self.pop_stack()?;
        self.charge_work(buf.len() as u64 + 32)?;
        let hash = hash160(&buf);
        self.push_stack(hash.to_vec())?;
        Ok(())
    }

    pub(super) fn op_hash256(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error("OP_HASH256 requires at least one item to be on the stack."));
        }
        let buf = self.pop_stack()?;
        self.charge_work(buf.len() as u64 + 32)?;
        let hash = sha256d(&buf);
        self.push_stack(hash.to_vec())?;
        Ok(())
    }

    pub(super) fn op_codeseparator(&mut self) {
        self.last_code_separator = Some(self.program_counter);
        // The scriptCode starts at the byte after this one-byte OP_CODESEPARATOR
        // (design row 16). The chunk path derives this offset from
        // `last_code_separator`; the Bytes path keeps the byte offset directly,
        // read only by `script_code`'s Bytes arm.
        {
            self.codesep_byte = self.byte_pos + 1;
        }
    }

    pub(super) fn op_checksig(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        self.require_two_items(opcode, "OP_CHECKSIG")?;
        let pubkey_bytes = self.pop_stack()?;
        let sig_bytes = self.pop_stack()?;

        // Validate encodings
        self.check_signature_encoding(&sig_bytes)?;
        self.check_public_key_encoding(&pubkey_bytes)?;

        // The scriptCode from the bytes, as the node builds it (script_code.rs, #654);
        // its construction scan is charged to the work budget (#1793). Serialised
        // once here, not inside `verify_signature`, so a single check reads it once.
        let subscript = self.script_code(&[&sig_bytes])?.to_binary();

        // Verify signature
        let success = if sig_bytes.is_empty() {
            false
        } else {
            self.verify_signature(&sig_bytes, &pubkey_bytes, &subscript)?
        };

        // NULLFAIL (interpreter.cpp:1491-1497, under the version gate):
        // a signature that fails must be the empty vector.
        if !success && self.require_null_fail && !sig_bytes.is_empty() {
            return Err(self.error(&format!(
                "{} requires failing signatures to be empty.",
                opcode_to_name(opcode).unwrap_or("OP_CHECKSIG")
            )));
        }

        self.push_stack(if success { vec![1] } else { vec![] })?;

        if opcode == OP_CHECKSIGVERIFY {
            if !success {
                return Err(
                    self.error("OP_CHECKSIGVERIFY requires that a valid signature is provided.")
                );
            }
            self.pop_stack()?;
        }
        Ok(())
    }

    // ========================================================================
    // OP_CHECKMULTISIG Implementation
    // ========================================================================

    pub(super) fn op_checkmultisig(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        let (n_keys, pubkeys) = self.multisig_keys(opcode)?;

        let (n_sigs, sigs) = self.multisig_signatures(opcode, &pubkeys)?;

        let success = self.multisig_verify(n_keys, n_sigs, &sigs, &pubkeys)?;

        // NULLFAIL (interpreter.cpp:1640-1646, under the version gate): when
        // the operation fails, every signature must be the empty vector.
        if !success && self.require_null_fail && sigs.iter().any(|s| !s.is_empty()) {
            return Err(self.error(&format!(
                "{} requires failing signatures to be empty.",
                opcode_to_name(opcode).unwrap_or("OP_CHECKMULTISIG")
            )));
        }

        // Pop the dummy element. NULLDUMMY (interpreter.cpp:1664-1670, under
        // the version gate) requires it to be empty.
        if self.stack.is_empty() {
            return Err(self.error(&format!(
                "{} requires an extra item (dummy) to be on the stack.",
                opcode_to_name(opcode).unwrap_or("OP_CHECKMULTISIG")
            )));
        }
        let dummy = self.pop_stack()?;
        if self.require_null_dummy && !dummy.is_empty() {
            return Err(self.error(&format!(
                "{} requires the extra stack item (dummy) to be empty.",
                opcode_to_name(opcode).unwrap_or("OP_CHECKMULTISIG")
            )));
        }

        self.push_stack(if success { vec![1] } else { vec![] })?;

        if opcode == OP_CHECKMULTISIGVERIFY {
            if !success {
                return Err(self.error(
                    "OP_CHECKMULTISIGVERIFY requires that a sufficient number of valid signatures are provided.",
                ));
            }
            self.pop_stack()?;
        }

        Ok(())
    }

    /// The key count, judged at full width, then the keys, popped from the
    /// last pushed: the first two stretches of `OP_CHECKMULTISIG`.
    #[inline]
    fn multisig_keys(&mut self, opcode: u8) -> Counted {
        // Get number of public keys
        if self.stack.is_empty() {
            return Err(self.error(&format!(
                "{} requires at least 1 item for nKeys.",
                opcode_to_name(opcode).unwrap_or("OP_CHECKMULTISIG")
            )));
        }

        let n_keys_bytes = self.pop_stack()?;
        let n_keys_bn = self.read_count(&n_keys_bytes, 0)?;
        drop(n_keys_bytes);
        let n_keys = n_keys_bn.to_i64().unwrap_or(-1);

        // The range test, then the conversion it makes exact on every target:
        // one refusal for both.
        let (false, Ok(key_count)) = (
            !(0..=MAX_MULTISIG_KEY_COUNT).contains(&n_keys),
            usize::try_from(n_keys),
        ) else {
            return Err(self.error(&format!(
                "{} requires a key count between 0 and {}.",
                opcode_to_name(opcode).unwrap_or("OP_CHECKMULTISIG"),
                MAX_MULTISIG_KEY_COUNT
            )));
        };
        self.pre_genesis_keys(n_keys)?;
        let n_keys = key_count;

        // Get public keys
        if self.stack.len() < n_keys {
            return Err(self.error(&format!(
                "{} stack too small for keys. Need {}, have {}.",
                opcode_to_name(opcode).unwrap_or("OP_CHECKMULTISIG"),
                n_keys,
                self.stack.len()
            )));
        }

        Ok((n_keys, self.pop_list(0, n_keys)?))
    }

    /// The top `count` elements, popped from the last pushed into a list, while
    /// the step holds `in_hand` bytes off the stacks: the list's own bytes asked
    /// of the memory budget, then of the allocator, before it is made.
    fn pop_list(
        &mut self,
        in_hand: u64,
        count: usize,
    ) -> Result<Vec<Vec<u8>>, ScriptEvaluationError> {
        let bytes = slot_bytes(count);
        self.memory_room(ScriptResource::Stack, in_hand.saturating_add(bytes))?;
        let mut list = Vec::new();
        list.try_reserve_exact(count).map_err(|_| {
            self.allocation_declined_holding(in_hand, crate::primitives::saturating_usize(bytes))
        })?;
        for _ in 0..count {
            list.push(self.pop_stack()?);
        }
        Ok(list)
    }

    /// The signature count, judged against the key count, then the
    /// signatures: the third and fourth stretches of `OP_CHECKMULTISIG`.
    #[inline]
    fn multisig_signatures(&mut self, opcode: u8, pubkeys: &[Vec<u8>]) -> Counted {
        let n_keys = pubkeys.len();
        // the keys and their list, held by the step
        let keys = pubkeys.iter().map(|key| key.len() as u64).sum::<u64>() + slot_bytes(n_keys);
        // Get number of signatures
        if self.stack.is_empty() {
            return Err(self.error(&format!(
                "{} requires item for nSigs.",
                opcode_to_name(opcode).unwrap_or("OP_CHECKMULTISIG")
            )));
        }

        let n_sigs_bytes = self.pop_stack()?;
        let n_sigs_bn = self.read_count(&n_sigs_bytes, keys)?;
        drop(n_sigs_bytes);
        let n_sigs = n_sigs_bn.to_i64().unwrap_or(-1);

        // The signature count is judged against the key count at full width
        // before it is narrowed, so a count that does not fit the platform's
        // index is refused, never folded to a shorter one.
        let n_sigs = usize::try_from(n_sigs)
            .ok()
            .filter(|&n_sigs| n_sigs <= n_keys)
            .ok_or_else(|| {
                self.error(&format!(
                    "{} requires the number of signatures to be no greater than the number of keys.",
                    opcode_to_name(opcode).unwrap_or("OP_CHECKMULTISIG")
                ))
            })?;

        // Get signatures
        if self.stack.len() < n_sigs {
            return Err(self.error(&format!(
                "{} stack too small for sigs. Need {}, have {}.",
                opcode_to_name(opcode).unwrap_or("OP_CHECKMULTISIG"),
                n_sigs,
                self.stack.len()
            )));
        }

        Ok((n_sigs, self.pop_list(keys, n_sigs)?))
    }

    /// The scriptCode, then each signature checked against the keys in
    /// order: whether enough of them verified, before NULLFAIL and the dummy.
    #[inline]
    fn multisig_verify(
        &mut self,
        n_keys: usize,
        n_sigs: usize,
        sigs: &[Vec<u8>],
        pubkeys: &[Vec<u8>],
    ) -> Result<bool, ScriptEvaluationError> {
        // The scriptCode from the bytes, every signature without FORKID
        // deleted, as the node builds it (script_code.rs, #654); the per-
        // signature scans are charged to the work budget (#1793). Serialised
        // once here, not inside `verify_signature`, so the whole scriptCode is
        // not re-copied for every key of the check (#1899).
        let subscript = self.script_code(sigs)?.to_binary();

        // Verify signatures
        let mut success = true;
        let mut sig_idx = 0;
        let mut key_idx = 0;

        while success && sig_idx < n_sigs {
            // `sigs` and `pubkeys` hold `n_sigs` and `n_keys` items (each
            // filled by its count's pops), so the keys running out is the one
            // way a read misses.
            let (Some(sig_bytes), Some(pubkey_bytes)) = (sigs.get(sig_idx), pubkeys.get(key_idx))
            else {
                success = false;
                break;
            };

            // Validate encodings: each helper's own refusal, as OP_CHECKSIG
            // returns it (Spend.ts:1809-1815, the wrapper unreachable there;
            // interpreter.cpp:1605-1615; #657).
            self.check_signature_encoding(sig_bytes)?;
            self.check_public_key_encoding(pubkey_bytes)?;

            let sig_valid = if sig_bytes.is_empty() {
                false
            } else {
                self.verify_signature(sig_bytes, pubkey_bytes, &subscript)?
            };

            if sig_valid {
                sig_idx += 1;
            }
            key_idx += 1;

            if n_sigs - sig_idx > n_keys - key_idx {
                success = false;
            }
        }

        Ok(success)
    }

    // ========================================================================
    // Signature Verification Helpers
    // ========================================================================

    pub(super) fn check_public_key_encoding(
        &self,
        pubkey: &[u8],
    ) -> Result<(), ScriptEvaluationError> {
        if pubkey.is_empty() {
            return Err(self.error("Public key is empty."));
        }

        if pubkey.len() < 33 {
            return Err(self.error("The public key is too short, it must be at least 33 bytes."));
        }

        let prefix = pubkey.first().copied();
        if prefix == Some(0x04) {
            if pubkey.len() != 65 {
                return Err(self.error("The non-compressed public key must be 65 bytes."));
            }
        } else if prefix == Some(0x02) || prefix == Some(0x03) {
            if pubkey.len() != 33 {
                return Err(self.error("The compressed public key must be 33 bytes."));
            }
        } else {
            return Err(self.error("The public key is in an unknown format."));
        }

        // COMPRESSED_PUBKEYTYPE (interpreter.cpp:322-327): only compressed
        // keys are accepted under the flag.
        if self.require_compressed_pubkey && prefix == Some(0x04) {
            return Err(self.error("The public key must be compressed."));
        }

        // The length and the prefix alone, as `IsCompressedOrUncompressedPubKey`
        // reads them (interpreter.cpp:132-152); the point is the signature
        // check's (key_point.rs, #660).
        self.check_public_key_point(pubkey)
    }

    pub(super) fn verify_signature(
        &mut self,
        sig_bytes: &[u8],
        pubkey_bytes: &[u8],
        script_bytes: &[u8],
    ) -> Result<bool, ScriptEvaluationError> {
        // The signature as the encoding check read it (`signature_read.rs`):
        // under a word the node's lax parse, whose overflow is the all-zero
        // signature that verifies nothing (`CPubKey::Verify`,
        // pubkey.cpp:183-214); without one the reference's `fromDER`.
        let Some(tx_sig) = self.read_signature(sig_bytes) else {
            return Ok(false);
        };

        let Some(pubkey) = self.signature_key(pubkey_bytes) else {
            return Ok(false);
        };

        // The digest, dispatched as the reference's `SignatureHash` does
        // (`interpreter.cpp:2112-2124`), in either mode: BIP143
        // for a FORKID type without the CHRONICLE bit, the original digest
        // otherwise (Calhooon/bsv-rs#22). The BIP143 midstates are the
        // transaction's, shared by every input's spend. The scriptCode is
        // serialised once by the caller and read here; the dispatch walks it
        // whatever digest it builds.
        if self.work_limit.is_some() {
            let (cost, midstates) = self.transaction.read().hashing_work(
                self.input_index,
                script_bytes,
                tx_sig.scope,
                self.midstates_owed,
            );
            // Before the charge, which may decline: a run after a reset owes
            // them then too, whoever has hashed them since.
            self.midstates_charged |= midstates;
            self.midstates_owed &= !midstates;
            // A signature check always runs one verification and reads the
            // whole scriptCode; charge the hashed bytes, but at least the fixed
            // floor and at least the scriptCode it walks, so a digest that
            // serialises little is not charged below the work it does.
            let floor = MIN_SIGNATURE_CHECK_WORK.max(script_bytes.len() as u64);
            self.charge_work(cost.max(floor))?;
        }
        let Some(sighash) = self.transaction.read().digest(
            self.input_index,
            script_bytes,
            self.source_satoshis,
            tx_sig.scope,
        ) else {
            return Ok(false);
        };

        // Verify
        Ok(pubkey.verify(&sighash, &tx_sig.signature))
    }
}

#[cfg(test)]
#[path = "crypto_der_tests.rs"]
mod der_tests;
