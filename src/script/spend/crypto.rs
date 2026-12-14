//! The crypto opcodes: the hashes, `OP_CODESEPARATOR`, `OP_CHECKSIG` and
//! `OP_CHECKMULTISIG`; the signature and public key encoding rules, the
//! scriptCode a signature commits to, and the sighash dispatch it is verified
//! against.

use crate::primitives::bsv::sighash::SIGHASH_FORKID;
use crate::primitives::{hash160, ripemd160, sha1, sha256, sha256d};
use crate::script::evaluation_error::ScriptEvaluationError;
use crate::script::op::{opcode_to_name, OP_CHECKMULTISIGVERIFY, OP_CHECKSIGVERIFY};
use crate::script::Script;

use super::limits::MAX_MULTISIG_KEY_COUNT;
use super::Spend;

/// A count `OP_CHECKMULTISIG` reads from the stack and the elements it
/// counted, popped from the last pushed.
type Counted = Result<(usize, Vec<Vec<u8>>), ScriptEvaluationError>;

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

    // Sequence tag
    if sig[0] != 0x30 {
        return false;
    }

    // Length check
    if sig[1] as usize != sig.len() - 3 {
        return false;
    }

    // R value
    if sig[2] != 0x02 {
        return false;
    }

    let r_len = sig[3] as usize;
    if r_len == 0 || 5 + r_len >= sig.len() {
        return false;
    }

    // S value
    let s_offset = 4 + r_len;
    if sig[s_offset] != 0x02 {
        return false;
    }

    let s_len = sig[s_offset + 1] as usize;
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
/// once the frame's lengths are judged, so every index is inside `sig`.
/// Marked `#[inline]`, as the two ASM reader helpers are, so the crate's code
/// units are split as before the stretch was lifted out.
#[inline]
fn der_integers_are_minimal(sig: &[u8], r_len: usize, s_offset: usize, s_len: usize) -> bool {
    // Check R not negative
    if (sig[4] & 0x80) != 0 {
        return false;
    }

    // Check R not excessively padded
    if r_len > 1 && sig[4] == 0x00 && (sig[5] & 0x80) == 0 {
        return false;
    }

    // Check S not negative
    let s_value_offset = s_offset + 2;
    if (sig[s_value_offset] & 0x80) != 0 {
        return false;
    }

    // Check S not excessively padded
    if s_len > 1 && sig[s_value_offset] == 0x00 && (sig[s_value_offset + 1] & 0x80) == 0 {
        return false;
    }

    true
}

impl Spend {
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
        #[cfg(feature = "a8-read-in-place")]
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

        // The scriptCode from the bytes, as the node builds it (script_code.rs, #654).
        let subscript = self.script_code(&[&sig_bytes]);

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

        let (n_sigs, sigs) = self.multisig_signatures(opcode, n_keys)?;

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
        let n_keys_bn = self.read_count(&n_keys_bytes)?;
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

        let mut pubkeys = Vec::with_capacity(n_keys);
        for _ in 0..n_keys {
            pubkeys.push(self.pop_stack()?);
        }

        Ok((n_keys, pubkeys))
    }

    /// The signature count, judged against the key count, then the
    /// signatures: the third and fourth stretches of `OP_CHECKMULTISIG`.
    #[inline]
    fn multisig_signatures(&mut self, opcode: u8, n_keys: usize) -> Counted {
        // Get number of signatures
        if self.stack.is_empty() {
            return Err(self.error(&format!(
                "{} requires item for nSigs.",
                opcode_to_name(opcode).unwrap_or("OP_CHECKMULTISIG")
            )));
        }

        let n_sigs_bytes = self.pop_stack()?;
        let n_sigs_bn = self.read_count(&n_sigs_bytes)?;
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

        let mut sigs = Vec::with_capacity(n_sigs);
        for _ in 0..n_sigs {
            sigs.push(self.pop_stack()?);
        }

        Ok((n_sigs, sigs))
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
        // deleted, as the node builds it (script_code.rs, #654).
        let sig_refs: Vec<&[u8]> = sigs.iter().map(Vec::as_slice).collect();
        let subscript = self.script_code(&sig_refs);

        // Verify signatures
        let mut success = true;
        let mut sig_idx = 0;
        let mut key_idx = 0;

        while success && sig_idx < n_sigs {
            if key_idx >= n_keys {
                success = false;
                break;
            }

            let sig_bytes = &sigs[sig_idx];
            let pubkey_bytes = &pubkeys[key_idx];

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

        if pubkey[0] == 0x04 {
            if pubkey.len() != 65 {
                return Err(self.error("The non-compressed public key must be 65 bytes."));
            }
        } else if pubkey[0] == 0x02 || pubkey[0] == 0x03 {
            if pubkey.len() != 33 {
                return Err(self.error("The compressed public key must be 33 bytes."));
            }
        } else {
            return Err(self.error("The public key is in an unknown format."));
        }

        // COMPRESSED_PUBKEYTYPE (interpreter.cpp:322-327): only compressed
        // keys are accepted under the flag.
        if self.require_compressed_pubkey && pubkey[0] == 0x04 {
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
        subscript: &Script,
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
        // transaction's, shared by every input's spend (bsv-low #591).
        let script_bytes = subscript.to_binary();
        if self.work_limit.is_some() {
            let cost = self
                .transaction
                .hashing_work(self.input_index, &script_bytes, tx_sig.scope);
            self.charge_work(cost)?;
        }
        let sighash = self.transaction.sighash_dispatched_for_signing(
            self.input_index,
            &script_bytes,
            self.source_satoshis,
            tx_sig.scope,
        );

        // Verify
        Ok(pubkey.verify(&sighash, &tx_sig.signature))
    }
}

#[cfg(test)]
#[path = "crypto_der_tests.rs"]
mod der_tests;
