//! Signature encoding order and the default mode's visible refusal (#417).
//! Spend.ts:625-647 (`ts-stack@9bb8cd069`) checks hash type, fork ID, then
//! low-S; at version 1 this crate keeps the DER wrapper's words for the hash
//! type and low-S (docs/DIVERGENCES.md, #417), the fork ID in its own.
//! A word retains the node's DER, low-S, hash-type, fork-ID order and words.
//! After the strict encoding check the signature is read by the mode's judge
//! (`signature_read.rs`, #842's fold): the node's lax parse under a word, the
//! reference's `fromDER` without one.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::ScriptEvaluationError;

use super::crypto::is_valid_signature_encoding;
use super::hash_type::relaxed_by_default;
use super::signature_read::{self, ScriptSignature};
use super::SpendRun;

impl SpendRun<'_> {
    pub(super) fn check_signature_encoding(&self, sig: &[u8]) -> Result<(), ScriptEvaluationError> {
        if sig.is_empty() {
            return Ok(());
        }
        if !is_valid_signature_encoding(sig) {
            return Err(self.error("The signature format is invalid."));
        }
        let tx_sig = self
            .read_signature(sig)
            .ok_or_else(|| self.error("The signature format is invalid."))?;

        if self.flags.is_none() && !relaxed_by_default(self.transaction_version) {
            self.check_default_signature_requirements(&tx_sig)
        } else {
            self.check_low_s(&tx_sig)?;
            self.check_signature_hash_type(tx_sig.scope)?;
            self.check_forkid(&tx_sig)
        }
    }

    /// The default mode's checks at version 1 or below, in the reference's
    /// order (Spend.ts:634-638 at `ts-stack@9bb8cd069`): the hash type, the
    /// fork ID, low S; the first and the last in the DER wrapper's words.
    fn check_default_signature_requirements(
        &self,
        sig: &ScriptSignature,
    ) -> Result<(), ScriptEvaluationError> {
        let wrapped = |_| self.error("The signature format is invalid.");
        self.check_signature_hash_type(sig.scope).map_err(wrapped)?;
        self.check_forkid(sig)?;
        self.check_low_s(sig).map_err(wrapped)
    }

    /// The fork-ID gate, in every mode: the reference's default refuses a
    /// signature without the bit since `ts-stack@21972f250` (Spend.ts:604-614
    /// at `ts-stack@9bb8cd069`), and every supported word requires FORKID and
    /// implies STRICTENC, as `VerifyScript` does (interpreter.cpp:2315-2318).
    fn check_forkid(&self, sig: &ScriptSignature) -> Result<(), ScriptEvaluationError> {
        if !sig.has_forkid() {
            return Err(self.error("The signature must use SIGHASH_FORKID."));
        }
        Ok(())
    }

    /// The signature as the mode's judge reads it, at the encoding check and
    /// at the signature check alike (`signature_read.rs`): under a word the
    /// node's lax parse, without one the reference's `fromDER`. `None` is a
    /// reading that refuses: the reference's refusal in the default mode, the
    /// lax parse's 0 under a word (which BIP 66 leaves no signature to reach).
    pub(super) fn read_signature(&self, sig: &[u8]) -> Option<ScriptSignature> {
        if self.flags.is_some() {
            signature_read::under_word(sig)
        } else {
            signature_read::by_default(sig).ok()
        }
    }

    fn check_low_s(&self, sig: &ScriptSignature) -> Result<(), ScriptEvaluationError> {
        // The low-S predicate is the reading's (`signature_read.rs`): under a
        // word the node's on the lax parse, where r or s at or above the
        // order, or past 32 bytes, is the all-zero signature, which is low
        // (pubkey.cpp:32-175, :353-363; #14 and #847 by one reading); in the
        // default mode the reference's, #14's order exception kept.
        if self.require_low_s && !sig.low_s {
            return Err(self.error("The signature must have a low S value."));
        }
        Ok(())
    }
}

// The recorded vector is read through the crate's one JSON reader, which is
// built with `transaction`.
#[cfg(all(test, feature = "transaction"))]
mod tests {
    use super::*;
    use crate::primitives::from_hex;
    use crate::script::{LockingScript, SpendParams, UnlockingScript};

    #[test]
    fn issue_417_default_checks_hash_type_before_low_s_even_when_both_fail() {
        let recording: serde_json::Value = crate::util::json::from_str(include_str!(
            "../../../tests/vectors/script_signature_words_417.json"
        ))
        .unwrap();
        let case = recording["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "undefined-hash-type-and-high-s")
            .unwrap();
        let unlock = from_hex(case["unlock"].as_str().unwrap()).unwrap();
        let sig = signature_read::by_default(&unlock[1..]).unwrap();
        let spend = SpendRun::new(SpendParams {
            source_txid: [0; 32],
            source_output_index: 0,
            source_satoshis: 1,
            locking_script: LockingScript::new(),
            transaction_version: 1,
            other_inputs: vec![],
            outputs: vec![],
            input_index: 0,
            unlocking_script: UnlockingScript::new(),
            input_sequence: u32::MAX,
            lock_time: 0,
            memory_limit: None,
            work_limit: None,
        });
        assert_eq!(
            spend.check_low_s(&sig).unwrap_err().message,
            "The signature must have a low S value."
        );
        assert_eq!(
            spend
                .check_signature_hash_type(sig.scope)
                .unwrap_err()
                .message,
            "The signature's hash type (0x44) has no defined base type."
        );
        assert_eq!(
            spend
                .check_default_signature_requirements(&sig)
                .unwrap_err()
                .message,
            "The signature format is invalid."
        );
    }

    /// The reference's default checks the fork ID after the hash type and
    /// before low S (Spend.ts:634-638 at `ts-stack@9bb8cd069`): on the same
    /// high-S signature, an undefined type without the bit is the hash
    /// type's refusal and a defined type without the bit the fork ID's.
    #[test]
    fn the_default_checks_forkid_after_the_hash_type_and_before_low_s_forkid_default() {
        let recording: serde_json::Value = crate::util::json::from_str(include_str!(
            "../../../tests/vectors/script_signature_words_417.json"
        ))
        .unwrap();
        let case = recording["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "undefined-hash-type-and-high-s")
            .unwrap();
        let unlock = from_hex(case["unlock"].as_str().unwrap()).unwrap();
        let spend = SpendRun::new(SpendParams {
            source_txid: [0; 32],
            source_output_index: 0,
            source_satoshis: 1,
            locking_script: LockingScript::new(),
            transaction_version: 1,
            other_inputs: vec![],
            outputs: vec![],
            input_index: 0,
            unlocking_script: UnlockingScript::new(),
            input_sequence: u32::MAX,
            lock_time: 0,
            memory_limit: None,
            work_limit: None,
        });
        let words = |scope: u32| {
            let mut sig = signature_read::by_default(&unlock[1..]).unwrap();
            assert!(!sig.low_s);
            sig.scope = scope;
            spend
                .check_default_signature_requirements(&sig)
                .unwrap_err()
                .message
        };
        assert_eq!(words(0x04), "The signature format is invalid.");
        assert_eq!(words(0x01), "The signature must use SIGHASH_FORKID.");
        assert_eq!(words(0x41), "The signature format is invalid.");
    }
}
