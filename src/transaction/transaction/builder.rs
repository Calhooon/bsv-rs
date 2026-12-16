//! `Transaction`'s building doors: the inputs and outputs added, and the metadata.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use serde_json::Value;

use super::Transaction;
use crate::script::LockingScript;
use crate::transaction::{TransactionInput, TransactionOutput, Txid};
use crate::Result;

impl Transaction {
    /// Adds an input to the transaction.
    ///
    /// # Arguments
    ///
    /// * `input` - The input to add
    ///
    /// # Errors
    ///
    /// Returns an error if the input has neither a source TXID nor source transaction.
    pub fn add_input(&mut self, mut input: TransactionInput) -> Result<()> {
        if input.source_txid.is_none() && input.source_transaction.is_none() {
            return Err(crate::Error::TransactionError(
                "A reference to an input transaction is required. If the input transaction itself \
                 cannot be referenced, its TXID must still be provided."
                    .to_string(),
            ));
        }

        // Default sequence to final if not set
        if input.sequence == 0 {
            input.sequence = 0xFFFF_FFFF;
        }

        self.inputs_mut().push(input);
        Ok(())
    }

    /// Adds an output to the transaction.
    ///
    /// # Arguments
    ///
    /// * `output` - The output to add
    ///
    /// # Errors
    ///
    /// Returns an error if the output is missing required fields.
    pub fn add_output(&mut self, output: TransactionOutput) -> Result<()> {
        if !output.change && output.satoshis.is_none() {
            return Err(crate::Error::TransactionError(
                "Either satoshis must be defined or change must be set to true".to_string(),
            ));
        }

        self.outputs_mut().push(output);
        Ok(())
    }

    /// Adds a P2PKH output to the transaction.
    ///
    /// # Arguments
    ///
    /// * `address` - The P2PKH address (Base58Check encoded)
    /// * `satoshis` - Optional amount; if None, creates a change output
    ///
    /// # Errors
    ///
    /// `Error::InvalidBase58` or `Error::InvalidChecksum` when `address` is not
    /// Base58Check text or is too long to be a P2PKH address;
    /// `Error::TransactionError` for a version prefix other than one byte `0x00`
    /// or `0x6f`, or a payload that is not 20 bytes.
    pub fn add_p2pkh_output(&mut self, address: &str, satoshis: Option<u64>) -> Result<()> {
        use crate::primitives::encoding::from_base58_check_at_most;
        use crate::script::Script;

        // Decode the address to get the pubkey hash. A P2PKH address decodes to
        // a one-byte version, a 20-byte hash and a four-byte checksum; a longer
        // Base58 string cannot be one.
        let (version, pubkey_hash) = from_base58_check_at_most(address, 1, 1 + 20 + 4)?;

        // Verify it's a P2PKH address (version 0x00 for mainnet)
        if !matches!(version.as_slice(), [0x00 | 0x6f]) {
            return Err(crate::Error::TransactionError(format!(
                "Invalid P2PKH address version: {version:?}"
            )));
        }

        if pubkey_hash.len() != 20 {
            return Err(crate::Error::TransactionError(
                "Invalid pubkey hash length".to_string(),
            ));
        }

        // Build P2PKH locking script: OP_DUP OP_HASH160 <pubkeyhash> OP_EQUALVERIFY OP_CHECKSIG
        let mut script = Script::new();
        script
            .write_opcode(0x76) // OP_DUP
            .write_opcode(0xa9) // OP_HASH160
            .write_bin(&pubkey_hash)
            .write_opcode(0x88) // OP_EQUALVERIFY
            .write_opcode(0xac); // OP_CHECKSIG

        let locking_script = LockingScript::from_script(script);

        match satoshis {
            Some(sats) => self.add_output(TransactionOutput::new(sats, locking_script)),
            None => self.add_output(TransactionOutput::new_change(locking_script)),
        }
    }

    /// Adds an `OP_FALSE` `OP_RETURN` output with a single data payload.
    ///
    /// Creates a safe data carrier output (unspendable, prunable) with the given data.
    /// The output has 0 satoshis.
    ///
    /// # Arguments
    ///
    /// * `data` - The data to embed in the `OP_RETURN` output
    ///
    /// # Errors
    ///
    /// None: an `OP_RETURN` output has its amount, 0.
    pub fn add_op_return_output(&mut self, data: &[u8]) -> Result<()> {
        self.add_op_return_parts_output(&[data])
    }

    /// Adds an `OP_FALSE` `OP_RETURN` output with multiple data parts.
    ///
    /// Creates a safe data carrier output (unspendable, prunable) with multiple
    /// push-data segments. The output has 0 satoshis.
    ///
    /// # Arguments
    ///
    /// * `parts` - The data parts to embed in the `OP_RETURN` output
    ///
    /// # Errors
    ///
    /// None: an `OP_RETURN` output has its amount, 0.
    pub fn add_op_return_parts_output(&mut self, parts: &[&[u8]]) -> Result<()> {
        use crate::script::Script;

        let mut script = Script::new();
        script
            .write_opcode(0x00) // OP_FALSE
            .write_opcode(0x6a); // OP_RETURN
        for part in parts {
            script.write_bin(part);
        }

        let locking_script = LockingScript::from_script(script);
        self.add_output(TransactionOutput::new(0, locking_script))
    }

    /// Adds a hash puzzle output to the transaction.
    ///
    /// Creates a locking script that requires both knowledge of a secret preimage
    /// and a valid P2PKH signature to spend:
    /// `OP_HASH160 <HASH160(secret)> OP_EQUALVERIFY OP_DUP OP_HASH160 <pubkeyhash> OP_EQUALVERIFY OP_CHECKSIG`
    ///
    /// # Arguments
    ///
    /// * `secret` - The secret string whose HASH160 becomes the puzzle
    /// * `public_key_hash` - Hex-encoded 20-byte public key hash
    /// * `satoshis` - The amount to lock in the output
    ///
    /// # Errors
    ///
    /// `Error::InvalidHex` when `public_key_hash` is not hexadecimal;
    /// `Error::TransactionError` when it is not 20 bytes.
    pub fn add_hash_puzzle_output(
        &mut self,
        secret: &str,
        public_key_hash: &str,
        satoshis: u64,
    ) -> Result<()> {
        use crate::primitives::{from_hex as decode_hex, hash160};
        use crate::script::Script;

        let pubkey_hash_bytes = decode_hex(public_key_hash)?;
        if pubkey_hash_bytes.len() != 20 {
            return Err(crate::Error::TransactionError(
                "Invalid pubkey hash length, expected 20 bytes".to_string(),
            ));
        }

        let secret_hash = hash160(secret.as_bytes());

        let mut script = Script::new();
        script
            .write_opcode(0xa9) // OP_HASH160
            .write_bin(&secret_hash)
            .write_opcode(0x88) // OP_EQUALVERIFY
            .write_opcode(0x76) // OP_DUP
            .write_opcode(0xa9) // OP_HASH160
            .write_bin(&pubkey_hash_bytes)
            .write_opcode(0x88) // OP_EQUALVERIFY
            .write_opcode(0xac); // OP_CHECKSIG

        let locking_script = LockingScript::from_script(script);
        self.add_output(TransactionOutput::new(satoshis, locking_script))
    }

    /// Adds an input from a source transaction and output index, with an unlocking script template.
    ///
    /// This is a convenience wrapper that creates a `TransactionInput` with a full
    /// source transaction reference and assigns the given unlocking script template,
    /// matching the Go SDK's `AddInputFromTx` method.
    ///
    /// # Arguments
    ///
    /// * `source_tx` - The source transaction containing the output being spent
    /// * `vout` - The index of the output being spent in the source transaction
    /// * `template` - The unlocking script template for signing this input
    ///
    /// # Errors
    ///
    /// Returns an error if the input cannot be added (e.g., missing source data).
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use bsv_rs::transaction::Transaction;
    /// use bsv_rs::script::templates::P2PKH;
    ///
    /// let source_tx = Transaction::from_hex("...")?;
    /// let mut tx = Transaction::new();
    /// tx.add_input_from_tx(source_tx, 0, P2PKH::new().unlock(&private_key, None, None, None)?)?;
    /// ```
    pub fn add_input_from_tx(
        &mut self,
        source_tx: Transaction,
        vout: u32,
        template: crate::script::ScriptTemplateUnlock,
    ) -> Result<()> {
        let mut input = TransactionInput::with_source_transaction(source_tx, vout);
        input.set_unlocking_script_template(template);
        self.add_input(input)
    }

    /// Adds an input from a previous TXID, output index, locking script, and satoshis,
    /// with an unlocking script template.
    ///
    /// This is a convenience wrapper that creates a `TransactionInput` holding the
    /// spent output (the given locking script and satoshis) aside in
    /// [`TransactionInput::source_output`]. This allows signing to work without having
    /// the full source transaction available, matching the Go SDK's `AddInputFrom`
    /// method, which keeps the spent output on the input (`SetSourceTxOutput`).
    ///
    /// # Arguments
    ///
    /// * `prev_txid` - The TXID of the previous transaction, a [`Txid`] since
    ///   #843 (its hex text until then, parsed here): a caller with text writes
    ///   `Txid::from_hex(text)?`, which refuses any text that is not 64 hex
    ///   digits in its own words
    /// * `vout` - The index of the output being spent
    /// * `prev_locking_script` - The locking script of the output being spent
    /// * `satoshis` - The satoshi value of the output being spent
    /// * `template` - The unlocking script template for signing this input
    ///
    /// # Errors
    ///
    /// Returns `add_input`'s error. A text that names no txid is refused where
    /// the caller parses it, by [`Txid::from_hex`], since #843.
    ///
    /// # Example
    ///
    /// ```
    /// use bsv_rs::primitives::PrivateKey;
    /// use bsv_rs::script::templates::P2PKH;
    /// use bsv_rs::script::{LockingScript, SignOutputs};
    /// use bsv_rs::transaction::{Transaction, Txid};
    ///
    /// let key = PrivateKey::from_hex(&"01".repeat(32))?;
    /// let mut tx = Transaction::new();
    /// tx.add_input_from(
    ///     Txid::from_hex(&"ab".repeat(32))?,
    ///     0,
    ///     &LockingScript::from_hex("51")?,
    ///     100_000,
    ///     P2PKH::unlock(&key, SignOutputs::All, false),
    /// )?;
    /// assert_eq!(tx.inputs()[0].source_txid, Some(Txid::from_hex(&"ab".repeat(32))?));
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    ///
    /// A text is no `Txid`:
    ///
    /// ```compile_fail,E0308
    /// use bsv_rs::primitives::PrivateKey;
    /// use bsv_rs::script::templates::P2PKH;
    /// use bsv_rs::script::{LockingScript, SignOutputs};
    /// use bsv_rs::transaction::Transaction;
    ///
    /// let key = PrivateKey::from_hex(&"01".repeat(32)).unwrap();
    /// let mut tx = Transaction::new();
    /// tx.add_input_from(
    ///     &"ab".repeat(32),
    ///     0,
    ///     &LockingScript::new(),
    ///     1,
    ///     P2PKH::unlock(&key, SignOutputs::All, false),
    /// );
    /// ```
    pub fn add_input_from(
        &mut self,
        prev_txid: Txid,
        vout: u32,
        prev_locking_script: &LockingScript,
        satoshis: u64,
        template: crate::script::ScriptTemplateUnlock,
    ) -> Result<()> {
        // Hold the one spent output aside, as the Go SDK does, rather than
        // building a stand-in source transaction to carry it.
        let mut input = TransactionInput::new(prev_txid, vout);
        input.set_source_output(TransactionOutput::new(
            satoshis,
            prev_locking_script.clone(),
        ));
        input.set_unlocking_script_template(template);
        self.add_input(input)
    }

    /// Adds inputs from a slice of UTXOs.
    ///
    /// For each UTXO, creates a `TransactionInput` holding the spent output (the UTXO's
    /// locking script and satoshis) aside in [`TransactionInput::source_output`].
    /// The unlocking script template is **not** set; the caller must set templates on
    /// the inputs separately or provide them during signing.
    ///
    /// This matches the Go SDK's `AddInputsFromUTXOs` method.
    ///
    /// # Arguments
    ///
    /// * `utxos` - The UTXOs to add as inputs; each [`Utxo`](crate::transaction::Utxo)'s txid
    ///   a [`Txid`] since #843, parsed where the caller holds the text
    ///
    /// # Errors
    ///
    /// Returns `add_input`'s error for the first input it refuses.
    ///
    /// # Example
    ///
    /// ```
    /// use bsv_rs::script::LockingScript;
    /// use bsv_rs::transaction::{Transaction, Txid, Utxo};
    ///
    /// let utxos = vec![Utxo {
    ///     txid: Txid::from_hex(&"cd".repeat(32))?,
    ///     vout: 0,
    ///     satoshis: 100_000,
    ///     locking_script: LockingScript::from_hex("51")?,
    /// }];
    /// let mut tx = Transaction::new();
    /// tx.add_inputs_from_utxos(&utxos)?;
    /// assert_eq!(tx.inputs()[0].source_txid, Some(utxos[0].txid));
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    pub fn add_inputs_from_utxos(&mut self, utxos: &[super::input::Utxo]) -> Result<()> {
        for utxo in utxos {
            // Hold the one spent output aside, as the Go SDK does, rather than
            // building a stand-in source transaction to carry it.
            let mut input = TransactionInput::new(utxo.txid, utxo.vout);
            input.set_source_output(TransactionOutput::new(
                utxo.satoshis,
                utxo.locking_script.clone(),
            ));
            self.add_input(input)?;
        }
        Ok(())
    }

    /// Updates the transaction metadata.
    ///
    /// # Arguments
    ///
    /// * `key` - The metadata key
    /// * `value` - The metadata value
    pub fn update_metadata(&mut self, key: &str, value: Value) {
        self.metadata.insert(key.to_string(), value);
    }
}
