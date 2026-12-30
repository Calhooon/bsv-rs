//! The flag word applied to a spend and the switches it derives, with the
//! setters that override a derived rule.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::flags::{Gates, ScriptFlags};

#[cfg(doc)]
use super::Spend;
use super::SpendRun;

impl SpendRun<'_> {
    /// [`Spend::set_require_minimal`].
    pub(crate) fn set_require_minimal(&mut self, require: bool) {
        self.require_minimal = require;
    }

    /// [`Spend::set_require_push_only`].
    pub(crate) fn set_require_push_only(&mut self, require: bool) {
        self.require_push_only = require;
    }

    /// [`Spend::set_flags`].
    pub(crate) fn set_flags(&mut self, flags: ScriptFlags) {
        let Gates {
            push_only,
            minimal,
            low_s,
            clean_stack,
            null_dummy,
            null_fail,
            minimal_if,
            discourage_upgradable_nops,
            compressed_pubkey,
            utxo_after_chronicle,
        } = flags.gates(self.transaction_version);
        self.require_push_only = push_only;
        self.require_minimal = minimal;
        self.require_low_s = low_s;
        self.require_clean_stack = clean_stack;
        self.require_null_dummy = null_dummy;
        self.require_null_fail = null_fail;
        self.require_minimal_if = minimal_if;
        self.discourage_upgradable_nops = discourage_upgradable_nops;
        self.require_compressed_pubkey = compressed_pubkey;
        self.utxo_after_chronicle = utxo_after_chronicle;
        self.chronicle_opcodes = utxo_after_chronicle;
        // A coin from before Genesis, its opcodes not yet counted.
        self.pre_genesis = (!flags.contains(ScriptFlags::UTXO_AFTER_GENESIS)).then_some(0);
        self.utxo_after_genesis = flags.contains(ScriptFlags::UTXO_AFTER_GENESIS);
        self.flags = Some(flags);
    }

    /// [`Spend::set_utxo_after_chronicle`].
    pub(crate) fn set_utxo_after_chronicle(&mut self, after: bool) {
        self.utxo_after_chronicle = after;
        self.chronicle_opcodes = after;
    }

    /// The spent coin's era for the Genesis-gated conditional rule: `false`
    /// allows any number of `OP_ELSE` for one `OP_IF`, as a coin created
    /// before Genesis is judged (`interpreter.cpp:827-830` gated on
    /// `utxo_after_genesis`, `:411`).
    #[cfg_attr(
        not(feature = "transaction"),
        allow(dead_code, reason = "used with `transaction` alone")
    )]
    pub(crate) fn set_utxo_after_genesis(&mut self, after: bool) {
        self.utxo_after_genesis = after;
    }

    /// [`Spend::flags`].
    pub(crate) fn flags(&self) -> Option<ScriptFlags> {
        self.flags
    }
}
