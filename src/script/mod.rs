//! # BSV Script
//!
//! Bitcoin Script construction, parsing, execution, validation, and templates.
//!
//! This module provides:
//! - Opcode constants (`op` module)
//! - Script chunks (`ScriptChunk`)
//! - Script parsing and serialization (`Script`)
//! - Locking and unlocking script types (`LockingScript`, `UnlockingScript`)
//! - Script number encoding (`script_num` module)
//! - Script evaluation errors (`evaluation_error` module)
//! - Spend validation (`Spend`)
//! - Verification flag words: the node's block and standard words (`flags` module)
//! - Script templates (`template` module, `templates` module)
//!
//! # Example: Building Scripts
//!
//! ```rust
//! use bsv_rs::script::{Script, LockingScript, op};
//!
//! // Create a P2PKH locking script from ASM
//! let script = Script::from_asm("OP_DUP OP_HASH160 0000000000000000000000000000000000000000 OP_EQUALVERIFY OP_CHECKSIG").unwrap();
//!
//! // Build a script programmatically
//! let mut script = Script::new();
//! script
//!     .write_opcode(op::OP_DUP)
//!     .write_opcode(op::OP_HASH160)
//!     .write_bin(&[0u8; 20])
//!     .write_opcode(op::OP_EQUALVERIFY)
//!     .write_opcode(op::OP_CHECKSIG);
//!
//! // Serialize to hex
//! let hex = script.to_hex();
//!
//! // Convert to a locking script
//! let locking = LockingScript::from_script(script);
//! assert!(locking.is_locking_script());
//! ```
//!
//! # Example: Using Templates
//!
//! ```rust,ignore
//! use bsv_rs::script::templates::P2PKH;
//! use bsv_rs::script::template::{ScriptTemplate, SignOutputs};
//! use bsv_rs::primitives::ec::PrivateKey;
//!
//! let private_key = PrivateKey::random();
//! let pubkey_hash = private_key.public_key().hash160();
//!
//! // Create locking script
//! let template = P2PKH::new();
//! let locking = template.lock(&pubkey_hash)?;
//!
//! // Or from an address
//! let locking = P2PKH::lock_from_address("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")?;
//! ```
// A sign or wrap conversion in the script module says the range it expects: a
// checked conversion, or an allowance whose reason states the range (#1366).
// The unit tests' own casts (`cfg(test)`) are outside the denial.
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
        clippy::cast_precision_loss
    )
)]

pub mod address;
pub mod bip276;
pub mod chunk;
pub(crate) mod chunk_budget;
// The in-place instruction cursor (#601): the one walk over a script's bytes.
// The chunk parse stands on it since step 6, so it is compiled in every build;
// the interpreter's `Bytes` program reads it behind the unstable
// `a8-read-in-place` feature. `push_bounds`' tests hold this line.
pub(crate) mod cursor;
// The cursor's walk for this repository's fuzz crate alone (`fuzz_script_cursor`):
// no part of the API, built only with `internal-test-doors` beside the flag.
#[cfg(all(feature = "a8-read-in-place", feature = "internal-test-doors"))]
#[doc(hidden)]
pub use cursor::{
    push_only_for_test as cursor_push_only_for_test, walk_for_test as cursor_walk_for_test,
    StepForTest as CursorStepForTest,
};
// The selector primitive's door for this repository's fuzz crate alone
// (`fuzz_script_into_source_bytes`, #601 step 2): no part of the API, built only
// with `internal-test-doors` beside the flag.
#[cfg(all(feature = "a8-read-in-place", feature = "internal-test-doors"))]
#[doc(hidden)]
pub use script::source_bytes_of_binary_for_test;
// The interpreter's Bytes/Chunks differential door (#601 step 3): no part of
// the API, built only with `internal-test-doors` beside the flag.
#[cfg(all(feature = "a8-read-in-place", feature = "internal-test-doors"))]
#[doc(hidden)]
pub use spend::{read_in_place_agree_for_test, read_in_place_run_for_test};
// The differential door of the number engine (#514), its answers plain
// readings the caller holds to its oracle: no part of the API, built only
// with `internal-test-doors`.
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
pub use spend::{number_engine_run_for_test, NumberReadingsForTest, NumberRunForTest};
pub mod evaluation_error;
pub mod flags;
#[cfg(feature = "block")]
mod input_flags;
pub mod locking_script;
#[cfg(feature = "block")]
mod not_judged;
pub mod op;
// Compiled under `transaction`, every caller's feature: a slice without it would carry
// dead code (`ci.yml`'s clippy on each slice alone).
#[cfg(feature = "transaction")]
pub(crate) mod p2sh_redeem;
mod push_bounds;
#[allow(
    clippy::module_inception,
    reason = "`script::script::Script` is a public path"
)]
pub mod script;
#[cfg(test)]
mod script_length_603_tests;
pub mod script_num;
pub mod spend;
pub mod template;
mod template_push;
pub mod templates;
pub mod unlocking_script;

// Re-exports for convenience
pub use address::Address;
pub use bip276::*;
pub use chunk::ScriptChunk;
pub use evaluation_error::{
    ExecutionContext, ScriptEvaluationError, ScriptResource, ScriptResourceLimit,
};
pub use flags::{ProtocolEra, ScriptFlags, ScriptFlagsError};
#[cfg(feature = "block")]
pub use input_flags::{input_script_flags, Word};
pub use locking_script::LockingScript;
#[cfg(feature = "block")]
pub use not_judged::NotJudgedCause;
pub use script::Script;
pub use script_num::ScriptNum;
pub use spend::{Spend, SpendParams, TxSpendParams, LEGACY_DEFAULT_MEMORY_LIMIT};
pub use template::{
    chronicle_unlocking_script_code, ScriptTemplate, ScriptTemplateUnlock, SignOutputs,
    SigningContext,
};
pub use unlocking_script::UnlockingScript;

/// The interpreter's and the signer's types gained `Sync` with #843d1 (their
/// `Script`s were `RefCell`s until then); held here, so a `RefCell` added under
/// one fails every build, wasm32 included (#843d1's fold).
const _: () = {
    const fn shareable<T: Send + Sync>() {}
    shareable::<Spend>();
    shareable::<SpendParams>();
    shareable::<TxSpendParams>();
    shareable::<SigningContext<'static>>();
};
