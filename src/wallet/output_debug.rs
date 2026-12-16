//! The six output records that carry `custom_instructions` write their
//! `Debug` by hand (#1671): every field as the derive printed it, in its
//! order, save `custom_instructions`, printed through
//! `crate::util::debug_redact::OptBytes` as `None` or `Some(<N bytes>)`.
//! What an application stores beside an output so that it can spend it later
//! can hold a spending secret (the preimage of a hash lock), so a `{:?}` in a
//! log line writes its length and nothing of it. `tests/secret_debug_content_1671.rs`
//! pins each; `tests/arch_secret_debug.rs` refuses a `custom_instructions`
//! printed whole, derived or by hand.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;

use super::types::{BasketInsertion, CreateActionOutput, WalletActionOutput, WalletOutput};
use super::validation::{CreateActionOutputRaw, ValidCreateActionOutput};
use crate::util::debug_redact::OptBytes;

/// The `Debug` of a record that carries `custom_instructions`, written once:
/// the type's name, the fields before it, the instructions through
/// `OptBytes`, then the fields after it, each in the record's order.
macro_rules! output_debug {
    ($name:ident: [$($before:ident),*] [$($after:ident),*]) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name))
                    $(.field(stringify!($before), &self.$before))*
                    .field("custom_instructions", &OptBytes(&self.custom_instructions))
                    $(.field(stringify!($after), &self.$after))*
                    .finish()
            }
        }
    };
}

output_debug!(CreateActionOutput: [locking_script, satoshis, output_description, basket] [tags]);
output_debug!(CreateActionOutputRaw: [locking_script, satoshis, output_description, basket] [tags]);
output_debug!(ValidCreateActionOutput: [locking_script, satoshis, output_description, basket] [tags]);
output_debug!(WalletActionOutput: [satoshis, locking_script, spendable] [tags, output_index, output_description, basket]);
output_debug!(WalletOutput: [satoshis, locking_script, spendable] [tags, outpoint, labels]);
output_debug!(BasketInsertion: [basket] [tags]);
