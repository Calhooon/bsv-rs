//! The `messages` module's doors (`send_rule`'s header has the rule).

use super::{send, Values};
use crate::messages::sign_with_wallet;
use crate::wallet::WalletInterface;

// src/messages/signed_wallet.rs
fn signed_message_with_wallet<V: Values, W: WalletInterface + ?Sized>(v: &V) {
    let wallet = v.any::<&W>();
    send(sign_with_wallet(v.any(), wallet, v.any(), v.any()));
}
