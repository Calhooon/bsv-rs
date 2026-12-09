//! The quick start of the README: a key, its address and locking script, a signature checked.
//! The default feature set, no network.
//!
//! Run with `cargo run --example quickstart`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: example code: a failed unwrap is the example failing
use bsv_rs::primitives::{sha256, PrivateKey};
use bsv_rs::script::templates::P2PKH;

fn main() {
    let key = PrivateKey::random();
    let address = key.public_key().to_address();
    let lock = P2PKH::lock_from_address(&address).unwrap();
    let digest = sha256(b"Hello, BSV!");
    let signature = key.sign(&digest).unwrap();
    assert!(key.public_key().verify(&digest, &signature));
    println!("{address} is locked by {}", lock.to_asm());
}
