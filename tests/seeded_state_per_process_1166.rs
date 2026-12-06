//! #1166: the per-process key is drawn, so two processes key their hashers
//! apart. The test runs its own binary twice as a child (an environment
//! variable marks the child) and compares one hash from each; a constant key
//! fails it. It spawns its own binary, as every runner of the test matrix can;
//! no network, no file.
#![cfg(feature = "primitives")]
#![allow(clippy::expect_used)] // A child that does not answer is a test failure.

use std::hash::BuildHasher;
use std::process::Command;

const CHILD: &str = "BSV_RS_SEEDED_STATE_CHILD_1166";

fn child_hash() -> String {
    let out = Command::new(std::env::current_exe().expect("the test binary"))
        .env(CHILD, "1")
        .args(["--exact", "two_processes_draw_two_keys_1166", "--nocapture"])
        .output()
        .expect("the child runs");
    String::from_utf8(out.stdout)
        .expect("utf-8")
        .lines()
        .find(|l| l.starts_with("SEEDED "))
        .expect("the child prints its hash")
        .to_string()
}

#[test]
fn two_processes_draw_two_keys_1166() {
    if std::env::var_os(CHILD).is_some() {
        println!("SEEDED {}", bsv_rs::SeededState::default().hash_one("x"));
        return;
    }
    // Two draws of 128 bits each: equal only by a constant key.
    assert_ne!(child_hash(), child_hash(), "two processes drew one key");
}
