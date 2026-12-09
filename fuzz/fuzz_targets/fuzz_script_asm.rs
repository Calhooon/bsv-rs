//! The ASM text reader, `Script::from_asm`, on any text: it never panics, and
//! the ASM `to_asm` writes for a script it read is read again without a panic.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|s: &str| {
    if let Ok(script) = bsv_rs::script::Script::from_asm(s) {
        let _ = bsv_rs::script::Script::from_asm(&script.to_asm());
    }
});
