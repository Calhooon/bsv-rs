#![no_main]
//! The selector primitive `Script::into_source_bytes` (#601 step 2, behind the
//! unstable `a8-read-in-place` feature) on any bytes: a `from_binary` script
//! yields its exact source bytes, moved out (their parse is the chunk path's by
//! construction, since they are the bytes given). Never panics.
use bsv_rs::script::source_bytes_of_binary_for_test;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some(source) = source_bytes_of_binary_for_test(data) else {
        panic!("a from_binary script must yield its source bytes");
    };
    assert_eq!(source, data);
});
