#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    drop(sources::cache::key::parse(&String::from_utf8_lossy(data)));
});
