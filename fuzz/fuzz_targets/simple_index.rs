#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    drop(sources::cache::simple::index::parse(data));
});
