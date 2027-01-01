#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _load = record::netlog::load::load(data);
});
