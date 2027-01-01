#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _version = sources::discover::windows::product_version(data);
});
