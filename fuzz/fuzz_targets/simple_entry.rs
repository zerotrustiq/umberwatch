#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(entry) = sources::cache::simple::entry::parse(data) {
        drop(sources::cache::response_info::decode(entry.stream0));
    }
});
