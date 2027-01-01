#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(e) = sources::cache::blockfile::entry::parse(data) {
        drop(sources::cache::blockfile::entry::last_used(&e.inline_key));
    }
});
