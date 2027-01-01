#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(header) = sources::install::asar::Header::read(&mut std::io::Cursor::new(data)) {
        let _names = header.past_end();
    }
});
