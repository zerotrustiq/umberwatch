#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let word = |i: usize| {
        data.get(i * 4..i * 4 + 4)
            .and_then(|b| b.try_into().ok())
            .map_or(0, u32::from_le_bytes)
    };
    let len = u64::from(word(3)) << 8;
    drop(sources::cache::blockfile::addr::span(
        word(0),
        word(1),
        word(2),
        len,
    ));
});
