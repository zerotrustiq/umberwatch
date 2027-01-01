//! Entropy hint (FR-5): Shannon entropy over a byte histogram, skipping known compressed types.

/// Bits per byte above which a file is "encrypted-looking" (tech spec §5.4, ASSUMED; tune on real bundles).
pub const THRESHOLD: f64 = 7.9;
/// Smaller files are never flagged (ASSUMED 4 KiB): a few bytes always look random.
pub const MIN_SIZE: u64 = 4096;
/// The FR-5 wording. Never "encrypted".
pub const LABEL: &str = "encrypted-looking (high entropy, hint only)";

/// Magic bytes of compressed or already-packed types, which are high entropy by design.
const COMPRESSED: [&[u8]; 12] = [
    b"\x1f\x8b",           // gzip
    b"PK\x03\x04",         // zip, jar, docx, nupkg
    b"\x28\xb5\x2f\xfd",   // zstd
    b"\xfd7zXZ\x00",       // xz
    b"BZh",                // bzip2
    b"7z\xbc\xaf\x27\x1c", // 7z
    b"\x89PNG",            // png
    b"\xff\xd8\xff",       // jpeg
    b"GIF8",               // gif
    b"wOF2",               // woff2
    b"wOFF",               // woff
    b"OggS",               // ogg
];

pub fn compressed(head: &[u8]) -> bool {
    COMPRESSED.iter().any(|m| head.starts_with(m))
        || (head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WEBP"))
}

pub fn shannon(hist: &[u64; 256]) -> f64 {
    let total: u64 = hist.iter().sum();
    if total == 0 {
        return 0.0;
    }
    let total = total as f64;
    hist.iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = n as f64 / total;
            -p * p.log2()
        })
        .sum()
}

/// The hint for a whole file: large enough, not a compressed type, and above the threshold.
pub fn hint(size: u64, head: &[u8], hist: &[u64; 256]) -> bool {
    size >= MIN_SIZE && !compressed(head) && shannon(hist) > THRESHOLD
}
