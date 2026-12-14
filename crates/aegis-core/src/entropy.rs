//! Content checks on written files: entropy at several offsets, and whether
//! the bytes still match the format the file name claims.

use std::path::Path;

/// Bytes read per sample.
pub const SAMPLE_CHUNK: usize = 8 * 1024;
/// Most samples taken from one file, so at most 64 KiB is read per write.
pub const SAMPLE_COUNT: usize = 8;

/// Empirical Shannon entropy in bits per byte, from 0.0 to 8.0.
pub fn shannon(buffer: &[u8]) -> f32 {
    if buffer.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in buffer {
        counts[b as usize] += 1;
    }
    let len = buffer.len() as f32;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f32 / len;
            -p * p.log2()
        })
        .sum()
}

/// Where to read samples in a file of `len` bytes: the start, the end and
/// evenly spaced points between. Intermittent encryption leaves the start of
/// a file readable and scrambles blocks further in, so the first bytes alone
/// are not enough.
pub fn sample_offsets(len: u64) -> Vec<u64> {
    let chunk = SAMPLE_CHUNK as u64;
    if len <= chunk {
        return vec![0];
    }
    let count = len.div_ceil(chunk).min(SAMPLE_COUNT as u64);
    let last = len - chunk;
    (0..count).map(|i| last * i / (count - 1)).collect()
}

/// What the samples of one written file show.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ContentSample {
    /// Highest entropy among the samples.
    pub entropy: f32,
    pub magic_mismatch: bool,
}

/// `samples[0]` must be the start of the file.
pub fn assess(path: &Path, samples: &[&[u8]]) -> ContentSample {
    // A sample shorter than this says little about entropy unless it is the
    // whole file.
    const MIN: usize = 512;
    let mut entropy = 0.0f32;
    for (i, s) in samples.iter().enumerate() {
        if i == 0 || s.len() >= MIN {
            entropy = entropy.max(shannon(s));
        }
    }
    let head = samples.first().copied().unwrap_or_default();
    ContentSample {
        entropy,
        magic_mismatch: magic_mismatch(path, head),
    }
}

fn extension(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
}

const ZIP: &[&[u8]] = &[b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"];
const OLE: &[&[u8]] = &[b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"];

/// Formats whose files always begin with a fixed signature.
fn signatures(ext: &str) -> Option<&'static [&'static [u8]]> {
    Some(match ext {
        "pdf" => &[b"%PDF"],
        "png" => &[b"\x89PNG\r\n\x1a\n"],
        "jpg" | "jpeg" => &[b"\xFF\xD8\xFF"],
        "gif" => &[b"GIF87a", b"GIF89a"],
        "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "jar" | "apk" | "epub" => ZIP,
        "doc" | "xls" | "ppt" | "msg" => OLE,
        "gz" | "tgz" => &[b"\x1F\x8B"],
        "bz2" => &[b"BZh"],
        "xz" => &[b"\xFD7zXZ\x00"],
        "zst" => &[b"\x28\xB5\x2F\xFD"],
        "7z" => &[b"7z\xBC\xAF\x27\x1C"],
        "sqlite" | "sqlite3" => &[b"SQLite format 3\x00"],
        "rar" => &[b"Rar!\x1A\x07"],
        _ => return None,
    })
}

const TEXT: &[&str] = &[
    "txt", "md", "csv", "tsv", "json", "xml", "html", "htm", "yaml", "yml", "toml", "ini", "conf",
    "log", "rs", "py", "c", "h", "cpp", "js", "ts", "tsx", "go", "java", "sh", "sql", "css", "svg",
    "rtf", "tex",
];

/// Encrypted bytes are almost never valid UTF-8 and contain many control
/// characters; real text has neither problem.
fn looks_like_text(head: &[u8]) -> bool {
    let head = &head[..head.len().min(4096)];
    if head.starts_with(b"\xFF\xFE") || head.starts_with(b"\xFE\xFF") {
        return true; // UTF-16 with a byte order mark.
    }
    let valid = match std::str::from_utf8(head) {
        Ok(_) => true,
        // A multi-byte character cut off by the sample boundary is fine.
        Err(e) => e.error_len().is_none(),
    };
    if valid {
        return true;
    }
    let control = head
        .iter()
        .filter(|&&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C)) || b == 0x7F)
        .count();
    control * 20 < head.len()
}

/// True when the name claims a known format that the first bytes contradict.
/// Unknown extensions and empty files never count.
pub fn magic_mismatch(path: &Path, head: &[u8]) -> bool {
    let Some(ext) = extension(path) else {
        return false;
    };
    if head.len() < 8 {
        return false;
    }
    if let Some(sigs) = signatures(&ext) {
        return !sigs.iter().any(|s| head.starts_with(s));
    }
    match ext.as_str() {
        "mp4" | "m4a" | "mov" | "heic" => head.get(4..8) != Some(b"ftyp"),
        "webp" => !(head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WEBP")),
        "mp3" => !(head.starts_with(b"ID3") || (head[0] == 0xFF && head[1] & 0xE0 == 0xE0)),
        e if TEXT.contains(&e) => !looks_like_text(head),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(n: usize, seed: u64) -> Vec<u8> {
        // xorshift: deterministic bytes that look encrypted.
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn extremes() {
        assert_eq!(shannon(&[]), 0.0);
        assert_eq!(shannon(&[7; 1024]), 0.0);
        let all: Vec<u8> = (0..=255).cycle().take(4096).collect();
        assert!((shannon(&all) - 8.0).abs() < 1e-4);
    }

    #[test]
    fn offsets_cover_start_and_end() {
        assert_eq!(sample_offsets(100), vec![0]);
        let chunk = SAMPLE_CHUNK as u64;
        assert_eq!(sample_offsets(chunk * 2), vec![0, chunk]);
        let big = sample_offsets(10_000_000);
        assert_eq!(big.len(), SAMPLE_COUNT);
        assert_eq!(big[0], 0);
        assert_eq!(*big.last().unwrap(), 10_000_000 - chunk);
        assert!(big.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn intermittent_encryption_is_seen_past_a_readable_start() {
        // Readable text at the start, an encrypted block in the middle: the
        // version 0.1.0 check read only the start and saw ordinary text.
        let text = b"quarterly figures and notes ".repeat(300);
        let encrypted = random(SAMPLE_CHUNK, 9);
        let sample = assess(Path::new("report.txt"), &[&text, &encrypted, &text]);
        assert!(shannon(&text) < 5.0);
        assert!(sample.entropy > 7.5, "{}", sample.entropy);
        assert!(!sample.magic_mismatch);
    }

    #[test]
    fn signatures_catch_encryption_that_keeps_the_name() {
        let noise = random(4096, 3);
        for name in [
            "a.pdf", "a.docx", "a.png", "a.jpg", "a.xls", "a.txt", "a.csv", "a.mp4",
        ] {
            assert!(magic_mismatch(Path::new(name), &noise), "{name}");
        }
        let mut docx = b"PK\x03\x04".to_vec();
        docx.extend(random(4096, 4));
        assert!(!magic_mismatch(Path::new("a.docx"), &docx));
        assert!(!magic_mismatch(Path::new("a.pdf"), b"%PDF-1.7\n%..."));
        assert!(!magic_mismatch(
            Path::new("notes.txt"),
            "Grüße, café ".repeat(50).as_bytes()
        ));
        assert!(
            !magic_mismatch(Path::new("a.locked"), &noise),
            "unknown extensions never count"
        );
        assert!(
            !magic_mismatch(Path::new("a.pdf"), b"%P"),
            "too short to judge"
        );
    }

    #[test]
    fn legacy_text_encodings_are_still_text() {
        let latin1: Vec<u8> = b"caf\xe9 cr\xe8me br\xfbl\xe9e ".repeat(100);
        assert!(!magic_mismatch(Path::new("menu.txt"), &latin1));
    }
}
