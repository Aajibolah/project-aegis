/// Bytes sampled from the start of a file when estimating entropy.
pub const ENTROPY_SAMPLE: usize = 64 * 1024;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extremes() {
        assert_eq!(shannon(&[]), 0.0);
        assert_eq!(shannon(&[7; 1024]), 0.0);
        let all: Vec<u8> = (0..=255).cycle().take(4096).collect();
        assert!((shannon(&all) - 8.0).abs() < 1e-4);
    }
}
