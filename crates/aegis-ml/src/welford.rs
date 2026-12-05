use serde::{Deserialize, Serialize};

/// Online mean and variance.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Welford {
    count: u64,
    mean: f64,
    m2: f64,
}

impl Welford {
    pub fn update(&mut self, x: f64) {
        self.count += 1;
        let delta = x - self.mean;
        self.mean += delta / self.count as f64;
        self.m2 += delta * (x - self.mean);
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn mean(&self) -> f64 {
        self.mean
    }

    pub fn std_dev(&self) -> f64 {
        if self.count < 2 {
            0.0
        } else {
            (self.m2 / (self.count - 1) as f64).sqrt()
        }
    }

    /// Deviations above the mean. The floor on the deviation keeps a flat
    /// baseline from either blinding the detector or making it hair-triggered.
    pub fn z_above(&self, x: f64, floor: f64) -> f64 {
        if self.count < 2 {
            return 0.0;
        }
        ((x - self.mean) / self.std_dev().max(floor)).max(0.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_batch_statistics() {
        let mut w = Welford::default();
        [2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0]
            .iter()
            .for_each(|&x| w.update(x));
        assert!((w.mean() - 5.0).abs() < 1e-12);
        assert!((w.std_dev() - (32.0f64 / 7.0).sqrt()).abs() < 1e-12);
    }

    #[test]
    fn flat_baseline_still_detects_and_ignores_low_values() {
        let mut w = Welford::default();
        (0..100).for_each(|_| w.update(0.5));
        assert!(w.z_above(0.99, 0.05) > 5.0);
        assert_eq!(w.z_above(0.0, 0.05), 0.0);
    }
}
