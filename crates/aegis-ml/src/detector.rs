use aegis_core::{FeatureVector, Model, Rules, DIMS};
use rand::{rngs::StdRng, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::{hst::Forest, welford::Welford};

const TREES: usize = 25;
const DEPTH: u32 = 8;
const WINDOW: u32 = 250;
/// Smallest deviation assumed for feature values and for log mass.
const VALUE_FLOOR: f64 = 0.08;
const MASS_FLOOR: f64 = 0.5;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Scores {
    pub trees: f64,
    pub variance: f64,
    /// Highest of the two, capped below containment when nothing risky is seen.
    pub composite: f64,
    pub warming_up: bool,
}

/// Maps a number of standard deviations onto the policy score scale.
fn z_to_score(z: f64) -> f64 {
    const POINTS: [(f64, f64); 6] = [
        (0.0, 0.0),
        (2.0, 0.2),
        (3.0, 0.5),
        (4.5, 0.75),
        (6.0, 0.9),
        (8.0, 1.0),
    ];
    for w in POINTS.windows(2) {
        let ((z0, s0), (z1, s1)) = (w[0], w[1]);
        if z <= z1 {
            return s0 + (z.max(z0) - z0) / (z1 - z0) * (s1 - s0);
        }
    }
    1.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ModelState {
    forest: Forest,
    mass: Welford,
    values: [Welford; DIMS],
    learned: u64,
}

impl ModelState {
    fn new(seed: u64) -> Self {
        Self {
            forest: Forest::new(TREES, DEPTH, DIMS, WINDOW, &mut StdRng::seed_from_u64(seed)),
            mass: Welford::default(),
            values: Default::default(),
            learned: 0,
        }
    }

    fn scores(&self, x: &[f64; DIMS]) -> (f64, f64) {
        let trees = match self.forest.log_mass(x) {
            // Low mass is anomalous, so the sign is flipped.
            Some(m) if self.mass.count() >= 2 => {
                z_to_score((self.mass.mean() - m).max(0.0) / self.mass.std_dev().max(MASS_FLOOR))
            }
            _ => 0.0,
        };
        let z = self
            .values
            .iter()
            .zip(x)
            .map(|(w, &v)| w.z_above(v, VALUE_FLOOR))
            .fold(0.0, f64::max);
        (trees, z_to_score(z))
    }

    fn learn(&mut self, x: &[f64; DIMS]) {
        if let Some(m) = self.forest.log_mass(x) {
            self.mass.update(m);
        }
        self.forest.learn(x);
        for (w, &v) in self.values.iter_mut().zip(x) {
            w.update(v);
        }
        self.learned += 1;
    }
}

/// Learned baseline for file and network behaviour.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detector {
    filesystem: ModelState,
    network: ModelState,
}

impl Detector {
    pub fn new(seed: u64) -> Self {
        Self {
            filesystem: ModelState::new(seed),
            network: ModelState::new(seed.wrapping_add(1)),
        }
    }

    fn state(&self, model: Model) -> &ModelState {
        match model {
            Model::Filesystem => &self.filesystem,
            Model::Network => &self.network,
        }
    }

    pub fn learned(&self, model: Model) -> u64 {
        self.state(model).learned
    }

    /// Scores a vector and, if it looks benign, adds it to the baseline.
    pub fn evaluate(&mut self, vector: &FeatureVector, rules: &Rules) -> Scores {
        let warmup = rules.warmup_events.max(u64::from(WINDOW) * 2);
        let state = match vector.model {
            Model::Filesystem => &mut self.filesystem,
            Model::Network => &mut self.network,
        };
        if state.learned < warmup {
            // Activity with a concrete risk indicator is never learned, so an
            // attack already running at install time does not become normal.
            if !vector.risky {
                state.learn(&vector.values);
            }
            return Scores {
                trees: 0.0,
                variance: 0.0,
                composite: 0.0,
                warming_up: true,
            };
        }
        let (trees, variance) = state.scores(&vector.values);
        let mut composite = trees.max(variance);
        if !vector.risky {
            // Merely unusual behaviour is watched, never contained.
            composite = composite.min(rules.tier1_at - 0.01);
        }
        if composite < rules.benign_below {
            state.learn(&vector.values);
        }
        Scores {
            trees,
            variance,
            composite,
            warming_up: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;

    fn fs(values: [f64; DIMS], risky: bool) -> FeatureVector {
        FeatureVector {
            model: Model::Filesystem,
            values,
            risky,
        }
    }

    fn benign(rng: &mut StdRng) -> FeatureVector {
        fs(
            [
                0.55 + rng.gen::<f64>() * 0.15,
                rng.gen::<f64>() * 0.3,
                rng.gen::<f64>() * 0.05,
                rng.gen::<f64>() * 0.05,
            ],
            false,
        )
    }

    fn trained(seed: u64) -> (Detector, StdRng, Rules) {
        let rules = Rules::default();
        let mut rng = StdRng::seed_from_u64(seed);
        let mut d = Detector::new(seed);
        for _ in 0..3000 {
            d.evaluate(&benign(&mut rng), &rules);
        }
        (d, rng, rules)
    }

    #[test]
    fn z_mapping_is_monotonic() {
        let s: Vec<f64> = (0..100).map(|i| z_to_score(i as f64 / 10.0)).collect();
        assert!(s.windows(2).all(|w| w[0] <= w[1]));
        assert_eq!(z_to_score(3.0), 0.5);
        assert_eq!(z_to_score(50.0), 1.0);
    }

    #[test]
    fn nothing_fires_during_warmup() {
        let mut d = Detector::new(3);
        let s = d.evaluate(&fs([1.0; DIMS], true), &Rules::default());
        assert!(s.warming_up && s.composite == 0.0);
        assert_eq!(d.learned(Model::Filesystem), 0);
    }

    #[test]
    fn detects_encryption_and_tolerates_benign_traffic() {
        for seed in [1, 7, 42, 99, 1234] {
            let (mut d, mut rng, rules) = trained(seed);
            let attack = d.evaluate(&fs([0.99, 0.6, 1.0, 0.8], true), &rules);
            assert!(attack.composite >= 0.9, "seed {seed}: {attack:?}");
            assert!(
                attack.trees >= 0.5,
                "tree detector must fire, seed {seed}: {attack:?}"
            );
            let alarms = (0..2000)
                .filter(|_| d.evaluate(&benign(&mut rng), &rules).composite >= 0.5)
                .count();
            assert_eq!(alarms, 0, "seed {seed}");
        }
    }

    #[test]
    fn unusual_but_not_risky_is_only_observed() {
        let (mut d, _, rules) = trained(5);
        let s = d.evaluate(&fs([0.99, 0.9, 1.0, 0.9], false), &rules);
        assert!(s.composite < rules.tier1_at);
    }

    #[test]
    fn attacks_do_not_poison_the_baseline() {
        let (mut d, _, rules) = trained(11);
        let before = d.learned(Model::Filesystem);
        for _ in 0..500 {
            d.evaluate(&fs([0.99, 0.6, 1.0, 0.8], true), &rules);
        }
        assert_eq!(d.learned(Model::Filesystem), before);
    }

    #[test]
    fn baseline_survives_serialization() {
        let (d, _, rules) = trained(2);
        let mut restored: Detector =
            serde_json::from_str(&serde_json::to_string(&d).unwrap()).unwrap();
        let v = fs([0.99, 0.6, 1.0, 0.8], true);
        assert_eq!(
            restored.evaluate(&v, &rules),
            d.clone().evaluate(&v, &rules)
        );
    }
}
