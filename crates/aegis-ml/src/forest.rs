//! A small random forest, trained on labelled examples, used as a second
//! opinion beside the anomaly detector.
//!
//! The anomaly detector learns what is normal on this machine and has never
//! seen an attack. This is the opposite: it has seen labelled attacks and
//! normal work and answers "does this look like one of those?". The two make
//! different mistakes, so when they agree Aegis can be surer, and when only
//! this one speaks up Aegis raises an alert and says so.
//!
//! Plain CART trees on Gini impurity, bootstrap samples, a random subset of
//! columns at each split. Training is deterministic for a given seed.

use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
enum Node {
    Leaf(f64),
    Split {
        column: usize,
        threshold: f64,
        below: Box<Node>,
        above: Box<Node>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Forest {
    trees: Vec<Node>,
    columns: usize,
}

pub struct Settings {
    pub trees: usize,
    pub max_depth: usize,
    pub min_leaf: usize,
    pub seed: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            trees: 31,
            max_depth: 6,
            min_leaf: 3,
            seed: 7,
        }
    }
}

fn gini(positives: f64, total: f64) -> f64 {
    if total == 0.0 {
        return 0.0;
    }
    let p = positives / total;
    2.0 * p * (1.0 - p)
}

fn build(
    rows: &[(&[f64], bool)],
    depth: usize,
    s: &Settings,
    columns: usize,
    rng: &mut StdRng,
) -> Node {
    let positives = rows.iter().filter(|r| r.1).count() as f64;
    let total = rows.len() as f64;
    let leaf = Node::Leaf(if total == 0.0 { 0.0 } else { positives / total });
    if depth >= s.max_depth || rows.len() < s.min_leaf * 2 || positives == 0.0 || positives == total
    {
        return leaf;
    }
    let mut cols: Vec<usize> = (0..columns).collect();
    cols.shuffle(rng);
    cols.truncate(
        ((columns as f64).sqrt().ceil() as usize)
            .max(2)
            .min(columns),
    );
    let parent = gini(positives, total);
    let mut best: Option<(f64, usize, f64)> = None;
    for &c in &cols {
        let mut sorted: Vec<(f64, bool)> = rows.iter().map(|r| (r.0[c], r.1)).collect();
        sorted.sort_by(|a, b| a.0.total_cmp(&b.0));
        let mut left_pos = 0.0;
        for i in 0..sorted.len() - 1 {
            left_pos += f64::from(u8::from(sorted[i].1));
            if sorted[i].0 == sorted[i + 1].0
                || i + 1 < s.min_leaf
                || sorted.len() - i - 1 < s.min_leaf
            {
                continue;
            }
            let (ln, rn) = ((i + 1) as f64, (sorted.len() - i - 1) as f64);
            let score = (ln * gini(left_pos, ln) + rn * gini(positives - left_pos, rn)) / total;
            if score < parent - 1e-9 && best.is_none_or(|b| score < b.0) {
                best = Some((score, c, (sorted[i].0 + sorted[i + 1].0) / 2.0));
            }
        }
    }
    let Some((_, column, threshold)) = best else {
        return leaf;
    };
    let (low, high): (Vec<_>, Vec<_>) =
        rows.iter().copied().partition(|r| r.0[column] <= threshold);
    Node::Split {
        column,
        threshold,
        below: Box::new(build(&low, depth + 1, s, columns, rng)),
        above: Box::new(build(&high, depth + 1, s, columns, rng)),
    }
}

fn walk(node: &Node, x: &[f64]) -> f64 {
    match node {
        Node::Leaf(p) => *p,
        Node::Split {
            column,
            threshold,
            below,
            above,
        } => walk(
            if x.get(*column).copied().unwrap_or(0.0) <= *threshold {
                below
            } else {
                above
            },
            x,
        ),
    }
}

impl Forest {
    /// Trains on rows of `(features, is_attack)`. Every row needs the same length.
    pub fn train(rows: &[(Vec<f64>, bool)], s: &Settings) -> Option<Self> {
        let columns = rows.first()?.0.len();
        if rows.iter().any(|r| r.0.len() != columns)
            || !rows.iter().any(|r| r.1)
            || rows.iter().all(|r| r.1)
        {
            return None;
        }
        let mut rng = StdRng::seed_from_u64(s.seed);
        let trees = (0..s.trees)
            .map(|_| {
                let sample: Vec<(&[f64], bool)> = (0..rows.len())
                    .map(|_| {
                        let r = &rows[rng.gen_range(0..rows.len())];
                        (r.0.as_slice(), r.1)
                    })
                    .collect();
                build(&sample, 0, s, columns, &mut rng)
            })
            .collect();
        Some(Self { trees, columns })
    }

    /// The share of trees' leaf votes that say attack, from 0 to 1.
    pub fn probability(&self, x: &[f64]) -> f64 {
        if self.trees.is_empty() || x.len() != self.columns {
            return 0.0;
        }
        self.trees.iter().map(|t| walk(t, x)).sum::<f64>() / self.trees.len() as f64
    }

    pub fn columns(&self) -> usize {
        self.columns
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(n: usize, seed: u64) -> Vec<(Vec<f64>, bool)> {
        let mut rng = StdRng::seed_from_u64(seed);
        (0..n)
            .map(|_| {
                let attack = rng.gen_bool(0.4);
                // Attacks have high first and third values; noise elsewhere.
                let x = if attack {
                    vec![
                        rng.gen_range(0.6..1.0),
                        rng.gen_range(0.0..1.0),
                        rng.gen_range(0.5..1.0),
                    ]
                } else {
                    vec![
                        rng.gen_range(0.0..0.7),
                        rng.gen_range(0.0..1.0),
                        rng.gen_range(0.0..0.6),
                    ]
                };
                (x, attack)
            })
            .collect()
    }

    #[test]
    fn learns_a_pattern_and_generalises() {
        let forest = Forest::train(&data(600, 1), &Settings::default()).unwrap();
        let test = data(300, 2);
        let right = test
            .iter()
            .filter(|(x, y)| (forest.probability(x) >= 0.5) == *y)
            .count();
        assert!(right as f64 / test.len() as f64 > 0.9, "{right}/300");
    }

    #[test]
    fn is_deterministic_and_survives_a_round_trip() {
        let a = Forest::train(&data(200, 3), &Settings::default()).unwrap();
        let b = Forest::train(&data(200, 3), &Settings::default()).unwrap();
        assert_eq!(a, b);
        let back: Forest = serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
        assert_eq!(
            back.probability(&[0.9, 0.1, 0.9]),
            a.probability(&[0.9, 0.1, 0.9])
        );
    }

    #[test]
    fn refuses_one_sided_or_ragged_data() {
        assert!(Forest::train(&[(vec![1.0], true)], &Settings::default()).is_none());
        assert!(Forest::train(
            &[(vec![1.0], true), (vec![1.0, 2.0], false)],
            &Settings::default()
        )
        .is_none());
        assert_eq!(
            Forest::train(&data(50, 1), &Settings::default())
                .unwrap()
                .probability(&[1.0]),
            0.0
        );
    }
}
