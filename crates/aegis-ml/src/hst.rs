//! Streaming Half-Space Trees (Tan, Ting and Liu, 2011).

use rand::Rng;
use serde::{Deserialize, Serialize};

/// A node's children sit at `2i + 1` and `2i + 2` in the tree's arena.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Node {
    dim: usize,
    split: f64,
    reference: u32,
    latest: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tree {
    nodes: Vec<Node>,
    depth: u32,
}

impl Tree {
    fn new<R: Rng>(depth: u32, dims: usize, rng: &mut R) -> Self {
        // Each dimension gets a random work range that covers [0, 1].
        let ranges: Vec<(f64, f64)> = (0..dims)
            .map(|_| {
                let s: f64 = rng.gen();
                let half = 2.0 * s.max(1.0 - s);
                (s - half, s + half)
            })
            .collect();
        let size = (1usize << (depth + 1)) - 1;
        let mut nodes = vec![
            Node {
                dim: 0,
                split: 0.0,
                reference: 0,
                latest: 0
            };
            size
        ];
        Self::build(&mut nodes, 0, 0, depth, ranges, rng);
        Self { nodes, depth }
    }

    fn build<R: Rng>(
        nodes: &mut [Node],
        i: usize,
        level: u32,
        depth: u32,
        ranges: Vec<(f64, f64)>,
        rng: &mut R,
    ) {
        if level == depth {
            return;
        }
        let dim = rng.gen_range(0..ranges.len());
        let split = (ranges[dim].0 + ranges[dim].1) / 2.0;
        nodes[i].dim = dim;
        nodes[i].split = split;
        let mut left = ranges.clone();
        left[dim].1 = split;
        let mut right = ranges;
        right[dim].0 = split;
        Self::build(nodes, 2 * i + 1, level + 1, depth, left, rng);
        Self::build(nodes, 2 * i + 2, level + 1, depth, right, rng);
    }

    fn child(&self, i: usize, x: &[f64]) -> usize {
        let n = &self.nodes[i];
        2 * i + if x[n.dim] < n.split { 1 } else { 2 }
    }

    /// Mass at the first sparse node or leaf, weighted by depth. Higher is more normal.
    fn mass(&self, x: &[f64], size_limit: u32) -> f64 {
        let mut i = 0;
        for level in 0..=self.depth {
            let r = self.nodes[i].reference;
            if level == self.depth || r <= size_limit {
                return r as f64 * (1u64 << level) as f64;
            }
            i = self.child(i, x);
        }
        unreachable!("loop returns at the leaf level")
    }

    fn learn(&mut self, x: &[f64]) {
        let mut i = 0;
        for level in 0..=self.depth {
            self.nodes[i].latest += 1;
            if level < self.depth {
                i = self.child(i, x);
            }
        }
    }

    fn rotate(&mut self) {
        for n in &mut self.nodes {
            n.reference = n.latest;
            n.latest = 0;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Forest {
    trees: Vec<Tree>,
    window: u32,
    seen: u32,
    size_limit: u32,
    /// True once a full reference window exists.
    ready: bool,
}

impl Forest {
    pub fn new<R: Rng>(trees: usize, depth: u32, dims: usize, window: u32, rng: &mut R) -> Self {
        Self {
            trees: (0..trees).map(|_| Tree::new(depth, dims, rng)).collect(),
            window,
            seen: 0,
            size_limit: (window / 10).max(1),
            ready: false,
        }
    }

    pub fn ready(&self) -> bool {
        self.ready
    }

    /// Natural log of the mean mass; `None` until a reference window exists.
    pub fn log_mass(&self, x: &[f64]) -> Option<f64> {
        self.ready.then(|| {
            let total: f64 = self.trees.iter().map(|t| t.mass(x, self.size_limit)).sum();
            (1.0 + total / self.trees.len() as f64).ln()
        })
    }

    pub fn learn(&mut self, x: &[f64]) {
        self.trees.iter_mut().for_each(|t| t.learn(x));
        self.seen += 1;
        if self.seen >= self.window {
            self.trees.iter_mut().for_each(Tree::rotate);
            self.seen = 0;
            self.ready = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn familiar_points_have_more_mass_than_novel_ones() {
        let mut rng = StdRng::seed_from_u64(1);
        let mut f = Forest::new(25, 8, 4, 250, &mut rng);
        for _ in 0..1000 {
            let x: Vec<f64> = [0.5, 0.1, 0.05, 0.0]
                .iter()
                .map(|v| v + rng.gen::<f64>() * 0.1)
                .collect();
            f.learn(&x);
        }
        let familiar = f.log_mass(&[0.55, 0.15, 0.1, 0.05]).unwrap();
        let novel = f.log_mass(&[0.99, 0.9, 1.0, 0.9]).unwrap();
        assert!(familiar > novel + 1.0, "familiar {familiar} novel {novel}");
    }
}
