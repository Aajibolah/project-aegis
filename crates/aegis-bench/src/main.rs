//! The public test harness.
//!
//! `aegis-bench run` plays attack imitations against a freshly trained
//! engine and measures how many are caught, how fast, and how often ordinary
//! work raises an alarm. `aegis-bench train` builds the second-opinion forest
//! from the same simulators. CI runs `run --check`, so a change that makes
//! detection worse fails the build.
//!
//! What this is not: real malware. The attacks are imitations of how known
//! families behave (file entropy, rename patterns, beacon timing, persistence
//! paths), written by the people who wrote the detector. A good score here is
//! necessary and not sufficient; the README says the same.

use std::{fs, path::PathBuf, sync::Arc};

use aegis_core::{features::ProcessWindow, Egress, Rules, ThreatTier};
use aegis_crypto::OperatorKeys;
use aegis_daemon::{
    decoys::Decoys,
    engine::{second_opinion_input, Engine, EngineConfig, Mode},
};
use aegis_ml::{
    forest::{Forest, Settings},
    Detector,
};
use aegis_platform::simulate::{
    scenario, Background, Scenario, SimulatedResponder, SIMULATED_DECOYS, SIMULATED_EGRESS_PROGRAM,
};
use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use rand::{rngs::StdRng, SeedableRng};
use serde::Serialize;

const ATTACKS: &[(&str, Scenario, &str)] = &[
    ("ransomware", Scenario::Ransomware, "fast encryption sweep"),
    (
        "renamer",
        Scenario::Renamer,
        "renames documents to odd extensions",
    ),
    (
        "intermittent",
        Scenario::Intermittent,
        "encrypts parts of files, keeps names",
    ),
    (
        "masquerade",
        Scenario::Masquerade,
        "ransomware named like a system service",
    ),
    (
        "beacon",
        Scenario::Beacon,
        "reverse shell calling home on a timer",
    ),
    (
        "https-beacon",
        Scenario::HttpsBeacon,
        "HTTPS beacon with 25% jitter",
    ),
    ("decoy", Scenario::Decoy, "rewrites a bait file"),
    ("backup-wipe", Scenario::BackupWipe, "deletes backups"),
    (
        "persistence",
        Scenario::Persistence,
        "plants a cron job and SSH key",
    ),
    ("lineage", Scenario::Lineage, "browser starts a shell"),
    ("egress", Scenario::Egress, "breaks its egress list"),
];

#[derive(Parser)]
#[command(about = "Attack simulators and published detection rates for Aegis")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Measure detection and false alarms.
    Run {
        /// Seeds (independent trained engines) per scenario.
        #[arg(long, default_value_t = 20)]
        seeds: u64,
        /// Ordinary events to play for the false-alarm rate.
        #[arg(long, default_value_t = 60_000)]
        benign_events: u64,
        /// Use the trained second-opinion forest too.
        #[arg(long)]
        forest: Option<PathBuf>,
        /// Write the numbers as JSON.
        #[arg(long)]
        json: Option<PathBuf>,
        /// Write a markdown table.
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Exit with an error if any attack is missed or ordinary work alarms.
        #[arg(long)]
        check: bool,
    },
    /// Train the second-opinion forest from the simulators.
    Train {
        #[arg(long, default_value = "model/second-opinion.json")]
        out: PathBuf,
    },
}

fn engine(seed: u64, forest: Option<&Forest>) -> (Engine, u64) {
    let keys = OperatorKeys::generate();
    let rules = Rules {
        warmup_events: 600,
        egress: vec![Egress {
            program: SIMULATED_EGRESS_PROGRAM.into(),
            allow: vec!["10.0.0.0/8:443".into()],
        }],
        ..Rules::default()
    };
    let config = EngineConfig {
        rules,
        mode: Mode::Enforce,
        tier1_blocks_network: false,
        machine_id: "bench".into(),
        operator_key: keys.signing.verifying_key(),
        ssh_keys: Vec::new(),
        verify_exemptions: false,
    };
    let mut engine = Engine::new(config, Detector::new(seed), Arc::new(SimulatedResponder));
    engine.set_decoys(Decoys::from_paths(SIMULATED_DECOYS));
    if let Some(f) = forest {
        engine.set_forest(f.clone());
    }
    let mut rng = StdRng::seed_from_u64(seed);
    let mut background = Background::default();
    let mut now = 1_000_000;
    for _ in 0..8000 {
        now += 100;
        engine.handle(&background.next(now, &mut rng));
    }
    (engine, now)
}

#[derive(Serialize, Clone)]
struct Row {
    name: &'static str,
    what: &'static str,
    runs: u64,
    caught: u64,
    contained: u64,
    /// Median number of events before the first alert, among caught runs.
    median_events_to_alert: Option<usize>,
    median_events_to_contain: Option<usize>,
}

fn median(mut v: Vec<usize>) -> Option<usize> {
    v.sort_unstable();
    v.get(v.len() / 2).copied()
}

fn attack_rows(seeds: u64, forest: Option<&Forest>) -> Vec<Row> {
    ATTACKS
        .iter()
        .map(|(name, kind, what)| {
            let (mut caught, mut contained) = (0, 0);
            let (mut alert_at, mut contain_at) = (Vec::new(), Vec::new());
            for seed in 1..=seeds {
                let (mut e, now) = engine(seed, forest);
                let tiers: Vec<ThreatTier> = scenario(*kind, now + 1000)
                    .iter()
                    .map(|ev| e.handle(ev).map_or(ThreatTier::Clean, |r| r.tier))
                    .collect();
                if let Some(i) = tiers.iter().position(|t| *t >= ThreatTier::Alert) {
                    caught += 1;
                    alert_at.push(i + 1);
                }
                if let Some(i) = tiers.iter().position(|t| *t >= ThreatTier::NetworkBlock) {
                    contained += 1;
                    contain_at.push(i + 1);
                }
            }
            Row {
                name,
                what,
                runs: seeds,
                caught,
                contained,
                median_events_to_alert: median(alert_at),
                median_events_to_contain: median(contain_at),
            }
        })
        .collect()
}

#[derive(Serialize)]
struct Benign {
    events: u64,
    runs: u64,
    alerts: u64,
    containments: u64,
    /// The one-off backup-style burst, which looks like ransomware to a
    /// naive rule: how many of the runs alarmed.
    spike_runs: u64,
    spike_alarms: u64,
}

fn benign(seeds: u64, events: u64, forest: Option<&Forest>) -> Benign {
    let per = (events / seeds.max(1)).max(1);
    let (mut alerts, mut containments, mut spike_alarms) = (0, 0, 0);
    for seed in 1..=seeds {
        let (mut e, mut now) = engine(seed, forest);
        let mut rng = StdRng::seed_from_u64(seed ^ 0xBEEF);
        let mut background = Background::default();
        for _ in 0..per {
            now += 100;
            if let Some(r) = e.handle(&background.next(now, &mut rng)) {
                alerts += u64::from(r.tier >= ThreatTier::Alert);
                containments += u64::from(r.tier >= ThreatTier::NetworkBlock);
            }
        }
        let alarmed = scenario(Scenario::Spike, now + 1000)
            .iter()
            .filter_map(|ev| e.handle(ev))
            .any(|r| r.tier >= ThreatTier::NetworkBlock);
        spike_alarms += u64::from(alarmed);
    }
    Benign {
        events: per * seeds,
        runs: seeds,
        alerts,
        containments,
        spike_runs: seeds,
        spike_alarms,
    }
}

fn markdown(rows: &[Row], b: &Benign, forest: bool) -> String {
    let mut out = String::from("| Attack imitation | What it does | Caught | Contained | Events to alert | Events to contain |\n|---|---|---|---|---|---|\n");
    for r in rows {
        let n = |v: Option<usize>| v.map_or("-".into(), |x| x.to_string());
        out.push_str(&format!(
            "| {} | {} | {}/{} | {}/{} | {} | {} |\n",
            r.name,
            r.what,
            r.caught,
            r.runs,
            r.contained,
            r.runs,
            n(r.median_events_to_alert),
            n(r.median_events_to_contain)
        ));
    }
    out.push_str(&format!(
        "\nOrdinary work: {} events over {} independent runs raised {} alerts and {} containments.\nA one-off backup-style burst (7.99 entropy, 5 MB) was contained in {} of {} runs.\nSecond-opinion forest: {}.\n",
        b.events, b.runs, b.alerts, b.containments, b.spike_alarms, b.spike_runs, if forest { "on" } else { "off" }
    ));
    out
}

fn corpus() -> Vec<(Vec<f64>, bool)> {
    let rules = Rules::default();
    let mut rows = Vec::new();
    let mut windows: std::collections::HashMap<(u32, u64), ProcessWindow> = Default::default();
    let mut feed = |events: Vec<aegis_core::SecurityEvent>, attack: bool, skip: usize| {
        let mut seen: std::collections::HashMap<(u32, u64), usize> = Default::default();
        for ev in events {
            let key = (ev.process.pid, ev.process.start_time);
            let w = windows.entry(key).or_default();
            let v = w.observe(&ev, &rules);
            let n = seen.entry(key).or_default();
            *n += 1;
            if attack && *n <= skip {
                continue;
            }
            rows.push((second_opinion_input(&v), attack));
        }
        windows.clear();
    };
    for (_, kind, _) in ATTACKS {
        for round in 0..6u64 {
            feed(scenario(*kind, 1_000_000 + round * 100_000), true, 2);
        }
    }
    for seed in 0..10u64 {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut background = Background::default();
        let events = (0..4000)
            .map(|i| background.next(1_000_000 + i * 100, &mut rng))
            .collect();
        feed(events, false, 0);
        feed(scenario(Scenario::Spike, 1_000_000), false, 0);
    }
    rows
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Run {
            seeds,
            benign_events,
            forest,
            json,
            markdown: md,
            check,
        } => {
            let forest = match forest {
                Some(p) => Some(serde_json::from_str::<Forest>(&fs::read_to_string(p)?)?),
                None => None,
            };
            let rows = attack_rows(seeds, forest.as_ref());
            let b = benign(seeds, benign_events, forest.as_ref());
            let table = markdown(&rows, &b, forest.is_some());
            println!("{table}");
            if let Some(p) = md {
                fs::write(p, &table)?;
            }
            if let Some(p) = json {
                fs::write(
                    p,
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "attacks": rows, "ordinary_work": b }),
                    )?,
                )?;
            }
            if check {
                let missed: Vec<&str> = rows
                    .iter()
                    .filter(|r| r.caught < r.runs)
                    .map(|r| r.name)
                    .collect();
                if !missed.is_empty() {
                    bail!("attacks missed in some runs: {missed:?}");
                }
                if b.containments > 0 || b.alerts > 0 {
                    bail!(
                        "ordinary work raised {} alerts and {} containments",
                        b.alerts,
                        b.containments
                    );
                }
            }
        }
        Command::Train { out } => {
            let rows = corpus();
            let positives = rows.iter().filter(|r| r.1).count();
            let Some(forest) = Forest::train(&rows, &Settings::default()) else {
                bail!("the training data had only one class");
            };
            if let Some(dir) = out.parent() {
                fs::create_dir_all(dir)?;
            }
            fs::write(&out, serde_json::to_string(&forest)?)?;
            println!(
                "trained on {} rows ({positives} attack) -> {}",
                rows.len(),
                out.display()
            );
        }
    }
    Ok(())
}
