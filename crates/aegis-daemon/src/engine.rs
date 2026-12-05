//! Turns events into scores, streaks, policies and incidents.

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::Arc,
};

use aegis_core::{Model, ProcessKey, ProcessWindow, Rules, SecurityEvent, ThreatTier};
use aegis_crypto::{TokenError, UnlockToken, UsedNonces, VerifyingKey};
use aegis_ml::{Detector, Scores};
use aegis_platform::Responder;
use dashmap::DashMap;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};

const EVENT_LOG: usize = 500;
const IDLE_EVICT_MS: u64 = 10 * 60 * 1000;
const MAX_TRACKED: usize = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Decisions are logged; nothing on the system changes.
    DryRun,
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    /// Dry run: this is what would have happened.
    Observed,
    /// No automatic action exists or is configured for this tier.
    Alert,
    Contained,
    Failed,
    Released,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub process: ProcessKey,
    pub binary: PathBuf,
    pub tier: ThreatTier,
    pub status: IncidentStatus,
    pub score: f64,
    pub opened_at: u64,
    pub updated_at: u64,
    pub log: Vec<String>,
}

impl Incident {
    pub fn is_open(&self) -> bool {
        self.status != IncidentStatus::Released
    }
}

/// One processed event, as shown in the audit stream.
#[derive(Debug, Clone, Serialize)]
pub struct Record {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub pid: u32,
    pub binary: PathBuf,
    pub kind: &'static str,
    pub target: String,
    pub scores: Scores,
    pub risky: bool,
    pub streak: u32,
    pub tier: ThreatTier,
    /// The process already had a policy when the event arrived.
    pub fast_path: bool,
    pub incident: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessView {
    pub pid: u32,
    pub binary: PathBuf,
    pub score: f64,
    pub streak: u32,
    pub tier: ThreatTier,
    pub events: u64,
    pub last_seen_ms: u64,
}

struct Tracked {
    window: ProcessWindow,
    view: ProcessView,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Warmup {
    pub learned: u64,
    pub needed: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum UnlockError {
    #[error("no open incident with that id")]
    UnknownIncident,
    #[error(transparent)]
    Token(#[from] TokenError),
    #[error("release failed: {0}")]
    Release(String),
}

pub struct EngineConfig {
    pub rules: Rules,
    pub mode: Mode,
    /// Block new connections for tier 1, which has no quarantine yet.
    pub tier1_blocks_network: bool,
    pub machine_id: String,
    pub operator_key: VerifyingKey,
}

pub struct Engine {
    config: EngineConfig,
    pub detector: Detector,
    responder: Arc<dyn Responder>,
    processes: HashMap<ProcessKey, Tracked>,
    /// The fast-path cache: active containment per process.
    policies: Arc<DashMap<ProcessKey, ThreatTier>>,
    incidents: BTreeMap<String, Incident>,
    /// Processes an operator has released; they are left alone until they exit.
    released: HashSet<ProcessKey>,
    pub nonces: UsedNonces,
    records: VecDeque<Record>,
    pub events_total: u64,
    /// Set when incidents or nonces need saving.
    pub dirty: bool,
}

fn incident_id() -> String {
    let mut b = [0u8; 6];
    OsRng.fill_bytes(&mut b);
    format!("inc-{}", hex::encode(b))
}

impl Engine {
    pub fn new(config: EngineConfig, detector: Detector, responder: Arc<dyn Responder>) -> Self {
        Self {
            config,
            detector,
            responder,
            processes: HashMap::new(),
            policies: Arc::default(),
            incidents: BTreeMap::new(),
            released: HashSet::new(),
            nonces: UsedNonces::default(),
            records: VecDeque::new(),
            events_total: 0,
            dirty: false,
        }
    }

    /// Reloads saved incidents so containment is remembered across restarts.
    pub fn restore(&mut self, incidents: Vec<Incident>, nonces: UsedNonces) {
        for i in incidents {
            if i.is_open() {
                self.policies.insert(i.process, i.tier);
            } else {
                self.released.insert(i.process);
            }
            self.incidents.insert(i.id.clone(), i);
        }
        self.nonces = nonces;
    }

    pub fn rules(&self) -> &Rules {
        &self.config.rules
    }

    pub fn mode(&self) -> Mode {
        self.config.mode
    }

    pub fn machine_id(&self) -> &str {
        &self.config.machine_id
    }

    pub fn warmup(&self, model: Model) -> Warmup {
        let needed = self.config.rules.warmup_events.max(500);
        Warmup {
            learned: self.detector.learned(model).min(needed),
            needed,
        }
    }

    pub fn incidents(&self) -> Vec<Incident> {
        let mut list: Vec<Incident> = self.incidents.values().cloned().collect();
        list.sort_by_key(|i| std::cmp::Reverse(i.updated_at));
        list
    }

    pub fn records_after(&self, seq: u64) -> Vec<Record> {
        self.records
            .iter()
            .filter(|r| r.seq > seq)
            .cloned()
            .collect()
    }

    pub fn processes(&self, limit: usize) -> Vec<ProcessView> {
        let mut list: Vec<ProcessView> = self.processes.values().map(|t| t.view.clone()).collect();
        list.sort_by(|a, b| {
            b.tier
                .cmp(&a.tier)
                .then(b.score.total_cmp(&a.score))
                .then(b.last_seen_ms.cmp(&a.last_seen_ms))
        });
        list.truncate(limit);
        list
    }

    pub fn handle(&mut self, event: &SecurityEvent) -> Option<Record> {
        if self.config.rules.is_exempt(&event.binary) {
            return None;
        }
        self.events_total += 1;
        if self.events_total.is_multiple_of(1000) || self.processes.len() > MAX_TRACKED {
            self.evict(event.timestamp_ms);
        }
        let key = event.process;
        let current = self.policies.get(&key).map(|t| *t);
        let tracked = self.processes.entry(key).or_insert_with(|| Tracked {
            window: ProcessWindow::default(),
            view: ProcessView {
                pid: key.pid,
                binary: event.binary.clone(),
                score: 0.0,
                streak: 0,
                tier: current.unwrap_or(ThreatTier::Clean),
                events: 0,
                last_seen_ms: 0,
            },
        });
        let vector = tracked.window.observe(event, self.config.rules.window_ms);
        let scores = self.detector.evaluate(&vector, &self.config.rules);
        let rules = &self.config.rules;
        if !scores.warming_up {
            if scores.composite < rules.benign_below {
                tracked.view.streak = 0;
            } else if scores.composite >= rules.tier1_at {
                tracked.view.streak = tracked.view.streak.saturating_add(1);
            }
            // Between the two the streak holds.
        }
        tracked.view.score = scores.composite;
        tracked.view.events += 1;
        tracked.view.last_seen_ms = event.timestamp_ms;

        let mut tier = current.unwrap_or(ThreatTier::Clean);
        let streak = tracked.view.streak;
        let wanted = rules.tier_for(scores.composite);
        if streak >= rules.streak_threshold && wanted > tier && !self.released.contains(&key) {
            tier = wanted;
            self.escalate(event, tier, scores.composite);
        }
        if let Some(t) = self.processes.get_mut(&key) {
            t.view.tier = tier;
        }
        let record = Record {
            seq: self.events_total,
            timestamp_ms: event.timestamp_ms,
            pid: key.pid,
            binary: event.binary.clone(),
            kind: event.kind.name(),
            target: event.kind.target(),
            scores,
            risky: vector.risky,
            streak,
            tier,
            fast_path: current.is_some(),
            incident: self.open_incident(key).map(|i| i.id.clone()),
        };
        if self.records.len() == EVENT_LOG {
            self.records.pop_front();
        }
        self.records.push_back(record.clone());
        Some(record)
    }

    fn open_incident(&self, key: ProcessKey) -> Option<&Incident> {
        self.incidents
            .values()
            .find(|i| i.process == key && i.is_open())
    }

    fn escalate(&mut self, event: &SecurityEvent, tier: ThreatTier, score: f64) {
        let key = event.process;
        self.policies.insert(key, tier);
        let action = match tier {
            ThreatTier::ShadowQuarantine if self.config.tier1_blocks_network => {
                Some(ThreatTier::TransportWrap)
            }
            ThreatTier::ShadowQuarantine | ThreatTier::Clean => None,
            other => Some(other),
        };
        let (status, note) = match (self.config.mode, action) {
            (_, None) => (
                IncidentStatus::Alert,
                "tier 1: alert only (shadow quarantine is not implemented)".to_string(),
            ),
            (Mode::DryRun, Some(a)) => (
                IncidentStatus::Observed,
                format!("dry run: would apply {a:?}"),
            ),
            (Mode::Enforce, Some(a)) => match self.responder.contain(key, a) {
                Ok(done) => (IncidentStatus::Contained, done),
                Err(e) => (IncidentStatus::Failed, format!("{a:?} failed: {e}")),
            },
        };
        tracing::warn!(pid = key.pid, binary = %event.binary.display(), ?tier, score, "{note}");
        let now = crate::unix_secs();
        let existing = self.open_incident(key).map(|i| i.id.clone());
        let id = existing.unwrap_or_else(incident_id);
        let incident = self
            .incidents
            .entry(id.clone())
            .or_insert_with(|| Incident {
                id,
                process: key,
                binary: event.binary.clone(),
                tier,
                status,
                score,
                opened_at: now,
                updated_at: now,
                log: Vec::new(),
            });
        incident.tier = tier;
        incident.score = score;
        incident.updated_at = now;
        // A later alert or failure must not hide containment already in place.
        if incident.status != IncidentStatus::Contained {
            incident.status = status;
        }
        incident.log.push(note);
        self.dirty = true;
    }

    /// Releases an incident on the strength of a signed token.
    pub fn unlock(&mut self, token: &UnlockToken, now: u64) -> Result<Incident, UnlockError> {
        let request = token.verify(&self.config.operator_key, &self.config.machine_id, now)?;
        let incident = self
            .incidents
            .get(&request.incident_id)
            .filter(|i| i.is_open())
            .ok_or(UnlockError::UnknownIncident)?;
        let (key, status) = (incident.process, incident.status);
        self.nonces.consume(&request, now)?;
        self.dirty = true;
        // A failed containment may have been partly applied, so release it too.
        if matches!(status, IncidentStatus::Contained | IncidentStatus::Failed)
            && self.config.mode == Mode::Enforce
        {
            match self.responder.release(key) {
                Ok(()) | Err(aegis_platform::PlatformError::Gone(_)) => {}
                Err(e) => return Err(UnlockError::Release(e.to_string())),
            }
        } else if status == IncidentStatus::Contained {
            return Err(UnlockError::Release(
                "containment is active; restart the daemon with --enforce to release it".into(),
            ));
        }
        self.policies.remove(&key);
        self.released.insert(key);
        if let Some(t) = self.processes.get_mut(&key) {
            t.view.streak = 0;
            t.view.tier = ThreatTier::Clean;
        }
        let incident = self
            .incidents
            .get_mut(&request.incident_id)
            .expect("checked above");
        incident.status = IncidentStatus::Released;
        incident.updated_at = now;
        incident
            .log
            .push("released by signed operator token".into());
        Ok(incident.clone())
    }

    fn evict(&mut self, now_ms: u64) {
        let policies = &self.policies;
        let limit = if self.processes.len() > MAX_TRACKED {
            30_000
        } else {
            IDLE_EVICT_MS
        };
        self.processes.retain(|k, t| {
            policies.contains_key(k) || now_ms.saturating_sub(t.view.last_seen_ms) < limit
        });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aegis_crypto::OperatorKeys;
    use aegis_platform::{
        simulate::{scenario, Background, Scenario},
        PlatformError,
    };
    use rand::{rngs::StdRng, SeedableRng};
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct Spy {
        pub calls: Mutex<Vec<(u32, Option<ThreatTier>)>>,
        pub fail: bool,
    }

    impl Responder for Spy {
        fn contain(&self, p: ProcessKey, tier: ThreatTier) -> Result<String, PlatformError> {
            self.calls.lock().unwrap().push((p.pid, Some(tier)));
            if self.fail {
                Err(PlatformError::Failed("boom".into()))
            } else {
                Ok("done".into())
            }
        }
        fn release(&self, p: ProcessKey) -> Result<(), PlatformError> {
            self.calls.lock().unwrap().push((p.pid, None));
            Ok(())
        }
    }

    pub fn trained(mode: Mode, spy: Arc<Spy>, keys: &OperatorKeys, seed: u64) -> (Engine, u64) {
        let rules = Rules {
            warmup_events: 600,
            ..Rules::default()
        };
        let config = EngineConfig {
            rules,
            mode,
            tier1_blocks_network: false,
            machine_id: "host".into(),
            operator_key: keys.signing.verifying_key(),
        };
        let mut engine = Engine::new(config, Detector::new(seed), spy);
        let mut rng = StdRng::seed_from_u64(seed);
        let mut background = Background::default();
        let mut now = 1_000_000;
        for _ in 0..8000 {
            now += 100;
            engine.handle(&background.next(now, &mut rng));
        }
        (engine, now)
    }

    fn play(engine: &mut Engine, kind: Scenario, start: u64) -> Vec<Record> {
        scenario(kind, start)
            .iter()
            .filter_map(|e| engine.handle(e))
            .collect()
    }

    #[test]
    fn attacks_are_contained_and_normal_work_is_not() {
        for seed in [1, 2, 3, 4, 5] {
            let keys = OperatorKeys::generate();
            let spy = Arc::new(Spy::default());
            let (mut engine, now) = trained(Mode::Enforce, spy.clone(), &keys, seed);
            assert!(
                engine.incidents().is_empty(),
                "seed {seed}: background raised {:?}",
                engine.incidents()
            );

            let ransom = play(&mut engine, Scenario::Ransomware, now + 1000);
            assert_eq!(
                ransom.last().unwrap().tier,
                ThreatTier::Lockdown,
                "seed {seed}"
            );
            assert!(ransom.last().unwrap().fast_path);
            let contained_at = ransom
                .iter()
                .position(|r| r.tier > ThreatTier::Clean)
                .unwrap();
            assert!(
                contained_at < 12,
                "seed {seed}: too slow, event {contained_at}"
            );

            let beacon = play(&mut engine, Scenario::Beacon, now + 10_000);
            assert!(
                beacon.last().unwrap().tier >= ThreatTier::TransportWrap,
                "seed {seed}: {:?}",
                beacon.last()
            );

            let spike = play(&mut engine, Scenario::Spike, now + 60_000);
            assert_eq!(spike[0].tier, ThreatTier::Clean);
            assert_eq!(engine.incidents().len(), 2, "seed {seed}");

            let renamer = play(&mut engine, Scenario::Renamer, now + 120_000);
            assert_eq!(
                renamer.last().unwrap().tier,
                ThreatTier::Lockdown,
                "seed {seed}: {:?}",
                renamer.last()
            );
        }
    }

    #[test]
    fn dry_run_never_calls_the_responder() {
        let keys = OperatorKeys::generate();
        let spy = Arc::new(Spy::default());
        let (mut engine, now) = trained(Mode::DryRun, spy.clone(), &keys, 9);
        play(&mut engine, Scenario::Ransomware, now + 1000);
        assert!(spy.calls.lock().unwrap().is_empty());
        assert_eq!(engine.incidents()[0].status, IncidentStatus::Observed);
    }

    #[test]
    fn failures_are_reported_as_failures() {
        let keys = OperatorKeys::generate();
        let spy = Arc::new(Spy {
            fail: true,
            ..Spy::default()
        });
        let (mut engine, now) = trained(Mode::Enforce, spy, &keys, 9);
        play(&mut engine, Scenario::Ransomware, now + 1000);
        assert_eq!(engine.incidents()[0].status, IncidentStatus::Failed);
    }

    #[test]
    fn only_a_valid_fresh_token_releases() {
        let keys = OperatorKeys::generate();
        let spy = Arc::new(Spy::default());
        let (mut engine, now) = trained(Mode::Enforce, spy.clone(), &keys, 9);
        let events = scenario(Scenario::Ransomware, now + 1000);
        events.iter().for_each(|e| {
            engine.handle(e);
        });
        let id = engine.incidents()[0].id.clone();

        let forged = UnlockToken::issue(&OperatorKeys::generate().signing, &id, "host", 500, 60);
        assert!(matches!(
            engine.unlock(&forged, 500),
            Err(UnlockError::Token(TokenError::BadSignature))
        ));
        let token = UnlockToken::issue(&keys.signing, &id, "host", 500, 60);
        assert_eq!(
            engine.unlock(&token, 500).unwrap().status,
            IncidentStatus::Released
        );
        assert!(matches!(
            engine.unlock(&token, 501),
            Err(UnlockError::UnknownIncident)
        ));
        assert_eq!(spy.calls.lock().unwrap().last().unwrap().1, None);
        // A released process is not immediately re-contained.
        let record = engine.handle(events.last().unwrap()).unwrap();
        assert_eq!(record.tier, ThreatTier::Clean);
    }

    #[test]
    fn restored_incidents_refill_the_policy_cache() {
        let keys = OperatorKeys::generate();
        let (mut first, now) = trained(Mode::Enforce, Arc::default(), &keys, 9);
        let events = scenario(Scenario::Ransomware, now + 1000);
        events.iter().for_each(|e| {
            first.handle(e);
        });
        let (mut second, _) = trained(Mode::Enforce, Arc::default(), &keys, 9);
        second.restore(first.incidents(), first.nonces.clone());
        assert!(second.handle(events.last().unwrap()).unwrap().fast_path);
    }
}
