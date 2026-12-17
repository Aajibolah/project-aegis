//! Turns events into scores, streaks, policies and incidents.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    sync::Arc,
};

use aegis_core::{
    dns::{name_suspect, TunnelTracker},
    signals,
    ssh::{parse_auth_line, BruteTracker, Finding},
    EventKind, Model, ProcessIdentity, ProcessKey, ProcessWindow, Rules, SecurityEvent, ThreatTier,
};
use aegis_crypto::{TokenError, UnlockToken, UsedNonces, VerifyingKey};
use aegis_ml::{Detector, Scores};
use aegis_platform::{
    guard::{GuardMode, GuardTable},
    PlatformError, Responder,
};
use dashmap::DashMap;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{
    decoys::Decoys,
    exempt::{ApproveError, Exemptions},
    notify::Notice,
};

const EVENT_LOG: usize = 500;
const IDLE_EVICT_MS: u64 = 10 * 60 * 1000;
const MAX_TRACKED: usize = 20_000;
/// Log lines kept per incident.
const INCIDENT_LOG: usize = 50;
/// Stands in for a process on incidents that are not about one.
const NO_PROCESS: ProcessKey = ProcessKey {
    pid: 0,
    start_time: 0,
};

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentKind {
    /// A process scored as a threat.
    #[default]
    Process,
    /// The sensors dropped events, so activity went unscored for a while.
    SensorBlind,
    /// A saved file failed its checksum at startup and was discarded.
    Integrity,
    /// DNS lookups that look like tunnelling or machine-made names. They belong
    /// to the machine: reading DNS off the wire cannot say which program asked.
    Dns,
    /// Password guessing over SSH, read from sshd's own log.
    Ssh,
    /// An outgoing TLS connection made by software on the block list.
    Tls,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    #[serde(default)]
    pub kind: IncidentKind,
    pub process: ProcessKey,
    pub binary: PathBuf,
    /// Who ran the process. Empty on incidents saved by version 0.1.0.
    #[serde(default)]
    pub identity: ProcessIdentity,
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
    /// Warning signs seen so far from this process, such as `decoy_touched`.
    pub signals: Vec<&'static str>,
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
    /// Started by a program that has no business starting it.
    lineage: bool,
    /// A score floor that lasts until the given time, from a recent warning sign.
    timed_floor: f64,
    timed_until: u64,
    backup_hits: VecDeque<u64>,
    signals: BTreeSet<&'static str>,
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

#[derive(Debug, thiserror::Error)]
pub enum ApproveFailure {
    #[error("no incident with that id")]
    UnknownIncident,
    #[error("this incident is not about a program")]
    NotAProgram,
    #[error(transparent)]
    Token(#[from] TokenError),
    #[error(transparent)]
    Program(#[from] ApproveError),
    #[error("release failed: {0}")]
    Release(String),
}

/// A program an operator approved as safe, with the signed token to prove it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Approval {
    pub path: PathBuf,
    /// Hash of the file when it was approved; a changed file loses the approval.
    pub sha256: Option<String>,
    /// The incident that led to it.
    pub incident_id: String,
    pub approved_at: u64,
}

pub struct EngineConfig {
    pub rules: Rules,
    pub mode: Mode,
    /// Block new connections for tier 1, which has no quarantine yet.
    pub tier1_blocks_network: bool,
    pub machine_id: String,
    pub operator_key: VerifyingKey,
    /// SSH keys (including hardware keys) that may also sign tokens.
    pub ssh_keys: Vec<aegis_crypto::SshKey>,
    /// Check that exempt binaries are root owned and match their hash. Off
    /// only in tests and the simulator, whose paths are not real files.
    pub verify_exemptions: bool,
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
    exemptions: Exemptions,
    /// Bait files; touching one suspends the program at once.
    decoys: Option<Decoys>,
    /// A trained second opinion beside the anomaly detector.
    forest: Option<aegis_ml::forest::Forest>,
    /// Things worth telling people about, taken by the engine loop.
    notices: Vec<Notice>,
    /// Volumes waiting to be snapshotted, and when each was last asked for.
    snapshots: Vec<(String, String)>,
    /// Fingerprints already logged.
    tls_seen: HashSet<String>,
    pub(crate) tls_allowed: aegis_core::tls::TlsAllow,
    pub(crate) tls_allowed_dirty: bool,
    snapshot_asked: HashMap<String, u64>,
    dns: TunnelTracker,
    ssh: BruteTracker,
    dns_odd: VecDeque<u64>,
    /// Programs approved from the dashboard, kept across restarts.
    approvals: Vec<Approval>,
    /// Told which processes the inline guard should act on. Only in enforce mode.
    guard: Option<GuardTable>,
    /// Processes given a group of their own at their first anomaly.
    prepared: HashSet<ProcessKey>,
    pub events_total: u64,
    pub exempt_events: u64,
    /// Set when incidents or nonces need saving.
    pub dirty: bool,
}

fn push_log(incident: &mut Incident, line: String) {
    incident.log.push(line);
    if incident.log.len() > INCIDENT_LOG {
        let extra = incident.log.len() - INCIDENT_LOG;
        incident.log.drain(..extra);
    }
}

/// How sure the forest must be before it adds an alert.
const SECOND_OPINION_AT: f64 = 0.9;

/// What the forest sees: the four feature values, then whether the activity
/// is risky, then whether it is network (1) or file (0) activity.
pub fn second_opinion_input(v: &aegis_core::features::FeatureVector) -> Vec<f64> {
    let mut x = v.values.to_vec();
    x.push(f64::from(u8::from(v.risky)));
    x.push(f64::from(u8::from(v.model == Model::Network)));
    x
}

fn tier_number(tier: ThreatTier) -> u8 {
    match tier {
        ThreatTier::Clean => 0,
        ThreatTier::Alert => 1,
        ThreatTier::NetworkBlock => 2,
        ThreatTier::Suspend => 3,
    }
}

fn guard_mode(tier: ThreatTier) -> GuardMode {
    if tier == ThreatTier::Suspend {
        GuardMode::Deny
    } else {
        GuardMode::Vault
    }
}

fn incident_id() -> String {
    let mut b = [0u8; 6];
    OsRng.fill_bytes(&mut b);
    format!("inc-{}", hex::encode(b))
}

impl Engine {
    pub fn new(config: EngineConfig, detector: Detector, responder: Arc<dyn Responder>) -> Self {
        let exemptions = Exemptions::new(&config.rules.exempt, config.verify_exemptions);
        let rules_burst = config.rules.dns_burst.max(1);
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
            exemptions,
            decoys: None,
            forest: None,
            notices: Vec::new(),
            snapshots: Vec::new(),
            tls_seen: HashSet::new(),
            tls_allowed: Default::default(),
            tls_allowed_dirty: false,
            snapshot_asked: HashMap::new(),
            dns: TunnelTracker::new(60_000, rules_burst),
            dns_odd: VecDeque::new(),
            ssh: BruteTracker::default(),
            approvals: Vec::new(),
            guard: None,
            prepared: HashSet::new(),
            events_total: 0,
            exempt_events: 0,
            dirty: false,
        }
    }

    /// Reloads saved incidents so containment is remembered across restarts.
    pub fn restore(&mut self, incidents: Vec<Incident>, nonces: UsedNonces) {
        for i in incidents {
            if i.kind != IncidentKind::Process {
                // Not about a process, so nothing to contain or exempt.
            } else if i.is_open() {
                self.policies.insert(i.process, i.tier);
            } else {
                self.released.insert(i.process);
            }
            self.incidents.insert(i.id.clone(), i);
        }
        self.nonces = nonces;
    }

    /// Connects the inline guard. Suspicious processes are copied from at
    /// their first anomaly and refused once suspended. Does nothing in dry run.
    pub fn set_guard(&mut self, table: GuardTable) {
        // Contained processes stay refused across a restart.
        for i in self.incidents.values() {
            if i.kind == IncidentKind::Process
                && i.is_open()
                && matches!(i.status, IncidentStatus::Contained | IncidentStatus::Failed)
            {
                table.set(i.process, guard_mode(i.tier));
            }
        }
        self.guard = Some(table);
    }

    fn guard_set(&self, key: ProcessKey, mode: GuardMode) {
        if self.config.mode == Mode::Enforce {
            if let Some(g) = &self.guard {
                g.set(key, mode);
            }
        }
    }

    fn guard_clear(&self, key: ProcessKey) {
        if let Some(g) = &self.guard {
            g.clear(key);
        }
    }

    /// Connects the decoy files. Touching one suspends the program at once.
    pub fn set_decoys(&mut self, decoys: Decoys) {
        self.decoys = Some(decoys);
    }

    /// Adds a trained second opinion. It can only raise a risky event to an
    /// alert; it never lowers a score and never contains anything alone.
    pub fn set_forest(&mut self, forest: aegis_ml::forest::Forest) {
        self.forest = Some(forest);
    }

    /// Replaces the rules with ones from a signed policy. The local `notify`
    /// section stays: where a machine reports is set on the machine itself.
    pub fn apply_policy(&mut self, mut rules: Rules) -> Result<(), String> {
        rules.notify = self.config.rules.notify.clone();
        rules.telemetry = self.config.rules.telemetry.clone();
        rules.validate().map_err(|e| e.to_string())?;
        self.exemptions = Exemptions::new(&rules.exempt, self.config.verify_exemptions);
        self.dns = TunnelTracker::new(60_000, rules.dns_burst.max(1));
        self.config.rules = rules;
        self.dirty = true;
        Ok(())
    }

    pub fn decoys(&self) -> Option<&Decoys> {
        self.decoys.as_ref()
    }

    pub fn operator_key(&self) -> VerifyingKey {
        self.config.operator_key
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
        if self.exemptions.is_exempt(&event.binary) || self.config.rules.folder_exempt(&event.kind)
        {
            self.exempt_events += 1;
            return None;
        }
        // A command line only matters if it is one of the known risky ones.
        let command = match &event.kind {
            EventKind::Exec { cmdline } => {
                let argv: Vec<&str> = cmdline.split_whitespace().collect();
                Some(signals::command_sign(&argv).filter(|_| self.config.rules.command_watch)?)
            }
            _ => None,
        };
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
            lineage: event
                .parent_binary
                .as_ref()
                .is_some_and(|p| signals::lineage_suspect(&self.config.rules, p, &event.binary)),
            timed_floor: 0.0,
            timed_until: 0,
            backup_hits: VecDeque::new(),
            signals: BTreeSet::new(),
        });
        let vector = tracked.window.observe(event, &self.config.rules);
        let mut scores = self.detector.evaluate(&vector, &self.config.rules);
        let rules = &self.config.rules;

        // Warning signs that do not depend on the learned baseline, so they
        // work during warm-up too.
        let now = event.timestamp_ms;
        let decoy = self.decoys.as_ref().is_some_and(|d| {
            signals::changed_paths(&event.kind)
                .iter()
                .any(|p| d.is_decoy(p))
        });
        if let Some(forest) = &self.forest {
            let x = second_opinion_input(&vector);
            if vector.risky && forest.probability(&x) >= SECOND_OPINION_AT {
                tracked.signals.insert(signals::SECOND_OPINION);
                tracked.timed_floor = tracked.timed_floor.max(rules.tier1_at + 0.05);
                tracked.timed_until = tracked.timed_until.max(event.timestamp_ms + 30_000);
            }
        }
        let signs = signals::path_signs(rules, &event.kind, &event.binary);
        let soft = rules.tier1_at + 0.05;
        if tracked.lineage {
            tracked.signals.insert(signals::LINEAGE);
        }
        if signs.persistence {
            tracked.signals.insert(signals::PERSISTENCE);
            tracked.timed_floor = tracked.timed_floor.max(soft);
            tracked.timed_until = tracked.timed_until.max(now + 60_000);
        }
        if signs.backup {
            tracked.signals.insert(signals::BACKUP);
            tracked.backup_hits.push_back(now);
            while tracked
                .backup_hits
                .front()
                .is_some_and(|t| now.saturating_sub(*t) > 60_000)
            {
                tracked.backup_hits.pop_front();
            }
            // A few is alarming; a sweep is an attack.
            let level = if tracked.backup_hits.len() >= 5 {
                rules.tier3_at
            } else {
                soft
            };
            tracked.timed_floor = tracked.timed_floor.max(level);
            tracked.timed_until = tracked.timed_until.max(now + 60_000);
        }
        if let Some(sign) = command {
            tracked.signals.insert(sign.name());
            tracked.timed_floor = tracked.timed_floor.max(soft);
            tracked.timed_until = tracked.timed_until.max(now + 60_000);
        }
        if signals::egress_violation(rules, &event.kind, &event.binary) {
            tracked.signals.insert(signals::EGRESS);
            // The operator wrote this program's list, so a breach is not a guess.
            tracked.timed_floor = tracked.timed_floor.max(rules.tier2_at);
            tracked.timed_until = tracked.timed_until.max(now + 60_000);
        }
        if now >= tracked.timed_until {
            tracked.timed_floor = 0.0;
        }
        let floor = if tracked.lineage { soft } else { 0.0 }.max(tracked.timed_floor);
        if decoy {
            tracked.signals.insert(signals::DECOY);
            scores.composite = 1.0;
            scores.warming_up = false;
        } else if floor > 0.0 {
            scores.composite = scores.composite.max(floor);
            scores.warming_up = false;
        }
        let scores = scores;
        if !scores.warming_up {
            if scores.composite < rules.benign_below {
                tracked.view.streak = 0;
            } else if scores.composite >= rules.tier1_at {
                tracked.view.streak = tracked.view.streak.saturating_add(1);
            }
            // Between the two the streak holds.
        }
        if decoy || command.is_some() {
            // Bait is never touched legitimately, and a command is one event
            // from a program that may exit at once, so there is no streak to wait for.
            tracked.view.streak = tracked.view.streak.max(rules.streak_threshold);
        }
        let seen: Vec<&'static str> = tracked.signals.iter().copied().collect();
        tracked.view.score = scores.composite;
        tracked.view.events += 1;
        tracked.view.last_seen_ms = event.timestamp_ms;

        // At the first anomalous score, give the process a group of its own,
        // so children it starts later cannot escape containment by detaching.
        if self.config.mode == Mode::Enforce
            && !scores.warming_up
            && scores.composite >= rules.tier1_at
            && current.is_none()
            && !self.released.contains(&key)
            && self.prepared.insert(key)
        {
            if let Some(g) = &self.guard {
                g.set(key, GuardMode::Vault);
            }
            match self.responder.prepare(key) {
                Ok(note) if !note.is_empty() => tracing::info!(pid = key.pid, "{note}"),
                Ok(_) | Err(PlatformError::Unsupported(_)) => {}
                Err(e) => tracing::warn!(pid = key.pid, "cannot track process early: {e}"),
            }
        }

        let mut tier = current.unwrap_or(ThreatTier::Clean);
        let streak = tracked.view.streak;
        let wanted = rules.tier_for(scores.composite);
        if streak >= rules.streak_threshold && wanted > tier && !self.released.contains(&key) {
            tier = wanted;
            self.escalate(event, tier, scores.composite, &seen);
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
            signals: seen,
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
            .find(|i| i.kind == IncidentKind::Process && i.process == key && i.is_open())
    }

    fn escalate(&mut self, event: &SecurityEvent, tier: ThreatTier, score: f64, seen: &[&str]) {
        let key = event.process;
        self.policies.insert(key, tier);
        self.guard_set(key, guard_mode(tier));
        let action = match tier {
            ThreatTier::Alert if self.config.tier1_blocks_network => Some(ThreatTier::NetworkBlock),
            ThreatTier::Alert | ThreatTier::Clean => None,
            other => Some(other),
        };
        let (status, note) = match (self.config.mode, action) {
            (_, None) => (IncidentStatus::Alert, "tier 1: alert only".to_string()),
            (Mode::DryRun, Some(a)) => (
                IncidentStatus::Observed,
                format!("dry run: would apply {a:?}"),
            ),
            (Mode::Enforce, Some(a)) => match self.responder.contain(key, a) {
                Ok(done) => (IncidentStatus::Contained, done),
                Err(e) => (IncidentStatus::Failed, format!("{a:?} failed: {e}")),
            },
        };
        let note = if seen.is_empty() {
            note
        } else {
            format!("{note}; warning signs: {}", seen.join(", "))
        };
        tracing::warn!(pid = key.pid, binary = %event.binary.display(), ?tier, score, "{note}");
        let now = crate::unix_secs();
        let existing = self.open_incident(key).map(|i| i.id.clone());
        let before = existing
            .as_ref()
            .and_then(|id| self.incidents.get(id))
            .map(|i| i.tier);
        let id = existing.unwrap_or_else(incident_id);
        let incident = self
            .incidents
            .entry(id.clone())
            .or_insert_with(|| Incident {
                id,
                kind: IncidentKind::Process,
                process: key,
                binary: event.binary.clone(),
                identity: event.identity.clone(),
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
        push_log(incident, note.clone());
        let (id, bin, shown) = (incident.id.clone(), incident.binary.clone(), incident.score);
        self.dirty = true;
        // Keep what is on disk as it stands now. Dry run changes nothing.
        if self.config.mode == Mode::Enforce && tier >= ThreatTier::NetworkBlock {
            self.request_snapshots(&id, now);
        }
        // Tell people about a new incident or a higher tier, not every event.
        if before.is_none_or(|b| tier > b) {
            let kind = if before.is_none() {
                "incident"
            } else {
                "escalated"
            };
            self.notice(kind, &id, tier_number(tier), shown, &bin, note);
        }
    }

    fn notice(
        &mut self,
        kind: &'static str,
        id: &str,
        tier: u8,
        score: f64,
        binary: &Path,
        summary: String,
    ) {
        if self.notices.len() < 512 {
            self.notices.push(Notice {
                at: crate::unix_secs(),
                machine: self.config.machine_id.clone(),
                kind,
                incident: id.to_string(),
                tier,
                score,
                binary: binary.display().to_string(),
                summary,
            });
        }
    }

    /// Hands over what should be sent to people and written to the audit log.
    /// Snapshots to take now, as (volume, incident id).
    pub fn take_snapshot_requests(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.snapshots)
    }

    /// Queues a snapshot of each configured volume, at most one every ten
    /// minutes per volume so a noisy program cannot fill the disk with them.
    fn request_snapshots(&mut self, incident: &str, now: u64) {
        for volume in &self.config.rules.snapshot_volumes {
            let due = self
                .snapshot_asked
                .get(volume)
                .is_none_or(|t| now.saturating_sub(*t) >= 600);
            if due {
                self.snapshot_asked.insert(volume.clone(), now);
                self.snapshots.push((volume.clone(), incident.to_string()));
            }
        }
    }

    pub fn take_notices(&mut self) -> Vec<Notice> {
        std::mem::take(&mut self.notices)
    }

    /// Opens, or adds to, an incident saying the sensors were overrun and
    /// some activity was never scored. Attackers can cause this on purpose.
    pub fn sensor_blind(&mut self, dropped: u64, window_secs: u64) {
        let now = crate::unix_secs();
        let note = format!(
            "the sensors dropped {dropped} events in {window_secs} seconds; activity in that time was not scored"
        );
        tracing::error!("{note}");
        let open = self
            .incidents
            .values_mut()
            .find(|i| i.kind == IncidentKind::SensorBlind && i.is_open());
        let incident = match open {
            Some(i) => i,
            None => {
                let id = incident_id();
                self.incidents.entry(id.clone()).or_insert(Incident {
                    id,
                    kind: IncidentKind::SensorBlind,
                    process: NO_PROCESS,
                    binary: PathBuf::from("aegis sensors"),
                    identity: ProcessIdentity::default(),
                    tier: ThreatTier::Alert,
                    status: IncidentStatus::Alert,
                    score: 0.0,
                    opened_at: now,
                    updated_at: now,
                    log: Vec::new(),
                })
            }
        };
        incident.updated_at = now;
        push_log(incident, note.clone());
        let id = incident.id.clone();
        self.dirty = true;
        self.notice(
            "sensor_blind",
            &id,
            1,
            0.0,
            Path::new("aegis sensors"),
            note,
        );
    }

    /// One DNS lookup seen on the wire. Opens (or adds to) a machine-level
    /// incident when names look like tunnelling or machine-generated lookups.
    pub fn dns_query(&mut self, name: &str, now_ms: u64) {
        if self.config.rules.dns_burst == 0 {
            return;
        }
        let tunnel = self.dns.observe(name, now_ms);
        let odd = name_suspect(name);
        let mut note = None;
        if let Some(parent) = tunnel {
            note = Some(format!(
                "many different names asked under {parent} in a minute, which is how DNS tunnelling carries data"
            ));
        }
        if let Some(why) = odd {
            self.dns_odd.push_back(now_ms);
            while self
                .dns_odd
                .front()
                .is_some_and(|t| now_ms.saturating_sub(*t) > 60_000)
            {
                self.dns_odd.pop_front();
            }
            if self.dns_odd.len() == 5 && note.is_none() {
                note = Some(format!(
                    "five {}s in a minute, the last was {}",
                    why.text(),
                    name.chars().take(80).collect::<String>()
                ));
            }
        }
        let Some(note) = note else { return };
        tracing::warn!("{note}");
        let now = crate::unix_secs();
        let open = self
            .incidents
            .values_mut()
            .find(|i| i.kind == IncidentKind::Dns && i.is_open());
        let (id, fresh) = match open {
            Some(i) => {
                i.updated_at = now;
                push_log(i, note.clone());
                (i.id.clone(), false)
            }
            None => {
                let id = incident_id();
                self.incidents.insert(
                    id.clone(),
                    Incident {
                        id: id.clone(),
                        kind: IncidentKind::Dns,
                        process: NO_PROCESS,
                        binary: PathBuf::from("dns lookups"),
                        identity: ProcessIdentity::default(),
                        tier: ThreatTier::Alert,
                        status: IncidentStatus::Alert,
                        score: 0.6,
                        opened_at: now,
                        updated_at: now,
                        log: vec![note.clone()],
                    },
                );
                (id, true)
            }
        };
        self.dirty = true;
        if fresh {
            self.notice("incident", &id, 1, 0.6, Path::new("dns lookups"), note);
        }
    }

    /// One line from sshd's log. Opens a machine-level incident when an
    /// address guesses passwords, and raises its score if that address then
    /// gets in. It never blocks anything.
    pub fn ssh_line(&mut self, line: &str, now_ms: u64) {
        let burst = self.config.rules.ssh_fail_burst;
        if burst == 0 {
            return;
        }
        let Some(event) = parse_auth_line(line) else {
            return;
        };
        let Some(finding) = self.ssh.observe(&event, burst, now_ms) else {
            return;
        };
        let (note, score) = match finding {
            Finding::Guessing { from, failures } => (
                format!("{failures} failed SSH logins from {from} within a minute"),
                0.6,
            ),
            Finding::GotIn { from, user } => (
                format!("{from} logged in over SSH as {user} after guessing passwords"),
                0.9,
            ),
        };
        tracing::warn!("{note}");
        let now = crate::unix_secs();
        let open = self
            .incidents
            .values_mut()
            .find(|i| i.kind == IncidentKind::Ssh && i.is_open());
        let (id, fresh) = match open {
            Some(i) => {
                i.updated_at = now;
                i.score = i.score.max(score);
                push_log(i, note.clone());
                (i.id.clone(), false)
            }
            None => {
                let id = incident_id();
                self.incidents.insert(
                    id.clone(),
                    Incident {
                        id: id.clone(),
                        kind: IncidentKind::Ssh,
                        process: NO_PROCESS,
                        binary: PathBuf::from("ssh logins"),
                        identity: ProcessIdentity::default(),
                        tier: ThreatTier::Alert,
                        status: IncidentStatus::Alert,
                        score,
                        opened_at: now,
                        updated_at: now,
                        log: vec![note.clone()],
                    },
                );
                (id, true)
            }
        };
        self.dirty = true;
        // Someone getting in is worth telling about even if already reported.
        if fresh || score > 0.8 {
            self.notice("incident", &id, 1, score, Path::new("ssh logins"), note);
        }
    }

    /// Replaces the saved allow list, as read at start.
    pub fn restore_tls_allowed(&mut self, list: aegis_core::tls::TlsAllow) {
        self.tls_allowed = list;
    }

    /// The allow list, if it changed since the last time it was taken.
    pub fn take_tls_allowed_if_changed(&mut self) -> Option<aegis_core::tls::TlsAllow> {
        std::mem::take(&mut self.tls_allowed_dirty).then(|| self.tls_allowed.clone())
    }

    /// Adds to the block list of a running engine; used by the simulator.
    pub(crate) fn block_fingerprint(&mut self, ja4: &str) {
        let list = &mut self.config.rules.tls_blocklist;
        if !list.iter().any(|f| f == ja4) {
            list.push(ja4.to_string());
        }
    }

    /// The JA4 of one outgoing TLS connection. Opens a machine-level incident
    /// when it is on the block list. It never blocks anything itself.
    pub fn tls_hello(&mut self, ja4: &str, destination: &str, program_path: Option<&Path>) {
        let program = program_path.map_or_else(
            || "a program that had already disconnected".to_string(),
            |p| p.display().to_string(),
        );
        let rules = &self.config.rules;
        if rules.tls_log && self.tls_seen.len() < 1000 && self.tls_seen.insert(ja4.to_string()) {
            tracing::info!("new TLS fingerprint {ja4} from {program} to {destination}");
        }
        let listed = rules.tls_blocklist.iter().any(|f| f == ja4);
        let learning = rules.tls_learn;
        let path = program_path.map(|p| p.to_string_lossy().replace('\\', "/"));
        if let (true, Some(path)) = (learning, &path) {
            // Learning records what a program does; it never alerts on it.
            if self.tls_allowed.permits(path, ja4) != Some(true)
                && self.tls_allowed.allow(path, ja4)
            {
                self.tls_allowed_dirty = true;
            }
        }
        let unfamiliar = !learning
            && path
                .as_deref()
                .is_some_and(|p| self.tls_allowed.permits(p, ja4) == Some(false));
        if !listed && !unfamiliar {
            return;
        }
        let note = if listed {
            format!("{program} connected to {destination} with blocked TLS fingerprint {ja4}")
        } else {
            format!("{program} connected to {destination} with TLS fingerprint {ja4}, which it has not used before")
        };
        let now = crate::unix_secs();
        let open = self
            .incidents
            .values_mut()
            .find(|i| i.kind == IncidentKind::Tls && i.is_open());
        let (id, fresh) = match open {
            Some(i) => {
                // The same connection over and over is one line, not thousands.
                if i.log.last().is_some_and(|l| l.ends_with(&note)) {
                    return;
                }
                i.updated_at = now;
                push_log(i, note.clone());
                (i.id.clone(), false)
            }
            None => {
                let id = incident_id();
                self.incidents.insert(
                    id.clone(),
                    Incident {
                        id: id.clone(),
                        kind: IncidentKind::Tls,
                        process: NO_PROCESS,
                        binary: PathBuf::from("tls connections"),
                        identity: ProcessIdentity::default(),
                        tier: ThreatTier::Alert,
                        status: IncidentStatus::Alert,
                        score: 0.7,
                        opened_at: now,
                        updated_at: now,
                        log: vec![note.clone()],
                    },
                );
                (id, true)
            }
        };
        tracing::warn!("{note}");
        self.dirty = true;
        if fresh {
            self.notice("incident", &id, 1, 0.7, Path::new("tls connections"), note);
        }
    }

    /// Opens an incident saying saved state failed its integrity check. It stays
    /// open until an operator acknowledges it with a signed token.
    pub fn integrity_alert(&mut self, note: String) {
        let now = crate::unix_secs();
        tracing::error!("{note}");
        let id = incident_id();
        self.notice(
            "integrity",
            &id.clone(),
            1,
            0.0,
            Path::new("aegis saved state"),
            note.clone(),
        );
        self.incidents.insert(
            id.clone(),
            Incident {
                id,
                kind: IncidentKind::Integrity,
                process: NO_PROCESS,
                binary: PathBuf::from("aegis saved state"),
                identity: ProcessIdentity::default(),
                tier: ThreatTier::Alert,
                status: IncidentStatus::Alert,
                score: 0.0,
                opened_at: now,
                updated_at: now,
                log: vec![note],
            },
        );
        self.dirty = true;
    }

    /// Processes whose containment must survive a restart.
    pub fn contained(&self) -> Vec<ProcessKey> {
        self.incidents
            .values()
            .filter(|i| {
                i.kind == IncidentKind::Process
                    && i.is_open()
                    && matches!(i.status, IncidentStatus::Contained | IncidentStatus::Failed)
            })
            .map(|i| i.process)
            .collect()
    }

    pub fn exemptions(&self) -> usize {
        self.exemptions.len()
    }

    /// Releases an incident on the strength of a signed token.
    pub fn unlock(&mut self, token: &UnlockToken, now: u64) -> Result<Incident, UnlockError> {
        let request = token.verify_with(
            &self.config.operator_key,
            &self.config.ssh_keys,
            &self.config.machine_id,
            now,
        )?;
        self.incidents
            .get(&request.incident_id)
            .filter(|i| i.is_open())
            .ok_or(UnlockError::UnknownIncident)?;
        self.nonces.consume(&request, now)?;
        self.dirty = true;
        self.release(
            &request.incident_id,
            now,
            "released by signed operator token",
        )
        .map_err(UnlockError::Release)
    }

    /// Lets an open incident's process go. Callers have checked authority.
    fn release(&mut self, id: &str, now: u64, note: &str) -> Result<Incident, String> {
        let incident = &self.incidents[id];
        let (key, status, kind) = (incident.process, incident.status, incident.kind);
        if kind != IncidentKind::Process {
            let incident = self.incidents.get_mut(id).expect("checked by the caller");
            incident.status = IncidentStatus::Released;
            incident.updated_at = now;
            push_log(incident, "acknowledged by signed operator token".into());
            let done = incident.clone();
            self.notice(
                "released",
                id,
                0,
                done.score,
                &done.binary,
                "acknowledged by signed operator token".into(),
            );
            return Ok(done);
        }
        // A failed containment may have been partly applied, so release it too.
        if matches!(status, IncidentStatus::Contained | IncidentStatus::Failed)
            && self.config.mode == Mode::Enforce
        {
            match self.responder.release(key) {
                Ok(()) | Err(aegis_platform::PlatformError::Gone(_)) => {}
                Err(e) => return Err(e.to_string()),
            }
            self.prepared.remove(&key);
        } else if status == IncidentStatus::Contained {
            return Err(
                "containment is active; restart the daemon with --enforce to release it".into(),
            );
        }
        if self.prepared.remove(&key) && self.config.mode == Mode::Enforce {
            if let Err(e) = self.responder.forget(key) {
                tracing::warn!(pid = key.pid, "cannot remove tracking group: {e}");
            }
        }
        self.policies.remove(&key);
        self.guard_clear(key);
        self.released.insert(key);
        if let Some(t) = self.processes.get_mut(&key) {
            t.view.streak = 0;
            t.view.tier = ThreatTier::Clean;
        }
        let incident = self.incidents.get_mut(id).expect("checked by the caller");
        incident.status = IncidentStatus::Released;
        incident.updated_at = now;
        push_log(incident, note.into());
        let done = incident.clone();
        self.notice("released", id, 0, done.score, &done.binary, note.into());
        Ok(done)
    }

    /// Approves the program behind an incident as safe, on the strength of a
    /// token signed for that purpose. Its file is pinned by hash, every open
    /// incident from the same program is released, and its events are ignored
    /// from now on.
    pub fn approve(&mut self, token: &UnlockToken, now: u64) -> Result<Approval, ApproveFailure> {
        let request = token.verify_exempt_with(
            &self.config.operator_key,
            &self.config.ssh_keys,
            &self.config.machine_id,
            now,
        )?;
        let incident = self
            .incidents
            .get(&request.incident_id)
            .ok_or(ApproveFailure::UnknownIncident)?;
        if incident.kind != IncidentKind::Process {
            return Err(ApproveFailure::NotAProgram);
        }
        let path = incident.binary.clone();
        let sha256 = self.exemptions.approvable(&path)?;
        // Free the processes first: if that fails, nothing has been approved.
        let open: Vec<String> = self
            .incidents
            .values()
            .filter(|i| i.is_open() && i.kind == IncidentKind::Process && i.binary == path)
            .map(|i| i.id.clone())
            .collect();
        for id in &open {
            self.release(
                id,
                now,
                "released: the program was approved by a signed operator token",
            )
            .map_err(ApproveFailure::Release)?;
        }
        self.nonces.consume(&request, now)?;
        let approval = Approval {
            path,
            sha256,
            incident_id: request.incident_id,
            approved_at: now,
        };
        self.apply(&approval);
        self.dirty = true;
        Ok(approval)
    }

    fn apply(&mut self, approval: &Approval) {
        self.exemptions.add(&aegis_core::Exempt {
            path: approval.path.clone(),
            sha256: approval.sha256.clone(),
        });
        self.approvals.retain(|a| a.path != approval.path);
        self.approvals.push(approval.clone());
    }

    /// Reloads approvals saved by an earlier run.
    pub fn restore_approvals(&mut self, saved: Vec<Approval>) {
        for approval in &saved {
            self.apply(approval);
        }
    }

    pub fn approvals(&self) -> &[Approval] {
        &self.approvals
    }

    /// Withdraws an approval. This only makes Aegis stricter, so the dashboard
    /// token is enough and no signature is needed. Exemptions that come from
    /// the rules file are not touched.
    pub fn revoke(&mut self, path: &std::path::Path) -> bool {
        let before = self.approvals.len();
        self.approvals.retain(|a| a.path != path);
        let removed = self.approvals.len() != before;
        if removed {
            self.exemptions.remove(path);
            // The rules file may list the same path; it still applies.
            if let Some(e) = self.config.rules.exempt.iter().find(|e| e.path == path) {
                self.exemptions.add(e);
            }
            self.dirty = true;
        }
        removed
    }

    fn evict(&mut self, now_ms: u64) {
        let policies = &self.policies;
        // A beacon is judged over beacon_history_ms, so an idle process is
        // kept at least that long or slow beacons would never be seen.
        let limit = if self.processes.len() > MAX_TRACKED {
            30_000
        } else {
            IDLE_EVICT_MS.max(self.config.rules.beacon_history_ms)
        };
        let mut gone = Vec::new();
        self.processes.retain(|k, t| {
            let keep =
                policies.contains_key(k) || now_ms.saturating_sub(t.view.last_seen_ms) < limit;
            if !keep {
                gone.push(*k);
            }
            keep
        });
        for key in gone {
            self.guard_clear(key);
            if self.prepared.remove(&key) && self.config.mode == Mode::Enforce {
                if let Err(e) = self.responder.forget(key) {
                    tracing::debug!(pid = key.pid, "cannot remove tracking group: {e}");
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aegis_crypto::OperatorKeys;
    use aegis_platform::simulate::{scenario, Background, Scenario};
    use rand::{rngs::StdRng, SeedableRng};
    use std::sync::Mutex;

    #[derive(Default)]
    pub struct Spy {
        pub calls: Mutex<Vec<(u32, Option<ThreatTier>)>>,
        pub prepared: Mutex<Vec<u32>>,
        pub forgotten: Mutex<Vec<u32>>,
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
        fn prepare(&self, p: ProcessKey) -> Result<String, PlatformError> {
            self.prepared.lock().unwrap().push(p.pid);
            Ok(String::new())
        }
        fn forget(&self, p: ProcessKey) -> Result<(), PlatformError> {
            self.forgotten.lock().unwrap().push(p.pid);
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
            ssh_keys: Vec::new(),
            verify_exemptions: false,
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
                ThreatTier::Suspend,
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
                beacon.last().unwrap().tier >= ThreatTier::NetworkBlock,
                "seed {seed}: {:?}",
                beacon.last()
            );

            let spike = play(&mut engine, Scenario::Spike, now + 60_000);
            assert_eq!(spike[0].tier, ThreatTier::Clean);
            assert_eq!(engine.incidents().len(), 2, "seed {seed}");

            let renamer = play(&mut engine, Scenario::Renamer, now + 120_000);
            assert_eq!(
                renamer.last().unwrap().tier,
                ThreatTier::Suspend,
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
    fn a_signed_approval_frees_and_then_ignores_the_program() {
        let keys = OperatorKeys::generate();
        let (mut engine, now) = trained(Mode::Enforce, Arc::default(), &keys, 9);
        let events = scenario(Scenario::Ransomware, now + 1000);
        events.iter().for_each(|e| {
            engine.handle(e);
        });
        let id = engine.incidents()[0].id.clone();
        let binary = engine.incidents()[0].binary.clone();

        // A release token is not an approval, and a forged approval is nothing.
        let unlock = UnlockToken::issue(&keys.signing, &id, "host", 500, 60);
        assert!(matches!(
            engine.approve(&unlock, 500),
            Err(ApproveFailure::Token(TokenError::BadSignature))
        ));
        let forged =
            UnlockToken::issue_exempt(&OperatorKeys::generate().signing, &id, "host", 500, 60);
        assert!(engine.approve(&forged, 500).is_err());
        assert!(engine.approvals().is_empty());

        let token = UnlockToken::issue_exempt(&keys.signing, &id, "host", 500, 60);
        let approval = engine.approve(&token, 500).unwrap();
        assert_eq!(approval.path, binary);
        assert_eq!(engine.incidents()[0].status, IncidentStatus::Released);
        // Nothing from that program is scored any more.
        assert!(engine.handle(events.last().unwrap()).is_none());
        // The same token cannot be used twice.
        assert!(matches!(
            engine.approve(&token, 501),
            Err(ApproveFailure::Token(TokenError::Replayed))
        ));

        // Withdrawing it makes the program count again.
        assert!(engine.revoke(&binary));
        assert!(!engine.revoke(&binary));
        assert!(engine.handle(events.last().unwrap()).is_some());
    }

    #[test]
    fn the_guard_follows_a_process_from_first_anomaly_to_release() {
        use aegis_platform::guard::{GuardMode, GuardTable};
        let keys = OperatorKeys::generate();
        let (mut engine, now) = trained(Mode::Enforce, Arc::default(), &keys, 9);
        let table = GuardTable::default();
        engine.set_guard(table.clone());
        let events = scenario(Scenario::Ransomware, now + 1000);
        let pid = events[0].process;
        let mut saw_vault = false;
        for e in &events {
            engine.handle(e);
            saw_vault |= table
                .get(pid.pid)
                .is_some_and(|(_, m)| m == GuardMode::Vault);
        }
        assert!(saw_vault, "copies start at the first anomalous event");
        assert_eq!(table.get(pid.pid).unwrap().1, GuardMode::Deny);

        let id = engine.incidents()[0].id.clone();
        engine
            .unlock(
                &UnlockToken::issue(&keys.signing, &id, "host", 500, 60),
                500,
            )
            .unwrap();
        assert!(table.get(pid.pid).is_none());
    }

    #[test]
    fn dry_run_never_arms_the_guard() {
        use aegis_platform::guard::GuardTable;
        let keys = OperatorKeys::generate();
        let (mut engine, now) = trained(Mode::DryRun, Arc::default(), &keys, 9);
        let table = GuardTable::default();
        engine.set_guard(table.clone());
        play(&mut engine, Scenario::Ransomware, now + 1000);
        assert!(table.is_empty());
    }

    #[test]
    fn an_integrity_alert_stays_open_until_a_signed_acknowledgement() {
        let keys = OperatorKeys::generate();
        let (mut engine, _) = trained(Mode::Enforce, Arc::default(), &keys, 9);
        engine.integrity_alert("the saved baseline failed its checksum".into());
        let incident = engine.incidents().remove(0);
        assert_eq!(incident.kind, IncidentKind::Integrity);
        assert!(incident.is_open());
        let token = UnlockToken::issue(&keys.signing, &incident.id, "host", 500, 60);
        assert_eq!(
            engine.unlock(&token, 500).unwrap().status,
            IncidentStatus::Released
        );
    }

    #[test]
    fn approvals_survive_a_restart() {
        let keys = OperatorKeys::generate();
        let (mut first, now) = trained(Mode::Enforce, Arc::default(), &keys, 9);
        let events = scenario(Scenario::Ransomware, now + 1000);
        events.iter().for_each(|e| {
            first.handle(e);
        });
        let id = first.incidents()[0].id.clone();
        let token = UnlockToken::issue_exempt(&keys.signing, &id, "host", 500, 60);
        first.approve(&token, 500).unwrap();

        let (mut second, _) = trained(Mode::Enforce, Arc::default(), &keys, 9);
        assert!(second.handle(events.last().unwrap()).is_some());
        second.restore_approvals(first.approvals().to_vec());
        assert!(second.handle(events.last().unwrap()).is_none());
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

    #[test]
    fn people_are_told_once_per_tier_and_on_release() {
        let keys = OperatorKeys::generate();
        let (mut engine, now) = trained(Mode::Enforce, Arc::default(), &keys, 4);
        play(&mut engine, Scenario::Ransomware, now + 1000);
        let notices = engine.take_notices();
        assert!(!notices.is_empty());
        assert_eq!(notices[0].kind, "incident");
        // One per new tier, not one per event.
        assert!(notices.len() <= 3, "{notices:?}");
        assert!(engine.take_notices().is_empty());
        let id = engine.incidents()[0].id.clone();
        let token = UnlockToken::issue(&keys.signing, &id, "host", now / 1000 + 10, 60);
        engine.unlock(&token, now / 1000 + 10).unwrap();
        assert_eq!(engine.take_notices().last().unwrap().kind, "released");
    }

    #[test]
    fn breaking_an_egress_list_blocks_the_network() {
        let keys = OperatorKeys::generate();
        let config = EngineConfig {
            rules: Rules {
                egress: vec![aegis_core::Egress {
                    program: aegis_platform::simulate::SIMULATED_EGRESS_PROGRAM.into(),
                    allow: vec!["10.0.0.0/8:443".into()],
                }],
                ..Rules::default()
            },
            mode: Mode::Enforce,
            tier1_blocks_network: false,
            machine_id: "host".into(),
            operator_key: keys.signing.verifying_key(),
            ssh_keys: Vec::new(),
            verify_exemptions: false,
        };
        let mut engine = Engine::new(config, Detector::new(1), Arc::new(Spy::default()));
        let hits = play(&mut engine, Scenario::Egress, 1000);
        let last = hits.last().expect("the breach raised nothing");
        assert!(last.tier >= ThreatTier::NetworkBlock, "{last:?}");
        assert!(last.signals.contains(&"egress_violation"));
    }

    #[test]
    fn a_risky_command_raises_an_alert_and_never_contains() {
        let keys = OperatorKeys::generate();
        let (mut engine, now) = trained(Mode::Enforce, Arc::default(), &keys, 3);
        let ev = |cmd: &str, pid: u32| SecurityEvent {
            process: ProcessKey { pid, start_time: 1 },
            ppid: 1,
            timestamp_ms: now + 10,
            binary: "/usr/sbin/useradd".into(),
            identity: ProcessIdentity::default(),
            parent_binary: None,
            kind: EventKind::Exec {
                cmdline: cmd.into(),
            },
        };
        // An ordinary command is ignored.
        assert!(engine.handle(&ev("systemctl status ssh", 9001)).is_none());
        let hit = engine
            .handle(&ev("useradd -m eve", 9002))
            .expect("no record");
        assert_eq!(hit.tier, ThreatTier::Alert, "{hit:?}");
        assert!(hit.signals.contains(&"command_adds_account"));
    }

    #[test]
    fn containment_asks_for_snapshots_only_when_enforcing() {
        for (mode, expected) in [(Mode::Enforce, 1), (Mode::DryRun, 0)] {
            let keys = OperatorKeys::generate();
            let (mut engine, now) = trained(mode, Arc::default(), &keys, 2);
            engine.config.rules.snapshot_volumes = vec!["zfs:tank/home".into()];
            play(&mut engine, Scenario::Ransomware, now + 1000);
            // A second attack soon after does not take another.
            play(&mut engine, Scenario::Ransomware, now + 60_000);
            assert_eq!(engine.take_snapshot_requests().len(), expected, "{mode:?}");
        }
    }

    #[test]
    fn only_a_listed_tls_fingerprint_opens_an_incident() {
        let keys = OperatorKeys::generate();
        let (mut engine, _) = trained(Mode::Enforce, Arc::default(), &keys, 2);
        let bad = "t13d1516h2_8daaf6152771_e5627efa2ab1";
        engine.config.rules.tls_blocklist = vec![bad.into()];
        engine.tls_hello(
            "t13d0000h2_000000000000_000000000000",
            "203.0.113.5:443",
            None,
        );
        for _ in 0..50 {
            engine.tls_hello(bad, "203.0.113.5:443", Some(Path::new("/tmp/x")));
        }
        let tls: Vec<_> = engine
            .incidents()
            .into_iter()
            .filter(|i| i.kind == IncidentKind::Tls)
            .collect();
        assert_eq!(tls.len(), 1);
        assert_eq!(tls[0].log.len(), 1);
        assert!(tls[0].log[0].contains("/tmp/x"));
    }

    #[test]
    fn a_remembered_program_with_a_new_fingerprint_is_flagged() {
        let keys = OperatorKeys::generate();
        let (mut engine, _) = trained(Mode::Enforce, Arc::default(), &keys, 2);
        let (usual, odd) = (
            "t13d1516h2_8daaf6152771_e5627efa2ab1",
            "t13d0000h2_000000000000_000000000000",
        );
        let curl = Some(Path::new("/usr/bin/curl"));
        let open = |e: &Engine| {
            e.incidents()
                .iter()
                .filter(|i| i.kind == IncidentKind::Tls)
                .count()
        };
        // While learning, anything goes and is remembered.
        engine.config.rules.tls_learn = true;
        engine.tls_hello(usual, "203.0.113.5:443", curl);
        engine.tls_hello(odd, "203.0.113.5:443", curl);
        assert_eq!(open(&engine), 0);
        assert!(engine.take_tls_allowed_if_changed().is_some());
        assert!(engine.take_tls_allowed_if_changed().is_none());
        // Learning over: start again from only the usual one.
        let mut list = aegis_core::tls::TlsAllow::default();
        list.allow("/usr/bin/curl", usual);
        engine.restore_tls_allowed(list);
        engine.config.rules.tls_learn = false;
        engine.tls_hello(usual, "203.0.113.5:443", curl);
        engine.tls_hello(odd, "203.0.113.5:443", Some(Path::new("/usr/bin/wget")));
        assert_eq!(open(&engine), 0, "an unlisted program is not judged");
        engine.tls_hello(odd, "198.51.100.9:443", curl);
        assert_eq!(open(&engine), 1);
    }

    #[test]
    fn ssh_guessing_opens_one_incident_and_notes_a_success() {
        let keys = OperatorKeys::generate();
        let (mut engine, now) = trained(Mode::Enforce, Arc::default(), &keys, 2);
        let line =
            |m: &str| format!("Dec 16 10:00:01 web sshd[1]: {m} from 203.0.113.5 port 4 ssh2");
        for i in 0..25u64 {
            engine.ssh_line(&line("Failed password for root"), now + i * 100);
        }
        engine.ssh_line(&line("Accepted password for root"), now + 5000);
        let ssh: Vec<_> = engine
            .incidents()
            .into_iter()
            .filter(|i| i.kind == IncidentKind::Ssh)
            .collect();
        assert_eq!(ssh.len(), 1);
        assert_eq!(ssh[0].log.len(), 2);
        assert!(ssh[0].score > 0.8);
    }

    #[test]
    fn dns_tunnelling_opens_one_machine_incident() {
        let keys = OperatorKeys::generate();
        let (mut engine, _) = trained(Mode::Enforce, Arc::default(), &keys, 2);
        for i in 0..200u64 {
            engine.dns_query("www.example.com", 1000 + i);
        }
        assert!(engine
            .incidents()
            .iter()
            .all(|i| i.kind != IncidentKind::Dns));
        for i in 0..80u64 {
            engine.dns_query(
                &format!("{:x}.t.evil-tunnel.example", 0xfeed_0000 + i * 7919),
                5000 + i * 50,
            );
        }
        let dns: Vec<_> = engine
            .incidents()
            .into_iter()
            .filter(|i| i.kind == IncidentKind::Dns)
            .collect();
        assert_eq!(dns.len(), 1);
        assert!(dns[0].log[0].contains("evil-tunnel.example"));
        assert_eq!(
            engine
                .take_notices()
                .iter()
                .filter(|n| n.kind == "incident")
                .count(),
            1
        );
    }

    /// A release signed by an SSH key, made by OpenSSH itself. Skipped when
    /// `ssh-keygen` is missing.
    #[test]
    fn an_ssh_key_can_release_an_incident() {
        use std::process::Command;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("k");
        let made = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "yubi", "-f"])
            .arg(&key)
            .status();
        if !matches!(made, Ok(s) if s.success()) {
            return;
        }
        let keys = OperatorKeys::generate();
        let (mut engine, now) = trained(Mode::Enforce, Arc::default(), &keys, 4);
        engine.config.ssh_keys = aegis_crypto::SshKey::parse_file(
            &std::fs::read_to_string(dir.path().join("k.pub")).unwrap(),
        )
        .unwrap();
        play(&mut engine, Scenario::Ransomware, now + 1000);
        let id = engine.incidents()[0].id.clone();
        let at = crate::unix_secs();
        let sign = |ns: &str| {
            let payload = UnlockToken::new_payload(&id, "host", at, 60);
            let file = dir.path().join("p");
            std::fs::write(&file, &payload).unwrap();
            assert!(Command::new("ssh-keygen")
                .args(["-Y", "sign", "-n", ns, "-f"])
                .arg(&key)
                .arg(&file)
                .status()
                .unwrap()
                .success());
            let sig = std::fs::read_to_string(dir.path().join("p.sig")).unwrap();
            std::fs::remove_file(dir.path().join("p.sig")).unwrap();
            UnlockToken::from_ssh(payload, sig)
        };
        // Signed for approvals, it cannot release.
        assert!(engine.unlock(&sign(UnlockToken::NS_EXEMPT), at).is_err());
        let released = engine.unlock(&sign(UnlockToken::NS_UNLOCK), at).unwrap();
        assert_eq!(released.status, IncidentStatus::Released);
    }

    #[test]
    fn a_policy_changes_the_rules_but_not_where_the_machine_reports() {
        let keys = OperatorKeys::generate();
        let (mut engine, _) = trained(Mode::Enforce, Arc::default(), &keys, 2);
        engine.config.rules.notify.fleet_url = Some("https://fleet.example".into());
        engine.config.rules.notify.fleet_token = Some("t".into());
        let mut next = Rules::from_toml(
            "streak_threshold = 5
",
        )
        .unwrap();
        next.notify.fleet_url = Some("https://evil.example".into());
        engine.apply_policy(next).unwrap();
        assert_eq!(engine.rules().streak_threshold, 5);
        assert_eq!(
            engine.rules().notify.fleet_url.as_deref(),
            Some("https://fleet.example")
        );
        let bad = Rules {
            streak_threshold: 0,
            ..Rules::default()
        };
        assert!(engine.apply_policy(bad).is_err());
        assert_eq!(engine.rules().streak_threshold, 5);
    }

    #[test]
    fn touching_a_decoy_suspends_at_once() {
        let keys = OperatorKeys::generate();
        let spy = Arc::new(Spy::default());
        let (mut engine, now) = trained(Mode::Enforce, spy.clone(), &keys, 2);
        engine.set_decoys(Decoys::from_paths(
            aegis_platform::simulate::SIMULATED_DECOYS,
        ));
        let hits = play(&mut engine, Scenario::Decoy, now + 1000);
        let last = hits.last().expect("the decoy write raised nothing");
        assert_eq!(last.tier, ThreatTier::Suspend);
        assert!(last.signals.contains(&"decoy_touched"));
    }

    #[test]
    fn decoys_work_before_the_baseline_is_learned() {
        let keys = OperatorKeys::generate();
        let config = EngineConfig {
            rules: Rules::default(),
            mode: Mode::Enforce,
            tier1_blocks_network: false,
            machine_id: "host".into(),
            operator_key: keys.signing.verifying_key(),
            ssh_keys: Vec::new(),
            verify_exemptions: false,
        };
        let mut engine = Engine::new(config, Detector::new(1), Arc::new(Spy::default()));
        engine.set_decoys(Decoys::from_paths(
            aegis_platform::simulate::SIMULATED_DECOYS,
        ));
        let hits = play(&mut engine, Scenario::Decoy, 1000);
        assert_eq!(hits.last().map(|r| r.tier), Some(ThreatTier::Suspend));
    }

    #[test]
    fn a_decoy_does_not_fire_without_decoys() {
        let keys = OperatorKeys::generate();
        let (mut engine, now) = trained(Mode::Enforce, Arc::default(), &keys, 2);
        let hits = play(&mut engine, Scenario::Decoy, now + 1000);
        assert!(hits.iter().all(|r| r.tier < ThreatTier::Suspend));
    }

    #[test]
    fn warning_signs_raise_the_floor() {
        for (kind, name) in [
            (Scenario::Lineage, "odd_parent"),
            (Scenario::BackupWipe, "backup_tampering"),
            (Scenario::Persistence, "persistence"),
            (Scenario::Command, "command"),
        ] {
            let keys = OperatorKeys::generate();
            let (mut engine, now) = trained(Mode::Enforce, Arc::default(), &keys, 4);
            let hits = play(&mut engine, kind, now + 1000);
            let last = hits
                .last()
                .unwrap_or_else(|| panic!("{kind:?} raised nothing"));
            assert!(last.tier >= ThreatTier::Alert, "{kind:?}: {last:?}");
            assert!(
                !last.signals.is_empty(),
                "{kind:?} left no signal: {last:?}"
            );
            let _ = name;
        }
    }

    #[test]
    fn evasions_from_the_review_are_caught() {
        for seed in [1, 2, 3, 4, 5] {
            let keys = OperatorKeys::generate();
            let spy = Arc::new(Spy::default());
            let (mut engine, now) = trained(Mode::Enforce, spy.clone(), &keys, seed);

            // A copy named like a system service is not exempt any more.
            let masquerade = play(&mut engine, Scenario::Masquerade, now + 1000);
            assert!(!masquerade.is_empty(), "seed {seed}: /tmp/sshd was exempt");
            assert_eq!(
                masquerade.last().unwrap().tier,
                ThreatTier::Suspend,
                "seed {seed}: {:?}",
                masquerade.last()
            );

            // Encryption past a readable start, keeping file names.
            let intermittent = play(&mut engine, Scenario::Intermittent, now + 30_000);
            assert!(
                intermittent.last().unwrap().tier >= ThreatTier::NetworkBlock,
                "seed {seed}: {:?}",
                intermittent.last()
            );

            // A jittered beacon on port 443.
            let https = play(&mut engine, Scenario::HttpsBeacon, now + 60_000);
            assert!(
                https.last().unwrap().tier >= ThreatTier::NetworkBlock,
                "seed {seed}: {:?}",
                https.last()
            );
        }
    }

    #[test]
    fn a_process_gets_its_own_group_before_it_is_contained() {
        let keys = OperatorKeys::generate();
        let spy = Arc::new(Spy::default());
        let (mut engine, now) = trained(Mode::Enforce, spy.clone(), &keys, 3);
        assert!(spy.prepared.lock().unwrap().is_empty());
        let records = play(&mut engine, Scenario::Ransomware, now + 1000);
        let pid = records[0].pid;
        let prepared = spy.prepared.lock().unwrap().clone();
        assert_eq!(prepared.iter().filter(|p| **p == pid).count(), 1);
        assert!(spy
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|(p, t)| *p == pid && t.is_some()));
    }

    #[test]
    fn dry_run_never_prepares() {
        let keys = OperatorKeys::generate();
        let spy = Arc::new(Spy::default());
        let (mut engine, now) = trained(Mode::DryRun, spy.clone(), &keys, 3);
        play(&mut engine, Scenario::Ransomware, now + 1000);
        assert!(spy.prepared.lock().unwrap().is_empty());
    }

    #[test]
    fn dropped_events_open_one_sensor_blind_incident() {
        let keys = OperatorKeys::generate();
        let (mut engine, _) = trained(Mode::Enforce, Arc::default(), &keys, 3);
        engine.sensor_blind(150, 60);
        engine.sensor_blind(400, 30);
        let blind: Vec<_> = engine
            .incidents()
            .into_iter()
            .filter(|i| i.kind == IncidentKind::SensorBlind)
            .collect();
        assert_eq!(blind.len(), 1);
        assert_eq!(blind[0].log.len(), 2);
        assert!(engine.contained().is_empty());

        let token = UnlockToken::issue(&keys.signing, &blind[0].id, "host", 500, 60);
        assert_eq!(
            engine.unlock(&token, 500).unwrap().status,
            IncidentStatus::Released
        );
        engine.sensor_blind(120, 60);
        let open = engine
            .incidents()
            .into_iter()
            .filter(|i| i.kind == IncidentKind::SensorBlind && i.is_open())
            .count();
        assert_eq!(open, 1);
    }

    #[test]
    fn incidents_record_who_ran_the_process() {
        let keys = OperatorKeys::generate();
        let (mut engine, now) = trained(Mode::Enforce, Arc::default(), &keys, 3);
        play(&mut engine, Scenario::Ransomware, now + 1000);
        let incident = &engine.incidents()[0];
        assert_eq!(incident.identity.uid, Some(1000));
        assert!(incident.identity.cgroup.is_some());
    }

    #[test]
    fn version_one_incidents_still_load() {
        let old = r#"{"id":"inc-1","process":{"pid":5,"start_time":9},"binary":"/tmp/x",
            "tier":"lockdown","status":"contained","score":0.9,"opened_at":1,"updated_at":2,"log":[]}"#;
        let incident: Incident = serde_json::from_str(old).unwrap();
        assert_eq!(incident.tier, ThreatTier::Suspend);
        assert_eq!(incident.kind, IncidentKind::Process);
    }
}
