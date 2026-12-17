//! Wires sensors, engine, persistence and API together.

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use aegis_core::{Rules, SecurityEvent};
use aegis_crypto::{OperatorKeys, UsedNonces};
use aegis_ml::Detector;
use aegis_platform::{
    simulate::{Background, SimulatedResponder},
    EventSink, Responder,
};
use anyhow::{bail, Context, Result};
use rand::{rngs::StdRng, Rng, SeedableRng};

use crate::{
    api::{router, Shared},
    audit::AuditLog,
    decoys::Decoys,
    engine::{Approval, Engine, EngineConfig, Incident, Mode},
    notify::{self, Notifier},
    state::{Signed, StateDir},
};

/// SSH public keys (a YubiKey's `id_ed25519_sk.pub`, for example) allowed to
/// sign unlock and approval tokens, one per line in `operator.ssh.pub`.
fn load_ssh_keys(state: &StateDir) -> Result<Vec<aegis_crypto::SshKey>> {
    match std::fs::read_to_string(state.file("operator.ssh.pub")) {
        Ok(text) => aegis_crypto::SshKey::parse_file(&text)
            .map_err(|e| anyhow::anyhow!("operator.ssh.pub is not valid: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// The second-opinion forest built by `aegis-bench train`.
const DEFAULT_FOREST: &str = include_str!("../../../model/second-opinion.json");

/// A `second-opinion.json` in the state folder replaces the built-in one.
fn load_forest(state: &StateDir) -> Option<aegis_ml::forest::Forest> {
    let text = std::fs::read_to_string(state.file("second-opinion.json"))
        .unwrap_or_else(|_| DEFAULT_FOREST.to_string());
    match serde_json::from_str::<aegis_ml::forest::Forest>(&text) {
        Ok(f) if f.columns() == 6 => Some(f),
        _ => {
            tracing::warn!("the second-opinion model is unusable; running without it");
            None
        }
    }
}

const APPLIED_POLICY: &str = "applied-policy.json";

/// Checks a signed policy and applies it if it is newer than the one already
/// in force. Returns the version now in force.
fn apply_signed(
    shared: &Shared,
    state: &StateDir,
    policy: &aegis_crypto::SignedPolicy,
) -> Result<u64> {
    let key = shared.engine().operator_key();
    let body = policy.verify(&key).map_err(|e| anyhow::anyhow!("{e}"))?;
    let current = state
        .load_json::<aegis_crypto::SignedPolicy>(APPLIED_POLICY)?
        .and_then(|p| p.verify(&key).ok())
        .map_or(0, |b| b.version);
    if body.version <= current {
        return Ok(current);
    }
    let rules = Rules::from_toml(&body.rules_toml)?;
    shared
        .engine()
        .apply_policy(rules)
        .map_err(|e| anyhow::anyhow!("the policy's rules were refused: {e}"))?;
    state.save_json(APPLIED_POLICY, policy)?;
    tracing::info!("applied signed policy version {}", body.version);
    Ok(body.version)
}

/// Reports in to the fleet server and picks up newer signed policy. Its own
/// thread, so a slow server never slows detection.
fn fleet_sync(
    shared: Arc<Shared>,
    state: StateDir,
    url: String,
    token: String,
    stop: Arc<AtomicBool>,
) {
    thread::spawn(move || {
        let url = url.trim_end_matches('/').to_string();
        let mut waited = 60;
        while !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_secs(1));
            waited += 1;
            if waited < 60 {
                continue;
            }
            waited = 0;
            let applied = state
                .load_json::<aegis_crypto::SignedPolicy>(APPLIED_POLICY)
                .ok()
                .flatten()
                .and_then(|p| p.verify(&shared.engine().operator_key()).ok())
                .map_or(0, |b| b.version);
            let auth = format!("Bearer {token}");
            let beat = ureq::post(&format!("{url}/fleet/heartbeat"))
                .timeout(Duration::from_secs(10))
                .set("Authorization", &auth)
                .send_json(serde_json::json!({ "version": env!("CARGO_PKG_VERSION"), "policy_version": applied }));
            if let Err(e) = beat {
                tracing::warn!("cannot reach the fleet server: {e}");
                continue;
            }
            match ureq::get(&format!("{url}/fleet/policy"))
                .timeout(Duration::from_secs(10))
                .set("Authorization", &auth)
                .call()
            {
                Ok(r) => match r.into_json::<aegis_crypto::SignedPolicy>() {
                    Ok(p) => {
                        if let Err(e) = apply_signed(&shared, &state, &p) {
                            tracing::error!("fleet policy not applied: {e:#}");
                        }
                    }
                    Err(e) => tracing::error!("fleet policy unreadable: {e}"),
                },
                Err(ureq::Error::Status(404, _)) => {}
                Err(e) => tracing::warn!("cannot fetch fleet policy: {e}"),
            }
        }
    });
}

const INCIDENTS: &str = "incidents.json";
const NONCES: &str = "nonces.json";
const APPROVALS: &str = "approvals.json";
const TLS_ALLOWED: &str = "tls-allowed.json";
const BASELINE: &str = "baseline.json";
const QUEUE: usize = 8192;
/// Version of the saved baseline. Version 0.2.0 changed the beacon and
/// entropy features, so a baseline learned by 0.1.0 no longer fits.
const BASELINE_FORMAT: u32 = 2;
const DROP_WINDOW: Duration = Duration::from_secs(60);

#[derive(serde::Serialize)]
struct SavedBaseline<'a> {
    format: u32,
    detector: &'a Detector,
}

#[derive(serde::Deserialize)]
struct LoadedBaseline {
    format: u32,
    detector: Detector,
}

/// The saved baseline, or `None` when there is none or it is from an older
/// version, in which case the engine learns again from scratch.
fn load_baseline(state: &StateDir, alerts: &mut Vec<String>) -> Result<Option<Detector>> {
    let value = match state.load_signed::<serde_json::Value>(BASELINE)? {
        Signed::Missing => return Ok(None),
        Signed::Valid(v) => v,
        Signed::Legacy(v) => {
            tracing::info!("the saved baseline has no checksum yet; it is signed from now on");
            v
        }
        Signed::Tampered(why) => {
            alerts.push(format!(
                "the saved baseline was discarded and is being learned again: {why}"
            ));
            return Ok(None);
        }
    };
    match value.get("format").and_then(serde_json::Value::as_u64) {
        Some(f) if f == u64::from(BASELINE_FORMAT) => {
            let loaded: LoadedBaseline = serde_json::from_value(value)
                .with_context(|| format!("{} is damaged", state.file(BASELINE).display()))?;
            debug_assert_eq!(loaded.format, BASELINE_FORMAT);
            Ok(Some(loaded.detector))
        }
        found => {
            tracing::warn!(
                "discarding the saved baseline (format {}); this version measures beacons and \
                 file contents differently, so the baseline is learned again during warm-up",
                found.map_or_else(|| "1".to_string(), |f| f.to_string())
            );
            Ok(None)
        }
    }
}

pub struct Options {
    pub state: StateDir,
    pub rules: Rules,
    pub mode: Mode,
    pub tier1_blocks_network: bool,
    pub simulate: bool,
    pub watch: Vec<PathBuf>,
    pub listen: SocketAddr,
    /// Turn on the inline guard (needs enforce mode on Linux).
    pub guard: bool,
    /// Read DNS lookups off the wire (Linux, root).
    pub dns: bool,
}

const DECOYS: &str = "decoys.json";

/// Places a program changes to survive a reboot, that exist on this machine.
/// Watching them is what lets the persistence warning sign work.
fn persistence_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = [
        "/etc/cron.d",
        "/etc/crontab",
        "/var/spool/cron",
        "/etc/systemd/system",
        "/etc/rc.local",
        "/etc/ld.so.preload",
        "/etc/profile.d",
        "/etc/sudoers.d",
        "/root/.ssh",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    if let Ok(homes) = std::fs::read_dir("/home") {
        out.extend(homes.flatten().map(|h| h.path().join(".ssh")));
    }
    out.retain(|p| p.exists());
    out
}

/// Plants the decoys (or finds the ones from last time) and tells the engine.
fn start_decoys(engine: &mut Engine, state: &StateDir, watch: &[PathBuf]) -> String {
    let extra = engine.rules().decoy_folders.clone();
    let salt = state.read_text("machine.id").unwrap_or_default();
    let mut found = Decoys::plant(watch, &extra, &salt).unwrap_or_default();
    // Ones from an earlier run that were moved or removed come back.
    if let Ok(Some(old)) = state.load_json::<Vec<(PathBuf, String)>>(DECOYS) {
        let old = Decoys::restore(old);
        old.repair();
        for (p, h) in old.saved() {
            if !found.is_decoy(&p) && p.exists() {
                found = Decoys::restore([found.saved(), vec![(p, h)]].concat());
            }
        }
    }
    found.repair();
    if let Err(e) = state.save_json(DECOYS, &found.saved()) {
        tracing::warn!("cannot save the decoy list: {e}");
    }
    let n = found.len();
    engine.set_decoys(found);
    if n == 0 {
        "decoys OFF (no watched folder to plant them in)".into()
    } else {
        format!("decoys: {n} bait file(s); touching one suspends the program")
    }
}

/// Trains the simulator's baseline so a demo is useful immediately.
fn pretrain(engine: &mut Engine) {
    let mut rng = StdRng::from_entropy();
    let mut background = Background::default();
    let mut at = crate::unix_ms().saturating_sub(800_000);
    for _ in 0..8000 {
        at += 100;
        engine.handle(&background.next(at, &mut rng));
    }
}

fn simulate_background(sender: SyncSender<SecurityEvent>, stop: Arc<AtomicBool>) {
    thread::spawn(move || {
        let mut rng = StdRng::from_entropy();
        let mut background = Background::default();
        while !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(rng.gen_range(70..130)));
            if sender
                .send(background.next(crate::unix_ms(), &mut rng))
                .is_err()
            {
                break;
            }
        }
    });
}

/// Starts the inline guard and says what happened. A failure is reported,
/// not fatal: the rest of Aegis keeps working without it.
fn start_guard(
    engine: &mut Engine,
    mode: Mode,
    simulate: bool,
    watch: &[PathBuf],
    state: &StateDir,
) -> String {
    use aegis_platform::{guard::GuardTable, vault::Vault};
    if mode != Mode::Enforce || simulate {
        return "inline guard OFF (needs --enforce)".into();
    }
    if watch.is_empty() {
        return "inline guard OFF (no --watch folder)".into();
    }
    let rules = engine.rules();
    let (max_file, budget, keep) = (
        rules.vault_max_file_mb << 20,
        rules.vault_budget_mb << 20,
        Duration::from_secs(rules.vault_keep_days * 86_400),
    );
    let vault = match Vault::open(&state.file("vault"), max_file, budget) {
        Ok(mut v) => {
            let purged = v.purge_older_than(keep);
            if purged > 0 {
                tracing::info!("removed {purged} old vault folder(s)");
            }
            Arc::new(Mutex::new(v))
        }
        Err(e) => return format!("inline guard OFF (cannot open the vault: {e})"),
    };
    let table = GuardTable::default();
    match aegis_platform::start_guard(watch, table.clone(), Some(vault)) {
        Ok(()) => {
            engine.set_guard(table);
            "inline guard: suspicious programs are copied from, then refused once suspended".into()
        }
        Err(e) => {
            tracing::warn!("inline guard is not running: {e}");
            format!("inline guard OFF ({e})")
        }
    }
}

/// Saves what must survive a restart. Simulated data is never persisted.
fn persist(shared: &Shared, state: &StateDir, simulate: bool, baseline: bool) {
    if simulate {
        return;
    }
    // Serialize under the lock, write outside it.
    let (changed, detector) = {
        let mut engine = shared.engine();
        let changed = std::mem::take(&mut engine.dirty).then(|| {
            (
                engine.incidents(),
                engine.nonces.clone(),
                engine.approvals().to_vec(),
            )
        });
        (changed, baseline.then(|| engine.detector.clone()))
    };
    if let Some((incidents, nonces, approvals)) = changed {
        let result = state
            .save_json(NONCES, &nonces)
            .and_then(|()| state.save_signed(APPROVALS, &approvals))
            .and_then(|()| state.save_json(INCIDENTS, &incidents));
        if let Err(e) = result {
            tracing::error!("cannot save incidents: {e:#}");
            shared.engine().dirty = true;
        }
    }
    let allowed = shared.engine().take_tls_allowed_if_changed();
    if let Some(list) = allowed {
        if let Err(e) = state.save_signed(TLS_ALLOWED, &list) {
            tracing::error!("cannot save the TLS allow list: {e:#}");
            shared.engine().tls_allowed_dirty = true;
        }
    }
    if let Some(d) = detector {
        let saved = SavedBaseline {
            format: BASELINE_FORMAT,
            detector: &d,
        };
        if let Err(e) = state.save_signed(BASELINE, &saved) {
            tracing::error!("cannot save baseline: {e:#}");
        }
    }
}

/// What the engine loop hands findings to.
struct Outputs {
    audit: Option<AuditLog>,
    notifier: Option<Notifier>,
    dns_rx: Option<Receiver<(String, u64)>>,
    ssh_rx: Option<Receiver<String>>,
    tls_rx: Option<Receiver<aegis_platform::TlsHello>>,
}

fn engine_loop(
    shared: Arc<Shared>,
    events: Receiver<SecurityEvent>,
    state: StateDir,
    simulate: bool,
    stop: Arc<AtomicBool>,
    outputs: Outputs,
) {
    let Outputs {
        mut audit,
        notifier,
        dns_rx,
        ssh_rx,
        tls_rx,
    } = outputs;
    let mut saved = Instant::now();
    let threshold = shared.engine().rules().dropped_events_alert;
    let mut window_start = Instant::now();
    let mut window_base = shared.dropped.load(Ordering::Relaxed);
    while !stop.load(Ordering::Relaxed) {
        shared.tick.store(crate::unix_ms(), Ordering::Relaxed);
        let total = shared.dropped.load(Ordering::Relaxed);
        let lost = total.saturating_sub(window_base);
        if lost >= threshold {
            let secs = window_start.elapsed().as_secs().max(1);
            shared.engine().sensor_blind(lost, secs);
            (window_start, window_base) = (Instant::now(), total);
        } else if window_start.elapsed() >= DROP_WINDOW {
            (window_start, window_base) = (Instant::now(), total);
        }
        match events.recv_timeout(Duration::from_millis(200)) {
            Ok(event) => {
                shared.engine().handle(&event);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if let Some(rx) = &dns_rx {
            let mut taken = 0;
            while let Ok((name, at)) = rx.try_recv() {
                shared.engine().dns_query(&name, at);
                taken += 1;
                if taken >= 500 {
                    break;
                }
            }
        }
        if let Some(rx) = &ssh_rx {
            for line in rx.try_iter().take(500) {
                shared.engine().ssh_line(&line, crate::unix_ms());
            }
        }
        if let Some(rx) = &tls_rx {
            for h in rx.try_iter().take(500) {
                let destination = h.destination.to_string();
                shared
                    .engine()
                    .tls_hello(&h.ja4, &destination, h.program.as_deref());
            }
        }
        let wanted = shared.engine().take_snapshot_requests();
        for (spec, incident) in wanted {
            let Some(volume) = aegis_core::snapshot::Volume::parse(&spec) else {
                continue;
            };
            let tag = format!("aegis-{}", crate::unix_ms());
            if let Some(log) = audit.as_mut() {
                if let Err(e) = log.append("snapshot", &format!("{spec} as {tag} for {incident}")) {
                    tracing::error!("cannot write the audit log: {e:#}");
                }
            }
            // Off the engine's thread: a busy pool can take a while.
            thread::spawn(
                move || match aegis_platform::snapshot::take(&volume, &tag) {
                    Ok(made) => tracing::warn!("snapshot taken for {incident}: {made}"),
                    Err(e) => tracing::error!("snapshot of {spec} failed: {e}"),
                },
            );
        }
        let notices = shared.engine().take_notices();
        for notice in notices {
            if let Some(log) = audit.as_mut() {
                let detail = serde_json::to_string(&notice).unwrap_or_default();
                if let Err(e) = log.append(notice.kind, &detail) {
                    tracing::error!("cannot write the audit log: {e:#}");
                }
            }
            if let Some(n) = &notifier {
                n.send(notice);
            }
        }
        let baseline = saved.elapsed() > Duration::from_secs(60);
        if baseline {
            saved = Instant::now();
        }
        if baseline || shared.engine().dirty {
            persist(&shared, &state, simulate, baseline);
        }
    }
    persist(&shared, &state, simulate, true);
}

async fn shutdown_signal() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("signal handler");
        tokio::select! { _ = interrupt => {}, _ = term.recv() => {} }
    }
    #[cfg(not(unix))]
    {
        let _ = interrupt.await;
    }
}

pub async fn run(options: Options) -> Result<()> {
    let Options {
        state,
        rules,
        mode,
        tier1_blocks_network,
        simulate,
        watch,
        listen,
        guard,
        dns,
    } = options;
    rules.validate()?;
    if !listen.ip().is_loopback() {
        bail!("the API only listens on loopback; use an SSH tunnel for remote access");
    }
    if simulate && mode == Mode::Enforce {
        bail!("--simulate and --enforce cannot be combined");
    }
    let config = EngineConfig {
        rules: if simulate {
            Rules {
                warmup_events: 600,
                egress: vec![aegis_core::Egress {
                    program: aegis_platform::simulate::SIMULATED_EGRESS_PROGRAM.into(),
                    allow: vec!["10.0.0.0/8:443".into()],
                }],
                ..rules
            }
        } else {
            rules
        },
        mode,
        tier1_blocks_network,
        machine_id: state.read_text("machine.id")?,
        operator_key: OperatorKeys::load_public(&state.file("operator.pub"))?,
        ssh_keys: load_ssh_keys(&state)?,
        verify_exemptions: !simulate,
    };
    // In dry run and simulation nothing on the system may change.
    let responder: Arc<dyn Responder> = match mode {
        Mode::Enforce => {
            aegis_platform::system_responder().context("cannot enforce on this system")?
        }
        Mode::DryRun => Arc::new(SimulatedResponder),
    };
    let mut alerts = Vec::new();
    let saved: Option<Detector> = if simulate {
        None
    } else {
        load_baseline(&state, &mut alerts)?
    };
    let detector = saved.unwrap_or_else(|| Detector::new(rand::random()));
    let mut engine = Engine::new(config, detector, responder.clone());
    if simulate {
        pretrain(&mut engine);
    } else {
        let incidents: Vec<Incident> = state.load_json(INCIDENTS)?.unwrap_or_default();
        let nonces: UsedNonces = state.load_json(NONCES)?.unwrap_or_default();
        engine.restore(incidents, nonces);
        match state.load_signed::<Vec<Approval>>(APPROVALS)? {
            Signed::Missing => {}
            Signed::Valid(list) => engine.restore_approvals(list),
            Signed::Legacy(list) => {
                engine.restore_approvals(list);
                // Saved again with a checksum.
                engine.dirty = true;
            }
            Signed::Tampered(why) => alerts.push(format!(
                "the saved program approvals were discarded; approve them again if they are still wanted: {why}"
            )),
        }
        match state.load_signed::<aegis_core::tls::TlsAllow>(TLS_ALLOWED)? {
            Signed::Missing => {}
            Signed::Valid(list) | Signed::Legacy(list) => engine.restore_tls_allowed(list),
            Signed::Tampered(why) => alerts.push(format!(
                "the saved TLS allow list was discarded; learn or import it again: {why}"
            )),
        }
        for note in alerts {
            engine.integrity_alert(note);
        }
    }
    if engine.rules().second_opinion {
        if let Some(f) = load_forest(&state) {
            engine.set_forest(f);
        }
    }
    if simulate {
        engine.set_decoys(Decoys::from_paths(
            aegis_platform::simulate::SIMULATED_DECOYS,
        ));
    }
    if mode == Mode::Enforce {
        // Tracking groups from a previous run that never led to containment.
        match responder.sweep(&engine.contained()) {
            Ok(0) => {}
            Ok(n) => tracing::info!("removed {n} tracking group(s) left by an earlier run"),
            Err(e) => tracing::warn!("cannot remove old tracking groups: {e}"),
        }
    }

    // Bind before starting sensors so a busy port fails cleanly.
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("cannot listen on {listen}"))?;

    let (sender, receiver) = sync_channel(QUEUE);
    let dropped = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    // Persistence places are watched by the sensors, but decoys and the guard
    // only belong in the folders the user chose.
    let mut sensor_watch = watch.clone();
    if !simulate && engine.rules().persistence_watch {
        for dir in persistence_dirs() {
            if !sensor_watch.contains(&dir) {
                sensor_watch.push(dir);
            }
        }
    }
    // Planted before the sensors start, so the daemon's own writes are never
    // mistaken for a program touching the bait.
    let decoy_note =
        (!simulate && engine.rules().decoys).then(|| start_decoys(&mut engine, &state, &watch));
    let sensors = if simulate {
        simulate_background(sender.clone(), stop.clone());
        vec!["simulator (synthetic events only)".to_string()]
    } else {
        // Sensors ignore events caused by the daemon itself.
        aegis_platform::start_sensors(
            &sensor_watch,
            EventSink::new(sender.clone(), dropped.clone()),
        )?
    };
    let mut sensors = sensors;
    if let Some(note) = decoy_note {
        sensors.push(note);
    } else if simulate {
        sensors.push("decoys: simulated bait files".into());
    }
    if guard {
        sensors.push(start_guard(&mut engine, mode, simulate, &watch, &state));
    }
    for s in &sensors {
        tracing::info!("sensor: {s}");
    }
    let shared = Arc::new(Shared {
        engine: Mutex::new(engine),
        token: state.read_text("api.token")?,
        dropped,
        sensors,
        simulator: simulate.then_some(sender),
        started: Instant::now(),
        tick: AtomicU64::new(crate::unix_ms()),
        state_dir: (!simulate).then(|| state.0.clone()),
    });
    if !simulate {
        // A policy that was applied before a restart is checked and applied again.
        if let Ok(Some(p)) = state.load_json::<aegis_crypto::SignedPolicy>(APPLIED_POLICY) {
            let key = shared.engine().operator_key();
            if let Ok(body) = p.verify(&key) {
                match Rules::from_toml(&body.rules_toml)
                    .map_err(|e| e.to_string())
                    .and_then(|r| shared.engine().apply_policy(r))
                {
                    Ok(()) => tracing::info!("signed policy version {} is in force", body.version),
                    Err(e) => tracing::error!("the saved signed policy was not applied: {e}"),
                }
            } else {
                shared.engine().integrity_alert(
                    "the saved signed policy no longer matches the operator key and was ignored"
                        .into(),
                );
            }
        }
        let n = shared.engine().rules().notify.clone();
        if let (Some(url), Some(token)) = (n.fleet_url, n.fleet_token) {
            fleet_sync(shared.clone(), state.clone(), url, token, stop.clone());
        }
    }
    if !simulate {
        crate::telemetry::start(shared.clone(), stop.clone());
    }
    let (dns_tx, dns_rx) = sync_channel::<(String, u64)>(4096);
    let dns_rx = if dns && !simulate && shared.engine().rules().dns_burst > 0 {
        match aegis_platform::start_dns(dns_tx) {
            Ok(_) => Some(dns_rx),
            Err(e) => {
                tracing::warn!("DNS watching is off: {e}");
                None
            }
        }
    } else {
        None
    };
    let (ssh_tx, ssh_rx) = sync_channel::<String>(4096);
    let ssh_rx = if !simulate && shared.engine().rules().ssh_fail_burst > 0 {
        match aegis_platform::start_ssh(ssh_tx) {
            Ok(note) => {
                tracing::info!("watching {note}");
                Some(ssh_rx)
            }
            Err(e) => {
                tracing::debug!("SSH watching is off: {e}");
                None
            }
        }
    } else {
        None
    };
    let (tls_tx, tls_rx) = sync_channel::<aegis_platform::TlsHello>(1024);
    let tls_wanted = {
        let engine = shared.engine();
        let rules = engine.rules();
        rules.tls_log
            || rules.tls_learn
            || !rules.tls_blocklist.is_empty()
            || !engine.tls_allowed.is_empty()
    };
    let tls_rx = if !simulate && tls_wanted {
        match aegis_platform::start_tls(tls_tx) {
            Ok(note) => {
                tracing::info!("{note}");
                Some(tls_rx)
            }
            Err(e) => {
                tracing::warn!("TLS fingerprinting is off: {e}");
                None
            }
        }
    } else {
        None
    };
    let (audit, notifier) = if simulate {
        (None, None)
    } else {
        let mut log = match AuditLog::open(&state) {
            Ok(l) => Some(l),
            Err(e) => {
                tracing::error!("the audit log is off: {e:#}");
                None
            }
        };
        if let Some(l) = log.as_mut() {
            let _ = l.append(
                "daemon_started",
                &format!("version {}, mode {mode:?}", env!("CARGO_PKG_VERSION")),
            );
        }
        (log, notify::start(shared.engine().rules().notify.clone()))
    };
    let worker = {
        let (shared, state, stop) = (shared.clone(), state.clone(), stop.clone());
        thread::Builder::new()
            .name("aegis-engine".into())
            .spawn(move || {
                engine_loop(
                    shared,
                    receiver,
                    state,
                    simulate,
                    stop,
                    Outputs {
                        audit,
                        notifier,
                        dns_rx,
                        ssh_rx,
                        tls_rx,
                    },
                )
            })?
    };
    tracing::info!(?mode, "dashboard and API on http://{listen}");
    let served = axum::serve(listener, router(shared))
        .with_graceful_shutdown(shutdown_signal())
        .await;
    stop.store(true, Ordering::Relaxed);
    let _ = worker.join();
    tracing::info!("stopped; any active containment stays in place until released");
    served.map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn save(state: &StateDir) {
        let detector = Detector::new(5);
        let saved = SavedBaseline {
            format: BASELINE_FORMAT,
            detector: &detector,
        };
        state.save_signed(BASELINE, &saved).unwrap();
    }

    #[test]
    fn a_signed_baseline_loads_and_an_edited_one_raises_an_alert() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir(dir.path().to_path_buf());
        let mut alerts = Vec::new();
        assert!(load_baseline(&state, &mut alerts).unwrap().is_none());
        assert!(alerts.is_empty(), "no file is not tampering");

        save(&state);
        assert!(load_baseline(&state, &mut alerts).unwrap().is_some());
        assert!(alerts.is_empty());

        let text = std::fs::read_to_string(state.file(BASELINE)).unwrap();
        std::fs::write(state.file(BASELINE), text.replacen("0", "1", 3)).unwrap();
        assert!(load_baseline(&state, &mut alerts).unwrap().is_none());
        assert_eq!(alerts.len(), 1, "{alerts:?}");
    }

    #[test]
    fn a_baseline_without_a_checksum_is_accepted_once() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir(dir.path().to_path_buf());
        let detector = Detector::new(5);
        let saved = SavedBaseline {
            format: BASELINE_FORMAT,
            detector: &detector,
        };
        state.save_json(BASELINE, &saved).unwrap();
        let mut alerts = Vec::new();
        assert!(load_baseline(&state, &mut alerts).unwrap().is_some());
        assert!(alerts.is_empty());
    }
}
