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
    engine::{Approval, Engine, EngineConfig, Incident, Mode},
    state::StateDir,
};

const INCIDENTS: &str = "incidents.json";
const NONCES: &str = "nonces.json";
const APPROVALS: &str = "approvals.json";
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
fn load_baseline(state: &StateDir) -> Result<Option<Detector>> {
    let Some(value) = state.load_json::<serde_json::Value>(BASELINE)? else {
        return Ok(None);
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
            .and_then(|()| state.save_json(APPROVALS, &approvals))
            .and_then(|()| state.save_json(INCIDENTS, &incidents));
        if let Err(e) = result {
            tracing::error!("cannot save incidents: {e:#}");
            shared.engine().dirty = true;
        }
    }
    if let Some(d) = detector {
        let saved = SavedBaseline {
            format: BASELINE_FORMAT,
            detector: &d,
        };
        if let Err(e) = state.save_json(BASELINE, &saved) {
            tracing::error!("cannot save baseline: {e:#}");
        }
    }
}

fn engine_loop(
    shared: Arc<Shared>,
    events: Receiver<SecurityEvent>,
    state: StateDir,
    simulate: bool,
    stop: Arc<AtomicBool>,
) {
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
                ..rules
            }
        } else {
            rules
        },
        mode,
        tier1_blocks_network,
        machine_id: state.read_text("machine.id")?,
        operator_key: OperatorKeys::load_public(&state.file("operator.pub"))?,
        verify_exemptions: !simulate,
    };
    // In dry run and simulation nothing on the system may change.
    let responder: Arc<dyn Responder> = match mode {
        Mode::Enforce => {
            aegis_platform::system_responder().context("cannot enforce on this system")?
        }
        Mode::DryRun => Arc::new(SimulatedResponder),
    };
    let saved: Option<Detector> = if simulate {
        None
    } else {
        load_baseline(&state)?
    };
    let detector = saved.unwrap_or_else(|| Detector::new(rand::random()));
    let mut engine = Engine::new(config, detector, responder.clone());
    if simulate {
        pretrain(&mut engine);
    } else {
        let incidents: Vec<Incident> = state.load_json(INCIDENTS)?.unwrap_or_default();
        let nonces: UsedNonces = state.load_json(NONCES)?.unwrap_or_default();
        engine.restore(incidents, nonces);
        let approvals: Vec<Approval> = state.load_json(APPROVALS)?.unwrap_or_default();
        engine.restore_approvals(approvals);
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
    let sensors = if simulate {
        simulate_background(sender.clone(), stop.clone());
        vec!["simulator (synthetic events only)".to_string()]
    } else {
        // Sensors ignore events caused by the daemon itself.
        aegis_platform::start_sensors(&watch, EventSink::new(sender.clone(), dropped.clone()))?
    };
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
    });
    let worker = {
        let (shared, state, stop) = (shared.clone(), state.clone(), stop.clone());
        thread::Builder::new()
            .name("aegis-engine".into())
            .spawn(move || engine_loop(shared, receiver, state, simulate, stop))?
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
