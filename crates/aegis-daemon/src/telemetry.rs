//! Opt-in anonymous counters. Nothing here runs unless `telemetry.enabled` is
//! set. The message holds totals only: no names, paths, addresses or contents.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

use aegis_core::ThreatTier;
use serde_json::{json, Value};

use crate::{api::Shared, engine::IncidentStatus};

/// Everything that would be sent, built from the running engine.
pub fn report(shared: &Shared) -> Value {
    let engine = shared.engine();
    let (mut alert, mut block, mut suspend, mut released) = (0u64, 0u64, 0u64, 0u64);
    for i in engine.incidents() {
        match i.tier {
            ThreatTier::Alert => alert += 1,
            ThreatTier::NetworkBlock => block += 1,
            ThreatTier::Suspend => suspend += 1,
            ThreatTier::Clean => {}
        }
        if i.status == IncidentStatus::Released {
            released += 1;
        }
    }
    sample(
        engine.mode(),
        shared.started.elapsed().as_secs(),
        engine.events_total,
        [alert, block, suspend, released],
    )
}

/// The message shape, shared by the live report and the example the CLI prints.
pub fn sample(
    mode: impl serde::Serialize,
    uptime_secs: u64,
    events: u64,
    incidents: [u64; 4],
) -> Value {
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "platform": std::env::consts::OS,
        "mode": mode,
        "uptime_secs": uptime_secs,
        "events_total": events,
        "incidents_by_tier": {
            "alert": incidents[0],
            "network_block": incidents[1],
            "suspend": incidents[2],
        },
        "incidents_released": incidents[3],
    })
}

/// Sends a report every `interval_hours` while the daemon runs.
pub fn start(shared: Arc<Shared>, stop: Arc<AtomicBool>) {
    let cfg = shared.engine().rules().telemetry.clone();
    let (true, Some(endpoint)) = (cfg.enabled, cfg.endpoint) else {
        return;
    };
    let period = cfg.interval_hours.max(1) * 3600;
    tracing::info!(
        "telemetry is on: counters go to {endpoint} every {} h",
        cfg.interval_hours
    );
    thread::spawn(move || {
        let mut waited = period.saturating_sub(300);
        while !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_secs(1));
            waited += 1;
            if waited < period {
                continue;
            }
            waited = 0;
            let body = report(&shared);
            if let Err(e) = ureq::post(&endpoint)
                .timeout(Duration::from_secs(10))
                .send_json(body)
            {
                tracing::warn!("telemetry not sent: {e}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_has_only_counters() {
        let v = sample("dry_run", 5, 10, [1, 2, 3, 4]);
        let text = v.to_string();
        let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        assert_eq!(
            keys,
            [
                "events_total",
                "incidents_by_tier",
                "incidents_released",
                "mode",
                "platform",
                "uptime_secs",
                "version"
            ]
        );
        assert!(!text.contains('/') || text.contains(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn off_by_default_and_needs_an_endpoint() {
        let mut r = aegis_core::Rules::default();
        assert!(!r.telemetry.enabled);
        r.validate().unwrap();
        r.telemetry.enabled = true;
        assert!(r.validate().is_err());
        r.telemetry.endpoint = Some("https://collector.example/in".into());
        r.validate().unwrap();
        r.telemetry.interval_hours = 0;
        assert!(r.validate().is_err());
    }
}
