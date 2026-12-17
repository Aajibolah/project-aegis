//! Local HTTP API and the embedded dashboard.
//!
//! It listens on loopback only, requires a bearer token for everything under
//! `/api`, and rejects foreign `Host` headers to block DNS rebinding.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::SyncSender,
        Arc, Mutex, MutexGuard,
    },
    time::Instant,
};

use aegis_core::{Model, SecurityEvent};
use aegis_crypto::UnlockToken;
use aegis_platform::simulate::{scenario, Scenario};
use axum::{
    body::Body,
    extract::{Path, Query, Request, State},
    http::{header, HeaderValue, StatusCode, Uri},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::json;

use crate::engine::{ApproveFailure, Engine, IncidentKind, UnlockError};

#[derive(rust_embed::RustEmbed)]
#[folder = "../../dashboard/dist"]
struct Assets;

pub struct Shared {
    pub engine: Mutex<Engine>,
    pub token: String,
    pub dropped: Arc<AtomicU64>,
    pub sensors: Vec<String>,
    /// Present in simulate mode only; feeds synthetic attacks into the engine.
    pub simulator: Option<SyncSender<SecurityEvent>>,
    pub started: Instant,
    /// Unix milliseconds of the engine loop's last pass. It passes at least
    /// every 200 ms, so an old value means the engine is stuck.
    pub tick: AtomicU64,
    /// Where the vault and restored copies live. `None` in a demo.
    pub state_dir: Option<std::path::PathBuf>,
}

/// How long the engine may go without a pass before it is reported stuck.
pub const STALL_MS: u64 = 5_000;

impl Shared {
    pub fn engine(&self) -> MutexGuard<'_, Engine> {
        self.engine.lock().unwrap_or_else(|p| p.into_inner())
    }
}

type App = Arc<Shared>;

fn error(status: StatusCode, message: impl ToString) -> Response {
    (status, Json(json!({ "error": message.to_string() }))).into_response()
}

fn local_host(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    matches!(name, "localhost" | "127.0.0.1" | "::1")
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn guard_host(request: Request, next: Next) -> Response {
    let allowed = request
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .is_some_and(local_host);
    if !allowed {
        return error(StatusCode::FORBIDDEN, "unexpected Host header");
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn authorize(State(app): State<App>, request: Request, next: Next) -> Response {
    let ok = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .is_some_and(|t| constant_time_eq(t.as_bytes(), app.token.as_bytes()));
    if !ok {
        return error(StatusCode::UNAUTHORIZED, "missing or wrong API token");
    }
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn status(State(app): State<App>) -> Response {
    let engine = app.engine();
    let tick_age = crate::unix_ms().saturating_sub(app.tick.load(Ordering::Relaxed));
    let blind = engine
        .incidents()
        .iter()
        .any(|i| i.kind == IncidentKind::SensorBlind && i.is_open());
    let mut problems = Vec::new();
    if tick_age > STALL_MS {
        problems.push(format!("the engine has not run for {tick_age} ms"));
    }
    if blind {
        problems.push("the sensors dropped events; see the sensor_blind incident".to_string());
    }
    Json(json!({
        "healthy": problems.is_empty(),
        "problems": problems,
        "engine_tick_age_ms": tick_age,
        "version": env!("CARGO_PKG_VERSION"),
        "platform": std::env::consts::OS,
        "machine_id": engine.machine_id(),
        "mode": engine.mode(),
        "simulated": app.simulator.is_some(),
        "sensors": app.sensors,
        "uptime_secs": app.started.elapsed().as_secs(),
        "events_total": engine.events_total,
        "events_dropped": app.dropped.load(Ordering::Relaxed),
        "events_exempt": engine.exempt_events,
        "exemptions": engine.exemptions(),
        "open_incidents": engine.incidents().iter().filter(|i| i.is_open()).count(),
        "warmup": {
            "filesystem": engine.warmup(Model::Filesystem),
            "network": engine.warmup(Model::Network),
        },
        "rules": engine.rules(),
    }))
    .into_response()
}

/// What telemetry would send, shown whether or not it is turned on.
async fn telemetry_preview(State(app): State<App>) -> Response {
    Json(json!({
        "enabled": app.engine().rules().telemetry.enabled,
        "message": crate::telemetry::report(&app),
    }))
    .into_response()
}

async fn processes(State(app): State<App>) -> Response {
    Json(app.engine().processes(50)).into_response()
}

async fn incidents(State(app): State<App>) -> Response {
    Json(app.engine().incidents()).into_response()
}

#[derive(Deserialize)]
struct After {
    #[serde(default)]
    after: u64,
}

async fn events(State(app): State<App>, Query(q): Query<After>) -> Response {
    let mut records = app.engine().records_after(q.after);
    if records.len() > 100 {
        records.drain(..records.len() - 100);
    }
    Json(records).into_response()
}

async fn unlock(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(token): Json<UnlockToken>,
) -> Response {
    // The signed payload decides which incident is released; the path must agree.
    let named: Option<String> = serde_json::from_str::<aegis_crypto::UnlockRequest>(&token.payload)
        .ok()
        .map(|r| r.incident_id);
    if named.as_deref() != Some(id.as_str()) {
        return error(
            StatusCode::BAD_REQUEST,
            "token was issued for a different incident",
        );
    }
    match app.engine().unlock(&token, crate::unix_secs()) {
        Ok(incident) => Json(incident).into_response(),
        Err(e @ UnlockError::UnknownIncident) => error(StatusCode::NOT_FOUND, e),
        Err(e @ UnlockError::Token(_)) => error(StatusCode::FORBIDDEN, e),
        Err(e @ UnlockError::Release(_)) => error(StatusCode::CONFLICT, e),
    }
}

fn vault_owner(app: &App, id: &str) -> Result<(aegis_platform::vault::Vault, String), Response> {
    let dir = app.state_dir.as_ref().ok_or_else(|| {
        error(
            StatusCode::NOT_IMPLEMENTED,
            "there is no vault in this mode",
        )
    })?;
    let process = app
        .engine()
        .incidents()
        .into_iter()
        .find(|i| i.id == id)
        .map(|i| i.process)
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "no such incident"))?;
    let vault = aegis_platform::vault::Vault::open(&dir.join("vault"), u64::MAX, u64::MAX)
        .map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok((vault, aegis_platform::vault::owner(&process)))
}

/// How many safe copies the guard took before this incident's program was stopped.
async fn vault_info(State(app): State<App>, Path(id): Path<String>) -> Response {
    let (vault, owner) = match vault_owner(&app, &id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let entries = vault.entries(&owner).unwrap_or_default();
    Json(json!({
        "files": entries.len(),
        "bytes": entries.iter().map(|e| e.size).sum::<u64>(),
    }))
    .into_response()
}

/// One click: copies the saved files under `restored/<incident>` in the state
/// folder, keeping their paths, so they can be looked at first. Putting them
/// back over the originals is `aegisd vault restore`, run as root, because
/// writing over files is not something the dashboard token should do.
async fn vault_restore(State(app): State<App>, Path(id): Path<String>) -> Response {
    let (vault, owner) = match vault_owner(&app, &id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let target = app
        .state_dir
        .as_ref()
        .expect("checked above")
        .join("restored")
        .join(&id);
    match vault.restore(&owner, Some(&target)) {
        Ok(0) => error(
            StatusCode::NOT_FOUND,
            "the guard saved no copies for this incident",
        ),
        Ok(n) => Json(json!({ "restored": n, "folder": target })).into_response(),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// Approves the program behind an incident as safe. Like an unlock, it needs
/// a token signed with the operator key, because it makes Aegis blind to that
/// program: the API token alone must not be able to do it.
async fn approve(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(token): Json<UnlockToken>,
) -> Response {
    let named: Option<String> = serde_json::from_str::<aegis_crypto::UnlockRequest>(&token.payload)
        .ok()
        .map(|r| r.incident_id);
    if named.as_deref() != Some(id.as_str()) {
        return error(
            StatusCode::BAD_REQUEST,
            "token was issued for a different incident",
        );
    }
    match app.engine().approve(&token, crate::unix_secs()) {
        Ok(approval) => Json(approval).into_response(),
        Err(e @ ApproveFailure::UnknownIncident) => error(StatusCode::NOT_FOUND, e),
        Err(e @ ApproveFailure::NotAProgram) => error(StatusCode::BAD_REQUEST, e),
        Err(e @ ApproveFailure::Token(_)) => error(StatusCode::FORBIDDEN, e),
        Err(e @ ApproveFailure::Program(_)) => error(StatusCode::UNPROCESSABLE_ENTITY, e),
        Err(e @ ApproveFailure::Release(_)) => error(StatusCode::CONFLICT, e),
    }
}

async fn exemptions(State(app): State<App>) -> Response {
    let engine = app.engine();
    Json(json!({
        "configured": engine.rules().exempt,
        "folders": engine.rules().exempt_folders,
        "approved": engine.approvals(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct Revoke {
    path: std::path::PathBuf,
}

async fn revoke(State(app): State<App>, Json(body): Json<Revoke>) -> Response {
    if app.engine().revoke(&body.path) {
        Json(json!({ "revoked": body.path })).into_response()
    } else {
        error(StatusCode::NOT_FOUND, "no approval for that program")
    }
}

async fn simulate(State(app): State<App>, Path(name): Path<String>) -> Response {
    let Some(sender) = app.simulator.clone() else {
        return error(
            StatusCode::CONFLICT,
            "the daemon is not running in simulate mode",
        );
    };
    if name == "dns-tunnel" {
        // DNS findings come from lookups, not process events.
        let app = app.clone();
        tokio::spawn(async move {
            for i in 0..60u64 {
                let host = format!("{:x}.t.evil-tunnel.example", 0xfeed_0000_u64 + i * 7919);
                app.engine().dns_query(&host, crate::unix_ms());
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            }
        });
        return (StatusCode::ACCEPTED, Json(json!({ "started": name }))).into_response();
    }
    if name == "ssh-guessing" {
        // Login findings come from sshd's log lines, not process events.
        let app = app.clone();
        tokio::spawn(async move {
            let line = |what: &str| {
                format!("Jan  1 00:00:00 demo sshd[4242]: {what} from 203.0.113.66 port 50000 ssh2")
            };
            for _ in 0..14 {
                app.engine().ssh_line(
                    &line("Failed password for invalid user admin"),
                    crate::unix_ms(),
                );
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            app.engine()
                .ssh_line(&line("Accepted password for demo"), crate::unix_ms());
        });
        return (StatusCode::ACCEPTED, Json(json!({ "started": name }))).into_response();
    }
    if name == "tls-fingerprint" {
        // A demo has an empty block list, so one entry is added for it.
        const DEMO: &str = "t13i190900_9dc949149365_97f8aa674fd9";
        let mut engine = app.engine();
        engine.block_fingerprint(DEMO);
        engine.tls_hello(
            DEMO,
            "198.51.100.23:8443",
            Some(std::path::Path::new("/tmp/.implant")),
        );
        return (StatusCode::ACCEPTED, Json(json!({ "started": name }))).into_response();
    }
    let Some(kind) = Scenario::parse(&name) else {
        return error(StatusCode::NOT_FOUND, "unknown scenario");
    };
    tokio::spawn(async move {
        let events = scenario(kind, 0);
        let mut previous = 0;
        for mut event in events {
            let offset = event.timestamp_ms;
            tokio::time::sleep(std::time::Duration::from_millis(offset - previous)).await;
            previous = offset;
            event.timestamp_ms = crate::unix_ms();
            if sender.try_send(event).is_err() {
                break;
            }
        }
    });
    (StatusCode::ACCEPTED, Json(json!({ "started": name }))).into_response()
}

async fn metrics(State(app): State<App>) -> Response {
    let engine = app.engine();
    let open = engine.incidents().iter().filter(|i| i.is_open()).count();
    format!(
        "# TYPE aegis_events_total counter\naegis_events_total {}\n\
         # TYPE aegis_events_dropped_total counter\naegis_events_dropped_total {}\n\
         # TYPE aegis_open_incidents gauge\naegis_open_incidents {open}\n",
        engine.events_total,
        app.dropped.load(Ordering::Relaxed),
    )
    .into_response()
}

async fn asset(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    match Assets::get(path) {
        Some(file) => {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            ([(header::CONTENT_TYPE, mime.as_ref())], Body::from(file.data.into_owned())).into_response()
        }
        None if path == "index.html" => (
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "The dashboard was not built into this binary. Run `npm ci && npm run build` in dashboard/, then rebuild aegisd.",
        )
            .into_response(),
        None => error(StatusCode::NOT_FOUND, "not found"),
    }
}

pub fn router(app: App) -> Router {
    let api = Router::new()
        .route("/status", get(status))
        .route("/telemetry", get(telemetry_preview))
        .route("/processes", get(processes))
        .route("/incidents", get(incidents))
        .route("/incidents/{id}/unlock", post(unlock))
        .route("/incidents/{id}/approve", post(approve))
        .route("/incidents/{id}/vault", get(vault_info))
        .route("/incidents/{id}/restore", post(vault_restore))
        .route("/exemptions", get(exemptions))
        .route("/exemptions/revoke", post(revoke))
        .route("/events", get(events))
        .route("/simulate/{scenario}", post(simulate))
        .route("/metrics", get(metrics))
        .fallback(|| async { error(StatusCode::NOT_FOUND, "not found") })
        .layer(middleware::from_fn_with_state(app.clone(), authorize))
        .with_state(app);
    Router::new()
        .nest("/api", api)
        .fallback(asset)
        .layer(middleware::from_fn(guard_host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{
        tests::{trained, Spy},
        Mode,
    };
    use aegis_crypto::OperatorKeys;
    use aegis_platform::simulate::scenario;
    use tower::ServiceExt;

    fn app() -> (App, OperatorKeys) {
        let keys = OperatorKeys::generate();
        let (mut engine, now) = trained(Mode::Enforce, Arc::<Spy>::default(), &keys, 4);
        for e in scenario(Scenario::Ransomware, now + 1000) {
            engine.handle(&e);
        }
        let shared = Shared {
            engine: Mutex::new(engine),
            token: "secret".into(),
            dropped: Arc::default(),
            sensors: vec![],
            simulator: None,
            started: Instant::now(),
            tick: AtomicU64::new(crate::unix_ms()),
            state_dir: None,
        };
        (Arc::new(shared), keys)
    }

    async fn call(
        app: &App,
        method: &str,
        path: &str,
        host: &str,
        auth: Option<&str>,
        body: String,
    ) -> (StatusCode, String) {
        let mut b = Request::builder()
            .method(method)
            .uri(path)
            .header("host", host)
            .header("content-type", "application/json");
        if let Some(t) = auth {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        let response = router(app.clone())
            .oneshot(b.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn requires_token_and_local_host() {
        let (app, _) = app();
        let ok = "127.0.0.1:7878";
        assert_eq!(
            call(&app, "GET", "/api/status", ok, None, String::new())
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/status",
                ok,
                Some("wrong!"),
                String::new()
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/status",
                "evil.example:7878",
                Some("secret"),
                String::new()
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/status",
                ok,
                Some("secret"),
                String::new()
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "GET",
                "/api/status",
                "[::1]:7878",
                Some("secret"),
                String::new()
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/api/simulate/ransomware",
                ok,
                Some("secret"),
                String::new()
            )
            .await
            .0,
            StatusCode::CONFLICT
        );
    }

    #[tokio::test]
    async fn approving_a_program_over_http() {
        let (app, keys) = app();
        let id = app.engine().incidents()[0].id.clone();
        let host = "localhost:7878";
        let path = format!("/api/incidents/{id}/approve");
        // A release token must not approve anything.
        let unlock = UnlockToken::issue(&keys.signing, &id, "host", crate::unix_secs(), 60);
        let wrong = call(
            &app,
            "POST",
            &path,
            host,
            Some("secret"),
            serde_json::to_string(&unlock).unwrap(),
        )
        .await;
        assert_eq!(wrong.0, StatusCode::FORBIDDEN, "{}", wrong.1);
        assert!(app.engine().approvals().is_empty());

        let token = UnlockToken::issue_exempt(&keys.signing, &id, "host", crate::unix_secs(), 60);
        let done = call(
            &app,
            "POST",
            &path,
            host,
            Some("secret"),
            serde_json::to_string(&token).unwrap(),
        )
        .await;
        assert_eq!(done.0, StatusCode::OK, "{}", done.1);

        let listed = call(
            &app,
            "GET",
            "/api/exemptions",
            host,
            Some("secret"),
            String::new(),
        )
        .await;
        assert!(listed.1.contains(&id), "{}", listed.1);

        let binary = app.engine().approvals()[0].path.clone();
        let body = serde_json::json!({ "path": binary }).to_string();
        let revoked = call(
            &app,
            "POST",
            "/api/exemptions/revoke",
            host,
            Some("secret"),
            body.clone(),
        )
        .await;
        assert_eq!(revoked.0, StatusCode::OK);
        let again = call(
            &app,
            "POST",
            "/api/exemptions/revoke",
            host,
            Some("secret"),
            body,
        )
        .await;
        assert_eq!(again.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn unlock_over_http() {
        let (app, keys) = app();
        let id = app.engine().incidents()[0].id.clone();
        let token = UnlockToken::issue(&keys.signing, &id, "host", crate::unix_secs(), 60);
        let body = serde_json::to_string(&token).unwrap();
        let host = "localhost:7878";
        let wrong = call(
            &app,
            "POST",
            "/api/incidents/inc-other/unlock",
            host,
            Some("secret"),
            body.clone(),
        )
        .await;
        assert_eq!(wrong.0, StatusCode::BAD_REQUEST);
        let done = call(
            &app,
            "POST",
            &format!("/api/incidents/{id}/unlock"),
            host,
            Some("secret"),
            body,
        )
        .await;
        assert_eq!(done.0, StatusCode::OK, "{}", done.1);
        assert!(done.1.contains("released"));
    }
}
