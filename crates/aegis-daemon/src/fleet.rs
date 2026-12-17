//! A small fleet server: many machines, one place to look, one signed policy.
//!
//! Agents (`aegisd daemon` with `fleet_url` set) send their alerts here and
//! fetch policy. The server stores what it is sent and shows it to people who
//! hold a viewer or admin role. It holds **no signing key**, so a stolen
//! server cannot change what agents do: policy is signed by the operator
//! offline (`aegisd policy-sign`) and every agent checks the signature itself.
//!
//! Roles: `agent` (a machine; can report and fetch policy), `viewer` (read
//! everything), `admin` (also publish a new signed policy). People can come
//! in two ways: a bearer token, or a header such as `X-Forwarded-User` set by
//! an SSO proxy (oauth2-proxy, Authelia, Cloudflare Access) in front of this
//! server. Header login is honoured only for requests that arrive from
//! loopback, i.e. from that proxy on the same machine.
//!
//! The server speaks plain HTTP. Put TLS in front of it (a reverse proxy);
//! agents on other machines must reach it only over HTTPS.

use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};

use aegis_crypto::{SignedPolicy, VerifyingKey};
use anyhow::{bail, Context, Result};
use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    audit::AuditLog,
    oidc::{self, OidcConfig, Provider},
    state::StateDir,
};

/// What an agent reports. Owned text, because it arrives over the network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notice {
    pub at: u64,
    pub machine: String,
    pub kind: String,
    pub incident: String,
    pub tier: u8,
    pub score: f64,
    pub binary: String,
    pub summary: String,
}

const MAX_NOTICES: usize = 5000;
const POLICY_FILE: &str = "fleet-policy.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Agent,
    Viewer,
    Admin,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenEntry {
    name: String,
    role: Role,
    secret: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserEntry {
    name: String,
    role: Role,
}

/// `fleet.toml` in the server's state folder.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FleetConfig {
    /// Header an SSO proxy sets to the signed-in user's name.
    sso_header: Option<String>,
    #[serde(rename = "token")]
    tokens: Vec<TokenEntry>,
    #[serde(rename = "user")]
    users: Vec<UserEntry>,
    /// Sign-in through an OpenID Connect provider. People still have to be
    /// listed as `[[user]]`, named by the provider's `user_claim`.
    oidc: Option<OidcConfig>,
}

impl FleetConfig {
    pub fn parse(text: &str) -> Result<Self> {
        let c: Self = toml::from_str(text).context("fleet.toml is not valid")?;
        if c.tokens.iter().any(|t| t.secret.len() < 20) {
            bail!("every token secret must be at least 20 characters");
        }
        if c.tokens.iter().any(|t| t.name.trim().is_empty()) {
            bail!("every token needs a name");
        }
        if let Some(o) = &c.oidc {
            o.validate()?;
            if c.users.is_empty() {
                bail!("[oidc] is set but no [[user]] is listed, so nobody could sign in");
            }
        }
        Ok(c)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Machine {
    pub name: String,
    pub last_seen: u64,
    pub version: String,
    pub policy_version: u64,
    pub notices: u64,
}

#[derive(Debug, Clone, Serialize)]
struct Stored {
    machine: String,
    received_at: u64,
    notice: Notice,
}

struct Inner {
    machines: BTreeMap<String, Machine>,
    notices: VecDeque<Stored>,
    policy: Option<SignedPolicy>,
    audit: Option<AuditLog>,
}

/// A sign-in that has been started and not finished.
struct Pending {
    nonce: String,
    verifier: String,
    at: u64,
}

struct Session {
    who: Who,
    expires: u64,
}

const SESSION_SECS: u64 = 8 * 3600;
const PENDING_SECS: u64 = 600;
const COOKIE: &str = "aegis_fleet";
/// Cookie-signed requests that change something must carry this header, which
/// a web page on another site cannot add without our permission.
const CSRF_HEADER: &str = "x-aegis-fleet";

pub struct Fleet {
    provider: std::sync::OnceLock<Provider>,
    pending: Mutex<std::collections::HashMap<String, Pending>>,
    sessions: Mutex<std::collections::HashMap<String, Session>>,
    config: FleetConfig,
    operator_key: VerifyingKey,
    state: StateDir,
    inner: Mutex<Inner>,
}

type App = Arc<Fleet>;

#[derive(Clone, Debug)]
struct Who {
    name: String,
    role: Role,
}

impl Fleet {
    pub fn new(state: StateDir, config: FleetConfig, operator_key: VerifyingKey) -> Result<App> {
        let policy: Option<SignedPolicy> = state.load_json(POLICY_FILE)?;
        let audit = AuditLog::open(&state).ok();
        Ok(Arc::new(Self {
            provider: std::sync::OnceLock::new(),
            pending: Mutex::new(Default::default()),
            sessions: Mutex::new(Default::default()),
            config,
            operator_key,
            state,
            inner: Mutex::new(Inner {
                machines: BTreeMap::new(),
                notices: VecDeque::new(),
                policy,
                audit,
            }),
        }))
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Who is asking, and whether that came from a browser cookie.
    fn who(&self, headers: &axum::http::HeaderMap, from: SocketAddr) -> Option<(Who, bool)> {
        let bearer = headers
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.strip_prefix("Bearer "));
        if let Some(t) = bearer {
            return self
                .config
                .tokens
                .iter()
                .find(|e| constant_time_eq(e.secret.as_bytes(), t.as_bytes()))
                .map(|e| {
                    (
                        Who {
                            name: e.name.clone(),
                            role: e.role,
                        },
                        false,
                    )
                });
        }
        // Only a proxy on this machine may vouch for a person.
        if let Some(header) = self
            .config
            .sso_header
            .as_ref()
            .filter(|_| from.ip().is_loopback())
        {
            if let Some(user) = headers.get(header).and_then(|v| v.to_str().ok()) {
                return self.config.users.iter().find(|u| u.name == user).map(|u| {
                    (
                        Who {
                            name: u.name.clone(),
                            role: u.role,
                        },
                        false,
                    )
                });
            }
        }
        let id = cookie(headers, COOKIE)?;
        let mut sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let found = sessions.get(&id)?;
        if found.expires <= now() {
            sessions.remove(&id);
            return None;
        }
        Some((found.who.clone(), true))
    }
}

/// One cookie's value from a request.
fn cookie(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn fail(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

async fn authenticate(
    State(app): State<App>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    mut request: Request,
    next: Next,
) -> Response {
    match app.who(request.headers(), from) {
        Some((who, by_cookie)) => {
            let reads = matches!(
                *request.method(),
                axum::http::Method::GET | axum::http::Method::HEAD
            );
            if by_cookie && !reads && !request.headers().contains_key(CSRF_HEADER) {
                return fail(
                    StatusCode::FORBIDDEN,
                    "a browser session must send the X-Aegis-Fleet header",
                );
            }
            request.extensions_mut().insert(who);
            next.run(request).await
        }
        None => fail(
            StatusCode::UNAUTHORIZED,
            "sign in with a token or through the SSO proxy",
        ),
    }
}

fn need(who: &Who, roles: &[Role]) -> Result<(), Response> {
    if roles.contains(&who.role) {
        Ok(())
    } else {
        Err(fail(StatusCode::FORBIDDEN, "your role cannot do this"))
    }
}

fn now() -> u64 {
    crate::unix_secs()
}

#[derive(Deserialize)]
struct Heartbeat {
    version: String,
    #[serde(default)]
    policy_version: u64,
}

async fn heartbeat(
    State(app): State<App>,
    Extension(who): Extension<Who>,
    Json(h): Json<Heartbeat>,
) -> Response {
    if let Err(r) = need(&who, &[Role::Agent]) {
        return r;
    }
    let mut inner = app.inner();
    let m = inner
        .machines
        .entry(who.name.clone())
        .or_insert_with(|| Machine {
            name: who.name.clone(),
            last_seen: 0,
            version: String::new(),
            policy_version: 0,
            notices: 0,
        });
    m.last_seen = now();
    m.version = h.version.chars().take(40).collect();
    m.policy_version = h.policy_version;
    StatusCode::NO_CONTENT.into_response()
}

async fn notice(
    State(app): State<App>,
    Extension(who): Extension<Who>,
    Json(n): Json<Notice>,
) -> Response {
    if let Err(r) = need(&who, &[Role::Agent]) {
        return r;
    }
    let mut inner = app.inner();
    if let Some(log) = inner.audit.as_mut() {
        // The agent's name comes from its token, never from what it claims.
        let detail = format!(
            "{} {}",
            who.name,
            serde_json::to_string(&n).unwrap_or_default()
        );
        let _ = log.append("fleet_notice", &detail);
    }
    if let Some(m) = inner.machines.get_mut(&who.name) {
        m.notices += 1;
        m.last_seen = now();
    }
    inner.notices.push_back(Stored {
        machine: who.name,
        received_at: now(),
        notice: n,
    });
    while inner.notices.len() > MAX_NOTICES {
        inner.notices.pop_front();
    }
    StatusCode::NO_CONTENT.into_response()
}

fn page(status: StatusCode, text: &str) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        format!("{text}\n"),
    )
        .into_response()
}

fn sso_ready(app: &App) -> Option<(&OidcConfig, &Provider)> {
    Some((app.config.oidc.as_ref()?, app.provider.get()?))
}

/// Whether the page should offer "Sign in with SSO".
async fn auth_status(State(app): State<App>) -> Response {
    Json(json!({ "oidc": sso_ready(&app).is_some() })).into_response()
}

/// Sends the browser to the provider.
async fn login(State(app): State<App>) -> Response {
    let Some((cfg, provider)) = sso_ready(&app) else {
        return page(StatusCode::NOT_FOUND, "single sign-on is not set up");
    };
    let (state, nonce, verifier) = (
        oidc::random_token(),
        oidc::random_token(),
        oidc::random_token(),
    );
    let url = oidc::authorize_url(cfg, provider, &state, &nonce, &verifier);
    let at = now();
    let mut pending = app.pending.lock().unwrap_or_else(|p| p.into_inner());
    pending.retain(|_, p| at.saturating_sub(p.at) < PENDING_SECS);
    if pending.len() >= 200 {
        return page(
            StatusCode::TOO_MANY_REQUESTS,
            "too many sign-ins in progress, try again shortly",
        );
    }
    pending.insert(
        state,
        Pending {
            nonce,
            verifier,
            at,
        },
    );
    (
        StatusCode::FOUND,
        [
            (header::LOCATION, url),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
    )
        .into_response()
}

#[derive(Deserialize)]
struct Callback {
    code: Option<String>,
    state: Option<String>,
}

/// Where the provider sends people back.
async fn callback(
    State(app): State<App>,
    axum::extract::Query(q): axum::extract::Query<Callback>,
) -> Response {
    let Some((cfg, provider)) = sso_ready(&app) else {
        return page(StatusCode::NOT_FOUND, "single sign-on is not set up");
    };
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return page(
            StatusCode::BAD_REQUEST,
            "the provider did not approve the sign-in",
        );
    };
    // A state works once, whatever happens next.
    let pending = app
        .pending
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(&state);
    let Some(pending) = pending.filter(|p| now().saturating_sub(p.at) < PENDING_SECS) else {
        return page(
            StatusCode::BAD_REQUEST,
            "this sign-in expired or was already used; start again",
        );
    };
    let (cfg2, provider2) = (cfg.clone(), provider.clone());
    let verifier = pending.verifier.clone();
    let token =
        tokio::task::spawn_blocking(move || oidc::exchange(&cfg2, &provider2, &code, &verifier))
            .await;
    let checked = match token {
        Ok(Ok(t)) => oidc::check_id_token(&t, cfg, &pending.nonce, now()),
        Ok(Err(e)) => Err(e),
        Err(e) => Err(e.into()),
    };
    let audit = |app: &App, what: &str, detail: String| {
        if let Some(log) = app.inner().audit.as_mut() {
            let _ = log.append(what, &detail);
        }
    };
    let name = match checked {
        Ok(n) => n,
        Err(e) => {
            audit(&app, "fleet_login_failed", e.to_string());
            return page(StatusCode::UNAUTHORIZED, "sign-in failed");
        }
    };
    let Some(entry) = app.config.users.iter().find(|u| u.name == name) else {
        audit(&app, "fleet_login_denied", format!("{name} is not listed"));
        return page(
            StatusCode::FORBIDDEN,
            "you are not allowed to use this fleet server",
        );
    };
    let id = oidc::random_token();
    {
        let at = now();
        let mut sessions = app.sessions.lock().unwrap_or_else(|p| p.into_inner());
        sessions.retain(|_, s| s.expires > at);
        if sessions.len() >= 1000 {
            return page(StatusCode::SERVICE_UNAVAILABLE, "too many sessions");
        }
        sessions.insert(
            id.clone(),
            Session {
                who: Who {
                    name: entry.name.clone(),
                    role: entry.role,
                },
                expires: at + SESSION_SECS,
            },
        );
    }
    audit(
        &app,
        "fleet_login",
        format!("{} signed in as {:?}", entry.name, entry.role),
    );
    let secure = if cfg.secure_cookie() { "; Secure" } else { "" };
    (
        StatusCode::FOUND,
        [
            (header::LOCATION, "/".to_string()),
            (header::CACHE_CONTROL, "no-store".to_string()),
            (
                header::SET_COOKIE,
                format!(
                    "{COOKIE}={id}; HttpOnly; SameSite=Lax; Path=/; Max-Age={SESSION_SECS}{secure}"
                ),
            ),
        ],
    )
        .into_response()
}

async fn logout(State(app): State<App>, request: Request) -> Response {
    if !request.headers().contains_key(CSRF_HEADER) {
        return page(StatusCode::FORBIDDEN, "missing X-Aegis-Fleet header");
    }
    if let Some(id) = cookie(request.headers(), COOKIE) {
        app.sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id);
    }
    (
        StatusCode::NO_CONTENT,
        [(
            header::SET_COOKIE,
            format!("{COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"),
        )],
    )
        .into_response()
}

async fn whoami(Extension(who): Extension<Who>) -> Response {
    Json(json!({ "name": who.name, "role": who.role })).into_response()
}

const UI_HTML: &str = include_str!("fleet_ui/index.html");
const UI_JS: &str = include_str!("fleet_ui/app.js");
const UI_CSS: &str = include_str!("fleet_ui/app.css");

/// The page and its two files. They hold no data, so they need no sign-in; the
/// data calls the page makes do. Everything comes from this server, and the
/// policy forbids anything else (no inline script, no outside requests), so
/// alert text from a machine cannot run as code in a viewer's browser.
fn ui(kind: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, kind),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ),
        ],
        body,
    )
        .into_response()
}

fn ui_router() -> Router {
    Router::new()
        .route(
            "/",
            get(|| async { ui("text/html; charset=utf-8", UI_HTML) }),
        )
        .route(
            "/ui",
            get(|| async { ui("text/html; charset=utf-8", UI_HTML) }),
        )
        .route(
            "/ui/app.js",
            get(|| async { ui("text/javascript; charset=utf-8", UI_JS) }),
        )
        .route(
            "/ui/app.css",
            get(|| async { ui("text/css; charset=utf-8", UI_CSS) }),
        )
}

async fn machines(State(app): State<App>, Extension(who): Extension<Who>) -> Response {
    if let Err(r) = need(&who, &[Role::Viewer, Role::Admin]) {
        return r;
    }
    Json(app.inner().machines.values().cloned().collect::<Vec<_>>()).into_response()
}

async fn notices(State(app): State<App>, Extension(who): Extension<Who>) -> Response {
    if let Err(r) = need(&who, &[Role::Viewer, Role::Admin]) {
        return r;
    }
    Json(
        app.inner()
            .notices
            .iter()
            .rev()
            .take(500)
            .cloned()
            .collect::<Vec<_>>(),
    )
    .into_response()
}

async fn get_policy(State(app): State<App>, Extension(_who): Extension<Who>) -> Response {
    match app.inner().policy.clone() {
        Some(p) => Json(p).into_response(),
        None => fail(StatusCode::NOT_FOUND, "no policy has been published"),
    }
}

async fn put_policy(
    State(app): State<App>,
    Extension(who): Extension<Who>,
    Json(policy): Json<SignedPolicy>,
) -> Response {
    if let Err(r) = need(&who, &[Role::Admin]) {
        return r;
    }
    let body = match policy.verify(&app.operator_key) {
        Ok(b) => b,
        Err(e) => return fail(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    if aegis_core::Rules::from_toml(&body.rules_toml)
        .and_then(|r| r.validate().map(|()| r))
        .is_err()
    {
        return fail(StatusCode::BAD_REQUEST, "the rules inside are not valid");
    }
    let mut inner = app.inner();
    if let Some(old) = inner
        .policy
        .as_ref()
        .and_then(|p| p.verify(&app.operator_key).ok())
    {
        if body.version <= old.version {
            return fail(
                StatusCode::CONFLICT,
                "the version must be higher than the published one",
            );
        }
    }
    if let Err(e) = app.state.save_json(POLICY_FILE, &policy) {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string());
    }
    if let Some(log) = inner.audit.as_mut() {
        let _ = log.append(
            "fleet_policy",
            &format!("{} published version {}", who.name, body.version),
        );
    }
    inner.policy = Some(policy);
    Json(json!({ "version": body.version })).into_response()
}

pub fn router(app: App) -> Router {
    let app_for_auth = app.clone();
    Router::new()
        .route("/fleet/heartbeat", post(heartbeat))
        .route("/fleet/notice", post(notice))
        .route("/fleet/whoami", get(whoami))
        .route("/fleet/machines", get(machines))
        .route("/fleet/notices", get(notices))
        .route("/fleet/policy", get(get_policy).put(put_policy))
        .layer(middleware::from_fn_with_state(app.clone(), authenticate))
        .with_state(app)
        .merge(ui_router())
        .merge(auth_router(app_for_auth))
}

fn auth_router(app: App) -> Router {
    Router::new()
        .route("/auth/status", get(auth_status))
        .route("/auth/login", get(login))
        .route("/auth/callback", get(callback))
        .route("/auth/logout", post(logout))
        .with_state(app)
}

/// Runs the server until interrupted.
pub async fn serve(state: StateDir, listen: SocketAddr, allow_remote: bool) -> Result<()> {
    if !listen.ip().is_loopback() && !allow_remote {
        bail!("the fleet server speaks plain HTTP; listen on loopback behind a TLS proxy, or pass --allow-remote if the network in front is already encrypted");
    }
    let text = std::fs::read_to_string(state.file("fleet.toml")).with_context(|| {
        format!(
            "create {} first (see the Fleet docs page)",
            state.file("fleet.toml").display()
        )
    })?;
    let config = FleetConfig::parse(&text)?;
    let key = aegis_crypto::OperatorKeys::load_public(&state.file("operator.pub"))
        .context("the fleet folder needs operator.pub (the operator's public key)")?;
    let app = Fleet::new(state, config, key)?;
    if let Some(cfg) = app.config.oidc.clone() {
        let provider = tokio::task::spawn_blocking(move || oidc::discover(&cfg))
            .await?
            .context("cannot set up single sign-on")?;
        let _ = app.provider.set(provider);
        tracing::info!("single sign-on is on: /auth/login");
    }
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!("fleet server on http://{listen}");
    axum::serve(
        listener,
        router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(Into::into)
}

/// Reads a path as a signed policy file and checks it.
pub fn load_policy_file(path: &Path, key: &VerifyingKey) -> Result<aegis_crypto::PolicyBody> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    let policy: SignedPolicy = serde_json::from_str(&text).context("not a signed policy")?;
    policy.verify(key).map_err(|e| anyhow::anyhow!("{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_crypto::OperatorKeys;
    use axum::body::Body;
    use tower::ServiceExt;

    const CONFIG: &str = r#"
sso_header = "X-Forwarded-User"
[[token]]
name = "web-1"
role = "agent"
secret = "agent-secret-agent-secret"
[[token]]
name = "viewer"
role = "viewer"
secret = "viewer-secret-viewer-secret"
[[token]]
name = "boss"
role = "admin"
secret = "admin-secret-admin-secret-1"
[[user]]
name = "alice"
role = "viewer"
"#;

    fn fleet() -> (App, OperatorKeys, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let keys = OperatorKeys::generate();
        let app = Fleet::new(
            StateDir(dir.path().to_path_buf()),
            FleetConfig::parse(CONFIG).unwrap(),
            keys.signing.verifying_key(),
        )
        .unwrap();
        (app, keys, dir)
    }

    async fn call(
        app: &App,
        method: &str,
        path: &str,
        auth: Option<&str>,
        sso: Option<(&str, &str)>,
        from: &str,
        body: String,
    ) -> (StatusCode, String) {
        let mut b = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json");
        if let Some(t) = auth {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        if let Some((k, v)) = sso {
            b = b.header(k, v);
        }
        let mut request = b.body(Body::from(body)).unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(from.parse::<SocketAddr>().unwrap()));
        let response = router(app.clone()).oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn notice_json() -> String {
        serde_json::json!({"at":1,"machine":"liar","kind":"incident","incident":"i","tier":3,"score":0.9,"binary":"/x","summary":"s"}).to_string()
    }

    const LOCAL: &str = "127.0.0.1:5000";
    const REMOTE: &str = "203.0.113.9:5000";

    #[tokio::test]
    async fn roles_are_enforced_and_names_come_from_tokens() {
        let (app, _, _dir) = fleet();
        let agent = Some("agent-secret-agent-secret");
        let viewer = Some("viewer-secret-viewer-secret");
        assert_eq!(
            call(
                &app,
                "GET",
                "/fleet/machines",
                None,
                None,
                REMOTE,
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
                "/fleet/machines",
                Some("wrong-token-wrong-token"),
                None,
                REMOTE,
                String::new()
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        let hb = r#"{"version":"0.4.0","policy_version":0}"#.to_string();
        assert_eq!(
            call(
                &app,
                "POST",
                "/fleet/heartbeat",
                agent,
                None,
                REMOTE,
                hb.clone()
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(
                &app,
                "POST",
                "/fleet/notice",
                agent,
                None,
                REMOTE,
                notice_json()
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        // A viewer cannot report as a machine, and an agent cannot read.
        assert_eq!(
            call(
                &app,
                "POST",
                "/fleet/notice",
                viewer,
                None,
                REMOTE,
                notice_json()
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(
                &app,
                "GET",
                "/fleet/machines",
                agent,
                None,
                REMOTE,
                String::new()
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        let (s, list) = call(
            &app,
            "GET",
            "/fleet/machines",
            viewer,
            None,
            REMOTE,
            String::new(),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert!(list.contains("web-1") && list.contains("\"notices\":1"));
        // The stored notice is filed under the token's name, not the claimed one.
        let (_, all) = call(
            &app,
            "GET",
            "/fleet/notices",
            viewer,
            None,
            REMOTE,
            String::new(),
        )
        .await;
        assert!(all.contains("\"machine\":\"web-1\""));
    }

    /// A stand-in for the provider's token endpoint: answers every request
    /// with an ID token made from whatever claims the test has set.
    fn mock_provider(claims: Arc<Mutex<serde_json::Value>>) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/token", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let mut buf = [0u8; 8192];
                let mut got = Vec::new();
                // Read the request headers and then the body.
                loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got).into_owned();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let len = head
                            .lines()
                            .find_map(|l| {
                                l.to_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if body.len() >= len || n == 0 {
                            break;
                        }
                    } else if n == 0 {
                        break;
                    }
                }
                let claims = claims.lock().unwrap().clone();
                let jwt = format!(
                    "{}.{}.sig",
                    B64.encode("{}"),
                    B64.encode(claims.to_string())
                );
                let body =
                    serde_json::json!({ "id_token": jwt, "token_type": "Bearer" }).to_string();
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        url
    }

    async fn raw(
        app: &App,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        let mut b = axum::http::Request::builder().method(method).uri(path);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut request = b.body(Body::empty()).unwrap();
        request.extensions_mut().insert(ConnectInfo(
            "203.0.113.9:5000".parse::<SocketAddr>().unwrap(),
        ));
        let response = router(app.clone()).oneshot(request).await.unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    fn query(location: &str, key: &str) -> String {
        location
            .split(['?', '&'])
            .find_map(|p| p.strip_prefix(&format!("{key}=")))
            .unwrap()
            .to_string()
    }

    fn sso_app(token_endpoint: String) -> (App, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let config = format!(
            "{CONFIG}\n[oidc]\nissuer = \"https://id.example\"\nclient_id = \"aegis\"\nclient_secret = \"s3cret-s3cret\"\nredirect_url = \"https://fleet.example/auth/callback\"\n\n[[user]]\nname = \"admin@example.com\"\nrole = \"admin\"\n"
        );
        let app = Fleet::new(
            StateDir(dir.path().to_path_buf()),
            FleetConfig::parse(&config).unwrap(),
            OperatorKeys::generate().signing.verifying_key(),
        )
        .unwrap();
        let _ = app.provider.set(Provider {
            authorization_endpoint: "https://id.example/auth".into(),
            token_endpoint,
        });
        (app, dir)
    }

    #[tokio::test]
    async fn single_sign_on_signs_in_only_listed_people_and_guards_changes() {
        let claims = Arc::new(Mutex::new(serde_json::json!({})));
        let (app, _dir) = sso_app(mock_provider(claims.clone()));
        let (_, _, status) = raw(&app, "GET", "/auth/status", &[]).await;
        assert!(status.contains("true"));

        // Starts at the provider, with PKCE and a fresh state each time.
        let (code, headers, _) = raw(&app, "GET", "/auth/login", &[]).await;
        assert_eq!(code, StatusCode::FOUND);
        let to = headers[header::LOCATION].to_str().unwrap().to_string();
        assert!(
            to.starts_with("https://id.example/auth?") && to.contains("code_challenge_method=S256")
        );
        let (state, nonce) = (query(&to, "state"), query(&to, "nonce"));

        let good = |who: &str, nonce: &str| serde_json::json!({"iss":"https://id.example","aud":"aegis","exp":crate::unix_secs()+600,"iat":crate::unix_secs(),"nonce":nonce,"email":who,"email_verified":true});
        // An unlisted person is refused even with a valid token.
        *claims.lock().unwrap() = good("mallory@example.com", &nonce);
        let (code, _, _) = raw(
            &app,
            "GET",
            &format!("/auth/callback?code=c&state={state}"),
            &[],
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN);
        // A state cannot be used twice.
        let (code, _, _) = raw(
            &app,
            "GET",
            &format!("/auth/callback?code=c&state={state}"),
            &[],
        )
        .await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        // An invented state is refused.
        let (code, _, _) = raw(&app, "GET", "/auth/callback?code=c&state=nope", &[]).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);

        // A token for the wrong nonce fails.
        let (_, headers, _) = raw(&app, "GET", "/auth/login", &[]).await;
        let to = headers[header::LOCATION].to_str().unwrap().to_string();
        *claims.lock().unwrap() = good("admin@example.com", "not-the-nonce");
        let (code, _, _) = raw(
            &app,
            "GET",
            &format!("/auth/callback?code=c&state={}", query(&to, "state")),
            &[],
        )
        .await;
        assert_eq!(code, StatusCode::UNAUTHORIZED);

        // The right person with the right token gets a cookie.
        let (_, headers, _) = raw(&app, "GET", "/auth/login", &[]).await;
        let to = headers[header::LOCATION].to_str().unwrap().to_string();
        *claims.lock().unwrap() = good("admin@example.com", &query(&to, "nonce"));
        let (code, headers, _) = raw(
            &app,
            "GET",
            &format!("/auth/callback?code=c&state={}", query(&to, "state")),
            &[],
        )
        .await;
        assert_eq!(code, StatusCode::FOUND, "{headers:?}");
        let set = headers[header::SET_COOKIE].to_str().unwrap().to_string();
        assert!(set.contains("HttpOnly") && set.contains("SameSite=Lax") && set.contains("Secure"));
        let cookie_header = set.split(';').next().unwrap().to_string();

        let (code, _, body) =
            raw(&app, "GET", "/fleet/whoami", &[("cookie", &cookie_header)]).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.contains("admin@example.com") && body.contains("admin"));
        // Reading needs no header, changing does.
        let (code, _, _) = raw(
            &app,
            "PUT",
            "/fleet/policy",
            &[
                ("cookie", &cookie_header),
                ("content-type", "application/json"),
            ],
        )
        .await;
        assert_eq!(code, StatusCode::FORBIDDEN);
        let (code, _, _) = raw(
            &app,
            "PUT",
            "/fleet/policy",
            &[
                ("cookie", &cookie_header),
                ("x-aegis-fleet", "1"),
                ("content-type", "application/json"),
            ],
        )
        .await;
        assert_ne!(code, StatusCode::FORBIDDEN);
        // A forged or missing cookie gives nothing.
        let (code, _, _) = raw(
            &app,
            "GET",
            "/fleet/whoami",
            &[("cookie", "aegis_fleet=forged")],
        )
        .await;
        assert_eq!(code, StatusCode::UNAUTHORIZED);

        // Logging out ends it.
        let (code, _, _) = raw(&app, "POST", "/auth/logout", &[("cookie", &cookie_header)]).await;
        assert_eq!(code, StatusCode::FORBIDDEN);
        let (code, _, _) = raw(
            &app,
            "POST",
            "/auth/logout",
            &[("cookie", &cookie_header), ("x-aegis-fleet", "1")],
        )
        .await;
        assert_eq!(code, StatusCode::NO_CONTENT);
        let (code, _, _) = raw(&app, "GET", "/fleet/whoami", &[("cookie", &cookie_header)]).await;
        assert_eq!(code, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn single_sign_on_needs_listed_people() {
        let text = format!(
            "{CONFIG}\n[oidc]\nissuer = \"https://id.example\"\nclient_id = \"a\"\nclient_secret = \"s3cret-s3cret\"\nredirect_url = \"https://f.example/auth/callback\"\n"
        );
        // CONFIG already lists a viewer, so remove it to test the empty case.
        let empty = text.replace("[[user]]\nname = \"alice\"\nrole = \"viewer\"\n", "");
        assert!(FleetConfig::parse(&empty).is_err());
        assert!(FleetConfig::parse(&text).is_ok());
    }

    #[tokio::test]
    async fn the_web_page_is_public_and_locked_down_but_data_is_not() {
        let (app, _, _dir) = fleet();
        for path in ["/", "/ui", "/ui/app.js", "/ui/app.css"] {
            let (status, body) = call(&app, "GET", path, None, None, REMOTE, String::new()).await;
            assert_eq!(status, StatusCode::OK, "{path}");
            assert!(!body.is_empty());
        }
        // No inline script or outside file in the page, and nothing set as HTML in the script.
        let (_, page) = call(&app, "GET", "/", None, None, REMOTE, String::new()).await;
        assert!(
            !page.contains("<script>") && !page.contains("http://") && !page.contains("https://")
        );
        let (_, js) = call(&app, "GET", "/ui/app.js", None, None, REMOTE, String::new()).await;
        assert!(
            !js.contains("innerHTML")
                && !js.contains("insertAdjacentHTML")
                && !js.contains("eval(")
        );
        for path in ["/fleet/machines", "/fleet/notices", "/fleet/whoami"] {
            let (status, _) = call(&app, "GET", path, None, None, REMOTE, String::new()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        }
        let (status, who) = call(
            &app,
            "GET",
            "/fleet/whoami",
            Some("viewer-secret-viewer-secret"),
            None,
            REMOTE,
            String::new(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(who.contains("viewer"));
    }

    #[tokio::test]
    async fn sso_header_only_counts_from_the_local_proxy() {
        let (app, _, _dir) = fleet();
        let sso = Some(("X-Forwarded-User", "alice"));
        assert_eq!(
            call(
                &app,
                "GET",
                "/fleet/machines",
                None,
                sso,
                LOCAL,
                String::new()
            )
            .await
            .0,
            StatusCode::OK
        );
        // The same header from another machine is just someone typing a header.
        assert_eq!(
            call(
                &app,
                "GET",
                "/fleet/machines",
                None,
                sso,
                REMOTE,
                String::new()
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        // An unknown user is refused.
        assert_eq!(
            call(
                &app,
                "GET",
                "/fleet/machines",
                None,
                Some(("X-Forwarded-User", "mallory")),
                LOCAL,
                String::new()
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        // alice is a viewer; she cannot publish.
        assert_eq!(
            call(
                &app,
                "PUT",
                "/fleet/policy",
                None,
                sso,
                LOCAL,
                r#"{"payload":"","signature":""}"#.into()
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn only_operator_signed_newer_policy_is_published() {
        let (app, keys, _dir) = fleet();
        let admin = Some("admin-secret-admin-secret-1");
        let agent = Some("agent-secret-agent-secret");
        let sign = |k: &OperatorKeys, v, toml: &str| {
            serde_json::to_string(&SignedPolicy::sign(&k.signing, v, 1, toml)).unwrap()
        };
        assert_eq!(
            call(
                &app,
                "GET",
                "/fleet/policy",
                agent,
                None,
                REMOTE,
                String::new()
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        // The server's own admin cannot invent policy without the operator key.
        let forged = sign(&OperatorKeys::generate(), 1, "streak_threshold = 1\n");
        assert_eq!(
            call(&app, "PUT", "/fleet/policy", admin, None, REMOTE, forged)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        // Rules that do not validate are refused even if signed.
        let bad = sign(&keys, 1, "streak_threshold = 0\n");
        assert_eq!(
            call(&app, "PUT", "/fleet/policy", admin, None, REMOTE, bad)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        let good = sign(&keys, 2, "streak_threshold = 4\n");
        assert_eq!(
            call(&app, "PUT", "/fleet/policy", admin, None, REMOTE, good)
                .await
                .0,
            StatusCode::OK
        );
        // Not the same version again, and not an older one.
        let old = sign(&keys, 2, "streak_threshold = 5\n");
        assert_eq!(
            call(&app, "PUT", "/fleet/policy", admin, None, REMOTE, old)
                .await
                .0,
            StatusCode::CONFLICT
        );
        let (s, body) = call(
            &app,
            "GET",
            "/fleet/policy",
            agent,
            None,
            REMOTE,
            String::new(),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let fetched: SignedPolicy = serde_json::from_str(&body).unwrap();
        assert_eq!(
            fetched
                .verify(&keys.signing.verifying_key())
                .unwrap()
                .version,
            2
        );
    }

    #[test]
    fn short_secrets_are_refused() {
        assert!(
            FleetConfig::parse("[[token]]\nname=\"a\"\nrole=\"agent\"\nsecret=\"short\"\n")
                .is_err()
        );
    }
}
