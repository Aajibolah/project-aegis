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

use crate::{audit::AuditLog, state::StateDir};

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

pub struct Fleet {
    config: FleetConfig,
    operator_key: VerifyingKey,
    state: StateDir,
    inner: Mutex<Inner>,
}

type App = Arc<Fleet>;

#[derive(Clone)]
struct Who {
    name: String,
    role: Role,
}

impl Fleet {
    pub fn new(state: StateDir, config: FleetConfig, operator_key: VerifyingKey) -> Result<App> {
        let policy: Option<SignedPolicy> = state.load_json(POLICY_FILE)?;
        let audit = AuditLog::open(&state).ok();
        Ok(Arc::new(Self {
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

    fn who(&self, headers: &axum::http::HeaderMap, from: SocketAddr) -> Option<Who> {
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
                .map(|e| Who {
                    name: e.name.clone(),
                    role: e.role,
                });
        }
        // Only a proxy on this machine may vouch for a person.
        let header = self
            .config
            .sso_header
            .as_ref()
            .filter(|_| from.ip().is_loopback())?;
        let user = headers.get(header)?.to_str().ok()?;
        self.config
            .users
            .iter()
            .find(|u| u.name == user)
            .map(|u| Who {
                name: u.name.clone(),
                role: u.role,
            })
    }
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
        Some(who) => {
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
