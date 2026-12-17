//! Sign-in with an OpenID Connect provider (Google, Microsoft Entra, Okta,
//! Keycloak and others), using the authorization code flow with PKCE.
//!
//! The ID token is fetched by this server straight from the provider's token
//! endpoint over TLS, in the same request that proves possession of the PKCE
//! secret and the client secret. OpenID Connect Core 3.1.3.7 allows the
//! signature check to be replaced by that TLS connection in this case, so no
//! token signed by anyone else is ever accepted, and no JWT signature code is
//! needed. The claims are still checked: issuer, audience, expiry and nonce.

use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use rand::RngCore;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The `[oidc]` table of `fleet.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// The provider's address, such as `https://accounts.google.com`.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Where the provider sends people back: `https://fleet.example/auth/callback`.
    pub redirect_url: String,
    #[serde(default = "default_scopes")]
    pub scopes: String,
    /// The claim that names the person; it is looked up in the `[[user]]` list.
    #[serde(default = "default_claim")]
    pub user_claim: String,
}

fn default_scopes() -> String {
    "openid email".into()
}

fn default_claim() -> String {
    "email".into()
}

fn loopback(url: &str) -> bool {
    let host = url
        .split_once("://")
        .map_or("", |(_, r)| r.split(['/', ':']).next().unwrap_or(""));
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

/// Plain HTTP is only acceptable on this machine, for tests and a local proxy.
fn secure_or_local(url: &str) -> bool {
    url.starts_with("https://") || (url.starts_with("http://") && loopback(url))
}

impl OidcConfig {
    pub fn validate(&self) -> Result<()> {
        if !secure_or_local(&self.issuer) || !secure_or_local(&self.redirect_url) {
            bail!("[oidc] issuer and redirect_url must start with https:// (http:// is only allowed for localhost)");
        }
        if self.client_id.trim().is_empty() || self.client_secret.len() < 8 {
            bail!("[oidc] needs a client_id and a client_secret");
        }
        if !self.scopes.split(' ').any(|s| s == "openid") {
            bail!("[oidc] scopes must include openid");
        }
        if self.user_claim.trim().is_empty() {
            bail!("[oidc] user_claim cannot be empty");
        }
        Ok(())
    }

    /// Whether cookies should carry the `Secure` flag.
    pub fn secure_cookie(&self) -> bool {
        self.redirect_url.starts_with("https://")
    }
}

#[derive(Debug, Clone)]
pub struct Provider {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        // A provider that sends us elsewhere is not followed.
        .redirects(0)
        .build()
}

/// Reads the provider's published endpoints. Blocking.
pub fn discover(cfg: &OidcConfig) -> Result<Provider> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        cfg.issuer.trim_end_matches('/')
    );
    let doc: Value = agent()
        .get(&url)
        .call()
        .with_context(|| format!("cannot read {url}"))?
        .into_json()?;
    let text = |k: &str| doc.get(k).and_then(Value::as_str).map(str::to_string);
    if text("issuer").map(|i| i.trim_end_matches('/').to_string())
        != Some(cfg.issuer.trim_end_matches('/').to_string())
    {
        bail!("the provider's issuer does not match [oidc] issuer");
    }
    let provider = Provider {
        authorization_endpoint: text("authorization_endpoint")
            .ok_or_else(|| anyhow!("no authorization_endpoint"))?,
        token_endpoint: text("token_endpoint").ok_or_else(|| anyhow!("no token_endpoint"))?,
    };
    if !secure_or_local(&provider.authorization_endpoint)
        || !secure_or_local(&provider.token_endpoint)
    {
        bail!("the provider's endpoints are not https");
    }
    Ok(provider)
}

/// 256 random bits as URL-safe text.
pub fn random_token() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    B64.encode(b)
}

pub fn challenge(verifier: &str) -> String {
    B64.encode(Sha256::digest(verifier.as_bytes()))
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn authorize_url(
    cfg: &OidcConfig,
    p: &Provider,
    state: &str,
    nonce: &str,
    verifier: &str,
) -> String {
    let sep = if p.authorization_endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    format!(
        "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        p.authorization_endpoint,
        encode(&cfg.client_id),
        encode(&cfg.redirect_url),
        encode(&cfg.scopes),
        encode(state),
        encode(nonce),
        challenge(verifier),
    )
}

/// Trades the code for an ID token. Blocking.
pub fn exchange(cfg: &OidcConfig, p: &Provider, code: &str, verifier: &str) -> Result<String> {
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}&code_verifier={}",
        encode(code),
        encode(&cfg.redirect_url),
        encode(&cfg.client_id),
        encode(&cfg.client_secret),
        encode(verifier),
    );
    let reply: Value = agent()
        .post(&p.token_endpoint)
        .set("Content-Type", "application/x-www-form-urlencoded")
        .set("Accept", "application/json")
        .send_string(&body)
        .context("the provider refused the code")?
        .into_json()?;
    reply
        .get("id_token")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow!("the provider sent no id_token"))
}

/// Checks the claims of an ID token received from the token endpoint and
/// returns the value of the user claim.
pub fn check_id_token(token: &str, cfg: &OidcConfig, nonce: &str, now: u64) -> Result<String> {
    let mut parts = token.split('.');
    let (_, payload, _) = (parts.next(), parts.next(), parts.next());
    let claims: Value =
        serde_json::from_slice(&B64.decode(payload.ok_or_else(|| anyhow!("not a JWT"))?)?)?;
    let trim = |s: &str| s.trim_end_matches('/').to_string();
    if claims.get("iss").and_then(Value::as_str).map(trim) != Some(trim(&cfg.issuer)) {
        bail!("wrong issuer");
    }
    let audiences: Vec<&str> = match claims.get("aud") {
        Some(Value::String(a)) => vec![a.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    if !audiences.contains(&cfg.client_id.as_str()) {
        bail!("the token is for another application");
    }
    if audiences.len() > 1
        && claims.get("azp").and_then(Value::as_str) != Some(cfg.client_id.as_str())
    {
        bail!("the token was issued to another party");
    }
    if claims
        .get("exp")
        .and_then(Value::as_u64)
        .is_none_or(|e| e <= now)
    {
        bail!("the token has expired");
    }
    if claims
        .get("iat")
        .and_then(Value::as_u64)
        .is_some_and(|i| i > now + 300)
    {
        bail!("the token is from the future");
    }
    if claims.get("nonce").and_then(Value::as_str) != Some(nonce) {
        bail!("wrong nonce");
    }
    let who = claims
        .get(&cfg.user_claim)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("the token has no {}", cfg.user_claim))?;
    if cfg.user_claim == "email" {
        let verified = match claims.get("email_verified") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => s == "true",
            _ => false,
        };
        if !verified {
            bail!("the provider has not verified this email address");
        }
    }
    Ok(who.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg() -> OidcConfig {
        OidcConfig {
            issuer: "https://id.example".into(),
            client_id: "aegis".into(),
            client_secret: "s3cret-s3cret".into(),
            redirect_url: "https://fleet.example/auth/callback".into(),
            scopes: default_scopes(),
            user_claim: default_claim(),
        }
    }

    fn token(claims: Value) -> String {
        format!(
            "{}.{}.sig",
            B64.encode("{}"),
            B64.encode(claims.to_string())
        )
    }

    fn good() -> Value {
        json!({"iss":"https://id.example/","aud":"aegis","exp":2000,"iat":1000,"nonce":"n1","email":"alice@example.com","email_verified":true})
    }

    #[test]
    fn a_good_token_names_the_person() {
        assert_eq!(
            check_id_token(&token(good()), &cfg(), "n1", 1500).unwrap(),
            "alice@example.com"
        );
    }

    #[test]
    fn every_claim_is_checked() {
        let bad = |change: &dyn Fn(&mut Value), nonce: &str, now: u64| {
            let mut c = good();
            change(&mut c);
            check_id_token(&token(c), &cfg(), nonce, now).is_err()
        };
        assert!(bad(
            &|c| c["iss"] = json!("https://evil.example"),
            "n1",
            1500
        ));
        assert!(bad(&|c| c["aud"] = json!("other"), "n1", 1500));
        assert!(bad(&|c| c["aud"] = json!(["aegis", "other"]), "n1", 1500));
        assert!(!bad(
            &|c| {
                c["aud"] = json!(["aegis", "other"]);
                c["azp"] = json!("aegis");
            },
            "n1",
            1500,
        ));
        assert!(bad(&|_| {}, "n1", 2500));
        assert!(bad(&|_| {}, "other-nonce", 1500));
        assert!(bad(&|c| c["iat"] = json!(9000), "n1", 1500));
        assert!(bad(&|c| c["email_verified"] = json!(false), "n1", 1500));
        assert!(bad(&|c| c["email"] = json!(""), "n1", 1500));
        assert!(bad(
            &|c| {
                c.as_object_mut().unwrap().remove("exp");
            },
            "n1",
            1500
        ));
        assert!(check_id_token("garbage", &cfg(), "n1", 1500).is_err());
        assert!(check_id_token("a.!!!.c", &cfg(), "n1", 1500).is_err());
    }

    #[test]
    fn pkce_matches_the_rfc_example() {
        assert_eq!(
            challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn the_address_is_built_with_everything_encoded() {
        let p = Provider {
            authorization_endpoint: "https://id.example/auth".into(),
            token_endpoint: "https://id.example/token".into(),
        };
        let url = authorize_url(&cfg(), &p, "st&ate", "no nce", "verifier");
        assert!(url.starts_with("https://id.example/auth?response_type=code&client_id=aegis&redirect_uri=https%3A%2F%2Ffleet.example%2Fauth%2Fcallback"));
        assert!(url.contains("state=st%26ate&nonce=no%20nce&code_challenge="));
        assert!(url.ends_with("code_challenge_method=S256"));
    }

    #[test]
    fn settings_are_checked() {
        assert!(cfg().validate().is_ok());
        let mut c = cfg();
        c.issuer = "http://id.example".into();
        assert!(c.validate().is_err());
        c.issuer = "http://127.0.0.1:9000".into();
        assert!(c.validate().is_ok());
        c.scopes = "email".into();
        assert!(c.validate().is_err());
    }
}
