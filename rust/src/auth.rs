use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::sync::Mutex;

use crate::error::{Error, ErrorKind, Result};

const K8S_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const DEFAULT_AUDIENCE: &str = "vaultic";

/// Custom OIDC token source: receives the audience, returns the token.
pub type OidcTokenFn = Arc<dyn Fn(&str) -> Result<String> + Send + Sync>;

/// Keyless auth configuration.
#[derive(Clone)]
pub struct WorkloadIdentityOptions {
    /// Name of the workload-identity provider configured in the Vaultic workspace.
    pub provider: String,
    /// OIDC audience to request where the runtime lets us choose one. Default "vaultic".
    pub audience: Option<String>,
    /// Overrides ambient discovery (tests, exotic runtimes).
    pub oidc_token: Option<OidcTokenFn>,
}

impl WorkloadIdentityOptions {
    pub fn new(provider: impl Into<String>) -> Self {
        Self { provider: provider.into(), audience: None, oidc_token: None }
    }
}

struct Cached {
    token: String,
    refresh_at: Instant,
}

/// How the client authenticates.
#[derive(Clone)]
pub enum Auth {
    /// A static `sht_` service token. Prefer workload identity where the runtime has an OIDC identity.
    ServiceToken(String),
    /// Exchange the runtime's OIDC token at `POST /auth/workload`; held in memory only and
    /// re-exchanged at expiry - max(60 s, 20% of TTL).
    WorkloadIdentity(Arc<Workload>),
}

impl Auth {
    pub fn service_token(token: impl Into<String>) -> Self {
        Auth::ServiceToken(token.into())
    }
    pub fn workload_identity(opts: WorkloadIdentityOptions) -> Self {
        Auth::WorkloadIdentity(Arc::new(Workload { opts, cached: Mutex::new(None) }))
    }

    pub(crate) async fn token(&self, ctx: &AuthContext<'_>, force: bool) -> Result<String> {
        match self {
            Auth::ServiceToken(t) if t.is_empty() => {
                Err(Error::new(ErrorKind::Authentication, "empty service token"))
            }
            Auth::ServiceToken(t) => Ok(t.clone()),
            Auth::WorkloadIdentity(w) => w.token(ctx, force).await,
        }
    }
}

// Never print credentials.
impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Auth::ServiceToken(_) => f.write_str("Auth::ServiceToken(<redacted>)"),
            Auth::WorkloadIdentity(w) => write!(f, "Auth::WorkloadIdentity({})", w.opts.provider),
        }
    }
}

pub(crate) struct AuthContext<'a> {
    pub server_url: &'a str,
    pub workspace: &'a str,
    pub http: &'a reqwest::Client,
}

pub struct Workload {
    opts: WorkloadIdentityOptions,
    cached: Mutex<Option<Cached>>,
}

fn auth_err(msg: impl Into<String>) -> Error {
    Error::new(ErrorKind::Authentication, msg)
}

fn read_token_file(path: &str) -> Result<String> {
    let t = std::fs::read_to_string(path)
        .map_err(|e| auth_err(format!("reading OIDC token {path}: {e}")))?;
    let t = t.trim().to_string();
    if t.is_empty() {
        return Err(auth_err(format!("OIDC token file {path} is empty")));
    }
    Ok(t)
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// refresh point: expiry - max(60 s, 20% of TTL), same rule as the k8s operator and other SDKs.
pub(crate) fn refresh_after(ttl: Duration) -> Duration {
    let margin = Duration::from_secs_f64((ttl.as_secs_f64() * 0.2).max(60.0));
    ttl.saturating_sub(margin)
}

#[derive(Deserialize)]
struct ExchangeResponse {
    token: Option<String>,
    #[serde(rename = "expiresAt")]
    expires_at: Option<String>,
}

impl Workload {
    async fn oidc(&self, ctx: &AuthContext<'_>) -> Result<String> {
        let audience = self.opts.audience.as_deref().unwrap_or(DEFAULT_AUDIENCE);
        if let Some(f) = &self.opts.oidc_token {
            return f(audience);
        }
        if let Some(t) = env_nonempty("VAULTIC_WORKLOAD_TOKEN") {
            return Ok(t);
        }
        if let Some(p) = env_nonempty("VAULTIC_WORKLOAD_TOKEN_FILE") {
            return read_token_file(&p);
        }
        if let (Some(url), Some(tok)) =
            (env_nonempty("ACTIONS_ID_TOKEN_REQUEST_URL"), env_nonempty("ACTIONS_ID_TOKEN_REQUEST_TOKEN"))
        {
            let res = ctx
                .http
                .get(&url)
                .query(&[("audience", audience)])
                .bearer_auth(tok)
                .header("accept", "application/json")
                .timeout(Duration::from_secs(10))
                .send()
                .await
                .map_err(|e| Error::new(ErrorKind::Network, format!("GitHub Actions OIDC endpoint: {e}")))?;
            if !res.status().is_success() {
                return Err(auth_err(format!(
                    "GitHub Actions OIDC request failed with HTTP {}; the job needs `permissions: {{ id-token: write }}`",
                    res.status().as_u16()
                )));
            }
            let body: serde_json::Value =
                res.json().await.map_err(|_| auth_err("GitHub Actions OIDC response was not JSON"))?;
            return body
                .get("value")
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or_else(|| auth_err("GitHub Actions OIDC response had no `value`"));
        }
        if std::path::Path::new(K8S_TOKEN_PATH).exists() {
            return read_token_file(K8S_TOKEN_PATH);
        }
        for name in ["VAULTIC_ID_TOKEN", "CI_JOB_JWT_V2"] {
            if let Some(t) = env_nonempty(name) {
                return Ok(t);
            }
        }
        Err(auth_err(
            "no ambient OIDC token found (looked for $VAULTIC_WORKLOAD_TOKEN[_FILE], GitHub Actions, Kubernetes, GitLab CI)",
        ))
    }

    async fn token(&self, ctx: &AuthContext<'_>, force: bool) -> Result<String> {
        // Held across the exchange so concurrent callers share one round trip.
        let mut cached = self.cached.lock().await;
        if !force {
            if let Some(c) = cached.as_ref() {
                if Instant::now() < c.refresh_at {
                    return Ok(c.token.clone());
                }
            }
        }
        let oidc = self.oidc(ctx).await?;
        let issued = chrono::Utc::now();
        let res = ctx
            .http
            .post(format!("{}/auth/workload", ctx.server_url))
            .header("x-vaultic-source", "sdk-rust")
            .timeout(Duration::from_secs(15))
            .json(&serde_json::json!({
                "workspace": ctx.workspace,
                "provider": self.opts.provider,
                "token": oidc,
            }))
            .send()
            .await
            .map_err(|e| Error::new(ErrorKind::Network, e.to_string()))?;
        let status = res.status().as_u16();
        let text = res.text().await.unwrap_or_default();
        let json: Option<serde_json::Value> = serde_json::from_str(&text).ok();
        if status >= 400 {
            let mut e = Error::from_response(status, json);
            e.kind = ErrorKind::Authentication; // a failed exchange is an authentication problem whatever the status
            return Err(e);
        }
        let body: ExchangeResponse = serde_json::from_str(&text)
            .map_err(|_| auth_err("workload exchange returned an unreadable response"))?;
        let (Some(token), Some(exp)) = (body.token, body.expires_at) else {
            return Err(auth_err("workload exchange returned no usable token"));
        };
        let expires = chrono::DateTime::parse_from_rfc3339(&exp)
            .map_err(|_| auth_err("workload exchange returned a bad expiry"))?;
        let ttl = (expires.with_timezone(&chrono::Utc) - issued).to_std().unwrap_or_default();
        *cached = Some(Cached { token: token.clone(), refresh_at: Instant::now() + refresh_after(ttl) });
        Ok(token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refresh_uses_larger_of_60s_or_20_percent() {
        assert_eq!(refresh_after(Duration::from_secs(900)), Duration::from_secs(720));
        assert_eq!(refresh_after(Duration::from_secs(100)), Duration::from_secs(40));
        assert_eq!(refresh_after(Duration::from_secs(30)), Duration::ZERO);
    }
}
