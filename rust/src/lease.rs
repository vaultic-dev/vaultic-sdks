use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::Method;
use tokio::sync::watch;

use crate::client::{enc, Inner, Vaultic};
use crate::error::{Error, ErrorKind, Result};

/// Options for [`Vaultic::lease`].
#[derive(Default, Clone, Debug)]
pub struct LeaseOptions {
    /// Requested TTL, e.g. "15m". Server default if `None`.
    pub ttl: Option<String>,
    /// Free-form label for who holds the lease.
    pub consumer: Option<String>,
}

pub(crate) struct LeaseShared {
    id: String,
    value: HashMap<String, String>,
    expires: Mutex<DateTime<Utc>>,
    max_expires: DateTime<Utc>,
    client: Arc<Inner>,
    done: AtomicBool,
    stop: watch::Sender<bool>,
}

/// A dynamic-secret lease, auto-renewed until [`Lease::revoke`] or [`Vaultic::close`].
#[derive(Clone)]
pub struct Lease(pub(crate) Arc<LeaseShared>);

impl Lease {
    pub fn id(&self) -> &str {
        &self.0.id
    }
    /// The issued credential, e.g. `username` / `password`. This SDK never logs it.
    pub fn value(&self) -> &HashMap<String, String> {
        &self.0.value
    }
    /// Current expiry; moves forward as the lease renews.
    pub fn expires_at(&self) -> DateTime<Utc> {
        *self.0.expires.lock().unwrap()
    }
    pub fn max_expires_at(&self) -> DateTime<Utc> {
        self.0.max_expires
    }
    /// End the lease now and stop renewal. Safe to call more than once.
    pub async fn revoke(&self) -> Result<()> {
        self.0.revoke().await
    }
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Lease({}, value=<redacted>)", self.0.id)
    }
}

impl LeaseShared {
    pub(crate) async fn revoke(self: &Arc<Self>) -> Result<()> {
        if self.done.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let _ = self.stop.send(true);
        self.client.unregister_lease(self);
        self.client.request(Method::DELETE, &format!("/leases/{}", enc(&self.id)), &[], None).await.map(|_| ())
    }

    async fn renew_loop(self: Arc<Self>) {
        let mut stop = self.stop.subscribe();
        let mut shutdown = self.client.shutdown.subscribe();
        // Set after a transient failure: try again soon without touching the recorded expiry.
        let mut retry: Option<Duration> = None;
        loop {
            if *stop.borrow() || *shutdown.borrow() {
                return;
            }
            let exp = *self.expires.lock().unwrap();
            let wait = match retry.take() {
                Some(w) => w,
                None => {
                    if exp >= self.max_expires {
                        return; // at max lifetime; cannot extend
                    }
                    let remaining = (exp - Utc::now()).to_std().unwrap_or_default();
                    (remaining * 2 / 3).max(Duration::from_secs(1))
                }
            };
            tokio::select! {
                _ = stop.changed() => return,
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(wait) => {}
            }
            let res = self
                .client
                .request(Method::POST, &format!("/leases/{}/renew", enc(&self.id)), &[], Some(serde_json::json!({})))
                .await;
            match res {
                Ok(r) => {
                    let parsed = match r.json::<serde_json::Value>().await {
                        Ok(v) => v
                            .get("expiresAt")
                            .and_then(|s| s.as_str())
                            .and_then(|s| DateTime::parse_from_rfc3339(s).ok()),
                        Err(_) => None,
                    };
                    match parsed {
                        Some(t) => *self.expires.lock().unwrap() = t.with_timezone(&Utc),
                        None => {
                            // A renewal we cannot read is not a renewal: retry rather than spin on the old expiry.
                            self.client.report(&Error::new(
                                ErrorKind::Other,
                                "lease renewal response had no usable expiresAt",
                            ));
                            if Utc::now() >= exp {
                                return; // the lease has expired: nothing left to renew
                            }
                            retry = Some(retry_delay(exp));
                        }
                    }
                }
                Err(e) => {
                    self.client.report(&e);
                    if !is_transient(&e) {
                        return; // server refused (revoked/expired/forbidden): stop renewing
                    }
                    if Utc::now() >= exp {
                        return; // the lease has expired: nothing left to renew
                    }
                    retry = Some(retry_delay(exp));
                }
            }
        }
    }
}

/// How soon to retry a failed renewal: 5 s, sooner as the expiry gets close.
fn retry_delay(exp: DateTime<Utc>) -> Duration {
    let remaining = (exp - Utc::now()).to_std().unwrap_or_default();
    (remaining / 3).clamp(Duration::from_secs(1), Duration::from_secs(5))
}

/// Worth retrying: no HTTP status (network), request timeout, rate limit, or a server error.
fn is_transient(e: &Error) -> bool {
    match e.status {
        None => true,
        Some(s) => s == 408 || s == 429 || s >= 500,
    }
}

impl Vaultic {
    /// Issue a lease for the dynamic secret `key`, renewing at ~2/3 of the remaining TTL.
    pub async fn lease(&self, key: &str, opts: LeaseOptions) -> Result<Lease> {
        if self.inner.is_closed() {
            return Err(Error::new(ErrorKind::Closed, "client closed"));
        }
        let mut body = serde_json::Map::new();
        if let Some(t) = opts.ttl {
            body.insert("ttl".into(), t.into());
        }
        if let Some(c) = opts.consumer {
            body.insert("consumer".into(), c.into());
        }
        let res = self
            .inner
            .request(
                Method::POST,
                &format!("/dynamic-secrets/{}/leases", enc(key)),
                &[],
                Some(serde_json::Value::Object(body)),
            )
            .await?;
        let b: serde_json::Value =
            res.json().await.map_err(|_| Error::new(ErrorKind::Other, "server returned an unreadable lease"))?;
        let field = |name: &str| -> Result<String> {
            b.get(name)
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or_else(|| Error::new(ErrorKind::Other, format!("lease response missing {name}")))
        };
        let ts = |s: String| -> Result<DateTime<Utc>> {
            DateTime::parse_from_rfc3339(&s)
                .map(|t| t.with_timezone(&Utc))
                .map_err(|_| Error::new(ErrorKind::Other, "lease response had a bad timestamp"))
        };
        let (stop, _) = watch::channel(false);
        let shared = Arc::new(LeaseShared {
            id: field("leaseId")?,
            value: serde_json::from_value(b.get("value").cloned().unwrap_or_default())
                .map_err(|_| Error::new(ErrorKind::Other, "lease response had an unreadable value"))?,
            expires: Mutex::new(ts(field("expiresAt")?)?),
            max_expires: ts(field("maxExpiresAt")?)?,
            client: self.inner.clone(),
            done: AtomicBool::new(false),
            stop,
        });
        self.inner.register_lease(shared.clone());
        tokio::spawn(shared.clone().renew_loop());
        Ok(Lease(shared))
    }
}
