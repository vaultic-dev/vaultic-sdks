use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::Method;
use serde::Deserialize;
use tokio::sync::{watch, Mutex};

use crate::auth::{Auth, AuthContext};
use crate::error::{Error, ErrorKind, Result};
use crate::lease::LeaseShared;

/// Used when neither `Options::server_url` nor `$VAULTIC_API_URL` is set.
pub const DEFAULT_SERVER_URL: &str = "https://vaultic.dev/api";

const SEG: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

pub(crate) fn enc(s: &str) -> String {
    utf8_percent_encode(s, SEG).to_string()
}

/// Identifies this app for rotation checkpoints.
#[derive(Clone, Debug)]
pub struct Consumer {
    pub identifier: String,
    /// Default "sdk-rust".
    pub kind: Option<String>,
}

/// `(key, next, prev)`; `None` means the key is absent on that side.
pub type ChangeHandler = Arc<dyn Fn(&str, Option<&str>, Option<&str>) + Send + Sync>;
/// Background failures. Never receives secret values.
pub type ErrorHandler = Arc<dyn Fn(&Error) + Send + Sync>;

/// Empty fields fall back to `$VAULTIC_API_URL`, `$VAULTIC_WORKSPACE`, `$VAULTIC_PROJECT`,
/// `$VAULTIC_ENVIRONMENT` and (for `auth`) `$VAULTIC_TOKEN`.
#[derive(Clone)]
pub struct Options {
    pub server_url: Option<String>,
    pub workspace: Option<String>,
    pub project: Option<String>,
    pub environment: Option<String>,
    pub auth: Option<Auth>,
    /// How often the background loop checks for changes. Default 60 s.
    pub refresh_interval: Duration,
    /// How long to keep serving the last good values when refresh fails. Default 1 h.
    pub stale_if_error: Duration,
    /// Subscribe to the SSE change stream for near-instant updates (the ETag poll stays as fallback).
    pub push: bool,
    pub consumer: Option<Consumer>,
    /// TLS verification stays on unless you supply a client that turns it off.
    pub http_client: Option<reqwest::Client>,
    pub on_error: Option<ErrorHandler>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            server_url: None,
            workspace: None,
            project: None,
            environment: None,
            auth: None,
            refresh_interval: Duration::from_secs(60),
            stale_if_error: Duration::from_secs(3600),
            push: false,
            consumer: None,
            http_client: None,
            on_error: None,
        }
    }
}

pub(crate) struct Snapshot {
    values: HashMap<String, String>,
    versions: HashMap<String, i64>,
    secret_ids: HashMap<String, String>,
    etag: String,
    fetched_at: Instant,
}

#[derive(Deserialize)]
struct ExportBody {
    values: HashMap<String, String>,
    #[serde(default)]
    versions: HashMap<String, i64>,
    #[serde(default, rename = "secretIds")]
    secret_ids: HashMap<String, String>,
    etag: String,
}

struct Listener {
    id: u64,
    keys: Option<HashSet<String>>,
    handler: ChangeHandler,
}

#[derive(Default)]
struct State {
    snap: Option<Snapshot>,
    listeners: Vec<Listener>,
    next_id: u64,
    failures: u32,
    started: bool,
    leases: Vec<Arc<LeaseShared>>,
}

pub(crate) struct Inner {
    server_url: String,
    workspace: String,
    project: String,
    environment: String,
    auth: Auth,
    http: reqwest::Client,
    refresh: Duration,
    stale: Duration,
    push: bool,
    consumer: Option<(String, String)>,
    on_error: Option<ErrorHandler>,
    state: StdMutex<State>,
    fetch_lock: Mutex<()>,
    pub(crate) shutdown: watch::Sender<bool>,
    closed: AtomicBool,
}

/// Runtime client. Cheap to clone; all clones share one cache and one background refresher.
/// Methods that start background work (`get` on first use, `on_change`, `lease`) must run inside
/// a Tokio runtime.
#[derive(Clone)]
pub struct Vaultic {
    pub(crate) inner: Arc<Inner>,
}

fn pick(v: &Option<String>, env: &str) -> String {
    v.clone().filter(|s| !s.is_empty()).or_else(|| std::env::var(env).ok()).unwrap_or_default()
}

impl Vaultic {
    pub fn new(o: Options) -> Result<Self> {
        let mut server_url = pick(&o.server_url, "VAULTIC_API_URL");
        if server_url.is_empty() {
            server_url = DEFAULT_SERVER_URL.to_string();
        }
        let workspace = pick(&o.workspace, "VAULTIC_WORKSPACE");
        let project = pick(&o.project, "VAULTIC_PROJECT");
        let environment = pick(&o.environment, "VAULTIC_ENVIRONMENT");
        if workspace.is_empty() || project.is_empty() || environment.is_empty() {
            return Err(Error::new(
                ErrorKind::Other,
                "workspace, project and environment are required (options or $VAULTIC_WORKSPACE / $VAULTIC_PROJECT / $VAULTIC_ENVIRONMENT)",
            ));
        }
        let auth = match o.auth {
            Some(a) => a,
            None => match std::env::var("VAULTIC_TOKEN").ok().filter(|t| !t.is_empty()) {
                Some(t) => Auth::service_token(t),
                None => {
                    return Err(Error::new(
                        ErrorKind::Authentication,
                        "no auth configured: set Options::auth or $VAULTIC_TOKEN",
                    ))
                }
            },
        };
        let http = match o.http_client {
            Some(c) => c,
            None => reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .map_err(|e| Error::new(ErrorKind::Other, e.to_string()))?,
        };
        let (shutdown, _) = watch::channel(false);
        Ok(Vaultic {
            inner: Arc::new(Inner {
                server_url: server_url.trim_end_matches('/').to_string(),
                workspace,
                project,
                environment,
                auth,
                http,
                refresh: o.refresh_interval.max(Duration::from_secs(1)),
                stale: o.stale_if_error,
                push: o.push,
                consumer: o.consumer.map(|c| (c.identifier, c.kind.unwrap_or_else(|| "sdk-rust".into()))),
                on_error: o.on_error,
                state: StdMutex::new(State::default()),
                fetch_lock: Mutex::new(()),
                shutdown,
                closed: AtomicBool::new(false),
            }),
        })
    }

    /// Value for `key`, from cache (loads on first use). `ErrorKind::NotFound` if unset.
    pub async fn get(&self, key: &str) -> Result<String> {
        self.try_get(key).await?.ok_or_else(|| {
            let mut e = Error::new(ErrorKind::NotFound, format!("Secret \"{key}\" is not set in this environment"));
            e.status = Some(404);
            e
        })
    }

    /// Like `get` but `Ok(None)` when unset.
    pub async fn try_get(&self, key: &str) -> Result<Option<String>> {
        self.inner.ensure().await?;
        Ok(self.inner.read(|s| s.values.get(key).cloned()))
    }

    /// The full resolved key→value map (a copy).
    pub async fn get_all(&self) -> Result<HashMap<String, String>> {
        self.inner.ensure().await?;
        Ok(self.inner.read(|s| s.values.clone()))
    }

    /// Re-check the server now. `Ok(true)` if the values changed.
    pub async fn refresh(&self) -> Result<bool> {
        let before = self.inner.read(|s| Some(s.etag.clone()));
        // An explicit refresh reports failure instead of serving stale.
        if self.inner.refresh_once(true).await? {
            self.inner.start_background();
        }
        let after = self.inner.read(|s| Some(s.etag.clone()));
        Ok(before != after)
    }

    /// Call `handler(key, next, prev)` when any of `keys` (every key if empty) changes, appears or
    /// disappears. Starts loading in the background. Returns an id for `off_change`.
    pub fn on_change<F>(&self, keys: &[&str], handler: F) -> u64
    where
        F: Fn(&str, Option<&str>, Option<&str>) + Send + Sync + 'static,
    {
        let id = {
            let mut st = self.inner.state.lock().unwrap();
            let id = st.next_id;
            st.next_id += 1;
            st.listeners.push(Listener {
                id,
                keys: if keys.is_empty() { None } else { Some(keys.iter().map(|k| k.to_string()).collect()) },
                handler: Arc::new(handler),
            });
            id
        };
        let inner = self.inner.clone();
        tokio::spawn(async move {
            if let Err(e) = inner.ensure().await {
                inner.report(&e);
            }
        });
        id
    }

    /// Remove a handler registered with `on_change`.
    pub fn off_change(&self, id: u64) {
        self.inner.state.lock().unwrap().listeners.retain(|l| l.id != id);
    }

    /// The grace-window (pre-rotation) value. `ErrorKind::Gone` once the window has expired.
    pub async fn get_previous(&self, key: &str) -> Result<String> {
        let res = self
            .inner
            .request(Method::POST, &format!("/secrets/{}/reveal?previous=true", enc(key)), &[], None)
            .await?;
        let body: serde_json::Value =
            res.json().await.map_err(|_| Error::new(ErrorKind::Other, "server returned an unreadable response"))?;
        body.get("value")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| Error::new(ErrorKind::Other, "server returned no previous value"))
    }

    /// Stop background work, revoke any leases still held, and drop cached values.
    pub async fn close(&self) -> Result<()> {
        let leases: Vec<_> = self.inner.state.lock().unwrap().leases.clone();
        let mut first: Option<Error> = None;
        for l in leases {
            if let Err(e) = l.revoke().await {
                first.get_or_insert(e);
            }
        }
        self.inner.closed.store(true, Ordering::SeqCst);
        let _ = self.inner.shutdown.send(true);
        {
            let mut st = self.inner.state.lock().unwrap();
            st.snap = None;
            st.listeners.clear();
        }
        first.map_or(Ok(()), Err)
    }
}

impl std::fmt::Debug for Vaultic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Vaultic({}/{}/{})", self.inner.workspace, self.inner.project, self.inner.environment)
    }
}

impl Inner {
    fn read<T: Default>(&self, f: impl FnOnce(&Snapshot) -> T) -> T {
        self.state.lock().unwrap().snap.as_ref().map(f).unwrap_or_default()
    }

    pub(crate) fn report(&self, e: &Error) {
        if let Some(h) = &self.on_error {
            h(e);
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn env_path(&self, suffix: &str) -> String {
        format!(
            "/workspaces/{}/projects/{}/environments/{}{}",
            enc(&self.workspace),
            enc(&self.project),
            enc(&self.environment),
            suffix
        )
    }

    pub(crate) fn register_lease(&self, l: Arc<LeaseShared>) {
        self.state.lock().unwrap().leases.push(l);
    }

    pub(crate) fn unregister_lease(&self, l: &Arc<LeaseShared>) {
        self.state.lock().unwrap().leases.retain(|x| !Arc::ptr_eq(x, l));
    }

    pub(crate) async fn request(
        &self,
        method: Method,
        suffix: &str,
        headers: &[(&str, String)],
        body: Option<serde_json::Value>,
    ) -> Result<reqwest::Response> {
        let ctx = AuthContext { server_url: &self.server_url, workspace: &self.workspace, http: &self.http };
        let url = format!("{}{}", self.server_url, self.env_path(suffix));
        let send = |force: bool| {
            let ctx = &ctx;
            let (method, url, body) = (method.clone(), url.clone(), body.clone());
            async move {
                let token = self.auth.token(ctx, force).await?;
                let mut req = self
                    .http
                    .request(method, url)
                    .bearer_auth(token)
                    .header("x-vaultic-source", "sdk-rust");
                for (k, v) in headers {
                    req = req.header(*k, v);
                }
                if let Some(b) = body {
                    req = req.json(&b);
                }
                req.send().await.map_err(|e| {
                    Error::new(
                        ErrorKind::Network,
                        format!("could not reach the Vaultic server at {}: {}", self.server_url, e.without_url()),
                    )
                })
            }
        };
        let mut res = send(false).await?;
        if res.status().as_u16() == 401 {
            // Server disagrees with our token-expiry arithmetic (clock drift): re-exchange once.
            res = send(true).await?;
        }
        let status = res.status().as_u16();
        if status == 304 || res.status().is_success() {
            return Ok(res);
        }
        let body = res.json::<serde_json::Value>().await.ok();
        Err(Error::from_response(status, body))
    }

    async fn fetch(&self) -> Result<Option<Snapshot>> {
        let etag = self.state.lock().unwrap().snap.as_ref().map(|s| s.etag.clone());
        let headers: Vec<(&str, String)> = etag.into_iter().map(|e| ("if-none-match", e)).collect();
        let res = self.request(Method::GET, "/export?include=versions", &headers, None).await?;
        if res.status().as_u16() == 304 {
            return Ok(None);
        }
        let b: ExportBody =
            res.json().await.map_err(|_| Error::new(ErrorKind::Other, "server returned an unreadable export"))?;
        Ok(Some(Snapshot {
            values: b.values,
            versions: b.versions,
            secret_ids: b.secret_ids,
            etag: b.etag,
            fetched_at: Instant::now(),
        }))
    }

    fn within_allowance(&self, s: &Snapshot) -> bool {
        s.fetched_at.elapsed() <= self.refresh + self.stale
    }

    pub(crate) async fn ensure(self: &Arc<Self>) -> Result<()> {
        if self.is_closed() {
            return Err(Error::new(ErrorKind::Closed, "client closed"));
        }
        let fresh = self.state.lock().unwrap().snap.as_ref().map(|s| self.within_allowance(s)).unwrap_or(false);
        if fresh {
            return Ok(());
        }
        if self.refresh_once(false).await? {
            self.start_background();
        }
        if self.state.lock().unwrap().snap.is_none() {
            return Err(Error::new(ErrorKind::Closed, "client closed"));
        }
        Ok(())
    }

    /// Spawns the poll (and optional push) loops. Called by the public entry points rather than
    /// from `refresh_once`, which the loops themselves call: spawning from there would make the
    /// future's `Send`-ness depend on itself.
    pub(crate) fn start_background(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move { me.poll_loop().await });
        if self.push {
            let me = self.clone();
            tokio::spawn(async move { me.push_loop().await });
        }
    }

    /// Returns `true` when this call installed the very first snapshot. `strict`: a failure is
    /// returned even when stale values could still be served (used by the public `refresh`).
    pub(crate) async fn refresh_once(self: &Arc<Self>, strict: bool) -> Result<bool> {
        let _serial = self.fetch_lock.lock().await;
        if self.is_closed() {
            return Err(Error::new(ErrorKind::Closed, "client closed"));
        }
        let fetched = self.fetch().await;
        let next = match fetched {
            Err(e) => {
                let serve_stale = {
                    let mut st = self.state.lock().unwrap();
                    st.failures += 1;
                    !strict && st.snap.as_ref().map(|s| self.within_allowance(s)).unwrap_or(false)
                };
                if serve_stale {
                    self.report(&e);
                    return Ok(false);
                }
                return Err(e);
            }
            Ok(n) => n,
        };

        let (changes, handlers, first, checkpoint) = {
            let mut st = self.state.lock().unwrap();
            st.failures = 0;
            let Some(next) = next else {
                if let Some(s) = st.snap.as_mut() {
                    s.fetched_at = Instant::now(); // 304
                }
                return Ok(false);
            };
            let before = st.snap.as_ref().map(|s| &s.values);
            // The first snapshot is not a change: listeners hear about later differences only.
            let mut keys: Vec<&String> = match before {
                Some(m) => m.keys().chain(next.values.keys()).collect(),
                None => Vec::new(),
            };
            keys.sort();
            keys.dedup();
            let changes: Vec<(String, Option<String>, Option<String>)> = keys
                .into_iter()
                .filter_map(|k| {
                    let a = before.and_then(|m| m.get(k)).cloned();
                    let b = next.values.get(k).cloned();
                    (a != b).then(|| (k.clone(), b, a))
                })
                .collect();
            let handlers: Vec<(Option<HashSet<String>>, ChangeHandler)> =
                st.listeners.iter().map(|l| (l.keys.clone(), l.handler.clone())).collect();
            let checkpoint = self.consumer.as_ref().map(|(id, kind)| {
                let secrets: Vec<_> = next
                    .secret_ids
                    .iter()
                    .map(|(k, sid)| serde_json::json!({"secretId": sid, "version": next.versions.get(k).copied().unwrap_or(0)}))
                    .collect();
                serde_json::json!({
                    "identifier": id,
                    "kind": kind,
                    "refreshIntervalSeconds": self.refresh.as_secs_f64().round() as u64,
                    "secrets": secrets,
                })
            });
            st.snap = Some(next);
            let first = !st.started;
            st.started = true;
            (changes, handlers, first, checkpoint)
        };

        for (key, next, prev) in &changes {
            for (keys, h) in &handlers {
                if keys.as_ref().map_or(true, |k| k.contains(key)) {
                    h(key, next.as_deref(), prev.as_deref());
                }
            }
        }
        if let Some(body) = checkpoint {
            let inner = self.clone();
            tokio::spawn(async move {
                // Telemetry only: never fail the app because a checkpoint could not be recorded.
                if let Err(e) = inner.request(Method::POST, "/consumers/checkpoint", &[], Some(body)).await {
                    inner.report(&e);
                }
            });
        }
        Ok(first)
    }

    async fn poll_loop(self: Arc<Self>) {
        let mut stop = self.shutdown.subscribe();
        loop {
            if *stop.borrow() {
                return;
            }
            let failures = self.state.lock().unwrap().failures;
            let backoff = if failures > 0 { f64::from(1u32 << failures.min(5)) } else { 1.0 };
            let jitter = 1.0 + rand::random_range(-0.1..0.1);
            let delay = self.refresh.mul_f64(backoff * jitter);
            tokio::select! {
                _ = stop.changed() => return,
                _ = tokio::time::sleep(delay) => {}
            }
            if let Err(e) = self.refresh_once(false).await {
                if e.kind == ErrorKind::Closed {
                    return;
                }
                self.report(&e);
            }
        }
    }

    async fn push_loop(self: Arc<Self>) {
        use futures_util::StreamExt;
        let mut stop = self.shutdown.subscribe();
        let mut attempt: u32 = 0;
        let mut force = false; // the stream was rejected with 401: mint a fresh token for the next attempt
        loop {
            if *stop.borrow() {
                return;
            }
            let force_now = std::mem::take(&mut force);
            let outcome: Result<()> = async {
                let ctx = AuthContext { server_url: &self.server_url, workspace: &self.workspace, http: &self.http };
                let token = self.auth.token(&ctx, force_now).await?;
                let res = self
                    .http
                    .get(format!("{}{}", self.server_url, self.env_path("/events")))
                    .bearer_auth(token)
                    .header("accept", "text/event-stream")
                    .header("x-vaultic-source", "sdk-rust")
                    // the stream is long-lived: override the client's overall request timeout
                    .timeout(Duration::from_secs(60 * 60 * 24))
                    .send()
                    .await
                    .map_err(|e| Error::new(ErrorKind::Network, e.without_url().to_string()))?;
                if !res.status().is_success() {
                    return Err(Error::from_response(res.status().as_u16(), None));
                }
                attempt = 0;
                let mut buf = String::new();
                let mut stream = res.bytes_stream();
                loop {
                    tokio::select! {
                        _ = stop.changed() => return Ok(()),
                        chunk = stream.next() => {
                            let Some(chunk) = chunk else { return Ok(()) };
                            let chunk = chunk.map_err(|e| Error::new(ErrorKind::Network, e.without_url().to_string()))?;
                            buf.push_str(&String::from_utf8_lossy(&chunk));
                            while let Some(idx) = buf.find("\n\n") {
                                let frame: String = buf.drain(..idx + 2).collect();
                                if frame.lines().any(|l| l.trim() == "event: change") {
                                    if let Err(e) = self.refresh_once(false).await {
                                        self.report(&e);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .await;
            if *stop.borrow() || self.is_closed() {
                return;
            }
            if let Err(e) = outcome {
                self.report(&e);
                if e.status == Some(401) {
                    force = true;
                }
                if matches!(e.status, Some(403) | Some(404)) {
                    return; // the server doesn't offer the stream; polling covers it
                }
            }
            attempt += 1;
            tokio::select! {
                _ = stop.changed() => return,
                _ = tokio::time::sleep(Duration::from_secs(1u64 << attempt.min(5))) => {}
            }
        }
    }
}
