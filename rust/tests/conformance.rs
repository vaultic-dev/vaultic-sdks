//! Runs the shared SDK conformance scenarios (../conformance) against the Rust client.
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use vaultic::{Auth, Consumer, ErrorKind, LeaseOptions, Options, Vaultic};

fn conf_dir() -> PathBuf {
    std::env::var("VAULTIC_CONFORMANCE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../conformance"))
}

/// Arrays/objects in `want` must be matched by the same positions/keys in `actual`.
fn subset(actual: &Value, want: &Value) -> bool {
    match want {
        Value::Array(w) => actual.as_array().is_some_and(|a| a.len() >= w.len() && w.iter().zip(a).all(|(w, a)| subset(a, w))),
        Value::Object(w) => actual.as_object().is_some_and(|a| w.iter().all(|(k, v)| a.get(k).is_some_and(|x| subset(x, v)))),
        _ => actual == want,
    }
}

async fn wait_for<F, Fut>(mut pred: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        if pred().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    pred().await
}

fn kind_of(name: &str) -> ErrorKind {
    match name {
        "NotFound" => ErrorKind::NotFound,
        "Gone" => ErrorKind::Gone,
        "Forbidden" => ErrorKind::Forbidden,
        other => panic!("unknown error kind {other}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn conformance() {
    let dir = conf_dir();
    let spec: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("scenarios.json")).unwrap()).unwrap();

    let mut child = Command::new("node")
        .arg(dir.join("mock-server.mjs"))
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("node is required for the conformance suite");
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let first = lines.next_line().await.unwrap().unwrap();
    let base = format!("http://127.0.0.1:{}", first.strip_prefix("LISTENING ").expect(&first).trim());

    let http = reqwest::Client::new();
    let post = |path: &str, body: Option<Value>| {
        let (http, url) = (http.clone(), format!("{base}{path}"));
        async move {
            let mut r = http.post(url);
            if let Some(b) = body {
                r = r.json(&b);
            }
            r.send().await.unwrap();
        }
    };
    let stats = || {
        let (http, url) = (http.clone(), format!("{base}/__control/stats"));
        async move { http.get(url).send().await.unwrap().json::<Value>().await.unwrap() }
    };

    let c = &spec["client"];
    let s = |v: &Value| v.as_str().unwrap().to_string();
    let mut failures = vec![];

    for sc in spec["scenarios"].as_array().unwrap() {
        let name = s(&sc["name"]);
        post("/__control/reset", None).await;
        let consumer = sc.get("consumer").map(|c| Consumer {
            identifier: s(&c["identifier"]),
            kind: c.get("kind").map(s),
        });
        let client = Vaultic::new(Options {
            server_url: Some(base.clone()),
            workspace: Some(s(&c["workspace"])),
            project: Some(s(&c["project"])),
            environment: Some(s(&c["environment"])),
            auth: Some(Auth::service_token(s(&c["token"]))),
            refresh_interval: Duration::from_secs(c["refreshIntervalSeconds"].as_u64().unwrap()),
            stale_if_error: Duration::from_secs(c["staleIfErrorSeconds"].as_u64().unwrap()),
            push: sc.get("push").and_then(Value::as_bool).unwrap_or(false),
            consumer,
            on_error: Some(Arc::new(|_| {})),
            ..Default::default()
        })
        .unwrap();

        let mut closed = false;
        let mut problem: Option<String> = None;
        'steps: for step in sc["steps"].as_array().unwrap() {
            if let Some(v) = step.get("server") {
                post("/__control/set", Some(v.clone())).await;
            } else if step.get("emit").is_some() {
                post("/__control/emit", None).await;
            } else if step.get("close").is_some() {
                client.close().await.unwrap();
                closed = true;
            } else if let Some(want) = step.get("stats") {
                let got = stats().await;
                if !subset(&got, want) {
                    problem = Some(format!("stats {got} do not match {want}"));
                    break 'steps;
                }
            } else if let Some(want) = step.get("waitStats") {
                if !wait_for(|| async { subset(&stats().await, want) }).await {
                    problem = Some(format!("stats {} never matched {want}", stats().await));
                    break 'steps;
                }
            } else if let Some(wg) = step.get("waitGet") {
                let (key, expect) = (s(&wg["key"]), s(&wg["expect"]));
                let ok = wait_for(|| {
                    let (client, key, expect) = (client.clone(), key.clone(), expect.clone());
                    async move { client.try_get(&key).await.ok().flatten().as_deref() == Some(expect.as_str()) }
                })
                .await;
                if !ok {
                    problem = Some(format!("get {key} never became {expect}"));
                    break 'steps;
                }
            } else {
                let key = step.get("key").map(s).unwrap_or_default();
                let got: Result<Value, vaultic::Error> = match s(&step["op"]).as_str() {
                    "get" => client.get(&key).await.map(Value::from),
                    "tryGet" => client.try_get(&key).await.map(|o| o.map_or(Value::Null, Value::from)),
                    "getAll" => client.get_all().await.map(|m| serde_json::to_value(m).unwrap()),
                    "refresh" => client.refresh().await.map(Value::from),
                    "getPrevious" => client.get_previous(&key).await.map(Value::from),
                    "lease" => client
                        .lease(&key, LeaseOptions::default())
                        .await
                        .map(|l| serde_json::to_value(l.value()).unwrap()),
                    other => panic!("unknown op {other}"),
                };
                match (step.get("error"), got) {
                    (Some(want), Err(_)) if want.as_str() == Some("Any") => {}
                    (Some(want), Err(e)) if want.as_str() != Some("Any") && e.kind == kind_of(want.as_str().unwrap()) => {}
                    (Some(want), other) => {
                        problem = Some(format!("want {want} error, got {other:?}"));
                        break 'steps;
                    }
                    (None, Ok(v)) if &v == step.get("expect").unwrap_or(&Value::Null) => {}
                    (None, other) => {
                        problem = Some(format!("op {} {key}: got {other:?}, want {:?}", step["op"], step.get("expect")));
                        break 'steps;
                    }
                }
            }
        }
        if !closed {
            let _ = client.close().await;
        }
        if let Some(p) = problem {
            failures.push(format!("{name}: {p}"));
        }
    }
    assert!(failures.is_empty(), "failed scenarios:\n{}", failures.join("\n"));
}
