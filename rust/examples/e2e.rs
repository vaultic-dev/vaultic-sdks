// Real-server end-to-end driver, run by Vaultic's packages/server/test/sdk-e2e.test.ts.
// Line protocol on stdout/stdin: READY, <stdin CHANGED>, OK, PUSH_READY, PUSH_OK, LEASE_OK <id>, LEASE_REVOKED, WL_OK.
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use vaultic::{Auth, Consumer, LeaseOptions, Options, Vaultic, WorkloadIdentityOptions};

fn env(k: &str) -> String { std::env::var(k).unwrap() }
fn mk(auth: Auth, push: bool, refresh: Duration, consumer: Option<Consumer>) -> Vaultic {
    Vaultic::new(Options {
        server_url: Some(env("URL")), workspace: Some(env("WS")), project: Some(env("PROJECT")), environment: Some(env("ENVN")),
        auth: Some(auth), push, refresh_interval: refresh, consumer, ..Default::default()
    }).unwrap()
}

#[tokio::main]
async fn main() {
    let tok = || Auth::service_token(env("TOKEN"));
    let v = mk(tok(), false, Duration::from_secs(60), Some(Consumer { identifier: "e2e/rust".into(), kind: None }));
    assert_eq!(v.get("A").await.unwrap(), "v1");
    assert!(!v.refresh().await.unwrap());
    println!("READY");
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(l) = lines.next_line().await.unwrap() { if l == "CHANGED" { break; } }
    assert!(v.refresh().await.unwrap());
    assert_eq!(v.get("A").await.unwrap(), "v2");
    v.close().await.unwrap();
    println!("OK");

    let p = mk(tok(), true, Duration::from_secs(3600), None);
    assert_eq!(p.get("A").await.unwrap(), "v2");
    println!("PUSH_READY");
    let end = Instant::now() + Duration::from_secs(10);
    while p.get("A").await.unwrap() != "v3" {
        assert!(Instant::now() < end, "push timeout");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    p.close().await.unwrap();
    println!("PUSH_OK");

    let l = mk(tok(), false, Duration::from_secs(60), None);
    let lease = l.lease(&env("LEASE_KEY"), LeaseOptions { ttl: Some("10m".into()), consumer: None }).await.unwrap();
    assert!(!lease.value().is_empty());
    println!("LEASE_OK {}", lease.id());
    lease.revoke().await.unwrap();
    l.close().await.unwrap();
    println!("LEASE_REVOKED");

    let w = mk(Auth::workload_identity(WorkloadIdentityOptions::new(env("PROVIDER"))), false, Duration::from_secs(60), None);
    assert_eq!(w.get("A").await.unwrap(), "v3");
    w.close().await.unwrap();
    println!("WL_OK");
}
