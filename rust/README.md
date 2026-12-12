# vaultic-sdk (Rust SDK)

```bash
cargo add vaultic-sdk   # use vaultic::…
```

```rust
use vaultic::{Auth, Consumer, Options, Vaultic, WorkloadIdentityOptions};

let v = Vaultic::new(Options {
    workspace: Some("acme".into()), project: Some("api".into()), environment: Some("prod".into()),
    auth: Some(Auth::workload_identity(WorkloadIdentityOptions::new("acme-gha"))), // or Auth::service_token(..)
    consumer: Some(Consumer { identifier: "app/payments-api".into(), kind: None }),
    ..Default::default()
})?;
let url = v.get("DATABASE_URL").await?;
v.on_change(&["DATABASE_URL"], |_key, next, _prev| { /* reconnect with `next` */ });
v.close().await?;
```

Async (Tokio + reqwest/rustls). Secrets live in memory only, refresh in the background via
`If-None-Match`, and are served stale for `stale_if_error` (default 1 h) when the server is
unreachable. `push: true` subscribes to the SSE change stream. `lease()` issues auto-renewing
dynamic-secret leases that are revoked on `close()`. Use a service/workload token, never a human
login token.

Tests: `cargo test` (the conformance suite needs `node`; set `VAULTIC_CONFORMANCE_DIR` to override `../conformance`).
