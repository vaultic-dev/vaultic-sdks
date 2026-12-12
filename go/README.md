# vaultic-go

```go
c, _ := vaultic.New(vaultic.Options{
    Workspace: "acme", Project: "api", Environment: "prod",
    Auth:     vaultic.WorkloadIdentity(vaultic.WorkloadIdentityOptions{Provider: "acme-gha"}), // or ServiceToken(...)
    Consumer: &vaultic.Consumer{Identifier: "app/payments-api"},
})
defer c.Close(ctx)
url, err := c.Get(ctx, "DATABASE_URL")
c.OnChange([]string{"DATABASE_URL"}, func(key string, next, prev *string) { pool.Reconnect(*next) })
```

Standard library only. Secrets live in memory only, refresh in the background via `If-None-Match`,
and are served stale for `StaleIfError` (default 1h) when the server is unreachable. `Push: true`
subscribes to the SSE change stream. Use a service/workload token, never a human login token.

Tests (`go test ./...`) run the shared conformance scenarios and need `node`; set
`VAULTIC_CONFORMANCE_DIR` if `../conformance` isn't where yours lives.
