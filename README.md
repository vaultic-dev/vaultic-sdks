# Vaultic SDKs

Official runtime SDKs for Vaultic. Same semantics in every language: fetch secrets by name, cache in
memory, refresh live via `If-None-Match` (optional SSE push), stale-if-error, rotation checkpoints,
dynamic-secret leases, and keyless auth via workload identity.

| Dir | Package | Test |
|---|---|---|
| [node](node) | `@vaultic-dev/sdk` (npm) | `cd node && pnpm install && pnpm test` |
| [python](python) | `vaultic-sdk` (PyPI, imports as `vaultic`) | `cd python && pip install -e '.[test]' && pytest` |
| [go](go) | `github.com/vaultic-dev/vaultic-sdks/go` | `cd go && go test ./...` |
| [rust](rust) | `vaultic-sdk` (crates.io, `use vaultic::…`) | `cd rust && cargo test` |
| [conformance](conformance) | shared mock server + scenarios every SDK must pass | needs `node` |

Go releases are tagged `go/vX.Y.Z` (Go requires the subdirectory prefix for nested modules).
