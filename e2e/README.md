# Real-server end-to-end drivers

One small program per SDK (`node.mjs`, `python.py`, `../go/cmd/e2e`, `../rust/examples/e2e.rs`) that
the Vaultic server's `packages/server/test/sdk-e2e.test.ts` runs against a real in-process server
and database. Each exercises: load, unchanged poll (304), live change, SSE push, a dynamic-secret
lease (issue + revoke), and workload-identity login. The test drives them over a tiny line protocol
(see the header of each file).

This is a local check, not part of CI. Run it from a Vaultic checkout with its test database up:

```bash
VAULTIC_SDKS_DIR=/path/to/vaultic-sdks pnpm --filter @vaultic/server exec vitest run test/sdk-e2e.test.ts
```

Prerequisites per SDK: `node/dist` built (`pnpm build` in `node/`), `httpx` installed for Python,
`go` and `cargo` on PATH. Set `VAULTIC_E2E_SDKS=node,python` to run a subset.
