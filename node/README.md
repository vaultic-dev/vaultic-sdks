# @vaultic-dev/sdk

```bash
npm install @vaultic-dev/sdk
```

Runtime SDK for Node ≥ 20. Zero dependencies. Secrets live in memory only.

```ts
import { Vaultic, workloadIdentity } from "@vaultic-dev/sdk";

const vaultic = new Vaultic({
  workspace: "acme", project: "api", environment: "prod",
  auth: workloadIdentity({ provider: "acme-gha" }), // or serviceToken(process.env.VAULTIC_TOKEN)
  consumer: { identifier: "app/payments-api" },      // optional: rotation checkpoints
});

const url = await vaultic.get("DATABASE_URL");
vaultic.onChange(["DATABASE_URL"], (next) => pool.reconnect(next));
await vaultic.close();
```

Refreshes in the background with `If-None-Match` (jitter ±10%, exponential backoff) and serves
the last good values for `cache.staleIfErrorSeconds` (default 3600) when the server is unreachable.
Use a service/workload token, never a human login token.
