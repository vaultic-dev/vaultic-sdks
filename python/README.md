# vaultic-sdk (Python SDK)

```bash
pip install vaultic-sdk   # import vaultic
```

```python
from vaultic import Vaultic, workload_identity

with Vaultic(workspace="acme", project="api", environment="prod",
             auth=workload_identity("acme-gha"),            # or service_token(os.environ["VAULTIC_TOKEN"])
             consumer={"identifier": "app/payments-api"}) as v:
    url = v.get("DATABASE_URL")
    v.on_change(["DATABASE_URL"], lambda new, prev, key: pool.reconnect(new))
```

`AsyncVaultic` is the asyncio twin (`await v.get(...)`). Secrets live in memory only, refresh in the
background via `If-None-Match`, and are served stale up to `stale_if_error_seconds` (default 3600) when
the server is unreachable. Pass `push=True` for the SSE change stream. Use a service/workload token,
never a human login token.

Tests: `pip install -e '.[test]' && pytest` (needs `node` for the shared conformance mock server; set
`VAULTIC_CONFORMANCE_DIR` if `../conformance` isn't where yours lives).
