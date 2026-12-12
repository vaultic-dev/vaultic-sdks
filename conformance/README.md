# SDK conformance suite

`mock-server.mjs` (Node, stdlib only) + `scenarios.json` define the behavior every Vaultic runtime
SDK (Node, Python, Go) must share. Each SDK has a small runner that:

1. starts `node mock-server.mjs` and reads the `LISTENING <port>` line,
2. for each scenario: `POST /__control/reset`, build a client from `scenarios.json#client`
   (plus the scenario's optional `consumer`), then execute `steps`,
3. closes the client.

Steps: `{op, key?, expect?|error?}` (ops: get, tryGet, getAll, refresh, getPrevious; `expect: null`
means "undefined/None/nil"; `error` is `NotFound|Gone|Forbidden`), `{server: {...}}` (POST
`/__control/set`), `{stats: {...}}` (exact match against `/__control/stats`), `{waitStats: {...}}`
(poll up to 5 s until the stats match; arrays/objects match as subsets), `{emit: true}` (POST
`/__control/emit`), `{waitGet: {key, expect}}` (poll `get` up to 5 s), `{close: true}` (close the client
now; runners must not close twice). Scenario flags: `push` (enable SSE mode), `consumer`. Extra op:
`lease` (returns the lease's credential: a string→string map).

Each SDK runner finds this directory at `../conformance` (override with `$VAULTIC_CONFORMANCE_DIR`).
