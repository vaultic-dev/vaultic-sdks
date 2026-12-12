#!/usr/bin/env node
// Mock Vaultic server shared by every SDK's conformance runner.
// Usage: node mock-server.mjs [port]   -> prints `LISTENING <port>` once ready.
// Control plane (not part of the real API):
//   POST /__control/reset                   restore defaults
//   POST /__control/set  {values?,version?,failExport?}
//   POST /__control/emit                    send `event: change` to every SSE client
//   GET  /__control/stats                   {exportCalls, notModified, checkpoints, lastAuth, leaseCalls, sseClients}
import { createServer } from "node:http";

const BASE = "/workspaces/acme/projects/api/environments/prod";
const fresh = () => ({
  values: { A: "1" },
  version: 1,
  failExport: false,
  exportCalls: 0,
  notModified: 0,
  checkpoints: [],
  lastAuth: null,
  leaseCalls: [],
});
let state = fresh();
let sse = [];

const server = createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    const json = (code, obj, headers = {}) => {
      res.writeHead(code, { "content-type": "application/json", ...headers });
      res.end(JSON.stringify(obj));
    };
    const etag = () => `"v${state.version}"`;
    const url = req.url;

    if (url === "/__control/reset") { sse.forEach((r) => r.end()); sse = []; state = fresh(); return json(200, {}); }
    if (url === "/__control/emit") { sse.forEach((r) => r.write("event: change\ndata: {}\n\n")); return json(200, {}); }
    if (url === "/__control/set") { Object.assign(state, JSON.parse(body || "{}")); return json(200, {}); }
    if (url === "/__control/stats") {
      const { exportCalls, notModified, checkpoints, lastAuth, leaseCalls } = state;
      return json(200, { exportCalls, notModified, checkpoints, lastAuth, leaseCalls, sseClients: sse.length });
    }

    state.lastAuth = req.headers.authorization ?? null;

    if (req.method === "GET" && url === `${BASE}/export?include=versions`) {
      state.exportCalls++;
      if (state.failExport) return json(500, { error: "boom" });
      if (req.headers["if-none-match"] === etag()) {
        state.notModified++;
        res.writeHead(304);
        return res.end();
      }
      const keys = Object.keys(state.values);
      return json(
        200,
        {
          values: state.values,
          versions: Object.fromEntries(keys.map((k) => [k, state.version])),
          secretIds: Object.fromEntries(keys.map((k) => [k, `id-${k}`])),
          etag: etag(),
        },
        { etag: etag() }
      );
    }
    if (req.method === "GET" && url === `${BASE}/events`) {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write("event: ready\ndata: {}\n\n");
      sse.push(res);
      return;
    }
    if (req.method === "POST" && url === `${BASE}/dynamic-secrets/DB/leases`) {
      state.leaseCalls.push("issue");
      return json(201, {
        leaseId: "L1", value: { username: "user", password: "pass" },
        expiresAt: new Date(Date.now() + 3000).toISOString(),
        maxExpiresAt: new Date(Date.now() + 60000).toISOString(),
      });
    }
    if (req.method === "POST" && url === `${BASE}/leases/L1/renew`) {
      state.leaseCalls.push("renew");
      return json(200, { expiresAt: new Date(Date.now() + 3000).toISOString() });
    }
    if (req.method === "DELETE" && url === `${BASE}/leases/L1`) {
      state.leaseCalls.push("revoke");
      return json(200, {});
    }
    if (req.method === "POST" && url === `${BASE}/consumers/checkpoint`) {
      state.checkpoints.push(JSON.parse(body));
      return json(200, {});
    }
    if (req.method === "POST" && url === `${BASE}/secrets/A/reveal?previous=true`) return json(200, { value: "old" });
    if (req.method === "POST" && url === `${BASE}/secrets/GONE/reveal?previous=true`) return json(410, { error: "grace expired" });
    if (req.method === "POST" && url === `${BASE}/secrets/NOPE/reveal?previous=true`) return json(403, { error: "no" });
    json(404, { error: "not found" });
  });
});

server.listen(Number(process.argv[2] ?? 0), "127.0.0.1", () => {
  console.log(`LISTENING ${server.address().port}`);
});
