import { describe, it, expect, afterEach, vi } from "vitest";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import {
  Vaultic,
  serviceToken,
  workloadIdentity,
  NotFoundError,
  GoneError,
  ForbiddenError,
} from "../src/index.js";

const BASE = "/workspaces/acme/projects/api/environments/prod";

interface Mock {
  url: string;
  server: Server;
  state: {
    values: Record<string, string>;
    version: number;
    exportCalls: number;
    notModified: number;
    checkpoints: any[];
    failExport: boolean;
    tokens: string[];
    exchanges: number;
    leaseCalls: string[];
    sse: Array<import("node:http").ServerResponse>;
  };
}

async function startMock(): Promise<Mock> {
  const state: Mock["state"] = {
    values: { A: "1" },
    version: 1,
    exportCalls: 0,
    notModified: 0,
    checkpoints: [],
    failExport: false,
    tokens: [],
    exchanges: 0,
    leaseCalls: [],
    sse: [],
  };
  const etag = () => `"v${state.version}"`;
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const json = (code: number, obj: unknown, headers: Record<string, string> = {}) => {
        res.writeHead(code, { "content-type": "application/json", ...headers });
        res.end(JSON.stringify(obj));
      };
      const auth = req.headers.authorization ?? "";
      if (req.url === "/auth/workload") {
        state.exchanges++;
        return json(200, {
          token: `wl-${state.exchanges}`,
          expiresAt: new Date(Date.now() + 900_000).toISOString(),
        });
      }
      state.tokens.push(auth);
      if (req.method === "GET" && req.url === `${BASE}/export?include=versions`) {
        state.exportCalls++;
        if (state.failExport) return json(500, { error: "boom" });
        if (req.headers["if-none-match"] === etag()) {
          state.notModified++;
          res.writeHead(304);
          return res.end();
        }
        return json(
          200,
          {
            values: state.values,
            versions: Object.fromEntries(Object.keys(state.values).map((k) => [k, state.version])),
            secretIds: Object.fromEntries(Object.keys(state.values).map((k) => [k, `id-${k}`])),
            etag: etag(),
          },
          { etag: etag() }
        );
      }
      if (req.method === "GET" && req.url === `${BASE}/events`) {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.write("event: ready\ndata: {}\n\n");
        state.sse.push(res);
        return;
      }
      if (req.method === "POST" && req.url === `${BASE}/dynamic-secrets/DB/leases`) {
        state.leaseCalls.push("issue");
        return json(201, {
          leaseId: "L1", value: { username: "user", password: "pass" },
          expiresAt: new Date(Date.now() + 3000).toISOString(),
          maxExpiresAt: new Date(Date.now() + 60_000).toISOString(),
        });
      }
      if (req.method === "POST" && req.url === `${BASE}/leases/L1/renew`) {
        state.leaseCalls.push("renew");
        return json(200, { expiresAt: new Date(Date.now() + 3000).toISOString() });
      }
      if (req.method === "DELETE" && req.url === `${BASE}/leases/L1`) {
        state.leaseCalls.push("revoke");
        return json(200, {});
      }
      if (req.method === "POST" && req.url === `${BASE}/consumers/checkpoint`) {
        state.checkpoints.push(JSON.parse(body));
        return json(200, {});
      }
      if (req.method === "POST" && req.url === `${BASE}/secrets/A/reveal?previous=true`) {
        return json(200, { value: "old" });
      }
      if (req.method === "POST" && req.url === `${BASE}/secrets/GONE/reveal?previous=true`) {
        return json(410, { error: "grace expired" });
      }
      if (req.method === "POST" && req.url === `${BASE}/secrets/NOPE/reveal?previous=true`) {
        return json(403, { error: "no" });
      }
      json(404, { error: "not found" });
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, server, state };
}

describe("@vaultic-dev/sdk", () => {
  const open: Array<{ close(): Promise<void> }> = [];
  const servers: Server[] = [];
  afterEach(async () => {
    vi.useRealTimers();
    await Promise.all(open.splice(0).map((c) => c.close()));
    servers.splice(0).forEach((s) => s.close());
  });

  async function setup(extra: Partial<ConstructorParameters<typeof Vaultic>[0]> = {}) {
    const mock = await startMock();
    servers.push(mock.server);
    const client = new Vaultic({
      serverUrl: mock.url,
      workspace: "acme",
      project: "api",
      environment: "prod",
      auth: serviceToken("sht_test"),
      ...extra,
    });
    open.push(client);
    return { mock, client };
  }

  it("loads once and serves get/getAll from cache", async () => {
    const { mock, client } = await setup();
    expect(await client.get("A")).toBe("1");
    expect(await client.getAll()).toEqual({ A: "1" });
    expect(mock.state.exportCalls).toBe(1);
    expect(mock.state.tokens[0]).toBe("Bearer sht_test");
  });

  it("throws NotFoundError for an unset key; tryGet returns undefined", async () => {
    const { client } = await setup();
    await expect(client.get("MISSING")).rejects.toBeInstanceOf(NotFoundError);
    expect(await client.tryGet("MISSING")).toBeUndefined();
  });

  it("refresh() uses If-None-Match and detects changes", async () => {
    const { mock, client } = await setup();
    await client.get("A");
    expect(await client.refresh()).toBe(false);
    expect(mock.state.notModified).toBe(1);

    mock.state.values = { A: "2" };
    mock.state.version = 2;
    expect(await client.refresh()).toBe(true);
    expect(await client.get("A")).toBe("2");
  });

  it("fires onChange with next/prev for watched keys only", async () => {
    const { mock, client } = await setup();
    await client.get("A");
    const seen: Array<[string | undefined, string | undefined, string]> = [];
    client.onChange(["A"], (n, p, k) => void seen.push([n, p, k]));
    mock.state.values = { A: "2", B: "x" };
    mock.state.version = 2;
    await client.refresh();
    expect(seen).toEqual([["2", "1", "A"]]);
  });

  it("serves stale on refresh failure, then throws past staleIfErrorSeconds", async () => {
    const errors: Error[] = [];
    const { mock, client } = await setup({
      cache: { refreshIntervalSeconds: 1, staleIfErrorSeconds: 0 },
      onError: (e) => errors.push(e),
    });
    await client.get("A");
    mock.state.failExport = true;
    // Within refresh + stale allowance (1s): refresh failure is swallowed, stale value served.
    await client.refresh();
    expect(errors).toHaveLength(1);
    expect(await client.get("A")).toBe("1");
    // Past the allowance: the failure surfaces.
    await new Promise((r) => setTimeout(r, 1100));
    await expect(client.get("A")).rejects.toThrow();
  });

  it("reports checkpoints with secretIds and versions", async () => {
    const { mock, client } = await setup({ consumer: { identifier: "app/payments-api" } });
    await client.get("A");
    await vi.waitFor(() => expect(mock.state.checkpoints).toHaveLength(1));
    expect(mock.state.checkpoints[0]).toMatchObject({
      identifier: "app/payments-api",
      kind: "sdk-node",
      refreshIntervalSeconds: 60,
      secrets: [{ secretId: "id-A", version: 1 }],
    });
  });

  it("getPrevious returns the grace value and maps 410 / 403 to typed errors", async () => {
    const { client } = await setup();
    expect(await client.getPrevious("A")).toBe("old");
    await expect(client.getPrevious("GONE")).rejects.toBeInstanceOf(GoneError);
    await expect(client.getPrevious("NOPE")).rejects.toBeInstanceOf(ForbiddenError);
  });

  it("exchanges workload identity once and reuses the token", async () => {
    const mock = await startMock();
    servers.push(mock.server);
    const client = new Vaultic({
      serverUrl: mock.url,
      workspace: "acme",
      project: "api",
      environment: "prod",
      auth: workloadIdentity({ provider: "gha", oidcToken: async () => "oidc" }),
    });
    open.push(client);
    await client.get("A");
    await client.refresh();
    expect(mock.state.exchanges).toBe(1);
    expect(mock.state.tokens[0]).toBe("Bearer wl-1");
  });

  it("push mode refreshes immediately on an SSE change event", async () => {
    const { mock, client } = await setup({ cache: { push: true, refreshIntervalSeconds: 3600 } });
    await client.get("A");
    await vi.waitFor(() => expect(mock.state.sse).toHaveLength(1));
    const seen: Array<string | undefined> = [];
    client.onChange(["A"], (n) => void seen.push(n));
    mock.state.values = { A: "pushed" };
    mock.state.version = 2;
    mock.state.sse[0].write("event: change\ndata: {}\n\n");
    await vi.waitFor(() => expect(seen).toEqual(["pushed"]));
    mock.state.sse.forEach((r) => r.end());
  });

  it("leases auto-renew and are revoked on close", async () => {
    const { mock, client } = await setup();
    const lease = await client.lease("DB", { ttl: "5m" });
    expect(lease.value).toEqual({ username: "user", password: "pass" });
    await vi.waitFor(() => expect(mock.state.leaseCalls).toContain("renew"), { timeout: 4000 });
    await client.close();
    expect(mock.state.leaseCalls).toContain("revoke");
  });

  it("requires workspace/project/environment and auth", () => {
    expect(() => new Vaultic({ auth: serviceToken("x"), serverUrl: "http://x" })).toThrow(/required/);
  });
});
