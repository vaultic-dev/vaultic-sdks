import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawn, type ChildProcess } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Vaultic, serviceToken, NotFoundError, GoneError, ForbiddenError } from "../src/index.js";

const dir = fileURLToPath(new URL("../../conformance/", import.meta.url));
const spec = JSON.parse(readFileSync(`${dir}scenarios.json`, "utf8"));
const ERRORS: Record<string, new (...a: any[]) => Error> = { NotFound: NotFoundError, Gone: GoneError, Forbidden: ForbiddenError };

let proc: ChildProcess;
let base: string;

beforeAll(async () => {
  proc = spawn("node", [`${dir}mock-server.mjs`], { stdio: ["ignore", "pipe", "inherit"] });
  base = await new Promise<string>((resolve) => {
    proc.stdout!.on("data", (d) => {
      const m = /LISTENING (\d+)/.exec(String(d));
      if (m) resolve(`http://127.0.0.1:${m[1]}`);
    });
  });
});
afterAll(() => void proc.kill());

const post = (path: string, body?: unknown) =>
  fetch(base + path, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const stats = async () => (await fetch(`${base}/__control/stats`)).json() as Promise<Record<string, any>>;

function subset(actual: any, want: any): boolean {
  if (Array.isArray(want)) return Array.isArray(actual) && want.every((w, i) => subset(actual[i], w));
  if (want && typeof want === "object") return !!actual && Object.entries(want).every(([k, v]) => subset(actual[k], v));
  return actual === want;
}

describe("conformance", () => {
  for (const sc of spec.scenarios) {
    it(sc.name, async () => {
      await post("/__control/reset");
      const c = spec.client;
      const client = new Vaultic({
        serverUrl: base, workspace: c.workspace, project: c.project, environment: c.environment,
        auth: serviceToken(c.token),
        cache: { refreshIntervalSeconds: c.refreshIntervalSeconds, staleIfErrorSeconds: c.staleIfErrorSeconds, push: !!sc.push },
        consumer: sc.consumer,
        onError: () => {},
      });
      let closed = false;
      try {
        for (const step of sc.steps) {
          if (step.emit) { await post("/__control/emit"); continue; }
          if (step.close) { await client.close(); closed = true; continue; }
          if (step.waitGet) {
            await expect.poll(() => client.get(step.waitGet.key), { timeout: 5000 }).toBe(step.waitGet.expect);
            continue;
          }
          if (step.server) { await post("/__control/set", step.server); continue; }
          if (step.stats) { expect(subset(await stats(), step.stats)).toBe(true); continue; }
          if (step.waitStats) {
            await expect.poll(async () => subset(await stats(), step.waitStats), { timeout: 5000 }).toBe(true);
            continue;
          }
          const call = async () => {
            switch (step.op) {
              case "get": return client.get(step.key);
              case "tryGet": return (await client.tryGet(step.key)) ?? null;
              case "getAll": return client.getAll();
              case "refresh": return client.refresh();
              case "getPrevious": return client.getPrevious(step.key);
              case "lease": return (await client.lease(step.key)).value;
            }
          };
          if (step.error === "Any") await expect(call()).rejects.toThrow();
          else if (step.error) await expect(call()).rejects.toBeInstanceOf(ERRORS[step.error]);
          else expect(await call()).toEqual(step.expect);
        }
      } finally {
        if (!closed) await client.close();
      }
    });
  }
});
