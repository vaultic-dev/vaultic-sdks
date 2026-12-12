// Real-server end-to-end driver, run by Vaultic's packages/server/test/sdk-e2e.test.ts.
// Line protocol on stdout/stdin: READY, <stdin CHANGED>, OK, PUSH_READY, PUSH_OK, LEASE_OK <id>, LEASE_REVOKED, WL_OK.
const { Vaultic, serviceToken, workloadIdentity } = await import(new URL("../node/dist/index.js", import.meta.url).href);
import { createInterface } from "node:readline";
const e = process.env;
const base = { serverUrl: e.URL, workspace: e.WS, project: e.PROJECT, environment: e.ENVN };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (fn, ms = 10000) => { const end = Date.now() + ms; while (Date.now() < end) { if (await fn()) return; await sleep(50); } throw new Error("timeout"); };

const v = new Vaultic({ ...base, auth: serviceToken(e.TOKEN), consumer: { identifier: "e2e/node" } });
if ((await v.get("A")) !== "v1") throw new Error("bad initial");
if (await v.refresh()) throw new Error("unexpected change");
console.log("READY");
const rl = createInterface({ input: process.stdin });
for await (const line of rl) { if (line === "CHANGED") break; }
if (!(await v.refresh())) throw new Error("no change seen");
if ((await v.get("A")) !== "v2") throw new Error("bad updated");
await v.close();
console.log("OK");

const p = new Vaultic({ ...base, auth: serviceToken(e.TOKEN), cache: { push: true, refreshIntervalSeconds: 3600 } });
if ((await p.get("A")) !== "v2") throw new Error("push initial");
console.log("PUSH_READY");
await until(async () => (await p.get("A")) === "v3");
await p.close();
console.log("PUSH_OK");

const l = new Vaultic({ ...base, auth: serviceToken(e.TOKEN) });
const lease = await l.lease(e.LEASE_KEY, { ttl: "10m" });
if (!lease.value || !Object.keys(lease.value).length) throw new Error("empty lease");
console.log("LEASE_OK " + lease.leaseId);
await lease.revoke(); await l.close();
console.log("LEASE_REVOKED");

const w = new Vaultic({ ...base, auth: workloadIdentity({ provider: e.PROVIDER }) });
if ((await w.get("A")) !== "v3") throw new Error("workload get");
await w.close();
console.log("WL_OK");
process.exit(0);
