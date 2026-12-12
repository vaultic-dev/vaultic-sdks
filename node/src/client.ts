import { type AuthProvider, serviceToken } from "./auth.js";
import {
  AuthenticationError,
  NetworkError,
  NotFoundError,
  VaulticError,
  errorFromResponse,
} from "./errors.js";

export const DEFAULT_SERVER_URL = "https://vaultic.dev/api";

export interface VaulticOptions {
  /** Default `$VAULTIC_API_URL`, then https://vaultic.dev/api. */
  serverUrl?: string;
  /** Default `$VAULTIC_WORKSPACE`. */
  workspace?: string;
  /** Default `$VAULTIC_PROJECT`. */
  project?: string;
  /** Default `$VAULTIC_ENVIRONMENT`. */
  environment?: string;
  /** Default: `serviceToken($VAULTIC_TOKEN)` if set. */
  auth?: AuthProvider;
  cache?: {
    /** How often the background loop checks for changes. Default 60. */
    refreshIntervalSeconds?: number;
    /** How long to keep serving the last good values when refresh fails. Default 3600. */
    staleIfErrorSeconds?: number;
    /** Subscribe to the server's SSE change stream for near-instant updates. The ETag poll keeps
     *  running as a fallback. Default false. */
    push?: boolean;
  };
  /** Report applied versions so rotation retirement can see this app. */
  consumer?: { identifier: string; kind?: string };
  /** Custom fetch (tests, proxies, custom CA via undici dispatcher). */
  fetch?: typeof fetch;
  /** Called on background refresh failures. Never receives secret values. */
  onError?: (err: Error) => void;
}

export interface Lease {
  readonly leaseId: string;
  /** Credential issued by the dynamic secret, e.g. `{ username, password }`. */
  readonly value: Record<string, string>;
  /** Current expiry; moves forward as the lease auto-renews. */
  readonly expiresAt: Date;
  readonly maxExpiresAt: Date;
  /** Revoke now and stop auto-renewal. */
  revoke(): Promise<void>;
}

export interface LeaseOptions {
  /** Requested TTL, e.g. "15m". Server default if omitted. */
  ttl?: string;
  /** Free-form label for who holds this lease. */
  consumer?: string;
}

export type ChangeHandler = (next: string | undefined, prev: string | undefined, key: string) => void | Promise<void>;

interface Snapshot {
  values: Record<string, string>;
  versions: Record<string, number>;
  secretIds: Record<string, string>;
  etag: string;
  fetchedAt: number;
}

interface Listener {
  keys: Set<string> | null; // null = all keys
  handler: ChangeHandler;
}

export class Vaultic {
  readonly #serverUrl: string;
  readonly #workspace: string;
  readonly #project: string;
  readonly #environment: string;
  readonly #auth: AuthProvider;
  readonly #fetch: typeof fetch;
  readonly #refreshMs: number;
  readonly #staleMs: number;
  readonly #consumer?: { identifier: string; kind: string };
  readonly #onError?: (err: Error) => void;
  readonly #push: boolean;
  #pushAbort: AbortController | null = null;
  #leases = new Set<Lease>();

  #snap: Snapshot | null = null;
  #loading: Promise<Snapshot> | null = null;
  #timer: ReturnType<typeof setTimeout> | null = null;
  #closed = false;
  #failures = 0;
  #listeners: Listener[] = [];

  constructor(opts: VaulticOptions = {}) {
    const env = process.env;
    this.#serverUrl = (opts.serverUrl ?? env.VAULTIC_API_URL ?? DEFAULT_SERVER_URL).replace(/\/+$/, "");
    const workspace = opts.workspace ?? env.VAULTIC_WORKSPACE;
    const project = opts.project ?? env.VAULTIC_PROJECT;
    const environment = opts.environment ?? env.VAULTIC_ENVIRONMENT;
    if (!workspace || !project || !environment) {
      throw new VaulticError(
        "workspace, project and environment are required (options or $VAULTIC_WORKSPACE / $VAULTIC_PROJECT / $VAULTIC_ENVIRONMENT)"
      );
    }
    this.#workspace = workspace;
    this.#project = project;
    this.#environment = environment;
    const auth = opts.auth ?? (env.VAULTIC_TOKEN ? serviceToken(env.VAULTIC_TOKEN) : undefined);
    if (!auth) throw new AuthenticationError("No auth configured: pass `auth` or set $VAULTIC_TOKEN");
    this.#auth = auth;
    this.#fetch = opts.fetch ?? globalThis.fetch;
    this.#refreshMs = Math.max(1, opts.cache?.refreshIntervalSeconds ?? 60) * 1000;
    this.#staleMs = Math.max(0, opts.cache?.staleIfErrorSeconds ?? 3600) * 1000;
    if (opts.consumer) this.#consumer = { identifier: opts.consumer.identifier, kind: opts.consumer.kind ?? "sdk-node" };
    this.#onError = opts.onError;
    this.#push = opts.cache?.push ?? false;
  }

  /** Value for `key`, from cache (loads on first use). Throws NotFoundError if unset. */
  async get(key: string): Promise<string> {
    const { values } = await this.#ensure();
    const v = values[key];
    if (v === undefined) throw new NotFoundError(`Secret "${key}" is not set in this environment`, 404);
    return v;
  }

  /** Like `get` but returns undefined instead of throwing when unset. */
  async tryGet(key: string): Promise<string | undefined> {
    return (await this.#ensure()).values[key];
  }

  /** The full resolved key→value map (a copy). */
  async getAll(): Promise<Record<string, string>> {
    return { ...(await this.#ensure()).values };
  }

  /** Force an immediate re-check against the server. Resolves true if values changed. */
  async refresh(): Promise<boolean> {
    const before = this.#snap?.etag;
    await this.#refreshOnce();
    return this.#snap?.etag !== before;
  }

  /**
   * Call `handler` when any of `keys` (or any key, if omitted) changes value, appears, or is
   * removed. Starts the background refresh loop. Returns an unsubscribe function.
   */
  onChange(keys: string[] | ChangeHandler, handler?: ChangeHandler): () => void {
    const listener: Listener =
      typeof keys === "function" ? { keys: null, handler: keys } : { keys: new Set(keys), handler: handler! };
    this.#listeners.push(listener);
    void this.#ensure().catch((e) => this.#onError?.(e as Error));
    return () => {
      this.#listeners = this.#listeners.filter((l) => l !== listener);
    };
  }

  /** The grace-window (pre-rotation) value of `key`. Throws GoneError once the window has expired. */
  async getPrevious(key: string): Promise<string> {
    const res = await this.#request(
      "POST",
      `/secrets/${encodeURIComponent(key)}/reveal?previous=true`
    );
    const body = (await res.json()) as { value?: string };
    if (typeof body.value !== "string") throw new VaulticError("Server returned no previous value");
    return body.value;
  }

  /**
   * Issue a dynamic-secret lease for `key` and keep it renewed until `revoke()` or `close()`
   * (which revokes every lease this client still holds). Renews at ~2/3 of the remaining TTL,
   * stopping at the lease's max lifetime.
   */
  async lease(key: string, opts: LeaseOptions = {}): Promise<Lease> {
    if (this.#closed) throw new VaulticError("Vaultic client is closed");
    const res = await this.#request("POST", `/dynamic-secrets/${encodeURIComponent(key)}/leases`, { body: opts });
    const b = (await res.json()) as { leaseId: string; value: Record<string, string>; expiresAt: string; maxExpiresAt: string };
    let expiresAt = new Date(b.expiresAt);
    const maxExpiresAt = new Date(b.maxExpiresAt);
    let timer: ReturnType<typeof setTimeout> | null = null;
    let done = false;

    const self = this;
    const lease: Lease = {
      leaseId: b.leaseId,
      value: b.value,
      get expiresAt() {
        return expiresAt;
      },
      maxExpiresAt,
      async revoke() {
        if (done) return;
        done = true;
        if (timer) clearTimeout(timer);
        self.#leases.delete(lease);
        await self.#request("DELETE", `/leases/${encodeURIComponent(b.leaseId)}`);
      },
    };

    const scheduleRenew = () => {
      if (done || this.#closed) return;
      const remaining = expiresAt.getTime() - Date.now();
      if (expiresAt.getTime() >= maxExpiresAt.getTime()) return; // at max lifetime; cannot extend
      timer = setTimeout(async () => {
        if (done) return;
        try {
          const r = await this.#request("POST", `/leases/${encodeURIComponent(b.leaseId)}/renew`, { body: {} });
          const next = (await r.json()) as { expiresAt: string };
          expiresAt = new Date(next.expiresAt);
        } catch (err) {
          this.#onError?.(err as Error);
          if (!(err instanceof VaulticError) || err.status === undefined) {
            // transient failure: retry soon, still before expiry
            expiresAt = new Date(Math.max(expiresAt.getTime(), Date.now() + 5_000));
          } else {
            return; // server refused (revoked/expired): stop renewing
          }
        }
        scheduleRenew();
      }, Math.max(1_000, remaining * (2 / 3)));
      timer.unref?.();
    };
    this.#leases.add(lease);
    scheduleRenew();
    return lease;
  }

  /** Stop the refresh loop and drop cached values. */
  async close(): Promise<void> {
    const leases = [...this.#leases];
    await Promise.allSettled(leases.map((l) => l.revoke()));
    this.#closed = true;
    this.#pushAbort?.abort();
    if (this.#timer) clearTimeout(this.#timer);
    this.#timer = null;
    this.#snap = null;
    this.#listeners = [];
  }

  // ---------- internals ----------

  #envPath(suffix: string): string {
    const e = encodeURIComponent;
    return `/workspaces/${e(this.#workspace)}/projects/${e(this.#project)}/environments/${e(this.#environment)}${suffix}`;
  }

  async #request(method: string, suffix: string, opts: { body?: unknown; headers?: Record<string, string> } = {}): Promise<Response> {
    const ctx = { serverUrl: this.#serverUrl, workspace: this.#workspace, fetch: this.#fetch };
    const send = async (force: boolean): Promise<Response> => {
      const token = await this.#auth.getToken(ctx, { force });
      const headers: Record<string, string> = {
        authorization: `Bearer ${token}`,
        "x-vaultic-source": "sdk-node",
        ...opts.headers,
      };
      if (opts.body !== undefined) headers["content-type"] = "application/json";
      try {
        return await this.#fetch(`${this.#serverUrl}${this.#envPath(suffix)}`, {
          method,
          headers,
          body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
          signal: AbortSignal.timeout(15_000),
        });
      } catch (err) {
        throw new NetworkError(`Could not reach the Vaultic server at ${this.#serverUrl}: ${(err as Error).message}`);
      }
    };

    let res = await send(false);
    // Server disagrees with our token-expiry arithmetic (clock drift) — re-exchange once.
    if (res.status === 401) res = await send(true);
    if (res.status === 304 || res.ok) return res;
    let body: unknown;
    try {
      body = await res.json();
    } catch {
      body = undefined;
    }
    throw errorFromResponse(res.status, body);
  }

  async #fetchSnapshot(): Promise<Snapshot | "not-modified"> {
    const headers: Record<string, string> = {};
    if (this.#snap) headers["if-none-match"] = this.#snap.etag;
    const res = await this.#request("GET", "/export?include=versions", { headers });
    if (res.status === 304) return "not-modified";
    const body = (await res.json()) as Omit<Snapshot, "fetchedAt">;
    return { ...body, fetchedAt: Date.now() };
  }

  async #ensure(): Promise<Snapshot> {
    if (this.#closed) throw new VaulticError("Vaultic client is closed");
    if (this.#snap) {
      // Serve the cache; a stale one past the allowance is an error, not a silent lie.
      if (Date.now() - this.#snap.fetchedAt > this.#refreshMs + this.#staleMs) {
        await this.#refreshOnce();
      }
      return this.#snap!;
    }
    this.#loading ??= this.#load().finally(() => {
      this.#loading = null;
    });
    return this.#loading;
  }

  async #load(): Promise<Snapshot> {
    const result = await this.#fetchSnapshot();
    // No snapshot yet means no If-None-Match was sent, so 304 cannot happen.
    const snap = result as Snapshot;
    this.#snap = snap;
    void this.#checkpoint(snap);
    this.#schedule();
    if (this.#push) void this.#pushLoop();
    return snap;
  }

  async #refreshOnce(): Promise<void> {
    if (this.#closed) return;
    try {
      const result = await this.#fetchSnapshot();
      this.#failures = 0;
      if (result === "not-modified") {
        if (this.#snap) this.#snap.fetchedAt = Date.now();
        return;
      }
      const prev = this.#snap;
      this.#snap = result;
      await this.#notify(prev, result);
      void this.#checkpoint(result);
    } catch (err) {
      this.#failures++;
      const staleFor = this.#snap ? Date.now() - this.#snap.fetchedAt : Infinity;
      if (this.#snap && staleFor <= this.#refreshMs + this.#staleMs) {
        this.#onError?.(err as Error); // serve stale
        return;
      }
      throw err;
    }
  }

  async #notify(prev: Snapshot | null, next: Snapshot): Promise<void> {
    const keys = new Set([...Object.keys(prev?.values ?? {}), ...Object.keys(next.values)]);
    for (const key of keys) {
      const a = prev?.values[key];
      const b = next.values[key];
      if (a === b) continue;
      for (const l of this.#listeners) {
        if (l.keys && !l.keys.has(key)) continue;
        try {
          await l.handler(b, a, key);
        } catch (err) {
          this.#onError?.(err as Error);
        }
      }
    }
  }

  async #checkpoint(snap: Snapshot): Promise<void> {
    if (!this.#consumer) return;
    const secrets = Object.keys(snap.secretIds).map((k) => ({ secretId: snap.secretIds[k], version: snap.versions[k] ?? 0 }));
    try {
      await this.#request("POST", "/consumers/checkpoint", {
        body: {
          identifier: this.#consumer.identifier,
          kind: this.#consumer.kind,
          refreshIntervalSeconds: Math.round(this.#refreshMs / 1000),
          secrets,
        },
      });
    } catch (err) {
      // Telemetry only: never fail the app because a checkpoint could not be recorded.
      this.#onError?.(err as Error);
    }
  }

  /** SSE subscription: any `change` event triggers an immediate conditional re-fetch. */
  async #pushLoop(): Promise<void> {
    let attempt = 0;
    while (!this.#closed) {
      const ctrl = (this.#pushAbort = new AbortController());
      try {
        const token = await this.#auth.getToken({ serverUrl: this.#serverUrl, workspace: this.#workspace, fetch: this.#fetch });
        const res = await this.#fetch(`${this.#serverUrl}${this.#envPath("/events")}`, {
          headers: { authorization: `Bearer ${token}`, accept: "text/event-stream", "x-vaultic-source": "sdk-node" },
          signal: ctrl.signal,
        });
        if (!res.ok || !res.body) throw errorFromResponse(res.status, undefined);
        attempt = 0;
        const reader = res.body.getReader();
        const dec = new TextDecoder();
        let buf = "";
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          let idx: number;
          while ((idx = buf.indexOf("\n\n")) >= 0) {
            const frame = buf.slice(0, idx);
            buf = buf.slice(idx + 2);
            if (/^event: change$/m.test(frame)) {
              try {
                await this.#refreshOnce();
              } catch (err) {
                this.#onError?.(err as Error);
              }
            }
          }
        }
      } catch (err) {
        if (this.#closed) return;
        this.#onError?.(err as Error);
        // A server that doesn't offer the stream (404/403) isn't worth hammering; polling covers it.
        if (err instanceof VaulticError && (err.status === 404 || err.status === 403)) return;
      }
      if (this.#closed) return;
      attempt++;
      await new Promise((r) => setTimeout(r, Math.min(1000 * 2 ** attempt, 30_000)));
    }
  }

  #schedule(): void {
    if (this.#closed) return;
    const backoff = this.#failures ? Math.min(2 ** this.#failures, 32) : 1;
    const jitter = 1 + (Math.random() * 0.2 - 0.1);
    const delay = this.#refreshMs * backoff * jitter;
    this.#timer = setTimeout(async () => {
      try {
        await this.#refreshOnce();
      } catch (err) {
        this.#onError?.(err as Error);
      }
      this.#schedule();
    }, delay);
    this.#timer.unref?.();
  }
}
