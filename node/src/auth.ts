import { existsSync, readFileSync } from "node:fs";
import { AuthenticationError, NetworkError, VaulticError, errorFromResponse } from "./errors.js";

/** Supplies a bearer token. `force` means the server rejected the last one — mint a new one. */
export interface AuthProvider {
  getToken(ctx: { serverUrl: string; workspace: string; fetch: typeof fetch }, opts?: { force?: boolean }): Promise<string>;
}

/** A static `sht_` service token. Prefer `workloadIdentity` where the runtime has an OIDC identity. */
export function serviceToken(token: string): AuthProvider {
  if (!token) throw new AuthenticationError("serviceToken() needs a non-empty token");
  return { getToken: async () => token };
}

const K8S_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const DEFAULT_AUDIENCE = "vaultic";

function readTokenFile(path: string): string {
  const token = readFileSync(path, "utf8").trim();
  if (!token) throw new AuthenticationError(`The OIDC token file ${path} is empty`);
  return token;
}

/** Ambient OIDC discovery — same order as the CLI: explicit, GitHub Actions, Kubernetes, GitLab. */
export function detectOidcSource(
  env: NodeJS.ProcessEnv = process.env
): { description: string; fetchToken(audience: string, f: typeof fetch): Promise<string> } | null {
  if (env.VAULTIC_WORKLOAD_TOKEN) {
    const t = env.VAULTIC_WORKLOAD_TOKEN;
    return { description: "$VAULTIC_WORKLOAD_TOKEN", fetchToken: async () => t };
  }
  if (env.VAULTIC_WORKLOAD_TOKEN_FILE) {
    const p = env.VAULTIC_WORKLOAD_TOKEN_FILE;
    return { description: `$VAULTIC_WORKLOAD_TOKEN_FILE (${p})`, fetchToken: async () => readTokenFile(p) };
  }
  const url = env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const reqToken = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (url && reqToken) {
    return {
      description: "GitHub Actions OIDC token endpoint",
      async fetchToken(audience, f) {
        const u = new URL(url);
        u.searchParams.set("audience", audience);
        const res = await f(u, {
          headers: { authorization: `Bearer ${reqToken}`, accept: "application/json" },
          signal: AbortSignal.timeout(10_000),
        });
        if (!res.ok) {
          throw new AuthenticationError(
            `GitHub Actions OIDC token request failed with HTTP ${res.status}; the job needs \`permissions: { id-token: write }\``
          );
        }
        const body = (await res.json()) as { value?: unknown };
        if (typeof body.value !== "string") throw new AuthenticationError("GitHub Actions OIDC response had no `value`");
        return body.value;
      },
    };
  }
  if (existsSync(K8S_TOKEN_PATH)) {
    return { description: `Kubernetes ServiceAccount token (${K8S_TOKEN_PATH})`, fetchToken: async () => readTokenFile(K8S_TOKEN_PATH) };
  }
  const gitlab = env.VAULTIC_ID_TOKEN ?? env.CI_JOB_JWT_V2;
  if (gitlab) {
    return { description: "GitLab CI id token", fetchToken: async () => gitlab };
  }
  return null;
}

export interface WorkloadIdentityOptions {
  /** Name of the workload-identity provider configured in the Vaultic workspace. */
  provider: string;
  /** OIDC audience to request where the runtime lets us choose one. Default "vaultic". */
  audience?: string;
  /** Inject a custom token source (tests, exotic runtimes). Defaults to ambient discovery. */
  oidcToken?: (audience: string) => Promise<string>;
}

/** Refresh point: expiry − max(60 s, 20% of TTL). Port of the k8s operator's rule. */
export function refreshAtMs(issuedAtMs: number, expiresAtMs: number): number {
  const ttl = expiresAtMs - issuedAtMs;
  return expiresAtMs - Math.max(60_000, ttl * 0.2);
}

/** Keyless auth: exchanges the runtime's OIDC token at `POST /auth/workload`, keeps the
 *  short-lived result in memory only, and re-exchanges before it expires. */
export function workloadIdentity(opts: WorkloadIdentityOptions): AuthProvider {
  let cached: { token: string; refreshAt: number } | null = null;
  let inflight: Promise<string> | null = null;

  async function exchange(ctx: { serverUrl: string; workspace: string; fetch: typeof fetch }): Promise<string> {
    const audience = opts.audience ?? DEFAULT_AUDIENCE;
    let oidc: string;
    if (opts.oidcToken) {
      oidc = await opts.oidcToken(audience);
    } else {
      const source = detectOidcSource();
      if (!source) {
        throw new AuthenticationError(
          "No ambient OIDC token found (looked for $VAULTIC_WORKLOAD_TOKEN[_FILE], GitHub Actions, Kubernetes, GitLab CI)"
        );
      }
      oidc = await source.fetchToken(audience, ctx.fetch);
    }
    const issuedAt = Date.now();
    let res: Response;
    try {
      res = await ctx.fetch(`${ctx.serverUrl}/auth/workload`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-vaultic-source": "sdk-node" },
        body: JSON.stringify({ workspace: ctx.workspace, provider: opts.provider, token: oidc }),
        signal: AbortSignal.timeout(15_000),
      });
    } catch (err) {
      throw new NetworkError(`Could not reach the Vaultic server at ${ctx.serverUrl}: ${(err as Error).message}`);
    }
    // A proxy may answer with HTML; a body that isn't JSON must not escape as a SyntaxError.
    let data: { token?: unknown; expiresAt?: unknown } | undefined;
    try {
      const text = await res.text();
      data = text ? JSON.parse(text) : {};
    } catch {
      data = undefined;
    }
    if (!res.ok) {
      const err = errorFromResponse(res.status, data);
      // A failed exchange is an authentication problem whatever the status the server chose.
      throw err instanceof VaulticError && res.status !== 401
        ? new AuthenticationError(err.message, res.status, err.details)
        : err;
    }
    if (typeof data?.token !== "string") throw new AuthenticationError("Workload exchange returned no token");
    const expiresAt = new Date(String(data.expiresAt)).getTime();
    if (!Number.isFinite(expiresAt)) throw new AuthenticationError("Workload exchange returned no usable expiry");
    cached = { token: data.token, refreshAt: refreshAtMs(issuedAt, expiresAt) };
    return data.token;
  }

  return {
    async getToken(ctx, { force = false } = {}) {
      if (!force && cached && Date.now() < cached.refreshAt) return cached.token;
      // One exchange at a time — concurrent callers share it.
      inflight ??= exchange(ctx).finally(() => {
        inflight = null;
      });
      return inflight;
    },
  };
}
