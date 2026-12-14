from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Callable, Optional

import httpx

from .errors import AuthenticationError, NetworkError, VaulticError, error_from_response

K8S_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"
DEFAULT_AUDIENCE = "vaultic"


@dataclass
class AuthContext:
    server_url: str
    workspace: str
    http: httpx.Client


@dataclass
class AsyncAuthContext:
    server_url: str
    workspace: str
    http: httpx.AsyncClient


class AuthProvider:
    """Supplies a bearer token. ``force`` means the server rejected the last one."""

    def get_token(self, ctx: AuthContext, force: bool = False) -> str:
        raise NotImplementedError

    async def aget_token(self, ctx: AsyncAuthContext, force: bool = False) -> str:
        raise NotImplementedError


class ServiceToken(AuthProvider):
    """A static ``sht_`` service token. Prefer :class:`WorkloadIdentity` where available."""

    def __init__(self, token: str):
        if not token:
            raise AuthenticationError("service_token() needs a non-empty token")
        self._token = token

    def get_token(self, ctx, force=False):
        return self._token

    async def aget_token(self, ctx, force=False):
        return self._token

    def __repr__(self) -> str:  # never print the token
        return "ServiceToken(<redacted>)"


def service_token(token: str) -> AuthProvider:
    return ServiceToken(token)


def _read_token_file(path: str) -> str:
    with open(path, encoding="utf8") as f:
        token = f.read().strip()
    if not token:
        raise AuthenticationError(f"The OIDC token file {path} is empty")
    return token


def refresh_at(issued_at: float, expires_at: float) -> float:
    """expiry - max(60 s, 20% of TTL); same rule as the k8s operator and the Node SDK."""
    ttl = expires_at - issued_at
    return expires_at - max(60.0, ttl * 0.2)


def _static_source(env) -> Optional[Callable[[], str]]:
    if env.get("VAULTIC_WORKLOAD_TOKEN"):
        t = env["VAULTIC_WORKLOAD_TOKEN"]
        return lambda: t
    if env.get("VAULTIC_WORKLOAD_TOKEN_FILE"):
        p = env["VAULTIC_WORKLOAD_TOKEN_FILE"]
        return lambda: _read_token_file(p)
    return None


def _tail_source(env) -> Optional[Callable[[], str]]:
    if os.path.exists(K8S_TOKEN_PATH):
        return lambda: _read_token_file(K8S_TOKEN_PATH)
    gitlab = env.get("VAULTIC_ID_TOKEN") or env.get("CI_JOB_JWT_V2")
    if gitlab:
        return lambda: gitlab
    return None


def _gha(env):
    url, tok = env.get("ACTIONS_ID_TOKEN_REQUEST_URL"), env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    return (url, tok) if url and tok else None


_NO_SOURCE = (
    "No ambient OIDC token found (looked for $VAULTIC_WORKLOAD_TOKEN[_FILE], "
    "GitHub Actions, Kubernetes, GitLab CI)"
)


def _gha_params(url: str, audience: str) -> httpx.URL:
    return httpx.URL(url).copy_merge_params({"audience": audience})


def _gha_value(res: httpx.Response) -> str:
    if res.status_code >= 400:
        raise AuthenticationError(
            f"GitHub Actions OIDC token request failed with HTTP {res.status_code}; "
            "the job needs `permissions: { id-token: write }`"
        )
    value = res.json().get("value")
    if not isinstance(value, str):
        raise AuthenticationError("GitHub Actions OIDC response had no `value`")
    return value


class WorkloadIdentity(AuthProvider):
    """Keyless auth: exchanges the runtime's OIDC token at ``POST /auth/workload``; the
    short-lived result is kept in memory only and re-exchanged before it expires."""

    def __init__(
        self,
        provider: str,
        audience: str = DEFAULT_AUDIENCE,
        oidc_token: Optional[Callable[[str], str]] = None,
    ):
        self.provider = provider
        self.audience = audience
        self._oidc_token = oidc_token
        self._token: Optional[str] = None
        self._refresh_at = 0.0
        self._lock = threading.Lock()

    def _body(self, ctx, oidc: str) -> dict:
        return {"workspace": ctx.workspace, "provider": self.provider, "token": oidc}

    def _store(self, res: httpx.Response, issued: float) -> str:
        # A proxy may answer with HTML; a body that isn't JSON must not escape as a ValueError.
        try:
            data = res.json() if res.content else {}
        except ValueError:
            data = None
        if not isinstance(data, dict):
            data = {} if res.status_code < 400 else None
        if res.status_code >= 400:
            err = error_from_response(res.status_code, data)
            if res.status_code != 401 and isinstance(err, VaulticError):
                raise AuthenticationError(str(err), res.status_code, err.details)
            raise err
        token = data.get("token")
        if not isinstance(token, str):
            raise AuthenticationError("Workload exchange returned no token")
        try:
            expires = datetime.fromisoformat(str(data["expiresAt"]).replace("Z", "+00:00")).timestamp()
        except (KeyError, ValueError):
            raise AuthenticationError("Workload exchange returned no usable expiry") from None
        self._token, self._refresh_at = token, refresh_at(issued, expires)
        return token

    def get_token(self, ctx, force=False):
        with self._lock:
            if not force and self._token and time.time() < self._refresh_at:
                return self._token
            if self._oidc_token:
                oidc = self._oidc_token(self.audience)
            else:
                env = os.environ
                src = _static_source(env)
                gha = _gha(env)
                if src:
                    oidc = src()
                elif gha:
                    oidc = _gha_value(
                        ctx.http.get(
                            _gha_params(gha[0], self.audience),
                            headers={"authorization": f"Bearer {gha[1]}", "accept": "application/json"},
                            timeout=10,
                        )
                    )
                else:
                    src = _tail_source(env)
                    if not src:
                        raise AuthenticationError(_NO_SOURCE)
                    oidc = src()
            issued = time.time()
            try:
                res = ctx.http.post(
                    f"{ctx.server_url}/auth/workload",
                    json=self._body(ctx, oidc),
                    headers={"x-vaultic-source": "sdk-python"},
                    timeout=15,
                )
            except httpx.HTTPError as err:
                raise NetworkError(f"Could not reach the Vaultic server at {ctx.server_url}: {err}") from None
            return self._store(res, issued)

    async def aget_token(self, ctx, force=False):
        if not force and self._token and time.time() < self._refresh_at:
            return self._token
        if self._oidc_token:
            oidc = self._oidc_token(self.audience)
        else:
            env = os.environ
            src = _static_source(env)
            gha = _gha(env)
            if src:
                oidc = src()
            elif gha:
                oidc = _gha_value(
                    await ctx.http.get(
                        _gha_params(gha[0], self.audience),
                        headers={"authorization": f"Bearer {gha[1]}", "accept": "application/json"},
                        timeout=10,
                    )
                )
            else:
                src = _tail_source(env)
                if not src:
                    raise AuthenticationError(_NO_SOURCE)
                oidc = src()
        issued = time.time()
        try:
            res = await ctx.http.post(
                f"{ctx.server_url}/auth/workload",
                json=self._body(ctx, oidc),
                headers={"x-vaultic-source": "sdk-python"},
                timeout=15,
            )
        except httpx.HTTPError as err:
            raise NetworkError(f"Could not reach the Vaultic server at {ctx.server_url}: {err}") from None
        return self._store(res, issued)

    def __repr__(self) -> str:
        return f"WorkloadIdentity(provider={self.provider!r})"


def workload_identity(provider: str, audience: str = DEFAULT_AUDIENCE, oidc_token=None) -> AuthProvider:
    return WorkloadIdentity(provider, audience, oidc_token)
