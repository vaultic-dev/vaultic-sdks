from __future__ import annotations

import asyncio
import os
import time
from datetime import datetime
from typing import Awaitable, Callable, Dict, Iterable, List, Optional, Union
from urllib.parse import quote

import httpx

from . import _core
from ._core import ChangeHandler, Config, Snapshot
from .auth import AsyncAuthContext, AuthProvider, service_token
from .client import _parse_ts
from .errors import AuthenticationError, NetworkError, NotFoundError, VaulticError, error_from_response


class AsyncLease:
    """Dynamic-secret lease, auto-renewed until :meth:`revoke` or client close."""

    def __init__(self, client: "AsyncVaultic", lease_id: str, value: Dict[str, str], expires_at: datetime, max_expires_at: datetime):
        self._client = client
        self.lease_id = lease_id
        self.value = value
        self.expires_at = expires_at
        self.max_expires_at = max_expires_at
        self._task: Optional[asyncio.Task] = None
        self._done = False

    def __repr__(self) -> str:
        return f"AsyncLease(lease_id={self.lease_id!r}, value=<redacted>)"

    async def revoke(self) -> None:
        if self._done:
            return
        self._done = True
        if self._task:
            self._task.cancel()
        self._client._leases.discard(self)
        await self._client._request("DELETE", f"/leases/{quote(self.lease_id, safe='')}")

    async def _renew_loop(self) -> None:
        retry: Optional[float] = None
        while not self._done and not self._client._closed:
            if retry is None and self.expires_at >= self.max_expires_at:
                return  # at max lifetime; cannot extend
            remaining = (self.expires_at - datetime.now(self.expires_at.tzinfo)).total_seconds()
            await asyncio.sleep(retry if retry is not None else max(1.0, remaining * 2 / 3))
            retry = None
            try:
                res = await self._client._request("POST", f"/leases/{quote(self.lease_id, safe='')}/renew", json={})
                self.expires_at = _parse_ts(res.json()["expiresAt"])
            except Exception as err:
                self._client._report(err)
                if not _core.is_transient(err):
                    return  # definitive refusal (revoked, expired, forbidden): stop renewing
                if datetime.now(self.expires_at.tzinfo) >= self.expires_at:
                    return  # the lease has expired: nothing left to renew
                retry = _core.retry_delay((self.expires_at - datetime.now(self.expires_at.tzinfo)).total_seconds())  # transient: try again soon


class AsyncVaultic:
    """asyncio client with the same semantics as :class:`vaultic.Vaultic`.

    Use ``async with AsyncVaultic(...) as v:`` or call ``await v.close()``."""

    def __init__(
        self,
        *,
        server_url: Optional[str] = None,
        workspace: Optional[str] = None,
        project: Optional[str] = None,
        environment: Optional[str] = None,
        auth: Optional[AuthProvider] = None,
        refresh_interval_seconds: float = 60,
        stale_if_error_seconds: float = 3600,
        push: bool = False,
        consumer: Optional[Dict[str, str]] = None,
        http_client: Optional[httpx.AsyncClient] = None,
        on_error: Optional[Callable[[Exception], None]] = None,
    ):
        self._cfg: Config = _core.build_config(
            server_url, workspace, project, environment,
            refresh_interval_seconds, stale_if_error_seconds, consumer, push,
        )
        token = os.environ.get("VAULTIC_TOKEN")
        auth = auth or (service_token(token) if token else None)
        if auth is None:
            raise AuthenticationError("No auth configured: pass `auth` or set $VAULTIC_TOKEN")
        self._auth = auth
        self._http = http_client or httpx.AsyncClient(timeout=15)
        self._own_http = http_client is None
        self._on_error = on_error
        self._snap: Optional[Snapshot] = None
        self._lock_obj: Optional[asyncio.Lock] = None  # created lazily: on Python 3.9 a Lock binds to the loop current at creation
        self._listeners: List[tuple] = []
        self._failures = 0
        self._closed = False
        self._tasks: List[asyncio.Task] = []
        self._started = False
        self._leases: set = set()

    @property
    def _lock(self) -> asyncio.Lock:
        if self._lock_obj is None:
            self._lock_obj = asyncio.Lock()
        return self._lock_obj

    async def get(self, key: str) -> str:
        values = (await self._ensure()).values
        if key not in values:
            raise NotFoundError(f'Secret "{key}" is not set in this environment', 404)
        return values[key]

    async def try_get(self, key: str) -> Optional[str]:
        return (await self._ensure()).values.get(key)

    async def get_all(self) -> Dict[str, str]:
        return dict((await self._ensure()).values)

    async def refresh(self) -> bool:
        before = self._snap.etag if self._snap else None
        await self._refresh_once(strict=True)  # an explicit refresh reports failure instead of serving stale
        return (self._snap.etag if self._snap else None) != before

    def on_change(self, keys, handler=None):
        """Handlers may be sync or async. Starts loading in the background; returns unsubscribe."""
        entry = (None, keys) if callable(keys) else (set(keys or []), handler)
        self._listeners.append(entry)
        self._spawn(self._ensure_quiet())
        return lambda: self._listeners.remove(entry) if entry in self._listeners else None

    async def get_previous(self, key: str) -> str:
        res = await self._request("POST", f"/secrets/{quote(key, safe='')}/reveal?previous=true")
        value = res.json().get("value")
        if not isinstance(value, str):
            raise VaulticError("Server returned no previous value")
        return value

    async def lease(self, key: str, ttl: Optional[str] = None, consumer: Optional[str] = None) -> AsyncLease:
        if self._closed:
            raise VaulticError("Vaultic client is closed")
        body = {k: v for k, v in (("ttl", ttl), ("consumer", consumer)) if v is not None}
        res = await self._request("POST", f"/dynamic-secrets/{quote(key, safe='')}/leases", json=body)
        b = res.json()
        lease = AsyncLease(self, b["leaseId"], b["value"], _parse_ts(b["expiresAt"]), _parse_ts(b["maxExpiresAt"]))
        self._leases.add(lease)
        lease._task = asyncio.ensure_future(lease._renew_loop())
        return lease

    async def close(self) -> None:
        for lease in list(self._leases):
            try:
                await lease.revoke()
            except Exception as err:
                self._report(err)
        self._closed = True
        for t in self._tasks:
            t.cancel()
        self._snap = None
        self._listeners = []
        if self._own_http:
            await self._http.aclose()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.close()

    def __repr__(self) -> str:
        return f"AsyncVaultic({self._cfg.workspace}/{self._cfg.project}/{self._cfg.environment})"

    # ---- internals ----

    def _report(self, err: Exception) -> None:
        if self._on_error:
            try:
                self._on_error(err)
            except Exception:
                pass

    def _spawn(self, coro) -> None:
        self._tasks.append(asyncio.ensure_future(coro))

    async def _ensure_quiet(self) -> None:
        try:
            await self._ensure()
        except Exception as err:
            self._report(err)

    async def _request(self, method: str, suffix: str, headers: Optional[dict] = None, json=None) -> httpx.Response:
        ctx = AsyncAuthContext(self._cfg.server_url, self._cfg.workspace, self._http)

        async def send(force: bool) -> httpx.Response:
            token = await self._auth.aget_token(ctx, force=force)
            h = {"authorization": f"Bearer {token}", "x-vaultic-source": "sdk-python", **(headers or {})}
            try:
                return await self._http.request(
                    method, self._cfg.server_url + self._cfg.env_path(suffix), headers=h, json=json
                )
            except httpx.HTTPError as err:
                raise NetworkError(f"Could not reach the Vaultic server at {self._cfg.server_url}: {err}") from None

        res = await send(False)
        if res.status_code == 401:
            res = await send(True)
        if res.status_code == 304 or res.is_success:
            return res
        try:
            body = res.json()
        except ValueError:
            body = None
        raise error_from_response(res.status_code, body)

    async def _fetch(self):
        headers = {"if-none-match": self._snap.etag} if self._snap else None
        res = await self._request("GET", "/export?include=versions", headers=headers)
        if res.status_code == 304:
            return None
        return Snapshot.from_body(res.json())

    async def _ensure(self) -> Snapshot:
        if self._closed:
            raise VaulticError("Vaultic client is closed")
        snap = self._snap
        if snap is not None and _core.within_stale_allowance(self._cfg, snap):
            return snap  # fast path: never waits for a refresh that is in flight
        await self._refresh_once(only_if_stale=True)
        snap = self._snap
        if snap is None:
            raise VaulticError("Vaultic client is closed")
        return snap

    async def _refresh_once(self, strict: bool = False, only_if_stale: bool = False) -> None:
        """One network refresh, serialised. ``strict``: a failure raises even when stale values
        could still be served (used by the public ``refresh()``). ``only_if_stale``: skip the fetch
        when another caller installed a usable snapshot while this one waited for the lock."""
        if self._closed:
            if strict:
                raise VaulticError("Vaultic client is closed")
            return
        async with self._lock:  # serialises fetches only; reads never take it
            if self._closed:
                if strict:
                    raise VaulticError("Vaultic client is closed")
                return
            if only_if_stale and self._snap is not None and _core.within_stale_allowance(self._cfg, self._snap):
                return
            try:
                nxt = await self._fetch()
                if self._closed:
                    return  # closed while fetching: don't put secrets back on a closed client
                self._failures = 0
                if nxt is None:
                    if self._snap:
                        self._snap.fetched_at = time.monotonic()
                    return
                prev, self._snap = self._snap, nxt
            except Exception as err:
                self._failures += 1
                if not strict and self._snap and _core.within_stale_allowance(self._cfg, self._snap):
                    self._report(err)  # serve stale
                    return
                raise
            self._start_background()
        await self._after_apply(prev, nxt)  # outside the lock: handlers may call back into the client

    async def _after_apply(self, prev: Optional[Snapshot], nxt: Snapshot) -> None:
        # The first snapshot is not a change: listeners hear about later differences only.
        if prev is not None:
            for key, new, old in _core.diff(prev, nxt):
                for keys, handler in list(self._listeners):
                    if keys is None or key in keys:
                        try:
                            r = handler(new, old, key)
                            if asyncio.iscoroutine(r):
                                await r
                        except Exception as err:
                            self._report(err)
        if self._cfg.consumer:
            self._spawn(self._send_checkpoint(nxt))

    async def _send_checkpoint(self, snap: Snapshot) -> None:
        try:
            await self._request("POST", "/consumers/checkpoint", json=_core.checkpoint_body(self._cfg, snap))
        except Exception as err:
            self._report(err)

    def _start_background(self) -> None:
        if self._started:
            return
        self._started = True
        self._spawn(self._poll_loop())
        if self._cfg.push:
            self._spawn(self._push_loop())

    async def _poll_loop(self) -> None:
        while not self._closed:
            await asyncio.sleep(_core.next_delay(self._cfg, self._failures))
            try:
                await self._refresh_once()
            except Exception as err:
                self._report(err)

    async def _push_loop(self) -> None:
        attempt = 0
        force = False  # the stream was rejected with 401: mint a fresh token for the next attempt
        while not self._closed:
            try:
                ctx = AsyncAuthContext(self._cfg.server_url, self._cfg.workspace, self._http)
                token = await self._auth.aget_token(ctx, force=force)
                force = False
                async with self._http.stream(
                    "GET",
                    self._cfg.server_url + self._cfg.env_path("/events"),
                    headers={"authorization": f"Bearer {token}", "accept": "text/event-stream",
                             "x-vaultic-source": "sdk-python"},
                    timeout=httpx.Timeout(15, read=None),
                ) as res:
                    if res.status_code >= 400:
                        raise error_from_response(res.status_code, None)
                    attempt = 0
                    buf = ""
                    async for chunk in res.aiter_text():
                        buf += chunk
                        frames, buf = _core.sse_frames(buf)
                        for frame in frames:
                            if _core.is_change_frame(frame):
                                try:
                                    await self._refresh_once()
                                except Exception as err:
                                    self._report(err)
            except asyncio.CancelledError:
                raise
            except Exception as err:
                if self._closed:
                    return
                self._report(err)
                if isinstance(err, VaulticError) and err.status == 401:
                    force = True
                if isinstance(err, VaulticError) and err.status in (403, 404):
                    return
            attempt += 1
            await asyncio.sleep(min(2 ** attempt, 30))
