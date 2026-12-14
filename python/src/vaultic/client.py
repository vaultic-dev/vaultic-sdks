from __future__ import annotations

import os
import threading
import time
from datetime import datetime
from typing import Callable, Dict, Iterable, List, Optional, Union
from urllib.parse import quote

import httpx

from . import _core
from ._core import ChangeHandler, Config, Snapshot
from .auth import AuthContext, AuthProvider, service_token
from .errors import (
    AuthenticationError, NetworkError, NotFoundError, VaulticError, error_from_response,
)


class Lease:
    """A dynamic-secret lease, auto-renewed until :meth:`revoke` or client close."""

    def __init__(self, client: "Vaultic", lease_id: str, value: Dict[str, str], expires_at: datetime, max_expires_at: datetime):
        self._client = client
        self.lease_id = lease_id
        self.value = value
        self.expires_at = expires_at
        self.max_expires_at = max_expires_at
        self._timer: Optional[threading.Timer] = None
        self._done = False

    def __repr__(self) -> str:  # never print the credential
        return f"Lease(lease_id={self.lease_id!r}, value=<redacted>)"

    def revoke(self) -> None:
        if self._done:
            return
        self._done = True
        if self._timer:
            self._timer.cancel()
        self._client._leases.discard(self)
        self._client._request("DELETE", f"/leases/{quote(self.lease_id, safe='')}")

    def _schedule(self, retry_in: Optional[float] = None) -> None:
        if self._done or self._client._closed:
            return
        if retry_in is None and self.expires_at >= self.max_expires_at:
            return  # at max lifetime; cannot extend
        remaining = (self.expires_at - datetime.now(self.expires_at.tzinfo)).total_seconds()
        delay = retry_in if retry_in is not None else max(1.0, remaining * 2 / 3)
        self._timer = threading.Timer(delay, self._renew)
        self._timer.daemon = True
        self._timer.start()

    def _renew(self) -> None:
        if self._done:
            return
        try:
            body = self._client._request("POST", f"/leases/{quote(self.lease_id, safe='')}/renew", json={}).json()
            self.expires_at = _parse_ts(body["expiresAt"])
        except Exception as err:
            self._client._report(err)
            # A definitive refusal (revoked, expired, forbidden) ends renewal; a network error, 408,
            # 429 or 5xx is transient, so keep trying while the lease may still be alive.
            if not _core.is_transient(err):
                return
            if datetime.now(self.expires_at.tzinfo) >= self.expires_at:
                return  # the lease has expired: nothing left to renew
            self._schedule(retry_in=_core.retry_delay((self.expires_at - datetime.now(self.expires_at.tzinfo)).total_seconds()))
            return
        self._schedule()


def _parse_ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


class Vaultic:
    """Synchronous client. Secrets are cached in memory only and refreshed on a daemon thread."""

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
        http_client: Optional[httpx.Client] = None,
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
        self._http = http_client or httpx.Client(timeout=15)  # TLS verification stays on
        self._own_http = http_client is None
        self._on_error = on_error
        self._snap: Optional[Snapshot] = None
        self._fetch_lock = threading.Lock()  # one network refresh at a time; reads never take it
        self._listeners: List[tuple] = []
        self._failures = 0
        self._closed = False
        self._stop = threading.Event()
        self._started = False
        self._stream: Optional[httpx.Response] = None  # open SSE response, closed by close()
        self._leases: set = set()

    # ---- public API ----

    def get(self, key: str) -> str:
        values = self._ensure().values
        if key not in values:
            raise NotFoundError(f'Secret "{key}" is not set in this environment', 404)
        return values[key]

    def try_get(self, key: str) -> Optional[str]:
        return self._ensure().values.get(key)

    def get_all(self) -> Dict[str, str]:
        return dict(self._ensure().values)

    def refresh(self) -> bool:
        before = self._snap.etag if self._snap else None
        self._refresh_once(strict=True)  # an explicit refresh reports failure instead of serving stale
        return (self._snap.etag if self._snap else None) != before

    def on_change(self, keys: Union[Iterable[str], ChangeHandler, None], handler=None):
        """``on_change(["KEY"], fn)`` or ``on_change(fn)``; ``fn(next, prev, key)``. Returns unsubscribe."""
        if callable(keys):
            entry = (None, keys)
        else:
            entry = (set(keys or []), handler)
        self._listeners.append(entry)
        try:
            self._ensure()
        except Exception as err:
            self._report(err)
        return lambda: self._listeners.remove(entry) if entry in self._listeners else None

    def get_previous(self, key: str) -> str:
        res = self._request("POST", f"/secrets/{quote(key, safe='')}/reveal?previous=true")
        value = res.json().get("value")
        if not isinstance(value, str):
            raise VaulticError("Server returned no previous value")
        return value

    def lease(self, key: str, ttl: Optional[str] = None, consumer: Optional[str] = None) -> Lease:
        if self._closed:
            raise VaulticError("Vaultic client is closed")
        body = {k: v for k, v in (("ttl", ttl), ("consumer", consumer)) if v is not None}
        b = self._request("POST", f"/dynamic-secrets/{quote(key, safe='')}/leases", json=body).json()
        lease = Lease(self, b["leaseId"], b["value"], _parse_ts(b["expiresAt"]), _parse_ts(b["maxExpiresAt"]))
        self._leases.add(lease)
        lease._schedule()
        return lease

    def close(self) -> None:
        for lease in list(self._leases):
            try:
                lease.revoke()
            except Exception as err:
                self._report(err)
        self._closed = True
        self._stop.set()
        self._snap = None
        self._listeners = []
        stream = self._stream
        if stream is not None:  # unblock the push thread even when the http client is the caller's
            try:
                stream.close()
            except Exception:
                pass
        if self._own_http:
            self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __repr__(self) -> str:
        return f"Vaultic({self._cfg.workspace}/{self._cfg.project}/{self._cfg.environment})"

    # ---- internals ----

    def _report(self, err: Exception) -> None:
        if self._on_error:
            try:
                self._on_error(err)
            except Exception:
                pass

    def _request(self, method: str, suffix: str, headers: Optional[dict] = None, json=None) -> httpx.Response:
        ctx = AuthContext(self._cfg.server_url, self._cfg.workspace, self._http)

        def send(force: bool) -> httpx.Response:
            token = self._auth.get_token(ctx, force=force)
            h = {"authorization": f"Bearer {token}", "x-vaultic-source": "sdk-python", **(headers or {})}
            try:
                return self._http.request(
                    method, self._cfg.server_url + self._cfg.env_path(suffix), headers=h, json=json
                )
            except httpx.HTTPError as err:
                raise NetworkError(f"Could not reach the Vaultic server at {self._cfg.server_url}: {err}") from None

        res = send(False)
        if res.status_code == 401:  # clock drift vs. our expiry arithmetic: re-exchange once
            res = send(True)
        if res.status_code == 304 or res.is_success:
            return res
        try:
            body = res.json()
        except ValueError:
            body = None
        raise error_from_response(res.status_code, body)

    def _fetch(self):
        headers = {"if-none-match": self._snap.etag} if self._snap else None
        res = self._request("GET", "/export?include=versions", headers=headers)
        if res.status_code == 304:
            return None
        return Snapshot.from_body(res.json())

    def _ensure(self) -> Snapshot:
        if self._closed:
            raise VaulticError("Vaultic client is closed")
        snap = self._snap
        if snap is not None and _core.within_stale_allowance(self._cfg, snap):
            return snap  # fast path: never waits for a refresh that is in flight
        self._refresh_once(only_if_stale=True)
        snap = self._snap
        if snap is None:
            raise VaulticError("Vaultic client is closed")
        return snap

    def _refresh_once(self, strict: bool = False, only_if_stale: bool = False) -> None:
        """One network refresh, serialised. ``strict``: a failure raises even when stale values
        could still be served (used by the public ``refresh()``). ``only_if_stale``: skip the fetch
        when another caller installed a usable snapshot while this one waited for the lock."""
        if self._closed:
            if strict:
                raise VaulticError("Vaultic client is closed")
            return
        with self._fetch_lock:
            if self._closed:
                if strict:
                    raise VaulticError("Vaultic client is closed")
                return
            if only_if_stale and self._snap is not None and _core.within_stale_allowance(self._cfg, self._snap):
                return
            try:
                nxt = self._fetch()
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
        self._after_apply(prev, nxt)  # outside the lock: handlers may call back into the client

    def _after_apply(self, prev: Optional[Snapshot], nxt: Snapshot) -> None:
        # The first snapshot is not a change: listeners hear about later differences only.
        if prev is not None:
            for key, new, old in _core.diff(prev, nxt):
                for keys, handler in list(self._listeners):
                    if keys is None or key in keys:
                        try:
                            handler(new, old, key)
                        except Exception as err:
                            self._report(err)
        self._checkpoint(nxt)

    def _checkpoint(self, snap: Snapshot) -> None:
        if not self._cfg.consumer:
            return
        threading.Thread(target=self._send_checkpoint, args=(snap,), daemon=True).start()

    def _send_checkpoint(self, snap: Snapshot) -> None:
        try:
            self._request("POST", "/consumers/checkpoint", json=_core.checkpoint_body(self._cfg, snap))
        except Exception as err:  # telemetry only: never fail the app
            self._report(err)

    def _start_background(self) -> None:
        if self._started:
            return
        self._started = True
        threading.Thread(target=self._poll_loop, daemon=True).start()
        if self._cfg.push:
            threading.Thread(target=self._push_loop, daemon=True).start()

    def _poll_loop(self) -> None:
        while not self._stop.wait(_core.next_delay(self._cfg, self._failures)):
            try:
                self._refresh_once()
            except Exception as err:
                self._report(err)

    def _push_loop(self) -> None:
        attempt = 0
        force = False  # the stream was rejected with 401: mint a fresh token for the next attempt
        while not self._closed:
            try:
                ctx = AuthContext(self._cfg.server_url, self._cfg.workspace, self._http)
                token = self._auth.get_token(ctx, force=force)
                force = False
                with self._http.stream(
                    "GET",
                    self._cfg.server_url + self._cfg.env_path("/events"),
                    headers={"authorization": f"Bearer {token}", "accept": "text/event-stream",
                             "x-vaultic-source": "sdk-python"},
                    timeout=httpx.Timeout(15, read=None),
                ) as res:
                    self._stream = res
                    if self._closed:
                        return  # close() ran before the stream was recorded
                    if res.status_code >= 400:
                        raise error_from_response(res.status_code, None)
                    attempt = 0
                    buf = ""
                    for chunk in res.iter_text():
                        if self._closed:
                            return
                        buf += chunk
                        frames, buf = _core.sse_frames(buf)
                        for frame in frames:
                            if _core.is_change_frame(frame):
                                try:
                                    self._refresh_once()
                                except Exception as err:
                                    self._report(err)
            except Exception as err:
                if self._closed:
                    return
                self._report(err)
                if isinstance(err, VaulticError) and err.status == 401:
                    force = True
                if isinstance(err, VaulticError) and err.status in (403, 404):
                    return  # polling covers it
            finally:
                self._stream = None
            attempt += 1
            if self._stop.wait(min(2 ** attempt, 30)):
                return
