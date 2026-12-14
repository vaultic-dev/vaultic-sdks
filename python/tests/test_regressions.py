"""Regression tests for behaviour the shared conformance scenarios don't cover."""
import asyncio
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from vaultic import AsyncVaultic, AuthenticationError, Vaultic, service_token, workload_identity
from vaultic.auth import AuthContext

BASE = "/workspaces/acme/projects/api/environments/prod"


def iso(seconds: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()


class Server:
    """A tiny in-memory server behind httpx.MockTransport."""

    def __init__(self):
        self.values = {"A": "1"}
        self.fail_export = False
        self.export_delay = threading.Event()  # when cleared, /export blocks until set
        self.export_delay.set()
        self.export_calls = 0
        self.renews = 0
        self.renew_failures = 0

    def handler(self, req: httpx.Request) -> httpx.Response:
        path = req.url.raw_path.decode()
        if path == f"{BASE}/export?include=versions":
            self.export_calls += 1
            self.export_delay.wait(10)
            if self.fail_export:
                return httpx.Response(500, json={"error": "boom"})
            etag = f"v{sorted(self.values.items())}"
            if req.headers.get("if-none-match") == etag:
                return httpx.Response(304)
            return httpx.Response(200, json={
                "values": self.values, "versions": {k: 1 for k in self.values},
                "secretIds": {k: f"id-{k}" for k in self.values}, "etag": etag,
            })
        if path == f"{BASE}/dynamic-secrets/DB/leases":
            return httpx.Response(201, json={
                "leaseId": "L1", "value": {"username": "u"}, "expiresAt": iso(3), "maxExpiresAt": iso(60),
            })
        if path == f"{BASE}/leases/L1/renew":
            self.renews += 1
            if self.renew_failures > 0:
                self.renew_failures -= 1
                return httpx.Response(503, json={"error": "try later"})
            return httpx.Response(200, json={"expiresAt": iso(3)})
        if path == f"{BASE}/leases/L1":
            return httpx.Response(200, json={})
        return httpx.Response(404, json={"error": "not found"})


def make(server: Server, **kw) -> Vaultic:
    return Vaultic(
        server_url="http://vaultic.test", workspace="acme", project="api", environment="prod",
        auth=service_token("sht_x"), http_client=httpx.Client(transport=httpx.MockTransport(server.handler)), **kw,
    )


def test_get_is_not_blocked_by_a_slow_background_refresh():
    server = Server()
    client = make(server)
    assert client.get("A") == "1"
    server.export_delay.clear()  # the next export hangs
    t = threading.Thread(target=client.refresh, daemon=True)
    t.start()
    time.sleep(0.2)
    started = time.monotonic()
    assert client.get("A") == "1"  # cached value, must not wait for the hung refresh
    assert time.monotonic() - started < 0.5
    server.export_delay.set()
    t.join(5)
    client.close()


def test_refresh_raises_when_the_server_is_down_but_get_serves_the_cache():
    server = Server()
    client = make(server)
    assert client.get("A") == "1"
    server.fail_export = True
    with pytest.raises(Exception):
        client.refresh()
    assert client.get("A") == "1"
    client.close()


def test_failed_background_refresh_is_reported_and_the_cache_is_served():
    server = Server()
    errors = []
    client = make(server, refresh_interval_seconds=1, stale_if_error_seconds=60, on_error=errors.append)
    assert client.get("A") == "1"
    server.fail_export = True
    deadline = time.monotonic() + 3.5
    while time.monotonic() < deadline and not errors:
        time.sleep(0.05)
    assert errors
    assert client.get("A") == "1"
    client.close()


def test_refresh_as_the_first_call_starts_the_background_refresh():
    server = Server()
    client = make(server, refresh_interval_seconds=1)
    client.refresh()
    calls = server.export_calls
    deadline = time.monotonic() + 3.5
    while time.monotonic() < deadline and server.export_calls <= calls:
        time.sleep(0.05)
    assert server.export_calls > calls
    client.close()


def test_on_change_is_not_fired_for_the_first_snapshot():
    server = Server()
    client = make(server)
    seen = []
    client.on_change(lambda new, old, key: seen.append(key))
    client.get("A")
    time.sleep(0.1)
    assert seen == []
    server.values = {"A": "2"}
    client.refresh()
    assert seen == ["A"]
    client.close()


def test_lease_keeps_renewing_after_a_transient_503():
    server = Server()
    client = make(server)
    server.renew_failures = 1
    lease = client.lease("DB")
    first = lease.expires_at
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline and not (server.renews >= 2 and lease.expires_at > first):
        time.sleep(0.05)
    assert server.renews >= 2 and lease.expires_at > first
    client.close()


def test_async_lease_keeps_renewing_after_a_transient_503():
    async def run():
        server = Server()
        client = AsyncVaultic(
            server_url="http://vaultic.test", workspace="acme", project="api", environment="prod",
            auth=service_token("sht_x"),
            http_client=httpx.AsyncClient(transport=httpx.MockTransport(server.handler)),
        )
        server.renew_failures = 1
        lease = await client.lease("DB")
        for _ in range(120):
            if server.renews >= 2:
                break
            await asyncio.sleep(0.05)
        assert server.renews >= 2
        await client.close()

    asyncio.run(run())


def test_non_json_exchange_response_is_an_authentication_error():
    def handler(req: httpx.Request):
        return httpx.Response(502, content=b"<html>Bad gateway</html>", headers={"content-type": "text/html"})

    http = httpx.Client(transport=httpx.MockTransport(handler))
    auth = workload_identity("gha", oidc_token=lambda aud: "oidc")
    with pytest.raises(AuthenticationError):
        auth.get_token(AuthContext("http://x", "acme", http))
