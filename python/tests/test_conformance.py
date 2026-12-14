"""Runs the shared SDK conformance scenarios against both the sync and async clients."""
import asyncio
import inspect
import json
import os
import subprocess
import time
from pathlib import Path

import httpx
import pytest

import vaultic
from vaultic import AsyncVaultic, Vaultic, service_token

CONF = Path(os.environ.get("VAULTIC_CONFORMANCE_DIR", Path(__file__).resolve().parents[2] / "conformance"))
SPEC = json.loads((CONF / "scenarios.json").read_text())
ERRORS = {"NotFound": vaultic.NotFoundError, "Gone": vaultic.GoneError, "Forbidden": vaultic.ForbiddenError}


@pytest.fixture(scope="module")
def base():
    proc = subprocess.Popen(["node", str(CONF / "mock-server.mjs")], stdout=subprocess.PIPE, text=True)
    line = proc.stdout.readline()
    assert line.startswith("LISTENING"), line
    yield f"http://127.0.0.1:{line.split()[1]}"
    proc.kill()


def subset(actual, want):
    if isinstance(want, list):
        return isinstance(actual, list) and len(actual) >= len(want) and all(subset(actual[i], w) for i, w in enumerate(want))
    if isinstance(want, dict):
        return isinstance(actual, dict) and all(subset(actual.get(k), v) for k, v in want.items())
    return actual == want


def wait_until(fn, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if fn():
            return
        time.sleep(0.05)
    assert fn()


def make_kwargs(base, sc):
    c = SPEC["client"]
    return dict(
        server_url=base, workspace=c["workspace"], project=c["project"], environment=c["environment"],
        auth=service_token(c["token"]), refresh_interval_seconds=c["refreshIntervalSeconds"],
        stale_if_error_seconds=c["staleIfErrorSeconds"], push=bool(sc.get("push")),
        consumer=sc.get("consumer"), on_error=lambda e: None,
    )


@pytest.mark.parametrize("sc", SPEC["scenarios"], ids=lambda s: s["name"])
def test_sync(base, sc):
    http = httpx.Client()
    stats = lambda: http.get(f"{base}/__control/stats").json()
    http.post(f"{base}/__control/reset")
    client = Vaultic(**make_kwargs(base, sc))
    closed = False
    try:
        for step in sc["steps"]:
            if "server" in step:
                http.post(f"{base}/__control/set", json=step["server"])
            elif "emit" in step:
                http.post(f"{base}/__control/emit")
            elif "close" in step:
                client.close(); closed = True
            elif "stats" in step:
                assert subset(stats(), step["stats"]), stats()
            elif "waitStats" in step:
                wait_until(lambda: subset(stats(), step["waitStats"]))
            elif "waitGet" in step:
                wait_until(lambda: client.try_get(step["waitGet"]["key"]) == step["waitGet"]["expect"])
            else:
                def call():
                    op = step["op"]
                    if op == "get": return client.get(step["key"])
                    if op == "tryGet": return client.try_get(step["key"])
                    if op == "getAll": return client.get_all()
                    if op == "refresh": return client.refresh()
                    if op == "getPrevious": return client.get_previous(step["key"])
                    if op == "lease": return client.lease(step["key"]).value
                if "error" in step:
                    with pytest.raises(Exception if step["error"] == "Any" else ERRORS[step["error"]]):
                        call()
                else:
                    assert call() == step["expect"]
    finally:
        if not closed:
            client.close()
        http.close()


@pytest.mark.parametrize("sc", SPEC["scenarios"], ids=lambda s: s["name"])
async def test_async(base, sc):
    async with httpx.AsyncClient() as http:
        stats = lambda: http.get(f"{base}/__control/stats")

        async def cur():
            return (await stats()).json()

        async def wait(pred, timeout=5.0):
            end = time.time() + timeout
            while time.time() < end:
                if await pred():
                    return
                await asyncio.sleep(0.05)
            assert await pred()

        await http.post(f"{base}/__control/reset")
        client = AsyncVaultic(**make_kwargs(base, sc))
        closed = False
        try:
            for step in sc["steps"]:
                if "server" in step:
                    await http.post(f"{base}/__control/set", json=step["server"])
                elif "emit" in step:
                    await http.post(f"{base}/__control/emit")
                elif "close" in step:
                    await client.close(); closed = True
                elif "stats" in step:
                    assert subset(await cur(), step["stats"])
                elif "waitStats" in step:
                    async def p(): return subset(await cur(), step["waitStats"])
                    await wait(p)
                elif "waitGet" in step:
                    async def p(): return (await client.try_get(step["waitGet"]["key"])) == step["waitGet"]["expect"]
                    await wait(p)
                else:
                    async def call():
                        op = step["op"]
                        if op == "get": return await client.get(step["key"])
                        if op == "tryGet": return await client.try_get(step["key"])
                        if op == "getAll": return await client.get_all()
                        if op == "refresh": return await client.refresh()
                        if op == "getPrevious": return await client.get_previous(step["key"])
                        if op == "lease": return (await client.lease(step["key"])).value
                    if "error" in step:
                        with pytest.raises(Exception if step["error"] == "Any" else ERRORS[step["error"]]):
                            await call()
                    else:
                        assert await call() == step["expect"]
        finally:
            if not closed:
                await client.close()
