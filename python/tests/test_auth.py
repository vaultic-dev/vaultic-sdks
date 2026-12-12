import json
import time

import httpx

from vaultic import workload_identity
from vaultic.auth import AuthContext, refresh_at


def test_refresh_at_uses_larger_of_60s_or_20_percent():
    assert refresh_at(0, 900) == 900 - 180
    assert refresh_at(0, 100) == 100 - 60


def test_exchange_once_and_reuse():
    calls = []

    def handler(req: httpx.Request):
        calls.append(json.loads(req.content))
        exp = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() + 900))
        return httpx.Response(200, json={"token": "wl-1", "expiresAt": exp})

    http = httpx.Client(transport=httpx.MockTransport(handler))
    auth = workload_identity("gha", oidc_token=lambda aud: "oidc")
    ctx = AuthContext("http://x", "acme", http)
    assert auth.get_token(ctx) == "wl-1"
    assert auth.get_token(ctx) == "wl-1"
    assert len(calls) == 1 and calls[0] == {"workspace": "acme", "provider": "gha", "token": "oidc"}
    auth.get_token(ctx, force=True)
    assert len(calls) == 2
