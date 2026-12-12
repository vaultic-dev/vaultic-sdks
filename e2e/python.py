# Real-server end-to-end driver, run by Vaultic's packages/server/test/sdk-e2e.test.ts.
# Line protocol on stdout/stdin: READY, <stdin CHANGED>, OK, PUSH_READY, PUSH_OK, LEASE_OK <id>, LEASE_REVOKED, WL_OK.
import os, sys, time
from vaultic import Vaultic, service_token, workload_identity
e = os.environ
base = dict(server_url=e["URL"], workspace=e["WS"], project=e["PROJECT"], environment=e["ENVN"])
def until(fn, secs=10):
    end = time.time() + secs
    while time.time() < end:
        if fn(): return
        time.sleep(0.05)
    raise TimeoutError()

v = Vaultic(**base, auth=service_token(e["TOKEN"]), consumer={"identifier": "e2e/python"})
assert v.get("A") == "v1"
assert v.refresh() is False
print("READY", flush=True)
for line in sys.stdin:
    if line.strip() == "CHANGED": break
assert v.refresh() is True
assert v.get("A") == "v2"
v.close()
print("OK", flush=True)

p = Vaultic(**base, auth=service_token(e["TOKEN"]), push=True, refresh_interval_seconds=3600)
assert p.get("A") == "v2"
print("PUSH_READY", flush=True)
until(lambda: p.get("A") == "v3")
p.close()
print("PUSH_OK", flush=True)

l = Vaultic(**base, auth=service_token(e["TOKEN"]))
lease = l.lease(e["LEASE_KEY"], ttl="10m")
assert lease.value and isinstance(lease.value, dict)
print("LEASE_OK " + lease.lease_id, flush=True)
lease.revoke(); l.close()
print("LEASE_REVOKED", flush=True)

w = Vaultic(**base, auth=workload_identity(e["PROVIDER"]))
assert w.get("A") == "v3"
w.close()
print("WL_OK", flush=True)
