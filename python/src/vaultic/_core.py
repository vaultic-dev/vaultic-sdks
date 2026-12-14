"""Sans-IO pieces shared by the sync and async clients."""
from __future__ import annotations

import os
import random
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import quote

from .errors import VaulticError

DEFAULT_SERVER_URL = "https://vaultic.dev/api"

ChangeHandler = Callable[[Optional[str], Optional[str], str], None]


@dataclass
class Config:
    server_url: str
    workspace: str
    project: str
    environment: str
    refresh_s: float
    stale_s: float
    consumer: Optional[Dict[str, str]]
    push: bool

    def env_path(self, suffix: str) -> str:
        q = lambda s: quote(s, safe="")
        return (
            f"/workspaces/{q(self.workspace)}/projects/{q(self.project)}"
            f"/environments/{q(self.environment)}{suffix}"
        )


def build_config(
    server_url=None, workspace=None, project=None, environment=None,
    refresh_interval_seconds=60, stale_if_error_seconds=3600, consumer=None, push=False,
) -> Config:
    env = os.environ
    workspace = workspace or env.get("VAULTIC_WORKSPACE")
    project = project or env.get("VAULTIC_PROJECT")
    environment = environment or env.get("VAULTIC_ENVIRONMENT")
    if not (workspace and project and environment):
        raise VaulticError(
            "workspace, project and environment are required "
            "(arguments or $VAULTIC_WORKSPACE / $VAULTIC_PROJECT / $VAULTIC_ENVIRONMENT)"
        )
    cons = None
    if consumer:
        cons = {"identifier": consumer["identifier"], "kind": consumer.get("kind", "sdk-python")}
    return Config(
        server_url=(server_url or env.get("VAULTIC_API_URL") or DEFAULT_SERVER_URL).rstrip("/"),
        workspace=workspace, project=project, environment=environment,
        refresh_s=max(1, refresh_interval_seconds), stale_s=max(0, stale_if_error_seconds),
        consumer=cons, push=push,
    )


@dataclass
class Snapshot:
    values: Dict[str, str]
    versions: Dict[str, int]
    secret_ids: Dict[str, str]
    etag: str
    fetched_at: float = field(default_factory=time.monotonic)

    @classmethod
    def from_body(cls, body: dict) -> "Snapshot":
        return cls(body["values"], body.get("versions", {}), body.get("secretIds", {}), body["etag"])


def diff(prev: Optional[Snapshot], nxt: Snapshot) -> List[Tuple[str, Optional[str], Optional[str]]]:
    """(key, next, prev) for every key whose value changed, appeared or vanished."""
    before = prev.values if prev else {}
    out = []
    for key in sorted(set(before) | set(nxt.values)):
        a, b = before.get(key), nxt.values.get(key)
        if a != b:
            out.append((key, b, a))
    return out


def checkpoint_body(cfg: Config, snap: Snapshot) -> dict:
    return {
        "identifier": cfg.consumer["identifier"],
        "kind": cfg.consumer["kind"],
        "refreshIntervalSeconds": int(round(cfg.refresh_s)),
        "secrets": [
            {"secretId": sid, "version": snap.versions.get(k, 0)} for k, sid in snap.secret_ids.items()
        ],
    }


def next_delay(cfg: Config, failures: int) -> float:
    backoff = min(2 ** failures, 32) if failures else 1
    return cfg.refresh_s * backoff * (1 + random.uniform(-0.1, 0.1))


def within_stale_allowance(cfg: Config, snap: Snapshot) -> bool:
    return time.monotonic() - snap.fetched_at <= cfg.refresh_s + cfg.stale_s


def is_transient(err: BaseException) -> bool:
    """Worth retrying: no HTTP status (network), request timeout, rate limit, or a server error."""
    status = getattr(err, "status", None)
    if not isinstance(err, VaulticError) or status is None:
        return True
    return status in (408, 429) or status >= 500


def retry_delay(remaining: float) -> float:
    """How soon to retry a failed lease renewal: 5 s, sooner as the expiry gets close."""
    return min(5.0, max(1.0, remaining / 3))


def sse_frames(buf: str):
    """Split an SSE buffer into (complete frames, remainder)."""
    parts = buf.split("\n\n")
    return parts[:-1], parts[-1]


def is_change_frame(frame: str) -> bool:
    return any(line.strip() == "event: change" for line in frame.splitlines())
