"""A deliberately small executable model of the VeriGate monitor.

This is a semantic prototype, not production security code.  It makes the
authorization lifecycle explicit so that tests and the later formal model have
one concrete behavior to discuss.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import threading
import time
import uuid
from typing import Any


class GrantState(str, Enum):
    ACTIVE = "active"
    CONSUMED = "consumed"
    REVOKED = "revoked"


def canonical_digest(tool: str, arguments: dict[str, Any]) -> str:
    """Hash a tool call after deterministic JSON normalization."""

    payload = json.dumps(
        {"tool": tool, "arguments": arguments},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class Request:
    task_id: str
    session_id: str
    tool: str
    arguments: dict[str, Any]

    @property
    def digest(self) -> str:
        return canonical_digest(self.tool, self.arguments)


@dataclass
class Grant:
    token: str
    task_id: str
    session_id: str
    action_digest: str
    epoch: int
    expires_at: float
    max_uses: int = 1
    uses: int = 0
    state: GrantState = GrantState.ACTIVE


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    token: str | None = None


@dataclass
class Monitor:
    """In-memory reference monitor with a linearized consume operation."""

    grants: dict[str, Grant] = field(default_factory=dict)
    task_epochs: dict[tuple[str, str], int] = field(default_factory=dict)
    active_tasks: set[tuple[str, str]] = field(default_factory=set)
    audit: list[dict[str, Any]] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def start_task(self, task_id: str, session_id: str) -> int:
        with self._lock:
            key = (task_id, session_id)
            epoch = self.task_epochs.get(key, 0) + 1
            self.task_epochs[key] = epoch
            self.active_tasks.add(key)
            return epoch

    def end_task(self, task_id: str, session_id: str) -> None:
        with self._lock:
            key = (task_id, session_id)
            self.active_tasks.discard(key)
            self.task_epochs[key] = self.task_epochs.get(key, 0) + 1
            for grant in self.grants.values():
                if (
                    grant.task_id == task_id
                    and grant.session_id == session_id
                    and grant.state == GrantState.ACTIVE
                ):
                    grant.state = GrantState.REVOKED

    def issue(self, request: Request, ttl_seconds: float = 60.0) -> Grant:
        with self._lock:
            key = (request.task_id, request.session_id)
            if key not in self.active_tasks:
                raise ValueError("task is not active")
            grant = Grant(
                token=uuid.uuid4().hex,
                task_id=request.task_id,
                session_id=request.session_id,
                action_digest=request.digest,
                epoch=self.task_epochs[key],
                expires_at=time.monotonic() + ttl_seconds,
            )
            self.grants[grant.token] = grant
            return grant

    def revoke(self, token: str) -> None:
        with self._lock:
            grant = self.grants[token]
            if grant.state == GrantState.ACTIVE:
                grant.state = GrantState.REVOKED

    def authorize(self, token: str, request: Request) -> Decision:
        """Atomically validate and consume one authorization use.

        The method authorizes an attempt; it does not claim the external tool's
        side effect happened exactly once.  Production integration needs an
        idempotency key or transaction protocol for that stronger property.
        """

        with self._lock:
            grant = self.grants.get(token)
            if grant is None:
                return Decision(False, "unknown-token")
            key = (request.task_id, request.session_id)
            if key not in self.active_tasks:
                return Decision(False, "inactive-task", token)
            if grant.state != GrantState.ACTIVE:
                return Decision(False, grant.state.value, token)
            if time.monotonic() >= grant.expires_at:
                grant.state = GrantState.REVOKED
                return Decision(False, "expired", token)
            if grant.epoch != self.task_epochs.get(key):
                return Decision(False, "stale-epoch", token)
            if (grant.task_id, grant.session_id) != key:
                return Decision(False, "scope-mismatch", token)
            if grant.action_digest != request.digest:
                return Decision(False, "action-mismatch", token)
            if grant.uses >= grant.max_uses:
                grant.state = GrantState.CONSUMED
                return Decision(False, "consumed", token)

            grant.uses += 1
            if grant.uses == grant.max_uses:
                grant.state = GrantState.CONSUMED
            self.audit.append(
                {
                    "token": token,
                    "task_id": request.task_id,
                    "session_id": request.session_id,
                    "action_digest": request.digest,
                    "result": "authorized",
                }
            )
            return Decision(True, "authorized", token)

