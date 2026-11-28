"""Executable lifecycle model for budgeted VeriGate approvals.

This module mirrors ``formal/BudgetedLifecycle.tla`` closely enough to serve as
an implementation-side regression oracle.  It is deliberately in-memory and
is not production security code.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
import threading
import time
from typing import Iterator
import uuid

from .lifecycle_kernel import (
    LifecycleSnapshot,
    apply_snapshot_action,
    initial_snapshot,
)
from .verigate import Request


class AttemptState(str, Enum):
    RESERVED = "reserved"
    EFFECTED = "effected"
    UNKNOWN = "unknown"
    COMMITTED = "committed"
    ABANDONED = "abandoned"


@dataclass(frozen=True)
class LifecycleEvent:
    """One accepted transition in a grant's abstract lifecycle trace."""

    sequence: int
    action: str
    after: LifecycleSnapshot
    permit_id: str | None = None


@dataclass
class BudgetGrant:
    token: str
    task_id: str
    session_id: str
    action_digest: str
    epoch: int
    expires_at: float
    permits: frozenset[str]
    available: set[str]
    committed: set[str] = field(default_factory=set)
    retired: set[str] = field(default_factory=set)
    events: list[LifecycleEvent] = field(default_factory=list)
    revoked: bool = False


@dataclass
class Attempt:
    attempt_id: str
    token: str
    permit_id: str
    request: Request
    state: AttemptState = AttemptState.RESERVED


@dataclass(frozen=True)
class LifecycleDecision:
    allowed: bool
    reason: str
    attempt_id: str | None = None
    permit_id: str | None = None


class LifecycleInvariantError(AssertionError):
    """Raised when the concrete lifecycle diverges from its safety model.

    This is an explicit runtime check rather than a Python ``assert`` so that
    optimization mode cannot silently remove the reference monitor's
    invariant and refinement instrumentation.
    """


def _require_lifecycle(condition: bool, message: str) -> None:
    if not condition:
        raise LifecycleInvariantError(message)


@dataclass
class LifecycleMonitor:
    """Reference monitor with atomic permit reservation and crash quarantine."""

    grants: dict[str, BudgetGrant] = field(default_factory=dict)
    attempts: dict[str, Attempt] = field(default_factory=dict)
    task_epochs: dict[tuple[str, str], int] = field(default_factory=dict)
    active_tasks: set[tuple[str, str]] = field(default_factory=set)
    effects: list[dict[str, str]] = field(default_factory=list)
    audit: list[dict[str, str]] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def start_task(self, task_id: str, session_id: str) -> int:
        with self._lock:
            key = (task_id, session_id)
            for grant in self.grants.values():
                if (grant.task_id, grant.session_id) == key:
                    with self._method_refinement_locked(grant):
                        if not grant.revoked:
                            grant.revoked = True
                            self._append_event_locked(grant, "revoke")
            epoch = self.task_epochs.get(key, 0) + 1
            self.task_epochs[key] = epoch
            self.active_tasks.add(key)
            self._assert_invariants_locked()
            return epoch

    def end_task(self, task_id: str, session_id: str) -> None:
        """Prevent new reservations; already-reserved attempts retain ownership."""

        with self._lock:
            key = (task_id, session_id)
            self.active_tasks.discard(key)
            self.task_epochs[key] = self.task_epochs.get(key, 0) + 1
            for grant in self.grants.values():
                if (grant.task_id, grant.session_id) == key:
                    with self._method_refinement_locked(grant):
                        if not grant.revoked:
                            grant.revoked = True
                            self._append_event_locked(grant, "revoke")
            self._assert_invariants_locked()

    def issue(
        self,
        request: Request,
        *,
        max_uses: int,
        ttl_seconds: float = 60.0,
    ) -> BudgetGrant:
        if max_uses <= 0:
            raise ValueError("max_uses must be positive")
        with self._lock:
            key = (request.task_id, request.session_id)
            if key not in self.active_tasks:
                raise ValueError("task is not active")
            token = uuid.uuid4().hex
            permits = frozenset(f"{token}:{index}" for index in range(max_uses))
            grant = BudgetGrant(
                token=token,
                task_id=request.task_id,
                session_id=request.session_id,
                action_digest=request.digest,
                epoch=self.task_epochs[key],
                expires_at=time.monotonic() + ttl_seconds,
                permits=permits,
                available=set(permits),
            )
            self.grants[token] = grant
            self._assert_invariants_locked()
            return grant

    def revoke(self, token: str) -> None:
        with self._lock:
            grant = self.grants[token]
            with self._method_refinement_locked(grant):
                if not grant.revoked:
                    grant.revoked = True
                    self._append_event_locked(grant, "revoke")
                self._assert_invariants_locked()

    def reserve(self, token: str, request: Request) -> LifecycleDecision:
        """Atomically claim one concrete permit from the grant budget."""

        with self._lock:
            grant = self.grants.get(token)
            if grant is None:
                return LifecycleDecision(False, "unknown-token")
            with self._method_refinement_locked(grant):
                key = (request.task_id, request.session_id)
                if key not in self.active_tasks:
                    return LifecycleDecision(False, "inactive-task")
                if grant.revoked:
                    return LifecycleDecision(False, "revoked")
                if time.monotonic() >= grant.expires_at:
                    grant.revoked = True
                    self._append_event_locked(grant, "revoke")
                    self._assert_invariants_locked()
                    return LifecycleDecision(False, "expired")
                if grant.epoch != self.task_epochs.get(key):
                    return LifecycleDecision(False, "stale-epoch")
                if (grant.task_id, grant.session_id) != key:
                    return LifecycleDecision(False, "scope-mismatch")
                if grant.action_digest != request.digest:
                    return LifecycleDecision(False, "action-mismatch")
                if not grant.available:
                    return LifecycleDecision(False, "budget-exhausted")

                permit_id = min(grant.available)
                grant.available.remove(permit_id)
                attempt_id = uuid.uuid4().hex
                self.attempts[attempt_id] = Attempt(
                    attempt_id=attempt_id,
                    token=token,
                    permit_id=permit_id,
                    request=request,
                )
                self._append_event_locked(grant, "reserve", permit_id)
                self._assert_invariants_locked()
                return LifecycleDecision(
                    True,
                    "reserved",
                    attempt_id=attempt_id,
                    permit_id=permit_id,
                )

    def mark_effected(self, attempt_id: str) -> LifecycleDecision:
        """Record that the adapter crossed the external-effect boundary."""

        with self._lock:
            attempt = self.attempts[attempt_id]
            grant = self.grants[attempt.token]
            with self._method_refinement_locked(grant):
                if attempt.state != AttemptState.RESERVED:
                    return self._attempt_denial(attempt, attempt.state.value)
                if any(
                    record["permit_id"] == attempt.permit_id
                    for record in self.effects
                ):
                    return self._attempt_denial(
                        attempt,
                        "permit-already-effected",
                    )
                attempt.state = AttemptState.EFFECTED
                self.effects.append(self._record(attempt))
                self._append_event_locked(
                    grant,
                    "execute",
                    attempt.permit_id,
                )
                self._assert_invariants_locked()
                return self._attempt_success(attempt, "effected")

    def commit(self, attempt_id: str) -> LifecycleDecision:
        with self._lock:
            attempt = self.attempts[attempt_id]
            grant = self.grants[attempt.token]
            with self._method_refinement_locked(grant):
                if attempt.state != AttemptState.EFFECTED:
                    return self._attempt_denial(attempt, attempt.state.value)
                attempt.state = AttemptState.COMMITTED
                grant.committed.add(attempt.permit_id)
                self.audit.append(self._record(attempt))
                self._append_event_locked(grant, "commit", attempt.permit_id)
                self._assert_invariants_locked()
                return self._attempt_success(attempt, "committed")

    def abort_before_effect(self, attempt_id: str) -> LifecycleDecision:
        with self._lock:
            attempt = self.attempts[attempt_id]
            grant = self.grants[attempt.token]
            with self._method_refinement_locked(grant):
                if attempt.state != AttemptState.RESERVED:
                    return self._attempt_denial(attempt, attempt.state.value)
                key = (grant.task_id, grant.session_id)
                attempt.state = AttemptState.ABANDONED
                if (
                    not grant.revoked
                    and key in self.active_tasks
                    and grant.epoch == self.task_epochs.get(key)
                ):
                    grant.available.add(attempt.permit_id)
                    reason = "aborted-permit-returned"
                else:
                    grant.retired.add(attempt.permit_id)
                    reason = "aborted-permit-retired"
                self._append_event_locked(grant, "abort", attempt.permit_id)
                self._assert_invariants_locked()
                return self._attempt_success(attempt, reason)

    def crash_after_effect(self, attempt_id: str) -> LifecycleDecision:
        with self._lock:
            attempt = self.attempts[attempt_id]
            grant = self.grants[attempt.token]
            with self._method_refinement_locked(grant):
                if attempt.state != AttemptState.EFFECTED:
                    return self._attempt_denial(attempt, attempt.state.value)
                attempt.state = AttemptState.UNKNOWN
                self._append_event_locked(
                    grant,
                    "crash",
                    attempt.permit_id,
                )
                self._assert_invariants_locked()
                return self._attempt_success(attempt, "outcome-unknown")

    def retry_unknown(self, attempt_id: str) -> LifecycleDecision:
        """Fail closed: an unknown external result never restores a permit."""

        with self._lock:
            attempt = self.attempts[attempt_id]
            grant = self.grants[attempt.token]
            with self._method_refinement_locked(grant):
                if attempt.state != AttemptState.UNKNOWN:
                    return self._attempt_denial(attempt, attempt.state.value)
                return self._attempt_denial(attempt, "outcome-unknown")

    def resolve_unknown(
        self,
        attempt_id: str,
        *,
        committed: bool,
    ) -> LifecycleDecision:
        """Resolve by external evidence; a failed outcome retires the permit."""

        with self._lock:
            attempt = self.attempts[attempt_id]
            grant = self.grants[attempt.token]
            with self._method_refinement_locked(grant):
                if attempt.state != AttemptState.UNKNOWN:
                    return self._attempt_denial(attempt, attempt.state.value)
                if committed:
                    attempt.state = AttemptState.COMMITTED
                    grant.committed.add(attempt.permit_id)
                    self.audit.append(self._record(attempt))
                    reason = "resolved-committed"
                    action = "resolve_committed"
                else:
                    attempt.state = AttemptState.ABANDONED
                    grant.retired.add(attempt.permit_id)
                    reason = "resolved-failed-permit-retired"
                    action = "resolve_failed"
                self._append_event_locked(grant, action, attempt.permit_id)
                self._assert_invariants_locked()
                return self._attempt_success(attempt, reason)

    def export_trace(self, token: str) -> dict[str, object]:
        """Return a stable, serializable trace for Lean replay."""

        with self._lock:
            grant = self.grants[token]
            permit_ids = sorted(grant.permits)
            permit_indices = {
                permit_id: index for index, permit_id in enumerate(permit_ids)
            }
            actions: list[dict[str, object]] = []
            for event in grant.events:
                action: dict[str, object] = {
                    "sequence": event.sequence,
                    "action": event.action,
                }
                if event.permit_id is not None:
                    action["permit_index"] = permit_indices[event.permit_id]
                action["after"] = {
                    "phases": list(event.after.phases),
                    "effects": list(reversed(event.after.effects)),
                    "audit": list(reversed(event.after.audit)),
                    "revoked": event.after.revoked,
                }
                actions.append(action)

            return {
                "schema": "verigate.lifecycle-trace.v2",
                "permit_count": len(permit_ids),
                "actions": actions,
                "effect_count": sum(
                    record["token"] == token for record in self.effects
                ),
                "audit_count": sum(
                    record["token"] == token for record in self.audit
                ),
                "revoked": grant.revoked,
            }

    def snapshot(self, token: str) -> LifecycleSnapshot:
        """Return the current locked abstract projection of one grant."""

        with self._lock:
            return self._snapshot_grant_locked(self.grants[token])

    def check_invariants(self) -> bool:
        with self._lock:
            self._assert_invariants_locked()
            return True

    def _assert_invariants_locked(self) -> None:
        active_states = {
            AttemptState.RESERVED,
            AttemptState.EFFECTED,
            AttemptState.UNKNOWN,
        }
        for token, grant in self.grants.items():
            held = {
                attempt.permit_id
                for attempt in self.attempts.values()
                if attempt.token == token and attempt.state in active_states
            }
            partitions = (grant.available, held, grant.committed, grant.retired)
            for index, left in enumerate(partitions):
                for right in partitions[index + 1 :]:
                    _require_lifecycle(
                        left.isdisjoint(right),
                        "permit lifecycle partitions overlap",
                    )
            _require_lifecycle(
                set().union(*partitions) == set(grant.permits),
                "permit lifecycle partitions are incomplete",
            )

            effect_permits = [
                record["permit_id"]
                for record in self.effects
                if record["token"] == token
            ]
            _require_lifecycle(
                len(effect_permits) == len(set(effect_permits)),
                "effect log contains a duplicate permit",
            )
            _require_lifecycle(
                set(effect_permits) <= set(grant.permits),
                "effect log contains an unknown permit",
            )
            _require_lifecycle(
                len(effect_permits) <= len(grant.permits),
                "effect count exceeds the permit budget",
            )
            _require_lifecycle(
                grant.committed <= set(effect_permits),
                "a committed permit has no recorded effect",
            )

            audit_permits = [
                record["permit_id"]
                for record in self.audit
                if record["token"] == token
            ]
            _require_lifecycle(
                len(audit_permits) == len(set(audit_permits)),
                "audit log contains a duplicate permit",
            )
            _require_lifecycle(
                set(audit_permits) == grant.committed,
                "audit log and committed permits disagree",
            )

            _require_lifecycle(
                [event.sequence for event in grant.events]
                == list(range(len(grant.events))),
                "lifecycle event sequence is not contiguous",
            )
            _require_lifecycle(
                all(
                    event.permit_id is None
                    or event.permit_id in grant.permits
                    for event in grant.events
                ),
                "lifecycle event references an unknown permit",
            )
            if grant.events:
                _require_lifecycle(
                    grant.events[-1].after == self._snapshot_grant_locked(grant),
                    "latest lifecycle event does not match concrete state",
                )

    def _append_event_locked(
        self,
        grant: BudgetGrant,
        action: str,
        permit_id: str | None = None,
    ) -> None:
        before = (
            grant.events[-1].after
            if grant.events
            else initial_snapshot(len(grant.permits))
        )
        permit_index = (
            None
            if permit_id is None
            else sorted(grant.permits).index(permit_id)
        )
        expected = apply_snapshot_action(before, action, permit_index)
        actual = self._snapshot_grant_locked(grant)
        if expected is None:
            raise LifecycleInvariantError(
                "concrete monitor accepted an abstract denial"
            )
        _require_lifecycle(
            expected == actual,
            "concrete transition diverged from abstract kernel",
        )
        grant.events.append(
            LifecycleEvent(
                sequence=len(grant.events),
                action=action,
                permit_id=permit_id,
                after=actual,
            )
        )

    @contextmanager
    def _method_refinement_locked(
        self,
        grant: BudgetGrant,
    ) -> Iterator[None]:
        """Check one locked method call as an abstract action sequence.

        A rejected method must stutter.  A method that emits events must end
        in exactly the state obtained by replaying those events from its
        entry projection.  The caller already holds ``self._lock``.
        """

        before = self._snapshot_grant_locked(grant)
        first_new_event = len(grant.events)
        try:
            yield
        finally:
            expected = before
            permit_ids = sorted(grant.permits)
            for event in grant.events[first_new_event:]:
                permit_index = (
                    None
                    if event.permit_id is None
                    else permit_ids.index(event.permit_id)
                )
                next_state = apply_snapshot_action(
                    expected,
                    event.action,
                    permit_index,
                )
                if next_state is None:
                    raise LifecycleInvariantError(
                        "method emitted an abstractly rejected event"
                    )
                _require_lifecycle(
                    next_state == event.after,
                    "method event snapshot diverged from abstract replay",
                )
                expected = next_state
            _require_lifecycle(
                expected == self._snapshot_grant_locked(grant),
                "method changed abstract state without matching events",
            )

    def _snapshot_grant_locked(
        self,
        grant: BudgetGrant,
    ) -> LifecycleSnapshot:
        permit_indices = {
            permit_id: index
            for index, permit_id in enumerate(sorted(grant.permits))
        }
        active_states = {
            AttemptState.RESERVED,
            AttemptState.EFFECTED,
            AttemptState.UNKNOWN,
        }
        active_attempts = {
            attempt.permit_id: attempt.state.value
            for attempt in self.attempts.values()
            if attempt.token == grant.token
            and attempt.state in active_states
        }
        phases: list[str] = []
        for permit_id in sorted(grant.permits):
            if permit_id in grant.available:
                phase = "available"
            elif permit_id in grant.committed:
                phase = "committed"
            elif permit_id in grant.retired:
                phase = "retired"
            else:
                phase = active_attempts[permit_id]
            phases.append(phase)

        return LifecycleSnapshot(
            phases=tuple(phases),
            effects=tuple(
                permit_indices[record["permit_id"]]
                for record in self.effects
                if record["token"] == grant.token
            ),
            audit=tuple(
                permit_indices[record["permit_id"]]
                for record in self.audit
                if record["token"] == grant.token
            ),
            revoked=grant.revoked,
        )

    @staticmethod
    def _record(attempt: Attempt) -> dict[str, str]:
        return {
            "token": attempt.token,
            "attempt_id": attempt.attempt_id,
            "permit_id": attempt.permit_id,
            "task_id": attempt.request.task_id,
            "session_id": attempt.request.session_id,
            "action_digest": attempt.request.digest,
        }

    @staticmethod
    def _attempt_success(attempt: Attempt, reason: str) -> LifecycleDecision:
        return LifecycleDecision(
            True,
            reason,
            attempt_id=attempt.attempt_id,
            permit_id=attempt.permit_id,
        )

    @staticmethod
    def _attempt_denial(attempt: Attempt, reason: str) -> LifecycleDecision:
        return LifecycleDecision(
            False,
            reason,
            attempt_id=attempt.attempt_id,
            permit_id=attempt.permit_id,
        )
