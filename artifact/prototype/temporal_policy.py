"""Monotonically tightening batch approvals for trace-only tool calls.

A trusted user action may open a fixed, non-renewing window over an explicitly
enumerated set of requests.  Medium-risk requests may run during ``burst``;
only low-risk requests remain automatic during ``cooling``; after expiry every
request needs a fresh approval.  Dispatch frequency never moves a deadline.

Temporal approval state is deliberately process-local in this prototype.  A
restart therefore loses the batch approval and fails closed, while each tool
attempt still uses the crash-conservative SQLite adapter.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
import math
import threading
import time
import uuid

from .persistent_adapter import CrashPoint, PersistentDecision
from .trace_adapter import ToolCallEnvelope, TraceOnlyGateway


class RiskClass(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3


class TemporalPhase(StrEnum):
    BURST = "burst"
    COOLING = "cooling"
    EXPIRED = "expired"


@dataclass(frozen=True)
class TemporalPolicy:
    """A fixed-window policy whose automatic authority only decreases."""

    burst_seconds: float
    expires_seconds: float
    max_uses: int
    burst_max_risk: RiskClass = RiskClass.MEDIUM
    cooling_max_risk: RiskClass = RiskClass.LOW

    def __post_init__(self) -> None:
        if not isinstance(self.burst_max_risk, RiskClass):
            raise TypeError("burst_max_risk must be a RiskClass")
        if not isinstance(self.cooling_max_risk, RiskClass):
            raise TypeError("cooling_max_risk must be a RiskClass")
        if not math.isfinite(self.burst_seconds) or self.burst_seconds <= 0:
            raise ValueError("burst_seconds must be finite and positive")
        if (
            not math.isfinite(self.expires_seconds)
            or self.expires_seconds <= self.burst_seconds
        ):
            raise ValueError("expires_seconds must exceed burst_seconds")
        if self.max_uses <= 0:
            raise ValueError("max_uses must be positive")
        if self.cooling_max_risk > self.burst_max_risk:
            raise ValueError("cooling authority cannot exceed burst authority")

    def phase_at(self, age_seconds: float) -> TemporalPhase:
        if not math.isfinite(age_seconds) or age_seconds < 0:
            raise ValueError("approval age must be finite and nonnegative")
        if age_seconds < self.burst_seconds:
            return TemporalPhase.BURST
        if age_seconds < self.expires_seconds:
            return TemporalPhase.COOLING
        return TemporalPhase.EXPIRED

    def risk_limit(self, phase: TemporalPhase) -> RiskClass | None:
        if phase is TemporalPhase.BURST:
            return self.burst_max_risk
        if phase is TemporalPhase.COOLING:
            return self.cooling_max_risk
        return None


@dataclass(frozen=True)
class TemporalAction:
    envelope: ToolCallEnvelope
    risk: RiskClass


@dataclass(frozen=True)
class TemporalDecision:
    allowed: bool
    reason: str
    phase: TemporalPhase | None
    remaining_uses: int
    persistent: PersistentDecision | None = None


@dataclass(frozen=True)
class TemporalSnapshot:
    approval_id: str
    phase: TemporalPhase | None
    remaining_uses: int
    approved_actions: int
    used_actions: int
    invalidated: bool


@dataclass
class _TemporalApprovalState:
    policy: TemporalPolicy
    issued_at: float
    last_observed_at: float
    action_risks: dict[str, RiskClass]
    remaining_uses: int
    used_digests: set[str] = field(default_factory=set)
    invalidated: bool = False


@dataclass
class TemporalBatchGateway:
    """Add a trusted, non-renewing batch-approval layer to a dry-run gateway."""

    gateway: TraceOnlyGateway
    clock: Callable[[], float] = time.monotonic
    _approvals: dict[str, _TemporalApprovalState] = field(
        default_factory=dict,
        init=False,
        repr=False,
    )
    _lock: threading.Lock = field(
        default_factory=threading.Lock,
        init=False,
        repr=False,
    )

    def approve_batch(
        self,
        actions: Iterable[TemporalAction],
        policy: TemporalPolicy,
    ) -> str:
        """Record one trusted user approval over a finite action set."""

        action_list = list(actions)
        if not action_list:
            raise ValueError("a temporal approval needs at least one action")
        if policy.max_uses > len(action_list):
            raise ValueError("max_uses cannot exceed approved action count")

        scopes = {
            (action.envelope.task_id, action.envelope.session_id)
            for action in action_list
        }
        if len(scopes) != 1:
            raise ValueError("one temporal approval cannot cross task/session scope")

        action_risks: dict[str, RiskClass] = {}
        for action in action_list:
            if not isinstance(action.risk, RiskClass):
                raise TypeError("temporal action risk must be a RiskClass")
            digest = action.envelope.to_request().digest
            if digest in action_risks:
                raise ValueError("approved actions must have distinct digests")
            action_risks[digest] = action.risk

        observed = float(self.clock())
        if not math.isfinite(observed):
            raise RuntimeError("clock returned a non-finite value")
        approval_id = uuid.uuid4().hex
        state = _TemporalApprovalState(
            policy=policy,
            issued_at=observed,
            last_observed_at=observed,
            action_risks=action_risks,
            remaining_uses=policy.max_uses,
        )
        with self._lock:
            self._approvals[approval_id] = state
        return approval_id

    def dispatch(
        self,
        approval_id: str,
        envelope: ToolCallEnvelope,
        *,
        crash_at: CrashPoint | None = None,
    ) -> TemporalDecision:
        request = envelope.to_request()
        digest = request.digest
        with self._lock:
            state = self._approvals.get(approval_id)
            if state is None:
                return TemporalDecision(
                    False,
                    "unknown-temporal-approval",
                    None,
                    0,
                )
            phase, time_error = self._observe_phase(state)
            if time_error is not None:
                return TemporalDecision(
                    False,
                    time_error,
                    phase,
                    state.remaining_uses,
                )
            if phase is None:
                raise RuntimeError("validated temporal phase unexpectedly absent")
            if phase is TemporalPhase.EXPIRED:
                return TemporalDecision(
                    False,
                    "fresh-approval-required",
                    phase,
                    state.remaining_uses,
                )
            risk = state.action_risks.get(digest)
            if risk is None:
                return TemporalDecision(
                    False,
                    "action-not-approved",
                    phase,
                    state.remaining_uses,
                )
            if digest in state.used_digests:
                return TemporalDecision(
                    False,
                    "action-already-used",
                    phase,
                    state.remaining_uses,
                )
            risk_limit = state.policy.risk_limit(phase)
            if risk_limit is None:
                raise RuntimeError("non-expired phase lacks a risk limit")
            if risk > risk_limit:
                return TemporalDecision(
                    False,
                    "confirmation-required",
                    phase,
                    state.remaining_uses,
                )
            if state.remaining_uses == 0:
                return TemporalDecision(
                    False,
                    "temporal-budget-exhausted",
                    phase,
                    0,
                )

            # This is the temporal linearization point.  Budget is consumed
            # before durable issue and is never refunded on a later failure.
            state.remaining_uses -= 1
            state.used_digests.add(digest)
            remaining = state.remaining_uses

        token = self.gateway.issue(envelope, max_uses=1)
        persistent = self.gateway.dispatch(
            token,
            envelope,
            crash_at=crash_at,
        )
        return TemporalDecision(
            persistent.allowed,
            persistent.reason,
            phase,
            remaining,
            persistent,
        )

    def snapshot(self, approval_id: str) -> TemporalSnapshot:
        with self._lock:
            state = self._approvals.get(approval_id)
            if state is None:
                raise KeyError(approval_id)
            phase, _ = self._observe_phase(state)
            return TemporalSnapshot(
                approval_id=approval_id,
                phase=phase,
                remaining_uses=state.remaining_uses,
                approved_actions=len(state.action_risks),
                used_actions=len(state.used_digests),
                invalidated=state.invalidated,
            )

    def _observe_phase(
        self,
        state: _TemporalApprovalState,
    ) -> tuple[TemporalPhase | None, str | None]:
        if state.invalidated:
            return None, "temporal-approval-invalidated"
        observed = float(self.clock())
        if not math.isfinite(observed):
            state.invalidated = True
            return None, "clock-invalid"
        if observed < state.last_observed_at:
            state.invalidated = True
            return None, "clock-regressed"
        state.last_observed_at = observed
        age = observed - state.issued_at
        return state.policy.phase_at(age), None
