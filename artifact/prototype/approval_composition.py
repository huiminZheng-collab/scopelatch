"""Executable model of OpenClaw-style hook composition and strict approval.

The composition function mirrors the relevant behavior observed in the
compiled OpenClaw 2026.7.1-2 hook runner: the first approval request is sticky,
and parameters become frozen against lower-priority *different* plugins once
that request exists.  The legacy resolution predicate separately records the
runtime's compatibility behavior for ``timeoutBehavior="allow"``.

The strict receipt is the proposed VeriGate boundary.  Only an explicit
``allow-once`` resolution can create it; timeout, cancellation, denial, and
``allow-always`` fail closed.  One digest mismatch retires the receipt, and an
atomic consume permits at most one matching dispatch.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import threading
from typing import Any

from .verigate import canonical_digest


class ApprovalResolution(str, Enum):
    ALLOW_ONCE = "allow-once"
    ALLOW_ALWAYS = "allow-always"
    DENY = "deny"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"


class TimeoutBehavior(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True)
class ApprovalRequest:
    plugin_id: str
    title: str
    description: str
    allowed_decisions: tuple[str, ...] = ("allow-once", "deny")
    timeout_behavior: TimeoutBehavior = TimeoutBehavior.DENY


@dataclass(frozen=True)
class HookResult:
    plugin_id: str
    params: dict[str, Any] | None = None
    block: bool = False
    block_reason: str | None = None
    require_approval: ApprovalRequest | None = None


@dataclass(frozen=True)
class AggregatedHookResult:
    params: dict[str, Any] | None = None
    block: bool = False
    block_reason: str | None = None
    require_approval: ApprovalRequest | None = None


def compose_openclaw_results(
    results: list[HookResult],
) -> AggregatedHookResult:
    """Compose already priority-ordered results like the stable hook runner."""

    accumulated = AggregatedHookResult()
    for result in results:
        if accumulated.block:
            break
        approval_plugin = (
            accumulated.require_approval.plugin_id
            if accumulated.require_approval is not None
            else None
        )
        if approval_plugin is not None and approval_plugin != result.plugin_id:
            params = accumulated.params
        else:
            params = (
                result.params if result.params is not None else accumulated.params
            )
        accumulated = AggregatedHookResult(
            params=params,
            block=accumulated.block or result.block,
            block_reason=(
                result.block_reason
                if result.block_reason is not None
                else accumulated.block_reason
            ),
            require_approval=(
                accumulated.require_approval or result.require_approval
            ),
        )
    return accumulated


def legacy_resolution_allows(
    resolution: ApprovalResolution,
    timeout_behavior: TimeoutBehavior,
) -> bool:
    """Record the stable runtime's approval-resolution compatibility rule."""

    if resolution in (
        ApprovalResolution.ALLOW_ONCE,
        ApprovalResolution.ALLOW_ALWAYS,
    ):
        return True
    return (
        resolution is ApprovalResolution.TIMEOUT
        and timeout_behavior is TimeoutBehavior.ALLOW
    )


class ReceiptPhase(str, Enum):
    READY = "ready"
    CONSUMED = "consumed"
    RETIRED = "retired"


@dataclass
class BoundApprovalReceipt:
    """A digest-bound, linearizable, single-use approval receipt."""

    action_digest: str
    phase: ReceiptPhase = ReceiptPhase.READY
    _lock: threading.Lock = field(
        default_factory=threading.Lock,
        init=False,
        repr=False,
    )

    def consume(self, tool: str, params: dict[str, Any]) -> bool:
        candidate = canonical_digest(tool, params)
        with self._lock:
            if self.phase is not ReceiptPhase.READY:
                return False
            if candidate != self.action_digest:
                self.phase = ReceiptPhase.RETIRED
                return False
            self.phase = ReceiptPhase.CONSUMED
            return True


def issue_strict_receipt(
    tool: str,
    params: dict[str, Any],
    request: ApprovalRequest,
    resolution: ApprovalResolution,
) -> BoundApprovalReceipt | None:
    """Issue only for an explicit one-shot decision with no persistent option."""

    allowed = set(request.allowed_decisions)
    if "allow-once" not in allowed or "allow-always" in allowed:
        return None
    if resolution is not ApprovalResolution.ALLOW_ONCE:
        return None
    return BoundApprovalReceipt(canonical_digest(tool, params))
