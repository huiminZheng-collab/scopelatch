"""Stable confirmation provenance and three-layer authorization budgets.

This module models the boundary *before* a one-shot receipt exists.  A broker
request begins pending.  Exactly one authenticated ``allow-once`` response may
create a stable confirmation event; timeout, denial, cancellation, disconnect,
or malformed input close that request permanently.  Duplicate delivery of the
same authenticated response is idempotent, while conflicting or late replies
cannot create fresh authority.

The resulting event may issue at most ``budget`` token-independent permits.
Each permit then passes through issue, admit, and effect, giving the executable
accounting chain ``N_effect <= N_admit <= N_issue <= budget``.

The model assumes that the caller has already authenticated ``response_id``.
It does not implement an approval UI, signature scheme, actor authentication,
or secure storage.  Its ``issue``, ``admit``, and ``record_effect`` methods are
an actor-agnostic accounting kernel and must not be exposed as a protected host
boundary.  The executable boundary is
``AuthenticatedApprovalAuthority``, which verifies the approval envelope and
a host-attested actor context before delegating to this kernel.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import threading
from typing import Any, Mapping

from .approval_composition import ApprovalResolution


class ConfirmationPhase(str, Enum):
    PENDING = "pending"
    CONFIRMED = "confirmed"
    TERMINAL = "terminal"


class TerminalReason(str, Enum):
    DENY = "deny"
    TIMEOUT = "timeout"
    CANCELLED = "cancelled"
    DISCONNECTED = "disconnected"
    MALFORMED = "malformed"
    UNAUTHENTICATED = "unauthenticated"
    EVIDENCE_REUSED = "evidence-reused"


@dataclass(frozen=True)
class ConfirmationEvent:
    event_id: str
    request_id: str
    response_id: str
    action_digest: str
    budget: int


@dataclass
class ConfirmationRecord:
    request_id: str
    action_digest: str
    budget: int
    phase: ConfirmationPhase = ConfirmationPhase.PENDING
    terminal_reason: TerminalReason | None = None
    event: ConfirmationEvent | None = None
    issued: list[str] = field(default_factory=list)
    admitted: list[str] = field(default_factory=list)
    effects: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class BudgetCounts:
    effects: int
    admitted: int
    issued: int
    budget: int

    @property
    def safe(self) -> bool:
        return self.effects <= self.admitted <= self.issued <= self.budget


def _nonempty(value: str, label: str) -> str:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError(f"{label} must be a nonempty string")
    return value


def _stable_id(*parts: str) -> str:
    encoded = json.dumps(
        parts,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class ConfirmationAuthority:
    """Thread-safe reference monitor for confirmation-origin authority."""

    def __init__(self) -> None:
        self._records: dict[str, ConfirmationRecord] = {}
        self._response_owner: dict[str, str] = {}
        self._lock = threading.RLock()

    def start_request(
        self,
        request_id: str,
        action_digest: str,
        *,
        budget: int = 1,
    ) -> None:
        request_id = _nonempty(request_id, "request_id")
        action_digest = _nonempty(action_digest, "action_digest")
        if isinstance(budget, bool) or not isinstance(budget, int) or budget < 1:
            raise ValueError("budget must be a positive integer")
        with self._lock:
            if request_id in self._records:
                raise ValueError("request identifier cannot be reused")
            self._records[request_id] = ConfirmationRecord(
                request_id=request_id,
                action_digest=action_digest,
                budget=budget,
            )

    def resolve(
        self,
        request_id: str,
        resolution: ApprovalResolution | TerminalReason,
        *,
        response_id: str | None = None,
        authenticated: bool = True,
    ) -> ConfirmationEvent | None:
        """Linearize one broker result and return no authority on ambiguity.

        Re-delivery of the exact winning authenticated response returns the
        same event.  It never creates a second event or refreshes the budget.
        """

        with self._lock:
            record = self._record(request_id)
            if record.phase is ConfirmationPhase.CONFIRMED:
                if (
                    resolution is ApprovalResolution.ALLOW_ONCE
                    and authenticated
                    and response_id is not None
                    and record.event is not None
                    and response_id == record.event.response_id
                ):
                    return record.event
                return None
            if record.phase is ConfirmationPhase.TERMINAL:
                return None

            if resolution is ApprovalResolution.ALLOW_ONCE:
                if not authenticated or response_id is None:
                    self._close(record, TerminalReason.UNAUTHENTICATED)
                    return None
                response_id = _nonempty(response_id, "response_id")
                previous_owner = self._response_owner.get(response_id)
                if previous_owner is not None and previous_owner != request_id:
                    self._close(record, TerminalReason.EVIDENCE_REUSED)
                    return None
                event = ConfirmationEvent(
                    event_id=_stable_id(
                        "confirmation-v1",
                        request_id,
                        response_id,
                        record.action_digest,
                        str(record.budget),
                    ),
                    request_id=request_id,
                    response_id=response_id,
                    action_digest=record.action_digest,
                    budget=record.budget,
                )
                record.phase = ConfirmationPhase.CONFIRMED
                record.event = event
                self._response_owner[response_id] = request_id
                return event

            reason = {
                ApprovalResolution.DENY: TerminalReason.DENY,
                ApprovalResolution.TIMEOUT: TerminalReason.TIMEOUT,
                ApprovalResolution.CANCELLED: TerminalReason.CANCELLED,
                ApprovalResolution.ALLOW_ALWAYS: TerminalReason.MALFORMED,
            }.get(resolution)
            if reason is None and isinstance(resolution, TerminalReason):
                reason = resolution
            if reason is None:
                reason = TerminalReason.MALFORMED
            self._close(record, reason)
            return None

    def issue(
        self,
        request_id: str,
        event_id: str,
        action_digest: str,
    ) -> str | None:
        """Issue one stable permit without exceeding the confirmed budget."""

        with self._lock:
            record = self._record(request_id)
            if (
                record.phase is not ConfirmationPhase.CONFIRMED
                or record.event is None
                or event_id != record.event.event_id
                or action_digest != record.action_digest
                or len(record.issued) >= record.budget
            ):
                return None
            permit = _stable_id(
                "permit-v1",
                record.event.event_id,
                str(len(record.issued)),
            )
            record.issued.append(permit)
            return permit

    def admit(self, request_id: str, permit: str) -> bool:
        with self._lock:
            record = self._record(request_id)
            if permit not in record.issued or permit in record.admitted:
                return False
            record.admitted.append(permit)
            return True

    def record_effect(self, request_id: str, permit: str) -> bool:
        with self._lock:
            record = self._record(request_id)
            if permit not in record.admitted or permit in record.effects:
                return False
            record.effects.append(permit)
            return True

    def counts(self, request_id: str) -> BudgetCounts:
        with self._lock:
            record = self._record(request_id)
            result = BudgetCounts(
                effects=len(record.effects),
                admitted=len(record.admitted),
                issued=len(record.issued),
                budget=record.budget,
            )
            if not result.safe:
                raise AssertionError("authorization accounting invariant violated")
            return result

    def snapshot(self) -> dict[str, Any]:
        """Export all security state needed for conservative restart."""

        with self._lock:
            return {
                "schema": "scopelatch.confirmation-authority.v1",
                "records": [
                    {
                        "request_id": record.request_id,
                        "action_digest": record.action_digest,
                        "budget": record.budget,
                        "phase": record.phase.value,
                        "terminal_reason": (
                            None
                            if record.terminal_reason is None
                            else record.terminal_reason.value
                        ),
                        "event": (
                            None
                            if record.event is None
                            else {
                                "event_id": record.event.event_id,
                                "request_id": record.event.request_id,
                                "response_id": record.event.response_id,
                                "action_digest": record.event.action_digest,
                                "budget": record.event.budget,
                            }
                        ),
                        "issued": list(record.issued),
                        "admitted": list(record.admitted),
                        "effects": list(record.effects),
                    }
                    for record in self._records.values()
                ],
            }

    @classmethod
    def from_snapshot(cls, value: Mapping[str, Any]) -> "ConfirmationAuthority":
        """Restore a checked snapshot; malformed state fails closed."""

        if value.get("schema") != "scopelatch.confirmation-authority.v1":
            raise ValueError("confirmation snapshot schema mismatch")
        raw_records = value.get("records")
        if not isinstance(raw_records, list):
            raise ValueError("confirmation snapshot records must be a list")
        authority = cls()
        with authority._lock:
            for item in raw_records:
                if not isinstance(item, Mapping):
                    raise ValueError("confirmation snapshot record is invalid")
                request_id = _nonempty(item.get("request_id"), "request_id")
                if request_id in authority._records:
                    raise ValueError("duplicate request identifier in snapshot")
                action_digest = _nonempty(
                    item.get("action_digest"), "action_digest"
                )
                budget = item.get("budget")
                if (
                    isinstance(budget, bool)
                    or not isinstance(budget, int)
                    or budget < 1
                ):
                    raise ValueError("snapshot budget is invalid")
                try:
                    phase = ConfirmationPhase(item.get("phase"))
                except ValueError as error:
                    raise ValueError("snapshot phase is invalid") from error
                reason_value = item.get("terminal_reason")
                try:
                    reason = (
                        None
                        if reason_value is None
                        else TerminalReason(reason_value)
                    )
                except ValueError as error:
                    raise ValueError("snapshot terminal reason is invalid") from error
                event_value = item.get("event")
                event = None
                if event_value is not None:
                    if not isinstance(event_value, Mapping):
                        raise ValueError("snapshot event is invalid")
                    event = ConfirmationEvent(
                        event_id=_nonempty(event_value.get("event_id"), "event_id"),
                        request_id=_nonempty(
                            event_value.get("request_id"), "event.request_id"
                        ),
                        response_id=_nonempty(
                            event_value.get("response_id"), "response_id"
                        ),
                        action_digest=_nonempty(
                            event_value.get("action_digest"),
                            "event.action_digest",
                        ),
                        budget=event_value.get("budget"),
                    )
                issued = cls._string_list(item.get("issued"), "issued")
                admitted = cls._string_list(item.get("admitted"), "admitted")
                effects = cls._string_list(item.get("effects"), "effects")
                record = ConfirmationRecord(
                    request_id=request_id,
                    action_digest=action_digest,
                    budget=budget,
                    phase=phase,
                    terminal_reason=reason,
                    event=event,
                    issued=issued,
                    admitted=admitted,
                    effects=effects,
                )
                authority._validate_record(record)
                authority._records[request_id] = record
                if event is not None:
                    previous = authority._response_owner.setdefault(
                        event.response_id, request_id
                    )
                    if previous != request_id:
                        raise ValueError("response evidence is reused in snapshot")
        return authority

    @staticmethod
    def _string_list(value: Any, label: str) -> list[str]:
        if not isinstance(value, list):
            raise ValueError(f"snapshot {label} is invalid")
        result = [_nonempty(item, label) for item in value]
        if len(set(result)) != len(result):
            raise ValueError(f"snapshot {label} contains duplicates")
        return result

    @staticmethod
    def _validate_record(record: ConfirmationRecord) -> None:
        if record.phase is ConfirmationPhase.CONFIRMED:
            if record.event is None or record.terminal_reason is not None:
                raise ValueError("confirmed snapshot record is inconsistent")
        elif record.event is not None:
            raise ValueError("unconfirmed snapshot record has an event")
        if record.phase is ConfirmationPhase.TERMINAL:
            if record.terminal_reason is None:
                raise ValueError("terminal snapshot record lacks a reason")
        elif record.terminal_reason is not None:
            raise ValueError("nonterminal snapshot record has a terminal reason")
        if record.event is not None and (
            record.event.request_id != record.request_id
            or record.event.action_digest != record.action_digest
            or record.event.budget != record.budget
            or record.event.event_id
            != _stable_id(
                "confirmation-v1",
                record.request_id,
                record.event.response_id,
                record.action_digest,
                str(record.budget),
            )
        ):
            raise ValueError("snapshot confirmation event binding is invalid")
        if (
            not set(record.effects).issubset(record.admitted)
            or not set(record.admitted).issubset(record.issued)
            or len(record.issued) > record.budget
        ):
            raise ValueError("snapshot budget accounting is invalid")

    def _record(self, request_id: str) -> ConfirmationRecord:
        try:
            return self._records[request_id]
        except KeyError as error:
            raise KeyError(f"unknown confirmation request: {request_id}") from error

    @staticmethod
    def _close(record: ConfirmationRecord, reason: TerminalReason) -> None:
        record.phase = ConfirmationPhase.TERMINAL
        record.terminal_reason = reason
