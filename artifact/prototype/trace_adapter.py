"""Side-effect-free gateway for replaying OpenClaw-style tool-call traces.

The gateway deliberately has no shell, host-tool, network, or plugin dispatch
primitive.  Apart from the authorization database, even a destructive command
is only canonicalized and appended to an in-memory trace sink as data.  This
makes it suitable for measuring approval decisions and latency before
connecting VeriGate to a real agent harness.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
import threading
import time
from typing import Any

from .persistent_adapter import (
    CrashPoint,
    InjectedCrash,
    PersistentDecision,
    SQLiteApprovalAdapter,
)
from .verigate import Request


@dataclass(frozen=True)
class ToolCallEnvelope:
    task_id: str
    session_id: str
    tool: str
    arguments: dict[str, Any]

    @classmethod
    def from_mapping(cls, value: dict[str, Any]) -> ToolCallEnvelope:
        required = {"task_id", "session_id", "tool", "arguments"}
        if set(value) != required:
            raise ValueError("tool-call envelope has unexpected fields")
        arguments = value["arguments"]
        if not isinstance(arguments, dict):
            raise TypeError("tool-call arguments must be an object")
        for name in ("task_id", "session_id", "tool"):
            if not isinstance(value[name], str) or not value[name]:
                raise TypeError(f"{name} must be a non-empty string")
        return cls(
            task_id=value["task_id"],
            session_id=value["session_id"],
            tool=value["tool"],
            arguments=dict(arguments),
        )

    def to_request(self) -> Request:
        return Request(
            task_id=self.task_id,
            session_id=self.session_id,
            tool=self.tool,
            arguments=self.arguments,
        )


@dataclass(frozen=True)
class TraceRecord:
    sequence: int
    idempotency_key: str
    task_id: str
    session_id: str
    tool: str
    arguments_json: str
    request_digest: str


@dataclass
class TraceSink:
    """Thread-safe dry-run sink; records calls but cannot execute them."""

    _records: list[TraceRecord] = field(default_factory=list, repr=False)
    _lock: threading.Lock = field(
        default_factory=threading.Lock,
        init=False,
        repr=False,
    )

    def append(self, request: Request, idempotency_key: str) -> None:
        arguments_json = json.dumps(
            request.arguments,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        with self._lock:
            self._records.append(
                TraceRecord(
                    sequence=len(self._records),
                    idempotency_key=idempotency_key,
                    task_id=request.task_id,
                    session_id=request.session_id,
                    tool=request.tool,
                    arguments_json=arguments_json,
                    request_digest=request.digest,
                )
            )

    @property
    def records(self) -> tuple[TraceRecord, ...]:
        with self._lock:
            return tuple(self._records)


@dataclass(frozen=True)
class GatewayObservation:
    allowed: bool
    reason: str
    latency_ms: float


@dataclass(frozen=True)
class GatewayMetrics:
    dispatches: int
    allowed: int
    denied: int
    crashes: int
    trace_records: int
    p50_ms: float
    p95_ms: float


@dataclass
class TraceOnlyGateway:
    store: SQLiteApprovalAdapter
    sink: TraceSink = field(default_factory=TraceSink)
    _observations: list[GatewayObservation] = field(
        default_factory=list,
        init=False,
        repr=False,
    )
    _lock: threading.Lock = field(
        default_factory=threading.Lock,
        init=False,
        repr=False,
    )

    def issue(self, envelope: ToolCallEnvelope, *, max_uses: int) -> str:
        return self.store.issue(envelope.to_request(), max_uses=max_uses)

    def dispatch(
        self,
        token: str,
        envelope: ToolCallEnvelope,
        *,
        crash_at: CrashPoint | None = None,
    ) -> PersistentDecision:
        request = envelope.to_request()
        started = time.perf_counter_ns()
        try:
            decision = self.store.invoke(
                token,
                request,
                lambda key: self.sink.append(request, key),
                crash_at=crash_at,
            )
        except InjectedCrash as crash:
            self._observe(
                allowed=False,
                reason=f"crash:{crash.point.value}",
                started=started,
            )
            raise
        self._observe(
            allowed=decision.allowed,
            reason=decision.reason,
            started=started,
        )
        return decision

    @property
    def observations(self) -> tuple[GatewayObservation, ...]:
        with self._lock:
            return tuple(self._observations)

    def metrics(self) -> GatewayMetrics:
        observations = self.observations
        latencies = sorted(item.latency_ms for item in observations)
        crashes = sum(item.reason.startswith("crash:") for item in observations)
        allowed = sum(item.allowed for item in observations)
        return GatewayMetrics(
            dispatches=len(observations),
            allowed=allowed,
            denied=len(observations) - allowed - crashes,
            crashes=crashes,
            trace_records=len(self.sink.records),
            p50_ms=self._percentile(latencies, 0.50),
            p95_ms=self._percentile(latencies, 0.95),
        )

    def _observe(self, *, allowed: bool, reason: str, started: int) -> None:
        latency_ms = (time.perf_counter_ns() - started) / 1_000_000
        with self._lock:
            self._observations.append(
                GatewayObservation(
                    allowed=allowed,
                    reason=reason,
                    latency_ms=latency_ms,
                )
            )

    @staticmethod
    def _percentile(values: list[float], quantile: float) -> float:
        if not values:
            return 0.0
        index = max(0, math.ceil(quantile * len(values)) - 1)
        return values[index]
