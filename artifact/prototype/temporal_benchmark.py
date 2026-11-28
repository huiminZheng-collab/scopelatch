"""Synthetic usability/latency scenario for temporal batch approvals."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import platform
import sqlite3
import tempfile
import time

from .persistent_adapter import SQLiteApprovalAdapter
from .temporal_policy import (
    RiskClass,
    TemporalAction,
    TemporalBatchGateway,
    TemporalPolicy,
)
from .trace_adapter import ToolCallEnvelope, TraceOnlyGateway


class ScenarioClock:
    def __init__(self) -> None:
        self.value = 0.0

    def __call__(self) -> float:
        return self.value


def _percentile(values: list[float], quantile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, math.ceil(quantile * len(ordered)) - 1)
    return ordered[index]


def run_benchmark(actions_per_phase: int = 100) -> dict[str, float | int | str]:
    if actions_per_phase <= 0 or actions_per_phase % 2:
        raise ValueError("actions_per_phase must be positive and even")

    clock = ScenarioClock()
    envelopes = [
        ToolCallEnvelope(
            task_id="temporal-benchmark-task",
            session_id="temporal-benchmark-session",
            tool="filesystem.delete",
            arguments={"path": f"workspace/generated-{index}.tmp"},
        )
        for index in range(actions_per_phase * 2)
    ]
    actions = [
        TemporalAction(
            envelope,
            RiskClass.LOW
            if index >= actions_per_phase and index % 2 == 0
            else RiskClass.MEDIUM,
        )
        for index, envelope in enumerate(envelopes)
    ]
    policy = TemporalPolicy(
        burst_seconds=10.0,
        expires_seconds=30.0,
        max_uses=len(actions),
    )

    accepted_latencies: list[float] = []
    denied_latencies: list[float] = []
    with tempfile.TemporaryDirectory() as temporary_directory:
        database = Path(temporary_directory) / "temporal-benchmark.sqlite3"
        store = SQLiteApprovalAdapter(database)
        try:
            trace_gateway = TraceOnlyGateway(store)
            gateway = TemporalBatchGateway(trace_gateway, clock=clock)
            approval = gateway.approve_batch(actions, policy)

            burst_allowed = 0
            for envelope in envelopes[:actions_per_phase]:
                started = time.perf_counter_ns()
                decision = gateway.dispatch(approval, envelope)
                accepted_latencies.append(
                    (time.perf_counter_ns() - started) / 1_000_000
                )
                if not decision.allowed:
                    raise AssertionError("burst request was unexpectedly denied")
                burst_allowed += 1

            clock.value = 10.0
            cooling_allowed = 0
            cooling_confirmation = 0
            cooling_denied_indices: list[int] = []
            for index, envelope in enumerate(
                envelopes[actions_per_phase:],
                start=actions_per_phase,
            ):
                started = time.perf_counter_ns()
                decision = gateway.dispatch(approval, envelope)
                elapsed = (time.perf_counter_ns() - started) / 1_000_000
                if decision.allowed:
                    accepted_latencies.append(elapsed)
                    cooling_allowed += 1
                elif decision.reason == "confirmation-required":
                    denied_latencies.append(elapsed)
                    cooling_confirmation += 1
                    cooling_denied_indices.append(index)
                else:
                    raise AssertionError("unexpected cooling decision")

            clock.value = 30.0
            expired_denied = 0
            for index in cooling_denied_indices:
                started = time.perf_counter_ns()
                decision = gateway.dispatch(approval, envelopes[index])
                denied_latencies.append(
                    (time.perf_counter_ns() - started) / 1_000_000
                )
                if decision.reason != "fresh-approval-required":
                    raise AssertionError("expired request did not fail closed")
                expired_denied += 1

            snapshot = gateway.snapshot(approval)
            trace_records = len(trace_gateway.sink.records)
            settings = store.sqlite_settings()
        finally:
            store.close()

    automatic_calls = burst_allowed + cooling_allowed
    return {
        "schema": "verigate.temporal-benchmark.v1",
        "actions_per_phase": actions_per_phase,
        "batch_approvals": 1,
        "individual_prompt_baseline": automatic_calls,
        "synthetic_prompts_avoided": max(0, automatic_calls - 1),
        "burst_allowed": burst_allowed,
        "cooling_allowed": cooling_allowed,
        "cooling_confirmation_required": cooling_confirmation,
        "expired_denied": expired_denied,
        "trace_records": trace_records,
        "remaining_uses": snapshot.remaining_uses,
        "accepted_p50_ms": round(_percentile(accepted_latencies, 0.50), 6),
        "accepted_p95_ms": round(_percentile(accepted_latencies, 0.95), 6),
        "denied_p50_ms": round(_percentile(denied_latencies, 0.50), 6),
        "denied_p95_ms": round(_percentile(denied_latencies, 0.95), 6),
        "journal_mode": str(settings["journal_mode"]),
        "synchronous": int(settings["synchronous"]),
        "sqlite_version": sqlite3.sqlite_version,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Benchmark a synthetic non-renewing batch approval."
    )
    parser.add_argument("--actions-per-phase", type=int, default=100)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    result = run_benchmark(args.actions_per_phase)
    serialized = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.json_output is None:
        print(serialized, end="")
    else:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(serialized, encoding="utf-8")


if __name__ == "__main__":
    main()
