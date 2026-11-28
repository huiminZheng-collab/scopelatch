"""Reproducible dry-run latency benchmark for the trace-only gateway."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import sqlite3
import tempfile
import time

from .persistent_adapter import SQLiteApprovalAdapter
from .trace_adapter import ToolCallEnvelope, TraceOnlyGateway


def run_benchmark(task_count: int = 100) -> dict[str, float | int | str]:
    if task_count <= 0:
        raise ValueError("task_count must be positive")
    started = time.perf_counter_ns()
    with tempfile.TemporaryDirectory() as temporary_directory:
        database = Path(temporary_directory) / "trace-benchmark.sqlite3"
        store = SQLiteApprovalAdapter(database)
        try:
            gateway = TraceOnlyGateway(store)
            settings = store.sqlite_settings()
            for index in range(task_count):
                envelope = ToolCallEnvelope(
                    task_id=f"benchmark-task-{index}",
                    session_id="benchmark-session",
                    tool="filesystem.read",
                    arguments={"path": f"workspace/input-{index}.txt"},
                )
                token = gateway.issue(envelope, max_uses=1)
                accepted = gateway.dispatch(token, envelope)
                if not accepted.allowed:
                    raise AssertionError("benign benchmark call was denied")
                replay = gateway.dispatch(token, envelope)
                if replay.allowed or replay.reason != "budget-exhausted":
                    raise AssertionError("consumed grant replay was accepted")
            metrics = gateway.metrics()
        finally:
            store.close()
    duration_ms = (time.perf_counter_ns() - started) / 1_000_000
    return {
        "schema": "verigate.trace-benchmark.v1",
        "task_count": task_count,
        "dispatches": metrics.dispatches,
        "allowed": metrics.allowed,
        "denied": metrics.denied,
        "crashes": metrics.crashes,
        "trace_records": metrics.trace_records,
        "p50_ms": round(metrics.p50_ms, 6),
        "p95_ms": round(metrics.p95_ms, 6),
        "total_duration_ms": round(duration_ms, 6),
        "journal_mode": str(settings["journal_mode"]),
        "synchronous": int(settings["synchronous"]),
        "sqlite_version": sqlite3.sqlite_version,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Benchmark side-effect-free VeriGate dispatch latency."
    )
    parser.add_argument("--tasks", type=int, default=100)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    result = run_benchmark(args.tasks)
    serialized = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.json_output is None:
        print(serialized, end="")
    else:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(serialized, encoding="utf-8")


if __name__ == "__main__":
    main()
