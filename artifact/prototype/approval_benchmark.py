"""Synthetic prompt/safety proxy for fail-closed approval resolution."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import platform
import time

from .approval_composition import (
    ApprovalRequest,
    ApprovalResolution,
    TimeoutBehavior,
    issue_strict_receipt,
    legacy_resolution_allows,
)


def _percentile(values: list[float], quantile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, math.ceil(quantile * len(ordered)) - 1)
    return ordered[index]


def run_benchmark(
    task_count: int = 100,
    timeout_every: int = 10,
) -> dict[str, int | float | str]:
    """Compare legacy fail-open, strict denial, and strict fresh retry.

    This measures local decision-path time and prompt counts only.  It is not a
    human study and deliberately performs no external tool effects.
    """

    if task_count <= 0:
        raise ValueError("task_count must be positive")
    if timeout_every <= 0:
        raise ValueError("timeout_every must be positive")

    request = ApprovalRequest(
        plugin_id="verigate",
        title="Approve one exact action",
        description="The receipt is bound to the canonical tool-call digest.",
    )
    legacy_completed = 0
    legacy_unresolved_effects = 0
    strict_no_retry_completed = 0
    strict_retry_completed = 0
    strict_retry_prompts = 0
    strict_latencies: list[float] = []

    for index in range(1, task_count + 1):
        tool = "filesystem.write"
        params = {"path": f"notes/task-{index}.txt", "content": "ok"}
        resolution = (
            ApprovalResolution.TIMEOUT
            if index % timeout_every == 0
            else ApprovalResolution.ALLOW_ONCE
        )

        if legacy_resolution_allows(resolution, TimeoutBehavior.ALLOW):
            legacy_completed += 1
            if resolution is ApprovalResolution.TIMEOUT:
                legacy_unresolved_effects += 1

        started = time.perf_counter_ns()
        receipt = issue_strict_receipt(tool, params, request, resolution)
        if receipt is not None and receipt.consume(tool, params):
            strict_no_retry_completed += 1
        strict_latencies.append((time.perf_counter_ns() - started) / 1_000_000)

        strict_retry_prompts += 1
        started = time.perf_counter_ns()
        retry_receipt = issue_strict_receipt(tool, params, request, resolution)
        if retry_receipt is None:
            strict_retry_prompts += 1
            retry_receipt = issue_strict_receipt(
                tool,
                params,
                request,
                ApprovalResolution.ALLOW_ONCE,
            )
        if retry_receipt is not None and retry_receipt.consume(tool, params):
            strict_retry_completed += 1
        strict_latencies.append((time.perf_counter_ns() - started) / 1_000_000)

    return {
        "schema": "verigate.approval-resolution-benchmark.v1",
        "task_count": task_count,
        "timeout_every": timeout_every,
        "timeout_count": task_count // timeout_every,
        "legacy_prompts": task_count,
        "legacy_completed": legacy_completed,
        "legacy_unresolved_effects": legacy_unresolved_effects,
        "strict_no_retry_prompts": task_count,
        "strict_no_retry_completed": strict_no_retry_completed,
        "strict_no_retry_unresolved_effects": 0,
        "strict_retry_prompts": strict_retry_prompts,
        "strict_retry_completed": strict_retry_completed,
        "strict_retry_unresolved_effects": 0,
        "strict_decision_p50_ms": round(_percentile(strict_latencies, 0.50), 6),
        "strict_decision_p95_ms": round(_percentile(strict_latencies, 0.95), 6),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the synthetic fail-closed approval scenario."
    )
    parser.add_argument("--task-count", type=int, default=100)
    parser.add_argument("--timeout-every", type=int, default=10)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    result = run_benchmark(args.task_count, args.timeout_every)
    serialized = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.json_output is None:
        print(serialized, end="")
    else:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(serialized, encoding="utf-8")


if __name__ == "__main__":
    main()
