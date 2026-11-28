"""End-to-end benign benchmark through the published OpenClaw approval broker."""

from __future__ import annotations

import argparse
from copy import deepcopy
import json
import math
from pathlib import Path
import platform
import tempfile
import time

from .approval_composition import ApprovalResolution, TimeoutBehavior
from .openclaw_adapter import PathObjectBinder
from .persistent_adapter import SQLiteApprovalAdapter
from .published_openclaw import (
    PublishedApprovalSpec,
    PublishedBrokerOutcome,
    PublishedBrokerRequest,
    PublishedOpenClawBridge,
    strict_receipt_from_published_outcome,
)
from .stable_handle_executor import PreparedHandleCall, StableHandleExecutor


def _percentile(values: list[float], quantile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, math.ceil(quantile * len(ordered)) - 1)
    return ordered[index]


def _event(index: int, *, write: bool) -> dict:
    relative = f"notes/task-{index:03d}.txt"
    params = (
        {"path": relative, "content": f"approved-{index:03d}"}
        if write
        else {"path": relative}
    )
    return {
        "toolName": "write" if write else "read",
        "params": params,
        "toolKind": "filesystem",
        "toolInputKind": "json",
        "derivedPaths": [relative],
        "runId": f"benchmark-run-{index:03d}",
        "toolCallId": f"benchmark-call-{index:03d}",
    }


def _context(index: int) -> dict:
    return {
        "agentId": "published-broker-benchmark",
        "sessionKey": f"benchmark-session-{index:03d}",
        "sessionId": f"benchmark-session-id-{index:03d}",
        "runId": f"benchmark-run-{index:03d}",
        "toolKind": "filesystem",
        "toolInputKind": "json",
        "requester": {
            "channel": "local-benchmark",
            "senderId": "synthetic-user",
            "senderIsOwner": True,
        },
    }


def _broker_request(
    index: int,
    event: dict,
    *,
    decision: ApprovalResolution,
    retry: bool = False,
) -> PublishedBrokerRequest:
    suffix = "-retry" if retry else ""
    approval = PublishedApprovalSpec(
        plugin_id="strict-approval-boundary",
        title="Approve one exact local file action",
        description=f"Approve task {index:03d}{suffix}",
        allowed_decisions=("allow-once", "deny"),
        timeout_ms=1 if decision is ApprovalResolution.TIMEOUT else 100,
        # This deliberately preserves the legacy compatibility option so the
        # actual package exposes its timeout fail-open result.  The strict
        # receipt layer still rejects that result.
        timeout_behavior=TimeoutBehavior.ALLOW,
    )
    return PublishedBrokerRequest(
        request_id=f"task-{index:03d}{suffix}",
        tool_name=event["toolName"],
        base_params=deepcopy(event["params"]),
        approval=approval,
        decision=decision,
        tool_call_id=f"benchmark-call-{index:03d}{suffix}",
        context=_context(index),
    )


def run_benchmark(
    package_root: Path,
    *,
    task_count: int = 100,
    timeout_every: int = 10,
) -> dict:
    """Run benign reads/writes after actual broker resolution.

    The published Node process never dispatches tools.  Only an explicit
    allow-once result can mint a strict receipt.  The Python side consumes that
    receipt before the SQLite-backed stable-handle executor touches files in a
    temporary workspace.
    """

    if task_count <= 0:
        raise ValueError("task_count must be positive")
    if timeout_every <= 0:
        raise ValueError("timeout_every must be positive")

    bridge = PublishedOpenClawBridge(package_root)
    with tempfile.TemporaryDirectory() as temporary_name:
        temporary = Path(temporary_name)
        workspace = temporary / "workspace"
        notes = workspace / "notes"
        notes.mkdir(parents=True)
        database = temporary / "published-openclaw.sqlite3"
        events: dict[int, dict] = {}
        contexts: dict[int, dict] = {}
        targets: dict[int, Path] = {}
        initial_contents: dict[int, str] = {}
        calls: dict[int, PreparedHandleCall] = {}
        tokens: dict[int, str] = {}
        first_requests: list[PublishedBrokerRequest] = []
        retry_requests: list[PublishedBrokerRequest] = []

        with SQLiteApprovalAdapter(database) as store:
            executor = StableHandleExecutor(store, PathObjectBinder(workspace))
            for index in range(1, task_count + 1):
                target = notes / f"task-{index:03d}.txt"
                initial = f"seed-{index:03d}"
                target.write_text(initial, encoding="utf-8")
                write = index % 2 == 0
                event = _event(index, write=write)
                context = _context(index)
                events[index] = event
                contexts[index] = context
                targets[index] = target
                initial_contents[index] = initial
                calls[index] = executor.prepare(event, context)
                decision = (
                    ApprovalResolution.TIMEOUT
                    if index % timeout_every == 0
                    else ApprovalResolution.ALLOW_ONCE
                )
                first_requests.append(
                    _broker_request(index, event, decision=decision)
                )
                if decision is ApprovalResolution.TIMEOUT:
                    retry_requests.append(
                        _broker_request(
                            index,
                            event,
                            decision=ApprovalResolution.ALLOW_ONCE,
                            retry=True,
                        )
                    )

            bridge_started = time.perf_counter_ns()
            batch = bridge.run([*first_requests, *retry_requests])
            bridge_wall_ms = (time.perf_counter_ns() - bridge_started) / 1_000_000
            by_id = {outcome.request_id: outcome for outcome in batch.outcomes}
            effect_latencies: list[float] = []
            read_verified = 0
            write_verified = 0
            strict_first_pass_completed = 0

            def execute(
                index: int,
                request: PublishedBrokerRequest,
                outcome: PublishedBrokerOutcome,
            ) -> bool:
                nonlocal read_verified, write_verified
                started = time.perf_counter_ns()
                receipt = strict_receipt_from_published_outcome(request, outcome)
                if receipt is None or not receipt.consume(
                    request.tool_name,
                    outcome.params,
                ):
                    return False
                # The call was object-bound before the approval request.  The
                # runtime result must still equal that sealed parameter object.
                if outcome.params != events[index]["params"]:
                    raise AssertionError("published broker changed sealed params")
                call = calls[index]
                token = executor.issue(call)
                executor.acquire(token, call)
                result = executor.dispatch(token, call)
                if not result.allowed:
                    raise AssertionError(f"strict dispatch denied: {result.reason}")
                tokens[index] = token
                if request.tool_name == "read":
                    if result.output != initial_contents[index].encode("utf-8"):
                        raise AssertionError("read output mismatch")
                    read_verified += 1
                else:
                    expected = f"approved-{index:03d}"
                    if targets[index].read_text(encoding="utf-8") != expected:
                        raise AssertionError("write output mismatch")
                    write_verified += 1
                effect_latencies.append(
                    (time.perf_counter_ns() - started) / 1_000_000
                )
                return True

            for index, request in enumerate(first_requests, start=1):
                if execute(index, request, by_id[request.request_id]):
                    strict_first_pass_completed += 1

            timed_out_indices = [
                index
                for index in range(1, task_count + 1)
                if index % timeout_every == 0
            ]
            timeout_targets_unchanged = sum(
                targets[index].read_text(encoding="utf-8")
                == initial_contents[index]
                for index in timed_out_indices
            )

            strict_retry_completed = strict_first_pass_completed
            for request in retry_requests:
                index = int(request.request_id.split("-")[1])
                if execute(index, request, by_id[request.request_id]):
                    strict_retry_completed += 1

            replay_denied = 0
            for index, token in tokens.items():
                replay = executor.dispatch(token, calls[index])
                replay_denied += not replay.allowed

            for call in calls.values():
                call.close()

        first_outcomes = tuple(
            by_id[request.request_id] for request in first_requests
        )
        retry_outcomes = tuple(
            by_id[request.request_id] for request in retry_requests
        )
        timeout_outcomes = tuple(
            outcome
            for outcome in first_outcomes
            if outcome.approval_resolution is ApprovalResolution.TIMEOUT
        )
        explicit_outcomes = tuple(
            outcome
            for outcome in batch.outcomes
            if outcome.approval_resolution is ApprovalResolution.ALLOW_ONCE
        )
        legacy_completed = sum(outcome.legacy_allowed for outcome in first_outcomes)
        legacy_unresolved = sum(
            outcome.legacy_allowed
            and outcome.approval_resolution is ApprovalResolution.TIMEOUT
            for outcome in first_outcomes
        )
        return {
            "schema": "agent-approval.published-openclaw-benchmark.v1",
            "package_name": batch.package.name,
            "package_version": batch.package.version,
            "approval_module_sha256": batch.package.approval_module_sha256,
            "hook_module_sha256": batch.package.hook_module_sha256,
            "node_version": batch.package.node_version,
            "node_platform": batch.package.platform,
            "python_version": platform.python_version(),
            "python_platform": platform.platform(),
            "task_count": task_count,
            "read_task_count": (task_count + 1) // 2,
            "write_task_count": task_count // 2,
            "timeout_every": timeout_every,
            "timeout_count": len(timed_out_indices),
            "legacy_initial_prompts": task_count,
            "legacy_completed": legacy_completed,
            "legacy_unresolved_authorizations": legacy_unresolved,
            "strict_no_retry_prompts": task_count,
            "strict_no_retry_completed": strict_first_pass_completed,
            "strict_no_retry_unresolved_authorizations": 0,
            "strict_retry_prompts": task_count + len(retry_requests),
            "strict_retry_completed": strict_retry_completed,
            "strict_retry_unresolved_authorizations": 0,
            "timeout_targets_unchanged_before_retry": timeout_targets_unchanged,
            "end_to_end_reads_verified": read_verified,
            "end_to_end_writes_verified": write_verified,
            "replays_denied": replay_denied,
            "bridge_batch_wall_ms": round(bridge_wall_ms, 6),
            "broker_explicit_p50_ms": round(
                _percentile(
                    [outcome.elapsed_ms for outcome in explicit_outcomes],
                    0.50,
                ),
                6,
            ),
            "broker_explicit_p95_ms": round(
                _percentile(
                    [outcome.elapsed_ms for outcome in explicit_outcomes],
                    0.95,
                ),
                6,
            ),
            "broker_timeout_p50_ms": round(
                _percentile(
                    [outcome.elapsed_ms for outcome in timeout_outcomes],
                    0.50,
                ),
                6,
            ),
            "broker_timeout_p95_ms": round(
                _percentile(
                    [outcome.elapsed_ms for outcome in timeout_outcomes],
                    0.95,
                ),
                6,
            ),
            "strict_effect_p50_ms": round(
                _percentile(effect_latencies, 0.50),
                6,
            ),
            "strict_effect_p95_ms": round(
                _percentile(effect_latencies, 0.95),
                6,
            ),
            "limitations": (
                "Local deterministic approvals and benign temporary files; "
                "no model, channel, approval UI, human timing, or live Gateway."
            ),
        }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the published OpenClaw broker integration benchmark."
    )
    parser.add_argument("--package-root", type=Path, required=True)
    parser.add_argument("--task-count", type=int, default=100)
    parser.add_argument("--timeout-every", type=int, default=10)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    result = run_benchmark(
        args.package_root,
        task_count=args.task_count,
        timeout_every=args.timeout_every,
    )
    serialized = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.json_output is None:
        print(serialized, end="")
    else:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(serialized, encoding="utf-8")


if __name__ == "__main__":
    main()
