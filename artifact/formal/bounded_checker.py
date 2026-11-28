"""Explicit-state checker for the finite VeriGate lifecycle abstraction.

The checker has two purposes:

1. produce a shortest counterexample for a naive check-then-use approval cache;
2. exhaust the reachable state graph of a repaired finite model and several
   deliberately weakened variants.

This is machine-executed exhaustive checking of a finite abstraction, not an
unbounded proof and not a substitute for running the accompanying TLA+ models.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, replace
from enum import Enum
import argparse
import json
from typing import Callable, Generic, Iterable, TypeVar


StateT = TypeVar("StateT")


@dataclass(frozen=True)
class Edge(Generic[StateT]):
    label: str
    target: StateT


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    states: int
    transitions: int
    max_depth: int
    violation: str | None
    trace: tuple[str, ...]
    truncated: bool


def explore(
    name: str,
    initial: StateT,
    successors: Callable[[StateT], Iterable[Edge[StateT]]],
    invariant: Callable[[StateT], str | None],
    depth_bound: int = 12,
) -> CheckResult:
    """Breadth-first exploration with shortest counterexample traces."""

    queue: deque[tuple[StateT, tuple[str, ...]]] = deque([(initial, ())])
    seen: set[StateT] = {initial}
    transitions = 0
    max_depth = 0
    truncated = False

    while queue:
        state, trace = queue.popleft()
        max_depth = max(max_depth, len(trace))
        violation = invariant(state)
        if violation is not None:
            return CheckResult(
                name=name,
                passed=False,
                states=len(seen),
                transitions=transitions,
                max_depth=max_depth,
                violation=violation,
                trace=trace,
                truncated=truncated,
            )

        for edge in successors(state):
            transitions += 1
            if edge.target in seen:
                continue
            if len(trace) == depth_bound:
                truncated = True
                continue
            seen.add(edge.target)
            queue.append((edge.target, trace + (edge.label,)))

    return CheckResult(
        name=name,
        passed=True,
        states=len(seen),
        transitions=transitions,
        max_depth=max_depth,
        violation=None,
        trace=(),
        truncated=truncated,
    )


# ---------------------------------------------------------------------------
# Naive check-then-use cache


WORKERS = ("w1", "w2")


@dataclass(frozen=True)
class NaiveState:
    consumed: bool = False
    checked: frozenset[str] = frozenset()
    effects: tuple[str, ...] = ()


def naive_successors(state: NaiveState) -> Iterable[Edge[NaiveState]]:
    for worker in WORKERS:
        if not state.consumed and worker not in state.checked:
            yield Edge(
                f"{worker}: check grant == unused",
                replace(state, checked=state.checked | {worker}),
            )
        if worker in state.checked and worker not in state.effects:
            yield Edge(
                f"{worker}: perform external effect",
                replace(state, effects=state.effects + (worker,)),
            )
        if worker in state.effects and not state.consumed:
            yield Edge(
                f"{worker}: mark grant consumed",
                replace(state, consumed=True),
            )


def naive_invariant(state: NaiveState) -> str | None:
    if len(state.effects) > 1:
        return "AtMostOnce violated: one grant produced multiple effects"
    return None


# ---------------------------------------------------------------------------
# Repaired lifecycle model and load-bearing ablations


class Phase(str, Enum):
    ACTIVE = "Active"
    RESERVED = "Reserved"
    CONSUMED = "Consumed"
    REVOKED = "Revoked"
    UNKNOWN = "OutcomeUnknown"


@dataclass(frozen=True)
class RequestShape:
    task: str
    session: str
    action: str


REQUESTS = {
    "good": RequestShape("task-a", "session-1", "delete:scratch"),
    "wrong-task": RequestShape("task-b", "session-1", "delete:scratch"),
    "wrong-session": RequestShape("task-a", "session-2", "delete:scratch"),
    "wrong-action": RequestShape("task-a", "session-1", "delete:important"),
}
GRANT = RequestShape("task-a", "session-1", "delete:scratch")
GRANT_EPOCH = 1


@dataclass(frozen=True)
class Execution:
    worker: str
    request: str
    epoch: int


@dataclass(frozen=True)
class FixedState:
    task_active: bool = True
    epoch: int = 1
    phase: Phase = Phase.ACTIVE
    owner: str | None = None
    reserved_request: str | None = None
    effected: bool = False
    effects: tuple[Execution, ...] = ()
    audit: tuple[Execution, ...] = ()


@dataclass(frozen=True)
class ModelConfig:
    name: str
    bind_task: bool = True
    bind_session: bool = True
    bind_action: bool = True
    bind_epoch: bool = True
    fail_closed_after_effect_crash: bool = True


def request_matches(state: FixedState, request_name: str, config: ModelConfig) -> bool:
    request = REQUESTS[request_name]
    return (
        (not config.bind_task or request.task == GRANT.task)
        and (not config.bind_session or request.session == GRANT.session)
        and (not config.bind_action or request.action == GRANT.action)
        and (not config.bind_epoch or state.epoch == GRANT_EPOCH)
    )


def fixed_successors(
    state: FixedState, config: ModelConfig
) -> Iterable[Edge[FixedState]]:
    if state.phase == Phase.ACTIVE and state.task_active:
        for worker in WORKERS:
            for request_name in REQUESTS:
                if request_matches(state, request_name, config):
                    yield Edge(
                        f"{worker}: reserve {request_name} at epoch {state.epoch}",
                        replace(
                            state,
                            phase=Phase.RESERVED,
                            owner=worker,
                            reserved_request=request_name,
                            effected=False,
                        ),
                    )

    if (
        state.phase == Phase.RESERVED
        and state.owner is not None
        and state.reserved_request is not None
        and not state.effected
        and state.task_active
    ):
        execution = Execution(state.owner, state.reserved_request, state.epoch)
        yield Edge(
            f"{state.owner}: perform {state.reserved_request}",
            replace(state, effected=True, effects=state.effects + (execution,)),
        )

    if state.phase == Phase.RESERVED and state.effected and state.owner is not None:
        execution = state.effects[-1]
        yield Edge(
            f"{state.owner}: commit and consume grant",
            replace(
                state,
                phase=Phase.CONSUMED,
                owner=None,
                reserved_request=None,
                effected=False,
                audit=state.audit + (execution,),
            ),
        )

    if state.phase == Phase.RESERVED and not state.effected:
        yield Edge(
            "abort before external effect",
            replace(
                state,
                phase=Phase.ACTIVE,
                owner=None,
                reserved_request=None,
                effected=False,
            ),
        )

    if state.phase in {Phase.ACTIVE, Phase.RESERVED}:
        next_phase = (
            Phase.UNKNOWN
            if state.phase == Phase.RESERVED and state.effected
            else Phase.REVOKED
        )
        yield Edge(
            "user revokes grant",
            replace(
                state,
                phase=next_phase,
                owner=None,
                reserved_request=None,
                effected=False,
            ),
        )

    if state.phase == Phase.RESERVED:
        if state.effected:
            crash_phase = (
                Phase.UNKNOWN
                if config.fail_closed_after_effect_crash
                else Phase.ACTIVE
            )
            label = "crash after effect; outcome becomes unknown"
        else:
            crash_phase = Phase.ACTIVE
            label = "crash before effect; release reservation"
        yield Edge(
            label,
            replace(
                state,
                phase=crash_phase,
                owner=None,
                reserved_request=None,
                effected=False,
            ),
        )

    # The finite abstraction has one task generation and one restart.  EndTask
    # increments the epoch and prevents the old grant from being accepted.
    if state.task_active and state.epoch == 1:
        if state.phase == Phase.RESERVED and state.effected:
            end_phase = Phase.UNKNOWN
        elif state.phase in {Phase.ACTIVE, Phase.RESERVED}:
            end_phase = Phase.REVOKED
        else:
            end_phase = state.phase
        yield Edge(
            "end task and increment epoch",
            replace(
                state,
                task_active=False,
                epoch=2,
                phase=end_phase,
                owner=None,
                reserved_request=None,
                effected=False,
            ),
        )

    if not state.task_active:
        yield Edge("start next task generation", replace(state, task_active=True))

    # Model a stale persistent snapshot that says the old grant was Active.
    # Correct epoch binding must still prevent its reuse.
    if state.task_active and state.epoch == 2 and state.phase != Phase.ACTIVE:
        yield Edge(
            "restore stale snapshot with grant marked Active",
            replace(
                state,
                phase=Phase.ACTIVE,
                owner=None,
                reserved_request=None,
                effected=False,
            ),
        )


def fixed_invariant(state: FixedState) -> str | None:
    if len(state.effects) > 1:
        return "AtMostOnce violated: one grant produced multiple effects"

    for execution in state.effects:
        request = REQUESTS[execution.request]
        if request != GRANT or execution.epoch != GRANT_EPOCH:
            return (
                "ScopeConfinement violated: effect does not match "
                "task/session/action/epoch"
            )

    if len(state.audit) > len(state.effects):
        return "AuditAgreement violated: commit without an effect"
    if len(set(state.audit)) != len(state.audit):
        return "AuditAgreement violated: duplicate commit record"
    for index, record in enumerate(state.audit):
        if record != state.effects[index]:
            return "AuditAgreement violated: audit/effect mismatch"

    if state.phase == Phase.CONSUMED and len(state.audit) != 1:
        return "AuditAgreement violated: consumed grant lacks one commit"
    return None


def run_suite(depth_bound: int) -> list[tuple[CheckResult, bool]]:
    results: list[tuple[CheckResult, bool]] = []

    results.append(
        (
            explore(
                "NaiveCheckThenUse",
                NaiveState(),
                naive_successors,
                naive_invariant,
                depth_bound,
            ),
            False,
        )
    )

    configs = [
        (ModelConfig("FixedLifecycle"), True),
        (ModelConfig("AblationNoTaskBinding", bind_task=False), False),
        (ModelConfig("AblationNoSessionBinding", bind_session=False), False),
        (ModelConfig("AblationNoActionBinding", bind_action=False), False),
        (ModelConfig("AblationNoEpochBinding", bind_epoch=False), False),
        (
            ModelConfig(
                "AblationRetryUnknownOutcome",
                fail_closed_after_effect_crash=False,
            ),
            False,
        ),
    ]
    for config, expected_pass in configs:
        result = explore(
            config.name,
            FixedState(),
            lambda state, c=config: fixed_successors(state, c),
            fixed_invariant,
            depth_bound,
        )
        results.append((result, expected_pass))
    return results


def text_report(results: list[tuple[CheckResult, bool]], depth_bound: int) -> str:
    lines = [
        "VeriGate finite-state lifecycle check",
        f"depth bound: {depth_bound}",
        "universe: 2 workers, 4 request shapes, 1 grant, epochs {1,2}",
        "",
    ]
    for result, expected_pass in results:
        verdict = "PASS" if result.passed else "FAIL"
        expectation = "PASS" if expected_pass else "FAIL"
        lines.append(
            f"[{verdict}] {result.name} (expected {expectation})"
        )
        lines.append(
            "  "
            f"states={result.states}, transitions={result.transitions}, "
            f"max_depth={result.max_depth}, truncated={str(result.truncated).lower()}"
        )
        if result.violation:
            lines.append(f"  violation: {result.violation}")
            lines.append("  shortest counterexample:")
            for step, label in enumerate(result.trace, start=1):
                lines.append(f"    {step}. {label}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--depth", type=int, default=12)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    results = run_suite(args.depth)
    if args.json:
        print(
            json.dumps(
                [
                    {**asdict(result), "expected_pass": expected}
                    for result, expected in results
                ],
                indent=2,
            )
        )
    else:
        print(text_report(results, args.depth), end="")

    expectations_met = all(
        result.passed == expected and not result.truncated
        for result, expected in results
    )
    return 0 if expectations_met else 1


if __name__ == "__main__":
    raise SystemExit(main())

