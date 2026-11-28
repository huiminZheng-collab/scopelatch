"""Generate a bounded Python-kernel-to-Lean equivalence certificate."""

from __future__ import annotations

import argparse
from collections import deque
import json
from pathlib import Path

from .lifecycle_kernel import (
    PERMIT_ACTIONS,
    LifecycleSnapshot,
    apply_snapshot_action,
    initial_snapshot,
)


_LEAN_CONSTRUCTORS = {
    "reserve": "reserve",
    "execute": "execute",
    "abort": "abort",
    "crash": "crash",
    "commit": "commit",
    "resolve_committed": "resolveCommitted",
    "resolve_failed": "resolveFailed",
}


def action_cases(permit_count: int) -> tuple[tuple[str, int | None], ...]:
    if permit_count <= 0:
        raise ValueError("permit_count must be positive")
    cases = tuple(
        (action, permit_index)
        for action in PERMIT_ACTIONS
        for permit_index in range(permit_count)
    )
    return cases + (("revoke", None),)


def enumerate_reachable_states(
    permit_count: int,
) -> tuple[LifecycleSnapshot, ...]:
    """Enumerate the complete reachable graph of the pure finite kernel."""

    actions = action_cases(permit_count)
    first = initial_snapshot(permit_count)
    states = [first]
    seen = {first}
    pending = deque([first])
    while pending:
        before = pending.popleft()
        for action, permit_index in actions:
            after = apply_snapshot_action(before, action, permit_index)
            if after is not None and after not in seen:
                seen.add(after)
                states.append(after)
                pending.append(after)
    return tuple(states)


def _lean_fin(index: int, permit_count: int) -> str:
    return f"⟨{index}, by decide⟩"


def _lean_action(
    action: str,
    permit_index: int | None,
    permit_count: int,
) -> str:
    if action == "revoke":
        return ".revoke"
    if permit_index is None:
        raise ValueError(f"{action} requires a permit index")
    return (
        f".{_LEAN_CONSTRUCTORS[action]} "
        f"{_lean_fin(permit_index, permit_count)}"
    )


def _lean_phase_list(phases: tuple[str, ...]) -> str:
    return "[" + ", ".join(f".{phase}" for phase in phases) + "]"


def _lean_fin_list(indices: tuple[int, ...], permit_count: int) -> str:
    values = ", ".join(
        _lean_fin(index, permit_count) for index in reversed(indices)
    )
    return f"[{values}]"


def _lean_nat_list(indices: tuple[int, ...]) -> str:
    return "[" + ", ".join(str(index) for index in reversed(indices)) + "]"


def _lean_snapshot(snapshot: LifecycleSnapshot) -> str:
    revoked = "true" if snapshot.revoked else "false"
    return (
        f"({_lean_phase_list(snapshot.phases)}, "
        f"{_lean_nat_list(snapshot.effects)}, "
        f"{_lean_nat_list(snapshot.audit)}, {revoked})"
    )


def _lean_state(
    number: int,
    snapshot: LifecycleSnapshot,
    permit_count: int,
) -> str:
    revoked = "true" if snapshot.revoked else "false"
    return f"""def state{number} : State (Fin {permit_count}) where
  phase := fun permit =>
    ({_lean_phase_list(snapshot.phases)} : List Phase).get permit
  effects := {_lean_fin_list(snapshot.effects, permit_count)}
  audit := {_lean_fin_list(snapshot.audit, permit_count)}
  revoked := {revoked}
"""


def build_kernel_certificate(
    permit_count: int = 2,
) -> tuple[str, dict[str, int | str]]:
    """Render every reachable state/action result as a Lean computation."""

    states = enumerate_reachable_states(permit_count)
    actions = action_cases(permit_count)
    definitions = "\n".join(
        _lean_state(number, state, permit_count)
        for number, state in enumerate(states)
    )
    guards: list[str] = []
    accepted = 0
    for number, before in enumerate(states):
        for action, permit_index in actions:
            lean_action = _lean_action(action, permit_index, permit_count)
            after = apply_snapshot_action(before, action, permit_index)
            if after is None:
                expected = "none"
            else:
                accepted += 1
                expected = f"some {_lean_snapshot(after)}"
            guards.append(
                f"#guard (applyAction state{number} ({lean_action})).map "
                f"snapshot = {expected}"
            )

    checked_cases = len(states) * len(actions)
    statistics: dict[str, int | str] = {
        "schema": "verigate.kernel-refinement.v1",
        "permit_count": permit_count,
        "reachable_states": len(states),
        "actions_per_state": len(actions),
        "checked_cases": checked_cases,
        "accepted_cases": accepted,
        "rejected_cases": checked_cases - accepted,
    }
    source = f"""import VeriGate.Executable

set_option autoImplicit false

namespace VeriGate.GeneratedKernelRefinement

def snapshot (state : State (Fin {permit_count})) :
    List Phase × List Nat × List Nat × Bool :=
  ((List.finRange {permit_count}).map state.phase,
    state.effects.map Fin.val,
    state.audit.map Fin.val,
    state.revoked)

{definitions}
-- Exhaustive finite refinement: every action on every Python-reachable state.
{chr(10).join(guards)}

end VeriGate.GeneratedKernelRefinement
"""
    return source, statistics


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate the bounded Python-kernel Lean certificate."
    )
    parser.add_argument("--permit-count", type=int, default=2)
    parser.add_argument("--lean-output", required=True, type=Path)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()

    source, statistics = build_kernel_certificate(args.permit_count)
    args.lean_output.parent.mkdir(parents=True, exist_ok=True)
    args.lean_output.write_text(source, encoding="utf-8")
    if args.json_output is not None:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(
            json.dumps(statistics, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
