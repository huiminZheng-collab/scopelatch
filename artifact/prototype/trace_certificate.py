"""Export Python lifecycle executions as Lean-replayable certificates."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Mapping, Sequence

from .lifecycle import LifecycleMonitor
from .verigate import Request


_LEAN_CONSTRUCTORS = {
    "reserve": "reserve",
    "execute": "execute",
    "abort": "abort",
    "crash": "crash",
    "commit": "commit",
    "resolve_committed": "resolveCommitted",
    "resolve_failed": "resolveFailed",
}

_PHASES = {
    "available",
    "reserved",
    "effected",
    "unknown",
    "committed",
    "retired",
}


def _require_trace(condition: bool, message: str) -> None:
    """Keep fixture construction and its side effects active under ``-O``."""

    if not condition:
        raise RuntimeError(f"reference trace construction failed: {message}")


def _natural(value: object, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{field} must be a natural number")
    return value


def _lean_action(action: Mapping[str, object], permit_count: int) -> str:
    name = action.get("action")
    if name == "revoke":
        if "permit_index" in action:
            raise ValueError("revoke must not carry a permit_index")
        return "  .revoke"
    if not isinstance(name, str) or name not in _LEAN_CONSTRUCTORS:
        raise ValueError(f"unsupported lifecycle action: {name!r}")
    permit_index = _natural(action.get("permit_index"), "permit_index")
    if permit_index >= permit_count:
        raise ValueError("permit_index is outside the declared permit universe")
    constructor = _LEAN_CONSTRUCTORS[name]
    return f"  .{constructor} ⟨{permit_index}, by decide⟩"


def _index_list(value: object, field: str, permit_count: int) -> list[int]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise ValueError(f"{field} must be a sequence")
    indices = [_natural(index, field) for index in value]
    if any(index >= permit_count for index in indices):
        raise ValueError(f"{field} contains an out-of-range permit")
    return indices


def _lean_snapshot_guard(
    action: Mapping[str, object],
    permit_count: int,
    prefix_length: int,
) -> str:
    raw_snapshot = action.get("after")
    if not isinstance(raw_snapshot, Mapping):
        raise ValueError("each accepted action needs an after snapshot")

    raw_phases = raw_snapshot.get("phases")
    if not isinstance(raw_phases, Sequence) or isinstance(
        raw_phases, (str, bytes)
    ):
        raise ValueError("snapshot phases must be a sequence")
    phases = list(raw_phases)
    if len(phases) != permit_count or any(
        not isinstance(phase, str) or phase not in _PHASES
        for phase in phases
    ):
        raise ValueError("snapshot phases do not match the permit universe")

    effects = _index_list(
        raw_snapshot.get("effects"),
        "snapshot effects",
        permit_count,
    )
    audit = _index_list(
        raw_snapshot.get("audit"),
        "snapshot audit",
        permit_count,
    )
    revoked = raw_snapshot.get("revoked")
    if not isinstance(revoked, bool):
        raise ValueError("snapshot revoked must be a boolean")

    phase_source = ", ".join(f".{phase}" for phase in phases)
    effect_source = ", ".join(str(index) for index in effects)
    audit_source = ", ".join(str(index) for index in audit)
    revoked_source = "true" if revoked else "false"
    return f"""#guard (run (State.initial : State (Fin {permit_count}))
  (actions.take {prefix_length})).map snapshot =
  some ([{phase_source}], [{effect_source}], [{audit_source}], {revoked_source})"""


def render_lean_certificate(trace: Mapping[str, object]) -> str:
    """Render a trace plus executable final-state checks as Lean source."""

    if trace.get("schema") != "verigate.lifecycle-trace.v2":
        raise ValueError("unsupported trace schema")
    permit_count = _natural(trace.get("permit_count"), "permit_count")
    if permit_count == 0:
        raise ValueError("a replay certificate needs at least one permit")

    raw_actions = trace.get("actions")
    if not isinstance(raw_actions, Sequence) or isinstance(
        raw_actions, (str, bytes)
    ):
        raise ValueError("actions must be a sequence")
    actions: list[Mapping[str, object]] = []
    for sequence, action in enumerate(raw_actions):
        if not isinstance(action, Mapping):
            raise ValueError("each action must be an object")
        if action.get("sequence") != sequence:
            raise ValueError("action sequence numbers must be contiguous")
        actions.append(action)

    effect_count = _natural(trace.get("effect_count"), "effect_count")
    audit_count = _natural(trace.get("audit_count"), "audit_count")
    revoked = trace.get("revoked")
    if not isinstance(revoked, bool):
        raise ValueError("revoked must be a boolean")

    rendered_actions = ",\n".join(
        _lean_action(action, permit_count) for action in actions
    )
    snapshot_guards = "\n".join(
        _lean_snapshot_guard(action, permit_count, sequence + 1)
        for sequence, action in enumerate(actions)
    )
    revoked_literal = "true" if revoked else "false"
    return f"""import VeriGate.Executable

set_option autoImplicit false

namespace VeriGate.GeneratedPythonTrace

def actions : List (Action (Fin {permit_count})) := [
{rendered_actions}
]

def snapshot (state : State (Fin {permit_count})) :
    List Phase × List Nat × List Nat × Bool :=
  ((List.finRange {permit_count}).map state.phase,
    state.effects.map Fin.val,
    state.audit.map Fin.val,
    state.revoked)

-- Check the complete Python projection after every accepted event.
{snapshot_guards}

#guard (run (State.initial : State (Fin {permit_count})) actions).isSome
#guard (run (State.initial : State (Fin {permit_count})) actions).map
  (fun state => state.effects.length) = some {effect_count}
#guard (run (State.initial : State (Fin {permit_count})) actions).map
  (fun state => state.audit.length) = some {audit_count}
#guard (run (State.initial : State (Fin {permit_count})) actions).map
  (fun state => state.revoked) = some {revoked_literal}

theorem replay_has_budget_bound {{finish : State (Fin {permit_count})}}
    (accepted :
      run (State.initial : State (Fin {permit_count})) actions = some finish) :
    finish.effects.length <= {permit_count} :=
  run_fin_budget_safety accepted

end VeriGate.GeneratedPythonTrace
"""


def build_reference_trace() -> dict[str, object]:
    """Exercise crash recovery and revocation in one accepted Python trace."""

    monitor = LifecycleMonitor()
    monitor.start_task("refinement-task", "refinement-session")
    request = Request(
        task_id="refinement-task",
        session_id="refinement-session",
        tool="filesystem.delete",
        arguments={"path": "workspace/scratch.txt"},
    )
    grant = monitor.issue(request, max_uses=2)

    first = monitor.reserve(grant.token, request)
    _require_trace(
        first.allowed and first.attempt_id is not None,
        "first reservation",
    )
    _require_trace(monitor.mark_effected(first.attempt_id).allowed, "first effect")
    _require_trace(
        monitor.crash_after_effect(first.attempt_id).allowed,
        "first crash",
    )
    _require_trace(
        monitor.resolve_unknown(first.attempt_id, committed=True).allowed,
        "first unknown resolution",
    )

    second = monitor.reserve(grant.token, request)
    _require_trace(
        second.allowed and second.attempt_id is not None,
        "second reservation",
    )
    monitor.revoke(grant.token)
    _require_trace(
        monitor.mark_effected(second.attempt_id).allowed,
        "second effect after revocation",
    )
    _require_trace(monitor.commit(second.attempt_id).allowed, "second commit")
    _require_trace(monitor.check_invariants(), "final lifecycle invariants")
    return monitor.export_trace(grant.token)


def build_all_actions_trace() -> dict[str, object]:
    """Cover every executable action and both sides of revocation."""

    monitor = LifecycleMonitor()
    monitor.start_task("all-actions-task", "all-actions-session")
    request = Request(
        task_id="all-actions-task",
        session_id="all-actions-session",
        tool="filesystem.delete",
        arguments={"path": "workspace/generated.tmp"},
    )
    grant = monitor.issue(request, max_uses=5)

    reusable = monitor.reserve(grant.token, request)
    _require_trace(
        reusable.allowed and reusable.attempt_id is not None,
        "reusable reservation",
    )
    _require_trace(
        monitor.abort_before_effect(reusable.attempt_id).allowed,
        "reusable abort",
    )
    committed = monitor.reserve(grant.token, request)
    _require_trace(
        committed.allowed and committed.attempt_id is not None,
        "committed reservation",
    )
    _require_trace(
        monitor.mark_effected(committed.attempt_id).allowed,
        "committed effect",
    )
    _require_trace(monitor.commit(committed.attempt_id).allowed, "commit")

    failed = monitor.reserve(grant.token, request)
    _require_trace(
        failed.allowed and failed.attempt_id is not None,
        "failed reservation",
    )
    _require_trace(monitor.mark_effected(failed.attempt_id).allowed, "failed effect")
    _require_trace(
        monitor.crash_after_effect(failed.attempt_id).allowed,
        "failed crash",
    )
    _require_trace(
        monitor.resolve_unknown(failed.attempt_id, committed=False).allowed,
        "failed unknown resolution",
    )

    recovered = monitor.reserve(grant.token, request)
    _require_trace(
        recovered.allowed and recovered.attempt_id is not None,
        "recovered reservation",
    )
    _require_trace(
        monitor.mark_effected(recovered.attempt_id).allowed,
        "recovered effect",
    )
    _require_trace(
        monitor.crash_after_effect(recovered.attempt_id).allowed,
        "recovered crash",
    )
    _require_trace(
        monitor.resolve_unknown(
            recovered.attempt_id,
            committed=True,
        ).allowed,
        "recovered unknown resolution",
    )

    post_revoke_commit = monitor.reserve(grant.token, request)
    post_revoke_abort = monitor.reserve(grant.token, request)
    _require_trace(
        post_revoke_commit.allowed and post_revoke_commit.attempt_id is not None,
        "post-revocation commit reservation",
    )
    _require_trace(
        post_revoke_abort.allowed and post_revoke_abort.attempt_id is not None,
        "post-revocation abort reservation",
    )
    monitor.revoke(grant.token)
    _require_trace(
        monitor.mark_effected(post_revoke_commit.attempt_id).allowed,
        "post-revocation effect",
    )
    _require_trace(
        monitor.commit(post_revoke_commit.attempt_id).allowed,
        "post-revocation commit",
    )
    _require_trace(
        monitor.abort_before_effect(post_revoke_abort.attempt_id).allowed,
        "post-revocation abort",
    )

    _require_trace(monitor.check_invariants(), "all-actions lifecycle invariants")
    return monitor.export_trace(grant.token)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate the Python-to-Lean refinement fixture."
    )
    parser.add_argument("--lean-output", required=True, type=Path)
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()

    trace = build_all_actions_trace()
    args.lean_output.parent.mkdir(parents=True, exist_ok=True)
    args.lean_output.write_text(
        render_lean_certificate(trace),
        encoding="utf-8",
    )
    if args.json_output is not None:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(
            json.dumps(trace, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
