"""Pure abstract transition kernel shared by refinement checks.

The executable monitor stores substantially more data than the Lean model.
This module defines only the projection that both implementations share.  It
is deliberately free of locks, clocks, UUIDs, requests, and mutable objects.
"""

from __future__ import annotations

from dataclasses import dataclass


PHASES = frozenset(
    {
        "available",
        "reserved",
        "effected",
        "unknown",
        "committed",
        "retired",
    }
)

PERMIT_ACTIONS = (
    "reserve",
    "execute",
    "abort",
    "crash",
    "commit",
    "resolve_committed",
    "resolve_failed",
)

ALL_ACTIONS = PERMIT_ACTIONS + ("revoke",)


@dataclass(frozen=True)
class LifecycleSnapshot:
    """Concrete grant state projected onto the Lean lifecycle fields.

    Effect and audit indices are kept in Python's chronological append order.
    The certificate generator reverses them because the Lean model prepends.
    """

    phases: tuple[str, ...]
    effects: tuple[int, ...]
    audit: tuple[int, ...]
    revoked: bool


def initial_snapshot(permit_count: int) -> LifecycleSnapshot:
    if permit_count <= 0:
        raise ValueError("permit_count must be positive")
    return LifecycleSnapshot(
        phases=("available",) * permit_count,
        effects=(),
        audit=(),
        revoked=False,
    )


def apply_snapshot_action(
    before: LifecycleSnapshot,
    action: str,
    permit_index: int | None = None,
) -> LifecycleSnapshot | None:
    """Apply one abstract action, returning ``None`` when it is rejected."""

    if action not in ALL_ACTIONS:
        raise ValueError(f"unsupported lifecycle action: {action!r}")
    if len(before.phases) == 0 or any(
        phase not in PHASES for phase in before.phases
    ):
        raise ValueError("snapshot has an invalid permit universe")

    if action == "revoke":
        if permit_index is not None:
            raise ValueError("revoke must not carry a permit index")
        if before.revoked:
            return None
        return LifecycleSnapshot(
            phases=before.phases,
            effects=before.effects,
            audit=before.audit,
            revoked=True,
        )

    if (
        not isinstance(permit_index, int)
        or isinstance(permit_index, bool)
        or permit_index < 0
        or permit_index >= len(before.phases)
    ):
        raise ValueError("permit action needs an in-range permit index")

    current = before.phases[permit_index]
    next_phase: str
    effects = before.effects
    audit = before.audit
    if action == "reserve":
        if before.revoked or current != "available":
            return None
        next_phase = "reserved"
    elif action == "execute":
        if current != "reserved":
            return None
        next_phase = "effected"
        effects += (permit_index,)
    elif action == "abort":
        if current != "reserved":
            return None
        next_phase = "retired" if before.revoked else "available"
    elif action == "crash":
        if current != "effected":
            return None
        next_phase = "unknown"
    elif action == "commit":
        if current != "effected":
            return None
        next_phase = "committed"
        audit += (permit_index,)
    elif action == "resolve_committed":
        if current != "unknown":
            return None
        next_phase = "committed"
        audit += (permit_index,)
    else:
        if current != "unknown":
            return None
        next_phase = "retired"

    phases = list(before.phases)
    phases[permit_index] = next_phase
    return LifecycleSnapshot(
        phases=tuple(phases),
        effects=effects,
        audit=audit,
        revoked=before.revoked,
    )
