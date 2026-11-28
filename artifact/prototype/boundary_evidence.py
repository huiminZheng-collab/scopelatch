"""Executable evidence for assumptions deliberately outside the monitor.

These experiments are negative results, not attacks claimed to be prevented.
They distinguish fail-closed malformed storage from two complete-mediation
assumptions: no client may rewrite SQLite behind the adapter, and no writer may
mutate the same filesystem object through a hard-link alias.
"""

from __future__ import annotations

import argparse
from contextlib import closing
from copy import deepcopy
import json
import os
from pathlib import Path
import platform
import sqlite3
import sys
import tempfile
from typing import Any

from .openclaw_adapter import PathObjectBinder
from .persistent_adapter import (
    DurablePhase,
    ProcessLease,
    RecordingEffect,
    SQLiteApprovalAdapter,
)
from .stable_handle_executor import StableHandleExecutor
from .verigate import Request


FIXTURE = (
    Path(__file__).parents[1]
    / "formal"
    / "openclaw"
    / "fixtures"
    / "before-tool-call-v2026.8.1.json"
)


def _constructor_failure_releases_lease(path: Path) -> tuple[str, bool]:
    failure = "none"
    adapter: SQLiteApprovalAdapter | None = None
    try:
        adapter = SQLiteApprovalAdapter(path)
    except sqlite3.DatabaseError as error:
        failure = type(error).__name__
    finally:
        if adapter is not None:
            adapter.close()

    lease = ProcessLease(path.with_name(f"{path.name}.lease"))
    released = False
    try:
        lease.acquire()
        released = True
    finally:
        lease.release()
    return failure, released


def malformed_storage_evidence(root: Path) -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=True)
    corrupt = root / "corrupt.sqlite3"
    corrupt.write_bytes(b"this is not a SQLite database")
    corrupt_failure, corrupt_released = _constructor_failure_releases_lease(
        corrupt
    )

    source = root / "source.sqlite3"
    request = Request(
        task_id="truncate-task",
        session_id="truncate-session",
        tool="filesystem.write",
        arguments={"path": "notes/report.txt"},
    )
    adapter = SQLiteApprovalAdapter(source)
    try:
        adapter.issue(request, max_uses=1)
    finally:
        adapter.close()
    with closing(sqlite3.connect(source)) as connection:
        connection.execute("PRAGMA wal_checkpoint(FULL)")
    source_bytes = source.read_bytes()
    truncated = root / "truncated.sqlite3"
    truncated.write_bytes(source_bytes[: max(128, len(source_bytes) // 3)])
    truncated_failure, truncated_released = (
        _constructor_failure_releases_lease(truncated)
    )

    return {
        "corrupt_constructor_failed": corrupt_failure != "none",
        "corrupt_exception": corrupt_failure,
        "corrupt_lease_released": corrupt_released,
        "truncated_constructor_failed": truncated_failure != "none",
        "truncated_exception": truncated_failure,
        "truncated_lease_released": truncated_released,
    }


def noncooperating_sqlite_evidence(root: Path) -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=True)
    database = root / "bypass.sqlite3"
    request = Request(
        task_id="bypass-task",
        session_id="bypass-session",
        tool="filesystem.write",
        arguments={"path": "notes/report.txt", "content": "bounded"},
    )
    adapter = SQLiteApprovalAdapter(database)
    effect = RecordingEffect()
    try:
        token = adapter.issue(request, max_uses=1)
        first = adapter.invoke(token, request, effect)

        # This client intentionally ignores the process lease.  It erases the
        # attempt/audit rows and recycles the permit directly.
        with closing(sqlite3.connect(database)) as connection:
            connection.execute("DELETE FROM events WHERE token = ?", (token,))
            connection.execute(
                "DELETE FROM attempts WHERE token = ?", (token,)
            )
            changed = connection.execute(
                "UPDATE permits SET phase = ? WHERE token = ?",
                (DurablePhase.AVAILABLE.value, token),
            ).rowcount
            connection.commit()

        invariant_check_before_reuse = adapter.check_invariants()
        second = adapter.invoke(token, request, effect)
        snapshot = adapter.snapshot(token)
        return {
            "first_effect_allowed": first.allowed,
            "raw_client_changed_rows": changed,
            "lease_blocked_raw_client": False,
            "invariant_check_before_reuse": invariant_check_before_reuse,
            "second_effect_allowed": second.allowed,
            "external_effect_count": len(effect.keys),
            "database_committed_count": snapshot.committed_count,
            "database_event_count": len(snapshot.events),
            "counterexample_observed": (
                first.allowed
                and second.allowed
                and len(effect.keys) == 2
                and snapshot.committed_count == 1
            ),
        }
    finally:
        adapter.close()


def hard_link_content_evidence(root: Path) -> dict[str, Any]:
    root.mkdir(parents=True, exist_ok=True)
    workspace = root / "workspace"
    notes = workspace / "notes"
    notes.mkdir(parents=True)
    target = notes / "report.txt"
    target.write_text("approved object", encoding="utf-8")
    alias = notes / "alias.txt"
    database = root / "handles.sqlite3"

    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    event = deepcopy(fixture["event"])
    event["toolName"] = "read"
    event["params"] = {"path": "notes/report.txt"}
    context = fixture["context"]

    alias_created = False
    mutation_succeeded = False
    mutation_error: str | None = None
    output: bytes | None = None
    allowed = False
    store = SQLiteApprovalAdapter(database)
    call = None
    try:
        os.link(target, alias)
        alias_created = True
        executor = StableHandleExecutor(store, PathObjectBinder(workspace))
        call = executor.prepare(event, context)
        token = executor.issue(call)
        executor.acquire(token, call)
        try:
            alias.write_text("mutated through alias", encoding="utf-8")
            mutation_succeeded = True
        except OSError as error:
            mutation_error = type(error).__name__
        result = executor.dispatch(token, call)
        allowed = result.allowed
        output = result.output
    except OSError as error:
        mutation_error = type(error).__name__
    finally:
        if call is not None:
            call.close()
        store.close()

    observed = output.decode("utf-8") if output is not None else None
    return {
        "hard_link_created": alias_created,
        "alias_mutation_succeeded": mutation_succeeded,
        "alias_mutation_error": mutation_error,
        "dispatch_allowed": allowed,
        "observed_content": observed,
        "same_object_content_race_observed": (
            alias_created
            and mutation_succeeded
            and allowed
            and observed == "mutated through alias"
        ),
    }


def collect_boundary_evidence() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        return {
            "schema": "agent-approval.boundary-evidence.v1",
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "malformed_storage": malformed_storage_evidence(
                root / "malformed"
            ),
            "noncooperating_sqlite": noncooperating_sqlite_evidence(
                root / "sqlite"
            ),
            "hard_link_content": hard_link_content_evidence(
                root / "hard-link"
            ),
            "interpretation": (
                "Malformed stores fail during construction and release the "
                "lease. The SQLite and hard-link cases are expected "
                "counterexamples outside complete mediation, not prevented "
                "attacks."
            ),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    arguments = parser.parse_args(argv)
    evidence = collect_boundary_evidence()
    encoded = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if arguments.output is None:
        sys.stdout.write(encoded)
    else:
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_text(encoded, encoding="utf-8")
        print(arguments.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
