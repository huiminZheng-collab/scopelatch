from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import replace
import json
import os
from pathlib import Path
import tempfile
import unittest

from prototype.openclaw_adapter import PathObjectBinder
from prototype.persistent_adapter import (
    CrashPoint,
    InjectedCrash,
    SQLiteApprovalAdapter,
)
from prototype.stable_handle_executor import (
    StableHandleError,
    StableHandleExecutor,
)


FIXTURE = (
    Path(__file__).parents[1]
    / "formal"
    / "openclaw"
    / "fixtures"
    / "before-tool-call-v2026.8.1.json"
)


class StableHandleExecutorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        temporary = Path(self.temporary_directory.name)
        self.workspace = temporary / "workspace"
        self.workspace.mkdir()
        self.notes = self.workspace / "notes"
        self.notes.mkdir()
        self.target = self.notes / "report.txt"
        self.target.write_text("approved object", encoding="utf-8")
        self.database = temporary / "handles.sqlite3"
        self.store = SQLiteApprovalAdapter(self.database)
        self.addCleanup(self.store.close)
        self.executor = StableHandleExecutor(
            self.store,
            PathObjectBinder(self.workspace),
        )
        fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.event = fixture["event"]
        self.context = fixture["context"]

    def prepare(self, event=None):
        call = self.executor.prepare(event or self.event, self.context)
        self.addCleanup(call.close)
        return call

    def read_event(self) -> dict:
        event = deepcopy(self.event)
        event["toolName"] = "read"
        event["params"] = {"path": "notes/report.txt"}
        return event

    def issue_and_acquire(self, call) -> str:
        token = self.executor.issue(call)
        self.executor.acquire(token, call)
        return token

    def test_write_uses_open_descriptor_and_commits_once(self) -> None:
        call = self.prepare()
        token = self.issue_and_acquire(call)

        result = self.executor.dispatch(token, call)

        self.assertTrue(result.allowed)
        self.assertEqual(result.reason, "committed")
        self.assertEqual(result.bytes_written, len(b"draft"))
        self.assertEqual(self.target.read_text(encoding="utf-8"), "draft")
        self.assertEqual(self.store.snapshot(token).committed_count, 1)

    def test_read_returns_exact_bytes_without_modification(self) -> None:
        call = self.prepare(self.read_event())
        token = self.issue_and_acquire(call)

        result = self.executor.dispatch(token, call)

        self.assertTrue(result.allowed)
        self.assertEqual(result.output, b"approved object")
        self.assertEqual(result.bytes_written, 0)
        self.assertEqual(
            self.target.read_text(encoding="utf-8"),
            "approved object",
        )

    def test_mutating_original_event_cannot_change_sealed_payload(self) -> None:
        call = self.prepare()
        token = self.issue_and_acquire(call)
        self.event["params"]["content"] = "attacker mutation"

        result = self.executor.dispatch(token, call)

        self.assertTrue(result.allowed)
        self.assertEqual(self.target.read_text(encoding="utf-8"), "draft")

    def test_replacement_after_open_cannot_redirect_write(self) -> None:
        alias = self.notes / "approved-alias.txt"
        try:
            os.link(self.target, alias)
        except OSError:
            alias = None

        call = self.prepare()
        token = self.issue_and_acquire(call)
        replacement = self.notes / "replacement.txt"
        replacement.write_text("attacker object", encoding="utf-8")
        try:
            os.replace(replacement, self.target)
            replaced = True
        except OSError:
            replaced = False

        result = self.executor.dispatch(token, call)

        self.assertTrue(result.allowed)
        if replaced:
            self.assertEqual(
                self.target.read_text(encoding="utf-8"),
                "attacker object",
            )
            if alias is not None:
                self.assertEqual(alias.read_text(encoding="utf-8"), "draft")
        else:
            self.assertEqual(self.target.read_text(encoding="utf-8"), "draft")

    def test_delete_and_recreate_cannot_redirect_read(self) -> None:
        call = self.prepare(self.read_event())
        token = self.issue_and_acquire(call)
        try:
            self.target.unlink()
            self.target.write_text("replacement object", encoding="utf-8")
            recreated = True
        except OSError:
            recreated = False

        result = self.executor.dispatch(token, call)

        self.assertTrue(result.allowed)
        self.assertEqual(result.output, b"approved object")
        if recreated:
            self.assertEqual(
                self.target.read_text(encoding="utf-8"),
                "replacement object",
            )

    def test_replacement_after_issue_before_acquire_is_detected(self) -> None:
        call = self.prepare()
        token = self.executor.issue(call)
        if call.identity.birthtime_ns is None:
            changed_generation = replace(
                call.identity,
                ctime_ns=call.identity.ctime_ns + 1,
            )
        else:
            changed_generation = replace(
                call.identity,
                birthtime_ns=call.identity.birthtime_ns + 1,
            )
        self.assertFalse(
            call.identity.same_approved_generation(changed_generation)
        )
        replacement = self.notes / "replacement.txt"
        replacement.write_text("attacker object", encoding="utf-8")
        os.replace(replacement, self.target)

        with self.assertRaisesRegex(
            StableHandleError,
            "opened-object-mismatch",
        ):
            self.executor.acquire(token, call)

        self.assertEqual(
            self.target.read_text(encoding="utf-8"),
            "attacker object",
        )
        self.assertFalse(call.acquired)
        denied = self.executor.dispatch(token, call)
        self.assertEqual(denied.reason, "stable-handle:not-acquired")
        self.assertEqual(self.store.snapshot(token).available_count, 1)

    def test_closed_handle_is_denied_before_reservation(self) -> None:
        call = self.prepare()
        token = self.issue_and_acquire(call)
        call.close()

        result = self.executor.dispatch(token, call)

        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "stable-handle:closed")
        self.assertEqual(self.store.snapshot(token).available_count, 1)

    def test_wrong_token_is_denied_before_reservation(self) -> None:
        call = self.prepare()
        token = self.issue_and_acquire(call)

        result = self.executor.dispatch("not-the-issued-token", call)

        self.assertFalse(result.allowed)
        self.assertEqual(result.reason, "stable-handle:token-mismatch")
        self.assertEqual(self.store.snapshot(token).available_count, 1)

    def test_nonexistent_directory_and_unsupported_tool_fail_closed(self) -> None:
        missing = deepcopy(self.event)
        missing["params"]["path"] = "notes/missing.txt"
        with self.assertRaisesRegex(
            StableHandleError,
            "existing-target-required",
        ):
            self.executor.prepare(missing, self.context)

        directory = self.read_event()
        directory["params"]["path"] = "notes"
        with self.assertRaisesRegex(StableHandleError, "regular-file-required"):
            self.executor.prepare(directory, self.context)

        edit = deepcopy(self.event)
        edit["toolName"] = "edit"
        edit["params"] = {"path": "notes/report.txt"}
        with self.assertRaisesRegex(
            StableHandleError,
            "unsupported-handle-tool",
        ):
            self.executor.prepare(edit, self.context)

    def test_parameter_shape_and_payload_bound_fail_closed(self) -> None:
        extra = deepcopy(self.event)
        extra["params"]["encoding"] = "utf-8"
        with self.assertRaisesRegex(
            StableHandleError,
            "write-parameters-must-be-path-content",
        ):
            self.executor.prepare(extra, self.context)

        bounded = StableHandleExecutor(
            self.store,
            PathObjectBinder(self.workspace),
            max_file_bytes=4,
        )
        with self.assertRaisesRegex(
            StableHandleError,
            "write-content-too-large",
        ):
            bounded.prepare(self.event, self.context)

    def test_concurrent_dispatch_has_one_effect(self) -> None:
        call = self.prepare()
        token = self.issue_and_acquire(call)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(
                pool.map(lambda _: self.executor.dispatch(token, call), range(8))
            )

        self.assertEqual(sum(result.allowed for result in results), 1)
        self.assertEqual(self.target.read_text(encoding="utf-8"), "draft")
        self.assertEqual(self.store.snapshot(token).committed_count, 1)

    def test_crash_after_effect_quarantines_without_replay(self) -> None:
        call = self.prepare()
        token = self.issue_and_acquire(call)

        with self.assertRaises(InjectedCrash):
            self.executor.dispatch(token, call, crash_at=CrashPoint.AFTER_EFFECT)

        self.assertEqual(self.target.read_text(encoding="utf-8"), "draft")
        self.assertTrue(call.closed)
        restarted = SQLiteApprovalAdapter(self.database)
        self.addCleanup(restarted.close)
        self.assertEqual(restarted.recover(), 1)
        self.assertEqual(restarted.snapshot(token).unknown_count, 1)
        restarted_executor = StableHandleExecutor(restarted, self.executor.binder)
        replay = restarted_executor.dispatch(token, call)
        self.assertFalse(replay.allowed)
        self.assertEqual(replay.reason, "stable-handle:closed")


if __name__ == "__main__":
    unittest.main()
