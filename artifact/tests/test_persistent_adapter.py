from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import threading
import unittest

from prototype.persistent_adapter import (
    CrashPoint,
    DurablePhase,
    InjectedCrash,
    LeaseUnavailable,
    RecordingEffect,
    SQLiteApprovalAdapter,
)
from prototype.verigate import Request


class PersistentAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.path = Path(self.temporary_directory.name) / "verigate.sqlite3"
        self.adapter = SQLiteApprovalAdapter(self.path)
        self.addCleanup(self.adapter.close)
        self.request = Request(
            task_id="durable-task",
            session_id="durable-session",
            tool="filesystem.delete",
            arguments={"path": "workspace/durable.tmp"},
        )

    def issue(self, max_uses: int = 1) -> str:
        return self.adapter.issue(self.request, max_uses=max_uses)

    def reopen(self) -> SQLiteApprovalAdapter:
        self.adapter.close()
        reopened = SQLiteApprovalAdapter(self.path)
        self.addCleanup(reopened.close)
        return reopened

    def test_second_live_owner_is_rejected(self) -> None:
        with self.assertRaises(LeaseUnavailable):
            SQLiteApprovalAdapter(self.path)

    def test_explicit_close_releases_process_lease(self) -> None:
        lease_path = self.adapter.lease_path
        self.assertTrue(lease_path.exists())
        self.adapter.close()
        reopened = SQLiteApprovalAdapter(self.path)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.lease_path, lease_path)

    def test_process_termination_releases_process_lease(self) -> None:
        self.adapter.close()
        repository = Path(__file__).resolve().parents[1]
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(repository)
        child_code = (
            "from pathlib import Path; import sys, time; "
            "from prototype.persistent_adapter import SQLiteApprovalAdapter; "
            "adapter = SQLiteApprovalAdapter(Path(sys.argv[1])); "
            "print('LEASED', flush=True); time.sleep(60)"
        )
        process = subprocess.Popen(
            [sys.executable, "-c", child_code, str(self.path)],
            cwd=repository,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert process.stdout is not None
            ready = process.stdout.readline().strip()
            if ready != "LEASED":
                assert process.stderr is not None
                self.fail(process.stderr.read())
            with self.assertRaises(LeaseUnavailable):
                SQLiteApprovalAdapter(self.path)
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=10)
            if process.stdout is not None:
                process.stdout.close()
            if process.stderr is not None:
                process.stderr.close()

        reopened = SQLiteApprovalAdapter(self.path)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.recover(), 0)

    def test_database_uses_wal_and_full_synchronous_commits(self) -> None:
        settings = self.adapter.sqlite_settings()
        self.assertEqual(settings["journal_mode"], "wal")
        self.assertEqual(settings["synchronous"], 2)
        self.assertEqual(settings["foreign_keys"], 1)

    def test_normal_commit_survives_reopen(self) -> None:
        token = self.issue()
        effect = RecordingEffect()
        decision = self.adapter.invoke(token, self.request, effect)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.reason, "committed")
        self.assertEqual(len(effect.keys), 1)

        reopened = self.reopen()
        self.assertEqual(reopened.recover(), 0)
        snapshot = reopened.snapshot(token)
        self.assertEqual(snapshot.committed_count, 1)
        self.assertEqual(snapshot.available_count, 0)
        self.assertEqual(snapshot.events, ("issue", "prepare", "commit"))
        self.assertTrue(reopened.check_invariants())

    def test_crash_after_prepare_quarantines_even_without_effect(self) -> None:
        token = self.issue()
        effect = RecordingEffect()
        with self.assertRaises(InjectedCrash) as crash:
            self.adapter.invoke(
                token,
                self.request,
                effect,
                crash_at=CrashPoint.AFTER_PREPARE,
            )
        self.assertEqual(crash.exception.point, CrashPoint.AFTER_PREPARE)
        self.assertEqual(effect.keys, ())

        restarted = self.reopen()
        before = restarted.snapshot(token)
        self.assertEqual(before.phases, (DurablePhase.PREPARED.value,))
        attempt_id = before.attempts[0][0]
        self.assertEqual(restarted.recover(), 1)
        self.assertEqual(restarted.recover(), 0)
        after = restarted.snapshot(token)
        self.assertEqual(after.unknown_count, 1)
        self.assertEqual(after.available_count, 0)
        self.assertFalse(restarted.retry(attempt_id).allowed)
        denied = restarted.invoke(token, self.request, effect)
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason, "budget-exhausted")
        self.assertEqual(effect.keys, ())

    def test_crash_after_effect_never_automatically_retries(self) -> None:
        token = self.issue()
        effect = RecordingEffect()
        with self.assertRaises(InjectedCrash) as crash:
            self.adapter.invoke(
                token,
                self.request,
                effect,
                crash_at=CrashPoint.AFTER_EFFECT,
            )
        self.assertEqual(crash.exception.point, CrashPoint.AFTER_EFFECT)
        self.assertEqual(len(effect.keys), 1)

        restarted = self.reopen()
        attempt_id = restarted.snapshot(token).attempts[0][0]
        self.assertEqual(restarted.recover(), 1)
        retry = restarted.retry(attempt_id)
        self.assertFalse(retry.allowed)
        self.assertEqual(retry.reason, "outcome-unknown")
        denied = restarted.invoke(token, self.request, effect)
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason, "budget-exhausted")
        self.assertEqual(len(effect.keys), 1)

        resolved = restarted.resolve_unknown(attempt_id, committed=True)
        self.assertTrue(resolved.allowed)
        self.assertEqual(restarted.snapshot(token).committed_count, 1)

    def test_crash_after_commit_preserves_known_outcome(self) -> None:
        token = self.issue()
        effect = RecordingEffect()
        with self.assertRaises(InjectedCrash) as crash:
            self.adapter.invoke(
                token,
                self.request,
                effect,
                crash_at=CrashPoint.AFTER_COMMIT,
            )
        self.assertEqual(crash.exception.point, CrashPoint.AFTER_COMMIT)
        self.assertEqual(len(effect.keys), 1)

        restarted = self.reopen()
        self.assertEqual(restarted.recover(), 0)
        self.assertEqual(restarted.snapshot(token).committed_count, 1)

    def test_effect_exception_is_treated_as_ambiguous(self) -> None:
        token = self.issue()
        observed: list[str] = []

        def uncertain_effect(key: str) -> None:
            observed.append(key)
            raise RuntimeError("connection dropped after request dispatch")

        with self.assertRaisesRegex(RuntimeError, "connection dropped"):
            self.adapter.invoke(token, self.request, uncertain_effect)
        snapshot = self.adapter.snapshot(token)
        self.assertEqual(len(observed), 1)
        self.assertEqual(snapshot.unknown_count, 1)
        self.assertEqual(snapshot.events[-1], "effect-exception")
        self.assertTrue(self.adapter.check_invariants())

    def test_atomic_reservation_bounds_concurrent_effects(self) -> None:
        token = self.issue(max_uses=2)
        effect = RecordingEffect()
        barrier = threading.Barrier(16)

        def invoke(_: int):
            barrier.wait()
            return self.adapter.invoke(token, self.request, effect)

        with ThreadPoolExecutor(max_workers=16) as pool:
            decisions = list(pool.map(invoke, range(16)))

        winners = [decision for decision in decisions if decision.allowed]
        self.assertEqual(len(winners), 2)
        self.assertEqual(len(effect.keys), 2)
        self.assertEqual(len(set(effect.keys)), 2)
        snapshot = self.adapter.snapshot(token)
        self.assertEqual(snapshot.committed_count, 2)
        self.assertEqual(snapshot.available_count, 0)
        self.assertTrue(self.adapter.check_invariants())

    def test_scope_and_action_denials_are_durable_stutters(self) -> None:
        token = self.issue()
        before = self.adapter.snapshot(token)
        wrong_scope = Request(
            task_id="other-task",
            session_id=self.request.session_id,
            tool=self.request.tool,
            arguments=self.request.arguments,
        )
        wrong_action = Request(
            task_id=self.request.task_id,
            session_id=self.request.session_id,
            tool=self.request.tool,
            arguments={"path": "workspace/other.tmp"},
        )
        self.assertEqual(
            self.adapter.invoke(token, wrong_scope, lambda _: None).reason,
            "scope-mismatch",
        )
        self.assertEqual(
            self.adapter.invoke(token, wrong_action, lambda _: None).reason,
            "action-mismatch",
        )
        self.assertEqual(self.adapter.snapshot(token), before)

    def test_failed_resolution_retires_without_restoring_budget(self) -> None:
        token = self.issue()
        with self.assertRaises(InjectedCrash):
            self.adapter.invoke(
                token,
                self.request,
                lambda _: None,
                crash_at=CrashPoint.AFTER_PREPARE,
            )
        restarted = self.reopen()
        attempt_id = restarted.snapshot(token).attempts[0][0]
        restarted.recover()
        resolution = restarted.resolve_unknown(
            attempt_id,
            committed=False,
        )
        self.assertTrue(resolution.allowed)
        snapshot = restarted.snapshot(token)
        self.assertEqual(snapshot.retired_count, 1)
        self.assertEqual(snapshot.available_count, 0)


if __name__ == "__main__":
    unittest.main()
