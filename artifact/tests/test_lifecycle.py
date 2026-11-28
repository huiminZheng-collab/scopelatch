from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
import threading
import unittest

from prototype.lifecycle import (
    AttemptState,
    LifecycleInvariantError,
    LifecycleMonitor,
)
from prototype.verigate import Request


class LifecycleMonitorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.monitor = LifecycleMonitor()
        self.monitor.start_task("task-a", "session-1")
        self.request = Request(
            task_id="task-a",
            session_id="session-1",
            tool="filesystem.delete",
            arguments={"path": "workspace/scratch.txt"},
        )

    def reserve(self, max_uses: int = 1):
        grant = self.monitor.issue(self.request, max_uses=max_uses)
        decision = self.monitor.reserve(grant.token, self.request)
        self.assertTrue(decision.allowed)
        self.assertIsNotNone(decision.attempt_id)
        return grant, decision

    @staticmethod
    def race(*operations):
        barrier = threading.Barrier(len(operations))

        def start_together(operation):
            barrier.wait()
            return operation()

        with ThreadPoolExecutor(max_workers=len(operations)) as pool:
            futures = [pool.submit(start_together, op) for op in operations]
            return [future.result() for future in futures]

    def test_budget_is_atomically_reserved_under_concurrency(self) -> None:
        grant = self.monitor.issue(self.request, max_uses=2)
        with ThreadPoolExecutor(max_workers=16) as pool:
            decisions = list(
                pool.map(
                    lambda _: self.monitor.reserve(grant.token, self.request),
                    range(64),
                )
            )
        winners = [decision for decision in decisions if decision.allowed]
        self.assertEqual(len(winners), 2)
        self.assertEqual(len({winner.permit_id for winner in winners}), 2)
        for winner in winners:
            self.assertTrue(self.monitor.mark_effected(winner.attempt_id).allowed)
            self.assertTrue(self.monitor.commit(winner.attempt_id).allowed)
        self.assertEqual(len(self.monitor.effects), 2)
        self.assertEqual(len(self.monitor.audit), 2)
        self.assertTrue(self.monitor.check_invariants())

    def test_execute_and_abort_have_one_linearization_winner(self) -> None:
        for _ in range(20):
            grant, decision = self.reserve()
            results = self.race(
                lambda: self.monitor.mark_effected(decision.attempt_id),
                lambda: self.monitor.abort_before_effect(decision.attempt_id),
            )
            self.assertEqual(sum(result.allowed for result in results), 1)
            self.assertEqual(len(grant.events), 2)
            self.assertIn(
                grant.events[-1].action,
                {"execute", "abort"},
            )
            self.assertTrue(self.monitor.check_invariants())

    def test_commit_and_crash_have_one_linearization_winner(self) -> None:
        for _ in range(20):
            grant, decision = self.reserve()
            self.assertTrue(
                self.monitor.mark_effected(decision.attempt_id).allowed
            )
            results = self.race(
                lambda: self.monitor.commit(decision.attempt_id),
                lambda: self.monitor.crash_after_effect(decision.attempt_id),
            )
            self.assertEqual(sum(result.allowed for result in results), 1)
            self.assertEqual(len(grant.events), 3)
            self.assertIn(grant.events[-1].action, {"commit", "crash"})
            self.assertTrue(self.monitor.check_invariants())

    def test_unknown_resolutions_have_one_linearization_winner(self) -> None:
        for _ in range(20):
            grant, decision = self.reserve()
            self.assertTrue(
                self.monitor.mark_effected(decision.attempt_id).allowed
            )
            self.assertTrue(
                self.monitor.crash_after_effect(decision.attempt_id).allowed
            )
            results = self.race(
                lambda: self.monitor.resolve_unknown(
                    decision.attempt_id,
                    committed=True,
                ),
                lambda: self.monitor.resolve_unknown(
                    decision.attempt_id,
                    committed=False,
                ),
            )
            self.assertEqual(sum(result.allowed for result in results), 1)
            self.assertEqual(len(grant.events), 4)
            self.assertIn(
                grant.events[-1].action,
                {"resolve_committed", "resolve_failed"},
            )
            self.assertTrue(self.monitor.check_invariants())

    def test_scope_failure_does_not_consume_budget(self) -> None:
        grant = self.monitor.issue(self.request, max_uses=1)
        changed = Request(
            task_id="task-a",
            session_id="session-1",
            tool=self.request.tool,
            arguments={"path": "workspace/important.txt"},
        )
        self.assertEqual(
            self.monitor.reserve(grant.token, changed).reason,
            "action-mismatch",
        )
        self.assertEqual(grant.available, set(grant.permits))

    def test_method_contract_detects_unlogged_projection_change(self) -> None:
        grant = self.monitor.issue(self.request, max_uses=1)
        with self.assertRaisesRegex(
            LifecycleInvariantError,
            "without matching events",
        ):
            with self.monitor._lock:
                with self.monitor._method_refinement_locked(grant):
                    grant.revoked = True

        optimized_probe = """
from prototype.lifecycle import LifecycleInvariantError, LifecycleMonitor
from prototype.verigate import Request

monitor = LifecycleMonitor()
monitor.start_task("task", "session")
request = Request("task", "session", "read", {"path": "target"})
grant = monitor.issue(request, max_uses=1)
grant.available.clear()
try:
    monitor.check_invariants()
except LifecycleInvariantError:
    raise SystemExit(0)
raise SystemExit("optimized Python silently accepted a corrupted state")
"""
        completed = subprocess.run(
            [sys.executable, "-O", "-c", optimized_probe],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            completed.returncode,
            0,
            msg=completed.stdout + completed.stderr,
        )

    def test_pre_effect_abort_returns_permit(self) -> None:
        grant, first = self.reserve()
        result = self.monitor.abort_before_effect(first.attempt_id)
        self.assertEqual(result.reason, "aborted-permit-returned")
        second = self.monitor.reserve(grant.token, self.request)
        self.assertTrue(second.allowed)
        self.assertEqual(second.permit_id, first.permit_id)

    def test_revocation_blocks_new_but_not_preexisting_attempt(self) -> None:
        grant = self.monitor.issue(self.request, max_uses=2)
        first = self.monitor.reserve(grant.token, self.request)
        self.monitor.revoke(grant.token)
        self.assertEqual(
            self.monitor.reserve(grant.token, self.request).reason,
            "revoked",
        )
        self.assertTrue(self.monitor.mark_effected(first.attempt_id).allowed)
        self.assertTrue(self.monitor.commit(first.attempt_id).allowed)
        self.assertEqual(len(self.monitor.audit), 1)

    def test_abort_after_revocation_retires_permit(self) -> None:
        grant, decision = self.reserve()
        self.monitor.revoke(grant.token)
        result = self.monitor.abort_before_effect(decision.attempt_id)
        self.assertEqual(result.reason, "aborted-permit-retired")
        self.assertIn(decision.permit_id, grant.retired)
        self.assertNotIn(decision.permit_id, grant.available)

    def test_unknown_outcome_cannot_be_retried(self) -> None:
        grant, decision = self.reserve()
        self.assertTrue(self.monitor.mark_effected(decision.attempt_id).allowed)
        self.assertTrue(self.monitor.crash_after_effect(decision.attempt_id).allowed)
        retry = self.monitor.retry_unknown(decision.attempt_id)
        self.assertFalse(retry.allowed)
        self.assertEqual(retry.reason, "outcome-unknown")
        self.assertEqual(
            self.monitor.attempts[decision.attempt_id].state,
            AttemptState.UNKNOWN,
        )
        resolved = self.monitor.resolve_unknown(
            decision.attempt_id,
            committed=False,
        )
        self.assertEqual(resolved.reason, "resolved-failed-permit-retired")
        self.assertIn(decision.permit_id, grant.retired)
        self.assertEqual(len(self.monitor.effects), 1)
        self.assertEqual(len(self.monitor.audit), 0)

    def test_unknown_outcome_can_be_committed_by_external_evidence(self) -> None:
        grant, decision = self.reserve()
        self.monitor.mark_effected(decision.attempt_id)
        self.monitor.crash_after_effect(decision.attempt_id)
        resolved = self.monitor.resolve_unknown(
            decision.attempt_id,
            committed=True,
        )
        self.assertEqual(resolved.reason, "resolved-committed")
        self.assertIn(decision.permit_id, grant.committed)
        self.assertEqual(len(self.monitor.effects), 1)
        self.assertEqual(len(self.monitor.audit), 1)

    def test_task_end_blocks_new_reservations(self) -> None:
        grant = self.monitor.issue(self.request, max_uses=1)
        self.monitor.end_task("task-a", "session-1")
        self.assertEqual(
            self.monitor.reserve(grant.token, self.request).reason,
            "inactive-task",
        )

    def test_task_restart_revokes_old_grant_and_retires_held_permit(self) -> None:
        grant, decision = self.reserve()
        self.monitor.start_task("task-a", "session-1")
        self.assertTrue(grant.revoked)
        result = self.monitor.abort_before_effect(decision.attempt_id)
        self.assertEqual(result.reason, "aborted-permit-retired")
        self.assertEqual(
            [event.action for event in grant.events],
            ["reserve", "revoke", "abort"],
        )

    def test_export_trace_contains_only_accepted_transitions(self) -> None:
        grant, decision = self.reserve()
        self.assertEqual(
            self.monitor.reserve(grant.token, self.request).reason,
            "budget-exhausted",
        )
        self.assertTrue(self.monitor.mark_effected(decision.attempt_id).allowed)
        self.assertTrue(
            self.monitor.crash_after_effect(decision.attempt_id).allowed
        )
        self.assertFalse(self.monitor.retry_unknown(decision.attempt_id).allowed)
        self.assertTrue(
            self.monitor.resolve_unknown(
                decision.attempt_id,
                committed=False,
            ).allowed
        )

        trace = self.monitor.export_trace(grant.token)
        self.assertEqual(trace["schema"], "verigate.lifecycle-trace.v2")
        self.assertEqual(trace["permit_count"], 1)
        self.assertEqual(trace["effect_count"], 1)
        self.assertEqual(trace["audit_count"], 0)
        self.assertEqual(
            [action["action"] for action in trace["actions"]],
            ["reserve", "execute", "crash", "resolve_failed"],
        )
        self.assertEqual(
            [action["sequence"] for action in trace["actions"]],
            list(range(4)),
        )
        self.assertEqual(
            trace["actions"][-1]["after"],
            {
                "phases": ["retired"],
                "effects": [0],
                "audit": [],
                "revoked": False,
            },
        )


if __name__ == "__main__":
    unittest.main()
