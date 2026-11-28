from concurrent.futures import ThreadPoolExecutor
import unittest

from prototype.verigate import Monitor, Request


class MonitorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.monitor = Monitor()
        self.monitor.start_task("task-a", "session-1")
        self.request = Request(
            task_id="task-a",
            session_id="session-1",
            tool="filesystem.delete",
            arguments={"path": "workspace/scratch.txt"},
        )

    def test_exact_action_is_authorized_once(self) -> None:
        grant = self.monitor.issue(self.request)
        self.assertTrue(self.monitor.authorize(grant.token, self.request).allowed)
        self.assertFalse(self.monitor.authorize(grant.token, self.request).allowed)

    def test_argument_tampering_is_rejected(self) -> None:
        grant = self.monitor.issue(self.request)
        changed = Request(
            task_id="task-a",
            session_id="session-1",
            tool="filesystem.delete",
            arguments={"path": "workspace/important.txt"},
        )
        self.assertEqual(
            self.monitor.authorize(grant.token, changed).reason,
            "action-mismatch",
        )

    def test_cross_task_use_is_rejected(self) -> None:
        grant = self.monitor.issue(self.request)
        self.monitor.start_task("task-b", "session-1")
        copied = Request(
            task_id="task-b",
            session_id="session-1",
            tool=self.request.tool,
            arguments=self.request.arguments,
        )
        self.assertEqual(
            self.monitor.authorize(grant.token, copied).reason,
            "scope-mismatch",
        )

    def test_revocation_is_effective(self) -> None:
        grant = self.monitor.issue(self.request)
        self.monitor.revoke(grant.token)
        self.assertEqual(
            self.monitor.authorize(grant.token, self.request).reason,
            "revoked",
        )

    def test_task_end_invalidates_outstanding_grants(self) -> None:
        grant = self.monitor.issue(self.request)
        self.monitor.end_task("task-a", "session-1")
        self.assertEqual(
            self.monitor.authorize(grant.token, self.request).reason,
            "inactive-task",
        )

    def test_concurrent_double_spend_has_one_winner(self) -> None:
        grant = self.monitor.issue(self.request)
        with ThreadPoolExecutor(max_workers=16) as pool:
            decisions = list(
                pool.map(
                    lambda _: self.monitor.authorize(grant.token, self.request),
                    range(64),
                )
            )
        self.assertEqual(sum(decision.allowed for decision in decisions), 1)
        self.assertEqual(len(self.monitor.audit), 1)


if __name__ == "__main__":
    unittest.main()

