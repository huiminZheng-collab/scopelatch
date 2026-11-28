from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import threading
import unittest

from prototype.persistent_adapter import (
    CrashPoint,
    InjectedCrash,
    SQLiteApprovalAdapter,
)
from prototype.trace_adapter import (
    ToolCallEnvelope,
    TraceOnlyGateway,
    TraceSink,
)
from prototype.trace_benchmark import run_benchmark


class TraceOnlyGatewayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        database = Path(self.temporary_directory.name) / "trace.sqlite3"
        self.store = SQLiteApprovalAdapter(database)
        self.addCleanup(self.store.close)
        self.sink = TraceSink()
        self.gateway = TraceOnlyGateway(self.store, self.sink)
        self.envelope = ToolCallEnvelope(
            task_id="trace-task",
            session_id="trace-session",
            tool="shell.exec",
            arguments={"argv": ["rm", "-f", "workspace/scratch.txt"]},
        )

    def test_destructive_command_is_recorded_as_data_only(self) -> None:
        sentinel = Path(self.temporary_directory.name) / "must-survive.txt"
        sentinel.write_text("still here", encoding="utf-8")
        envelope = ToolCallEnvelope(
            task_id=self.envelope.task_id,
            session_id=self.envelope.session_id,
            tool="shell.exec",
            arguments={"argv": ["rm", "-f", str(sentinel)]},
        )
        token = self.gateway.issue(envelope, max_uses=1)
        decision = self.gateway.dispatch(token, envelope)

        self.assertTrue(decision.allowed)
        self.assertTrue(sentinel.exists())
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "still here")
        self.assertEqual(len(self.sink.records), 1)
        self.assertIn('"rm"', self.sink.records[0].arguments_json)

    def test_argument_tampering_is_denied_without_trace(self) -> None:
        token = self.gateway.issue(self.envelope, max_uses=1)
        changed = ToolCallEnvelope(
            task_id=self.envelope.task_id,
            session_id=self.envelope.session_id,
            tool=self.envelope.tool,
            arguments={"argv": ["rm", "-f", "workspace/important.txt"]},
        )
        decision = self.gateway.dispatch(token, changed)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "action-mismatch")
        self.assertEqual(self.sink.records, ())
        metrics = self.gateway.metrics()
        self.assertEqual(metrics.dispatches, 1)
        self.assertEqual(metrics.denied, 1)

    def test_two_permits_bound_concurrent_trace_replay(self) -> None:
        token = self.gateway.issue(self.envelope, max_uses=2)
        barrier = threading.Barrier(16)

        def dispatch(_: int):
            barrier.wait()
            return self.gateway.dispatch(token, self.envelope)

        with ThreadPoolExecutor(max_workers=16) as pool:
            decisions = list(pool.map(dispatch, range(16)))
        self.assertEqual(sum(item.allowed for item in decisions), 2)
        self.assertEqual(len(self.sink.records), 2)
        self.assertEqual(
            len({item.idempotency_key for item in self.sink.records}),
            2,
        )
        metrics = self.gateway.metrics()
        self.assertEqual(metrics.allowed, 2)
        self.assertEqual(metrics.denied, 14)
        self.assertGreaterEqual(metrics.p95_ms, metrics.p50_ms)

    def test_crash_after_trace_is_quarantined_without_replay(self) -> None:
        token = self.gateway.issue(self.envelope, max_uses=1)
        with self.assertRaises(InjectedCrash):
            self.gateway.dispatch(
                token,
                self.envelope,
                crash_at=CrashPoint.AFTER_EFFECT,
            )
        self.assertEqual(len(self.sink.records), 1)
        self.assertEqual(self.gateway.metrics().crashes, 1)

        restarted = SQLiteApprovalAdapter(self.store.path)
        self.addCleanup(restarted.close)
        attempt_id = restarted.snapshot(token).attempts[0][0]
        self.assertEqual(restarted.recover(), 1)
        self.assertFalse(restarted.retry(attempt_id).allowed)
        self.assertEqual(len(self.sink.records), 1)

    def test_envelope_parser_is_strict(self) -> None:
        parsed = ToolCallEnvelope.from_mapping(
            {
                "task_id": "task",
                "session_id": "session",
                "tool": "filesystem.delete",
                "arguments": {"path": "workspace/a.txt"},
            }
        )
        self.assertEqual(parsed.tool, "filesystem.delete")
        with self.assertRaises(ValueError):
            ToolCallEnvelope.from_mapping(
                {
                    "task_id": "task",
                    "session_id": "session",
                    "tool": "filesystem.delete",
                    "arguments": {},
                    "untrusted_extra": "execute-directly",
                }
            )

    def test_microbenchmark_reports_accept_and_replay_denial(self) -> None:
        result = run_benchmark(task_count=3)
        self.assertEqual(result["dispatches"], 6)
        self.assertEqual(result["allowed"], 3)
        self.assertEqual(result["denied"], 3)
        self.assertEqual(result["trace_records"], 3)
        self.assertGreaterEqual(result["p95_ms"], result["p50_ms"])


if __name__ == "__main__":
    unittest.main()
