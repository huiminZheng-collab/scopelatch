from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import threading
import unittest

from prototype.persistent_adapter import SQLiteApprovalAdapter
from prototype.temporal_policy import (
    RiskClass,
    TemporalAction,
    TemporalBatchGateway,
    TemporalPhase,
    TemporalPolicy,
)
from prototype.temporal_benchmark import run_benchmark
from prototype.trace_adapter import ToolCallEnvelope, TraceOnlyGateway


class ManualClock:
    def __init__(self, value: float = 0.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value


class TemporalPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        database = Path(self.temporary_directory.name) / "temporal.sqlite3"
        self.store = SQLiteApprovalAdapter(database)
        self.addCleanup(self.store.close)
        self.trace_gateway = TraceOnlyGateway(self.store)
        self.clock = ManualClock(100.0)
        self.gateway = TemporalBatchGateway(
            self.trace_gateway,
            clock=self.clock,
        )

    @staticmethod
    def envelope(index: int, *, tool: str = "filesystem.delete"):
        return ToolCallEnvelope(
            task_id="temporal-task",
            session_id="temporal-session",
            tool=tool,
            arguments={"path": f"workspace/generated-{index}.tmp"},
        )

    @staticmethod
    def policy(max_uses: int) -> TemporalPolicy:
        return TemporalPolicy(
            burst_seconds=10.0,
            expires_seconds=30.0,
            max_uses=max_uses,
        )

    def approve(self, risks: list[RiskClass]) -> str:
        return self.gateway.approve_batch(
            [
                TemporalAction(self.envelope(index), risk)
                for index, risk in enumerate(risks)
            ],
            self.policy(len(risks)),
        )

    def test_policy_boundaries_tighten_at_exact_deadlines(self) -> None:
        policy = self.policy(1)
        self.assertEqual(policy.phase_at(0.0), TemporalPhase.BURST)
        self.assertEqual(policy.phase_at(9.999), TemporalPhase.BURST)
        self.assertEqual(policy.phase_at(10.0), TemporalPhase.COOLING)
        self.assertEqual(policy.phase_at(29.999), TemporalPhase.COOLING)
        self.assertEqual(policy.phase_at(30.0), TemporalPhase.EXPIRED)
        self.assertEqual(
            policy.risk_limit(TemporalPhase.BURST),
            RiskClass.MEDIUM,
        )
        self.assertEqual(
            policy.risk_limit(TemporalPhase.COOLING),
            RiskClass.LOW,
        )
        self.assertIsNone(policy.risk_limit(TemporalPhase.EXPIRED))

    def test_medium_risk_allowed_in_burst_but_not_cooling(self) -> None:
        approval = self.approve([RiskClass.MEDIUM, RiskClass.MEDIUM])
        first = self.gateway.dispatch(approval, self.envelope(0))
        self.assertTrue(first.allowed)
        self.assertEqual(first.phase, TemporalPhase.BURST)

        self.clock.value = 110.0
        second = self.gateway.dispatch(approval, self.envelope(1))
        self.assertFalse(second.allowed)
        self.assertEqual(second.reason, "confirmation-required")
        self.assertEqual(second.phase, TemporalPhase.COOLING)
        self.assertEqual(second.remaining_uses, 1)
        self.assertEqual(len(self.trace_gateway.sink.records), 1)

    def test_low_risk_remains_automatic_during_cooling(self) -> None:
        approval = self.approve([RiskClass.LOW])
        self.clock.value = 129.0
        decision = self.gateway.dispatch(approval, self.envelope(0))
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.phase, TemporalPhase.COOLING)
        self.assertEqual(decision.remaining_uses, 0)

    def test_expiry_requires_fresh_approval_without_consuming_budget(self) -> None:
        approval = self.approve([RiskClass.LOW])
        self.clock.value = 130.0
        decision = self.gateway.dispatch(approval, self.envelope(0))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "fresh-approval-required")
        self.assertEqual(decision.phase, TemporalPhase.EXPIRED)
        self.assertEqual(decision.remaining_uses, 1)
        self.assertEqual(self.trace_gateway.sink.records, ())

    def test_frequent_dispatch_does_not_extend_burst(self) -> None:
        approval = self.approve([RiskClass.MEDIUM] * 5)
        for index, observed in enumerate((100.0, 103.0, 106.0, 109.999)):
            self.clock.value = observed
            self.assertTrue(
                self.gateway.dispatch(approval, self.envelope(index)).allowed
            )

        self.clock.value = 110.0
        denied = self.gateway.dispatch(approval, self.envelope(4))
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason, "confirmation-required")
        self.assertEqual(denied.phase, TemporalPhase.COOLING)
        self.assertEqual(len(self.trace_gateway.sink.records), 4)

    def test_unapproved_action_does_not_consume_budget(self) -> None:
        approval = self.approve([RiskClass.LOW])
        denied = self.gateway.dispatch(approval, self.envelope(99))
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason, "action-not-approved")
        self.assertEqual(denied.remaining_uses, 1)

        allowed = self.gateway.dispatch(approval, self.envelope(0))
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.remaining_uses, 0)

    def test_one_approved_action_cannot_be_replayed(self) -> None:
        approval = self.approve([RiskClass.LOW])
        self.assertTrue(self.gateway.dispatch(approval, self.envelope(0)).allowed)
        replay = self.gateway.dispatch(approval, self.envelope(0))
        self.assertFalse(replay.allowed)
        self.assertEqual(replay.reason, "action-already-used")
        self.assertEqual(len(self.trace_gateway.sink.records), 1)

    def test_temporal_budget_is_atomic_under_concurrency(self) -> None:
        actions = [
            TemporalAction(self.envelope(index), RiskClass.LOW)
            for index in range(16)
        ]
        approval = self.gateway.approve_batch(actions, self.policy(2))
        barrier = threading.Barrier(16)

        def dispatch(index: int):
            barrier.wait()
            return self.gateway.dispatch(approval, self.envelope(index))

        with ThreadPoolExecutor(max_workers=16) as pool:
            decisions = list(pool.map(dispatch, range(16)))
        self.assertEqual(sum(item.allowed for item in decisions), 2)
        self.assertEqual(len(self.trace_gateway.sink.records), 2)
        self.assertEqual(
            sum(item.reason == "temporal-budget-exhausted" for item in decisions),
            14,
        )

    def test_clock_regression_permanently_invalidates_approval(self) -> None:
        approval = self.approve([RiskClass.LOW, RiskClass.LOW])
        self.clock.value = 101.0
        self.assertTrue(self.gateway.dispatch(approval, self.envelope(0)).allowed)

        self.clock.value = 100.5
        regressed = self.gateway.dispatch(approval, self.envelope(1))
        self.assertFalse(regressed.allowed)
        self.assertEqual(regressed.reason, "clock-regressed")

        self.clock.value = 102.0
        later = self.gateway.dispatch(approval, self.envelope(1))
        self.assertFalse(later.allowed)
        self.assertEqual(later.reason, "temporal-approval-invalidated")
        self.assertTrue(self.gateway.snapshot(approval).invalidated)
        self.assertEqual(len(self.trace_gateway.sink.records), 1)

    def test_high_risk_never_inherits_default_batch_authority(self) -> None:
        approval = self.approve([RiskClass.HIGH])
        decision = self.gateway.dispatch(approval, self.envelope(0))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "confirmation-required")
        self.assertEqual(decision.phase, TemporalPhase.BURST)

    def test_only_a_fresh_approval_reopens_burst(self) -> None:
        expired = self.approve([RiskClass.MEDIUM])
        self.clock.value = 130.0
        self.assertEqual(
            self.gateway.dispatch(expired, self.envelope(0)).reason,
            "fresh-approval-required",
        )

        fresh = self.approve([RiskClass.MEDIUM])
        reopened = self.gateway.dispatch(fresh, self.envelope(0))
        self.assertTrue(reopened.allowed)
        self.assertEqual(reopened.phase, TemporalPhase.BURST)

    def test_new_gateway_has_no_residual_batch_approval(self) -> None:
        approval = self.approve([RiskClass.LOW])
        restarted_layer = TemporalBatchGateway(
            self.trace_gateway,
            clock=self.clock,
        )
        decision = restarted_layer.dispatch(approval, self.envelope(0))
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "unknown-temporal-approval")

    def test_policy_and_batch_configuration_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            TemporalPolicy(0.0, 30.0, 1)
        with self.assertRaises(ValueError):
            TemporalPolicy(10.0, 10.0, 1)
        with self.assertRaises(ValueError):
            TemporalPolicy(
                10.0,
                30.0,
                1,
                burst_max_risk=RiskClass.LOW,
                cooling_max_risk=RiskClass.MEDIUM,
            )
        with self.assertRaises(ValueError):
            self.gateway.approve_batch([], self.policy(1))
        with self.assertRaises(ValueError):
            self.gateway.approve_batch(
                [TemporalAction(self.envelope(0), RiskClass.LOW)],
                self.policy(2),
            )
        with self.assertRaises(ValueError):
            self.gateway.approve_batch(
                [
                    TemporalAction(self.envelope(0), RiskClass.LOW),
                    TemporalAction(self.envelope(0), RiskClass.LOW),
                ],
                self.policy(2),
            )
        cross_scope = ToolCallEnvelope(
            task_id="other-task",
            session_id="temporal-session",
            tool="filesystem.delete",
            arguments={"path": "workspace/other.tmp"},
        )
        with self.assertRaises(ValueError):
            self.gateway.approve_batch(
                [
                    TemporalAction(self.envelope(0), RiskClass.LOW),
                    TemporalAction(cross_scope, RiskClass.LOW),
                ],
                self.policy(2),
            )

    def test_synthetic_benchmark_counts_tightening_decisions(self) -> None:
        result = run_benchmark(actions_per_phase=4)
        self.assertEqual(result["burst_allowed"], 4)
        self.assertEqual(result["cooling_allowed"], 2)
        self.assertEqual(result["cooling_confirmation_required"], 2)
        self.assertEqual(result["expired_denied"], 2)
        self.assertEqual(result["trace_records"], 6)
        self.assertEqual(result["synthetic_prompts_avoided"], 5)


if __name__ == "__main__":
    unittest.main()
