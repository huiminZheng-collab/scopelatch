from concurrent.futures import ThreadPoolExecutor
import unittest

from prototype.approval_benchmark import run_benchmark
from prototype.approval_composition import (
    ApprovalRequest,
    ApprovalResolution,
    HookResult,
    ReceiptPhase,
    TimeoutBehavior,
    compose_openclaw_results,
    issue_strict_receipt,
    legacy_resolution_allows,
)


class ApprovalCompositionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.request = ApprovalRequest(
            plugin_id="guard-a",
            title="Confirm",
            description="Approve one exact call",
        )

    def test_latest_parameters_win_before_approval(self) -> None:
        result = compose_openclaw_results(
            [
                HookResult("normalizer", params={"path": "first"}),
                HookResult("rewriter", params={"path": "second"}),
            ]
        )
        self.assertEqual(result.params, {"path": "second"})

    def test_different_plugin_cannot_rewrite_after_approval(self) -> None:
        result = compose_openclaw_results(
            [
                HookResult(
                    "guard-a",
                    params={"path": "approved"},
                    require_approval=self.request,
                ),
                HookResult("guard-b", params={"path": "substituted"}),
            ]
        )
        self.assertEqual(result.params, {"path": "approved"})

    def test_same_plugin_can_update_its_own_approved_result(self) -> None:
        result = compose_openclaw_results(
            [
                HookResult(
                    "guard-a",
                    params={"path": "first"},
                    require_approval=self.request,
                ),
                HookResult("guard-a", params={"path": "final"}),
            ]
        )
        self.assertEqual(result.params, {"path": "final"})

    def test_first_approval_is_sticky(self) -> None:
        second = ApprovalRequest("guard-b", "Other", "Other approval")
        result = compose_openclaw_results(
            [
                HookResult("guard-a", require_approval=self.request),
                HookResult("guard-b", require_approval=second),
            ]
        )
        self.assertEqual(result.require_approval, self.request)

    def test_block_is_terminal(self) -> None:
        result = compose_openclaw_results(
            [
                HookResult("guard-a", block=True, block_reason="denied"),
                HookResult("guard-b", params={"path": "unreachable"}),
            ]
        )
        self.assertTrue(result.block)
        self.assertEqual(result.block_reason, "denied")
        self.assertIsNone(result.params)

    def test_legacy_timeout_allow_is_fail_open_counterexample(self) -> None:
        self.assertTrue(
            legacy_resolution_allows(
                ApprovalResolution.TIMEOUT,
                TimeoutBehavior.ALLOW,
            )
        )

    def test_legacy_timeout_deny_and_cancellation_are_denied(self) -> None:
        self.assertFalse(
            legacy_resolution_allows(
                ApprovalResolution.TIMEOUT,
                TimeoutBehavior.DENY,
            )
        )
        self.assertFalse(
            legacy_resolution_allows(
                ApprovalResolution.CANCELLED,
                TimeoutBehavior.ALLOW,
            )
        )

    def test_strict_negative_resolutions_issue_no_receipt(self) -> None:
        for resolution in (
            ApprovalResolution.DENY,
            ApprovalResolution.TIMEOUT,
            ApprovalResolution.CANCELLED,
        ):
            with self.subTest(resolution=resolution):
                self.assertIsNone(
                    issue_strict_receipt(
                        "write",
                        {"path": "approved"},
                        self.request,
                        resolution,
                    )
                )

    def test_strict_mode_rejects_persistent_approval_option(self) -> None:
        persistent = ApprovalRequest(
            "guard-a",
            "Confirm",
            "Persistent approval is offered",
            allowed_decisions=("allow-once", "allow-always", "deny"),
        )
        self.assertIsNone(
            issue_strict_receipt(
                "write",
                {"path": "approved"},
                persistent,
                ApprovalResolution.ALLOW_ONCE,
            )
        )

    def test_exact_allow_once_is_consumed_once(self) -> None:
        params = {"path": "approved"}
        receipt = issue_strict_receipt(
            "write",
            params,
            self.request,
            ApprovalResolution.ALLOW_ONCE,
        )
        self.assertIsNotNone(receipt)
        assert receipt is not None
        self.assertTrue(receipt.consume("write", params))
        self.assertFalse(receipt.consume("write", params))
        self.assertEqual(receipt.phase, ReceiptPhase.CONSUMED)

    def test_digest_mismatch_retires_receipt(self) -> None:
        receipt = issue_strict_receipt(
            "write",
            {"path": "approved"},
            self.request,
            ApprovalResolution.ALLOW_ONCE,
        )
        assert receipt is not None
        self.assertFalse(receipt.consume("write", {"path": "changed"}))
        self.assertEqual(receipt.phase, ReceiptPhase.RETIRED)
        self.assertFalse(receipt.consume("write", {"path": "approved"}))

    def test_concurrent_consumers_have_one_winner(self) -> None:
        params = {"path": "approved"}
        receipt = issue_strict_receipt(
            "write",
            params,
            self.request,
            ApprovalResolution.ALLOW_ONCE,
        )
        assert receipt is not None
        with ThreadPoolExecutor(max_workers=8) as pool:
            decisions = list(
                pool.map(lambda _: receipt.consume("write", params), range(8))
            )
        self.assertEqual(sum(decisions), 1)

    def test_synthetic_retry_recovers_completion_without_unresolved_effects(self) -> None:
        result = run_benchmark(task_count=100, timeout_every=10)
        self.assertEqual(result["legacy_completed"], 100)
        self.assertEqual(result["legacy_unresolved_effects"], 10)
        self.assertEqual(result["strict_no_retry_completed"], 90)
        self.assertEqual(result["strict_retry_prompts"], 110)
        self.assertEqual(result["strict_retry_completed"], 100)
        self.assertEqual(result["strict_retry_unresolved_effects"], 0)


if __name__ == "__main__":
    unittest.main()
