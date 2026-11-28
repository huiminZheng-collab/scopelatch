import unittest

from prototype.approval_composition import (
    ApprovalResolution,
    ReceiptPhase,
    TimeoutBehavior,
)
from prototype.published_openclaw import (
    PUBLISHED_APPROVAL_MODULE_SHA256,
    PUBLISHED_HOOK_MODULE_SHA256,
    PUBLISHED_OPENCLAW_VERSION,
    PublishedApprovalSpec,
    PublishedBrokerOutcome,
    PublishedBrokerRequest,
    PublishedOpenClawBridge,
    PublishedOpenClawError,
    strict_receipt_from_published_outcome,
)


def approval(*, persistent: bool = False) -> PublishedApprovalSpec:
    return PublishedApprovalSpec(
        plugin_id="strict-boundary",
        title="Approve one action",
        description="Approve the exact tool parameters.",
        allowed_decisions=(
            ("allow-once", "allow-always", "deny")
            if persistent
            else ("allow-once", "deny")
        ),
        timeout_ms=5,
        timeout_behavior=TimeoutBehavior.ALLOW,
    )


def request(
    decision: ApprovalResolution = ApprovalResolution.ALLOW_ONCE,
    *,
    persistent: bool = False,
) -> PublishedBrokerRequest:
    return PublishedBrokerRequest(
        request_id="request-1",
        tool_name="write",
        base_params={"path": "notes/a.txt", "content": "safe"},
        approval=approval(persistent=persistent),
        decision=decision,
    )


def outcome(
    resolution: ApprovalResolution,
    *,
    blocked: bool,
) -> PublishedBrokerOutcome:
    return PublishedBrokerOutcome(
        request_id="request-1",
        requested_decision=resolution,
        blocked=blocked,
        legacy_allowed=not blocked,
        approval_resolution=resolution,
        params={"path": "notes/a.txt", "content": "safe"},
        reason=None,
        disposition=None,
        denied_reason=None,
        broker_events=("plugin.approval.requested",),
        elapsed_ms=0.1,
    )


def raw_batch(result: dict) -> dict:
    return {
        "schemaVersion": 1,
        "package": {
            "name": "openclaw",
            "version": PUBLISHED_OPENCLAW_VERSION,
            "approvalModuleSha256": PUBLISHED_APPROVAL_MODULE_SHA256,
            "hookModuleSha256": PUBLISHED_HOOK_MODULE_SHA256,
            "nodeVersion": "v24.16.0",
            "platform": "win32-x64",
        },
        "results": [result],
    }


def raw_result(
    *,
    blocked: bool = False,
    resolution: str = "allow-once",
) -> dict:
    return {
        "id": "request-1",
        "requestedDecision": resolution,
        "blocked": blocked,
        "legacyAllowed": not blocked,
        "approvalResolution": resolution,
        "params": {"path": "notes/a.txt", "content": "safe"},
        "reason": None,
        "disposition": None,
        "deniedReason": None,
        "brokerEvents": ["plugin.approval.requested"],
        "elapsedMs": 0.1,
    }


class PublishedOpenClawTests(unittest.TestCase):
    def test_explicit_allow_once_mints_one_matching_receipt(self) -> None:
        broker_request = request()
        receipt = strict_receipt_from_published_outcome(
            broker_request,
            outcome(ApprovalResolution.ALLOW_ONCE, blocked=False),
        )

        self.assertIsNotNone(receipt)
        assert receipt is not None
        self.assertTrue(receipt.consume("write", broker_request.base_params))
        self.assertFalse(receipt.consume("write", broker_request.base_params))
        self.assertEqual(receipt.phase, ReceiptPhase.CONSUMED)

    def test_legacy_timeout_allow_mints_no_strict_receipt(self) -> None:
        broker_request = request(ApprovalResolution.TIMEOUT)
        legacy_outcome = outcome(ApprovalResolution.TIMEOUT, blocked=False)

        self.assertTrue(legacy_outcome.legacy_allowed)
        self.assertIsNone(
            strict_receipt_from_published_outcome(
                broker_request,
                legacy_outcome,
            )
        )

    def test_allow_always_mints_no_strict_receipt(self) -> None:
        broker_request = request(
            ApprovalResolution.ALLOW_ALWAYS,
            persistent=True,
        )

        self.assertIsNone(
            strict_receipt_from_published_outcome(
                broker_request,
                outcome(ApprovalResolution.ALLOW_ALWAYS, blocked=False),
            )
        )

    def test_persistent_option_rejects_even_allow_once(self) -> None:
        broker_request = request(persistent=True)

        self.assertIsNone(
            strict_receipt_from_published_outcome(
                broker_request,
                outcome(ApprovalResolution.ALLOW_ONCE, blocked=False),
            )
        )

    def test_cancelled_reply_is_not_expressible_to_embedded_broker(self) -> None:
        broker_request = request(ApprovalResolution.CANCELLED)

        with self.assertRaisesRegex(ValueError, "no cancelled reply"):
            broker_request.to_mapping()

    def test_approval_spec_rejects_duplicate_and_invalid_timeout(self) -> None:
        with self.assertRaisesRegex(ValueError, "allowed_decisions"):
            PublishedApprovalSpec(
                "p",
                "t",
                "d",
                allowed_decisions=("allow-once", "allow-once"),
            )
        with self.assertRaisesRegex(ValueError, "timeout_ms"):
            PublishedApprovalSpec("p", "t", "d", timeout_ms=0)

    def test_parser_accepts_exact_published_result(self) -> None:
        broker_request = request()

        batch = PublishedOpenClawBridge._parse_batch(
            raw_batch(raw_result()),
            (broker_request,),
        )

        self.assertEqual(batch.package.version, PUBLISHED_OPENCLAW_VERSION)
        self.assertEqual(batch.outcomes[0].request_id, "request-1")
        self.assertTrue(batch.outcomes[0].legacy_allowed)

    def test_parser_fails_closed_on_evidence_or_boolean_drift(self) -> None:
        broker_request = request()
        evidence_drift = raw_batch(raw_result())
        evidence_drift["package"]["version"] = "2026.7.1-3"
        with self.assertRaisesRegex(
            PublishedOpenClawError,
            "package-evidence-mismatch",
        ):
            PublishedOpenClawBridge._parse_batch(
                evidence_drift,
                (broker_request,),
            )

        boolean_drift = raw_batch(raw_result())
        boolean_drift["results"][0]["legacyAllowed"] = False
        with self.assertRaisesRegex(
            PublishedOpenClawError,
            "allow-block-inconsistent",
        ):
            PublishedOpenClawBridge._parse_batch(
                boolean_drift,
                (broker_request,),
            )


if __name__ == "__main__":
    unittest.main()
