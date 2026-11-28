from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import unittest

from prototype.approval_composition import ApprovalResolution
from prototype.confirmation_provenance import (
    ConfirmationAuthority,
    ConfirmationPhase,
    TerminalReason,
)


class ConfirmationProvenanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.authority = ConfirmationAuthority()
        self.authority.start_request("request-1", "digest-1", budget=2)

    def test_timeout_is_terminal_and_late_allow_cannot_revive(self) -> None:
        self.assertIsNone(
            self.authority.resolve(
                "request-1",
                ApprovalResolution.TIMEOUT,
            )
        )
        self.assertIsNone(
            self.authority.resolve(
                "request-1",
                ApprovalResolution.ALLOW_ONCE,
                response_id="late-response",
            )
        )
        snapshot = self.authority.snapshot()["records"][0]
        self.assertEqual(snapshot["phase"], ConfirmationPhase.TERMINAL.value)
        self.assertEqual(snapshot["terminal_reason"], TerminalReason.TIMEOUT.value)
        self.assertEqual(self.authority.counts("request-1").issued, 0)

    def test_all_nonpositive_terminal_results_fail_closed(self) -> None:
        terminal_results = (
            ApprovalResolution.DENY,
            ApprovalResolution.CANCELLED,
            ApprovalResolution.ALLOW_ALWAYS,
            TerminalReason.DISCONNECTED,
            TerminalReason.MALFORMED,
        )
        for index, resolution in enumerate(terminal_results):
            with self.subTest(resolution=resolution):
                authority = ConfirmationAuthority()
                request_id = f"request-{index}"
                authority.start_request(request_id, "digest")
                self.assertIsNone(authority.resolve(request_id, resolution))
                self.assertIsNone(
                    authority.resolve(
                        request_id,
                        ApprovalResolution.ALLOW_ONCE,
                        response_id=f"late-{index}",
                    )
                )

    def test_unauthenticated_allow_closes_without_authority(self) -> None:
        self.assertIsNone(
            self.authority.resolve(
                "request-1",
                ApprovalResolution.ALLOW_ONCE,
                response_id="response-1",
                authenticated=False,
            )
        )
        self.assertIsNone(
            self.authority.resolve(
                "request-1",
                ApprovalResolution.ALLOW_ONCE,
                response_id="response-1",
            )
        )

    def test_duplicate_delivery_returns_same_confirmation_event(self) -> None:
        first = self.authority.resolve(
            "request-1",
            ApprovalResolution.ALLOW_ONCE,
            response_id="response-1",
        )
        second = self.authority.resolve(
            "request-1",
            ApprovalResolution.ALLOW_ONCE,
            response_id="response-1",
        )
        self.assertIsNotNone(first)
        self.assertEqual(first, second)

    def test_conflicting_reply_after_allow_creates_no_new_event(self) -> None:
        first = self.authority.resolve(
            "request-1",
            ApprovalResolution.ALLOW_ONCE,
            response_id="response-1",
        )
        self.assertIsNotNone(first)
        self.assertIsNone(
            self.authority.resolve("request-1", ApprovalResolution.DENY)
        )
        self.assertIsNone(
            self.authority.resolve(
                "request-1",
                ApprovalResolution.ALLOW_ONCE,
                response_id="conflicting-response",
            )
        )

    def test_response_evidence_cannot_authorize_two_requests(self) -> None:
        event = self.authority.resolve(
            "request-1",
            ApprovalResolution.ALLOW_ONCE,
            response_id="shared-response",
        )
        self.assertIsNotNone(event)
        self.authority.start_request("request-2", "digest-2")
        self.assertIsNone(
            self.authority.resolve(
                "request-2",
                ApprovalResolution.ALLOW_ONCE,
                response_id="shared-response",
            )
        )

    def test_restart_preserves_terminal_nonrevival(self) -> None:
        self.authority.resolve("request-1", ApprovalResolution.TIMEOUT)
        restored = ConfirmationAuthority.from_snapshot(
            deepcopy(self.authority.snapshot())
        )
        self.assertIsNone(
            restored.resolve(
                "request-1",
                ApprovalResolution.ALLOW_ONCE,
                response_id="after-restart",
            )
        )
        self.assertEqual(restored.counts("request-1").issued, 0)

    def test_restart_preserves_event_identity_and_spent_budget(self) -> None:
        event = self.authority.resolve(
            "request-1",
            ApprovalResolution.ALLOW_ONCE,
            response_id="response-1",
        )
        assert event is not None
        permit = self.authority.issue("request-1", event.event_id, "digest-1")
        self.assertIsNotNone(permit)
        restored = ConfirmationAuthority.from_snapshot(self.authority.snapshot())
        duplicate = restored.resolve(
            "request-1",
            ApprovalResolution.ALLOW_ONCE,
            response_id="response-1",
        )
        self.assertEqual(duplicate, event)
        self.assertEqual(restored.counts("request-1").issued, 1)

    def test_three_layer_budget_chain_and_duplicate_effect_rejection(self) -> None:
        event = self.authority.resolve(
            "request-1",
            ApprovalResolution.ALLOW_ONCE,
            response_id="response-1",
        )
        assert event is not None
        permits = [
            self.authority.issue("request-1", event.event_id, "digest-1")
            for _ in range(3)
        ]
        self.assertIsNotNone(permits[0])
        self.assertIsNotNone(permits[1])
        self.assertIsNone(permits[2])
        first, second = permits[:2]
        assert first is not None and second is not None
        self.assertTrue(self.authority.admit("request-1", first))
        self.assertFalse(self.authority.admit("request-1", first))
        self.assertTrue(self.authority.record_effect("request-1", first))
        self.assertFalse(self.authority.record_effect("request-1", first))
        self.assertEqual(
            self.authority.counts("request-1"),
            self.authority.counts("request-1").__class__(1, 1, 2, 2),
        )
        self.assertTrue(self.authority.counts("request-1").safe)

    def test_concurrent_issuance_respects_budget(self) -> None:
        event = self.authority.resolve(
            "request-1",
            ApprovalResolution.ALLOW_ONCE,
            response_id="response-1",
        )
        assert event is not None
        with ThreadPoolExecutor(max_workers=8) as pool:
            permits = list(
                pool.map(
                    lambda _: self.authority.issue(
                        "request-1", event.event_id, "digest-1"
                    ),
                    range(8),
                )
            )
        self.assertEqual(sum(permit is not None for permit in permits), 2)
        self.assertTrue(self.authority.counts("request-1").safe)

    def test_concurrent_duplicate_response_has_one_stable_identity(self) -> None:
        with ThreadPoolExecutor(max_workers=8) as pool:
            events = list(
                pool.map(
                    lambda _: self.authority.resolve(
                        "request-1",
                        ApprovalResolution.ALLOW_ONCE,
                        response_id="response-1",
                    ),
                    range(8),
                )
            )
        self.assertTrue(all(event is not None for event in events))
        self.assertEqual(len({event.event_id for event in events if event}), 1)

    def test_snapshot_rejects_budget_and_event_forgery(self) -> None:
        event = self.authority.resolve(
            "request-1",
            ApprovalResolution.ALLOW_ONCE,
            response_id="response-1",
        )
        assert event is not None
        forged = self.authority.snapshot()
        forged["records"][0]["event"]["budget"] = 99
        with self.assertRaisesRegex(ValueError, "event binding"):
            ConfirmationAuthority.from_snapshot(forged)

    def test_request_identifier_reuse_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "cannot be reused"):
            self.authority.start_request("request-1", "different")


if __name__ == "__main__":
    unittest.main()
