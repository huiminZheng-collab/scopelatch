import unittest

from prototype.trace_certificate import (
    build_all_actions_trace,
    build_reference_trace,
    render_lean_certificate,
)


class TraceCertificateTests(unittest.TestCase):
    def test_reference_trace_covers_recovery_and_revocation(self) -> None:
        trace = build_reference_trace()
        self.assertEqual(trace["permit_count"], 2)
        self.assertEqual(trace["effect_count"], 2)
        self.assertEqual(trace["audit_count"], 2)
        self.assertTrue(trace["revoked"])
        self.assertEqual(
            [action["action"] for action in trace["actions"]],
            [
                "reserve",
                "execute",
                "crash",
                "resolve_committed",
                "reserve",
                "revoke",
                "execute",
                "commit",
            ],
        )

    def test_certificate_instantiates_the_general_budget_theorem(self) -> None:
        source = render_lean_certificate(build_reference_trace())
        self.assertIn("#guard", source)
        self.assertIn("run_fin_budget_safety accepted", source)
        self.assertIn(".resolveCommitted", source)
        self.assertIn(".revoke", source)

    def test_certificate_rejects_noncontiguous_sequence_numbers(self) -> None:
        trace = build_reference_trace()
        trace["actions"][0]["sequence"] = 3
        with self.assertRaisesRegex(ValueError, "contiguous"):
            render_lean_certificate(trace)

    def test_all_actions_trace_checks_every_prefix(self) -> None:
        trace = build_all_actions_trace()
        self.assertEqual(trace["permit_count"], 5)
        self.assertEqual(trace["effect_count"], 4)
        self.assertEqual(trace["audit_count"], 3)
        self.assertEqual(len(trace["actions"]), 19)
        self.assertEqual(
            {action["action"] for action in trace["actions"]},
            {
                "reserve",
                "execute",
                "abort",
                "crash",
                "commit",
                "resolve_committed",
                "resolve_failed",
                "revoke",
            },
        )
        source = render_lean_certificate(trace)
        self.assertIn("actions.take 19", source)
        self.assertIn("Check the complete Python projection", source)

    def test_certificate_rejects_invalid_snapshot_phase(self) -> None:
        trace = build_reference_trace()
        trace["actions"][0]["after"]["phases"][0] = "corrupted"
        with self.assertRaisesRegex(ValueError, "phases"):
            render_lean_certificate(trace)


if __name__ == "__main__":
    unittest.main()
