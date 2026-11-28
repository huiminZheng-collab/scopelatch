import unittest

from prototype.kernel_certificate import build_kernel_certificate
from prototype.lifecycle_kernel import (
    LifecycleSnapshot,
    apply_snapshot_action,
    initial_snapshot,
)


class LifecycleKernelTests(unittest.TestCase):
    def test_repaired_unknown_outcome_has_no_retry_transition(self) -> None:
        state = LifecycleSnapshot(
            phases=("unknown",),
            effects=(0,),
            audit=(),
            revoked=False,
        )
        self.assertIsNone(apply_snapshot_action(state, "execute", 0))
        self.assertEqual(
            apply_snapshot_action(state, "resolve_failed", 0),
            LifecycleSnapshot(
                phases=("retired",),
                effects=(0,),
                audit=(),
                revoked=False,
            ),
        )

    def test_revoked_abort_retires_instead_of_reusing(self) -> None:
        reserved = apply_snapshot_action(initial_snapshot(1), "reserve", 0)
        self.assertIsNotNone(reserved)
        revoked = apply_snapshot_action(reserved, "revoke")
        self.assertIsNotNone(revoked)
        retired = apply_snapshot_action(revoked, "abort", 0)
        self.assertEqual(retired.phases, ("retired",))

    def test_two_permit_certificate_is_exhaustive_over_reachable_graph(
        self,
    ) -> None:
        source, statistics = build_kernel_certificate(2)
        self.assertEqual(statistics["reachable_states"], 121)
        self.assertEqual(statistics["actions_per_state"], 15)
        self.assertEqual(statistics["checked_cases"], 1815)
        self.assertEqual(statistics["accepted_cases"], 286)
        self.assertEqual(statistics["rejected_cases"], 1529)
        self.assertEqual(source.count("#guard"), 1815)


if __name__ == "__main__":
    unittest.main()
