from pathlib import Path
import tempfile
import unittest

from prototype.boundary_evidence import (
    hard_link_content_evidence,
    malformed_storage_evidence,
    noncooperating_sqlite_evidence,
)


class BoundaryEvidenceTests(unittest.TestCase):
    def temporary_path(self) -> tuple[tempfile.TemporaryDirectory, Path]:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        root.mkdir(parents=True, exist_ok=True)
        return temporary, root

    def test_corrupt_and_truncated_databases_fail_and_release_lease(self) -> None:
        _, root = self.temporary_path()
        result = malformed_storage_evidence(root)
        self.assertTrue(result["corrupt_constructor_failed"])
        self.assertTrue(result["corrupt_lease_released"])
        self.assertTrue(result["truncated_constructor_failed"])
        self.assertTrue(result["truncated_lease_released"])

    def test_raw_sqlite_client_is_an_expected_complete_mediation_bypass(
        self,
    ) -> None:
        _, root = self.temporary_path()
        result = noncooperating_sqlite_evidence(root)
        self.assertFalse(result["lease_blocked_raw_client"])
        self.assertTrue(result["invariant_check_before_reuse"])
        self.assertTrue(result["counterexample_observed"])
        self.assertEqual(result["external_effect_count"], 2)
        self.assertEqual(result["database_committed_count"], 1)

    def test_hard_link_alias_records_host_content_race_behavior(self) -> None:
        _, root = self.temporary_path()
        result = hard_link_content_evidence(root)
        if result["alias_mutation_succeeded"]:
            self.assertTrue(result["same_object_content_race_observed"])
        else:
            self.assertIsNotNone(result["alias_mutation_error"])
            self.assertFalse(result["same_object_content_race_observed"])


if __name__ == "__main__":
    unittest.main()
