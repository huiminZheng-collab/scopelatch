import unittest

from prototype.method_refinement import check_method_refinement


class MethodRefinementTests(unittest.TestCase):
    def test_two_permit_public_method_projection(self) -> None:
        statistics = check_method_refinement(2)
        self.assertEqual(statistics["permit_count"], 2)
        self.assertEqual(statistics["reachable_snapshots"], 121)
        self.assertEqual(statistics["successful_graph_edges"], 285)
        self.assertEqual(statistics["checked_method_cases"], 1831)
        self.assertEqual(statistics["accepted_cases"], 285)
        self.assertEqual(statistics["rejected_stutter_cases"], 1546)


if __name__ == "__main__":
    unittest.main()
