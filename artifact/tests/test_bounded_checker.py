import unittest

from formal.bounded_checker import run_suite


class BoundedCheckerTests(unittest.TestCase):
    def test_expected_models_pass_or_fail_without_truncation(self) -> None:
        results = run_suite(depth_bound=12)
        self.assertGreaterEqual(len(results), 7)
        for result, expected_pass in results:
            with self.subTest(model=result.name):
                self.assertEqual(result.passed, expected_pass)
                self.assertFalse(result.truncated)
                if expected_pass:
                    self.assertIsNone(result.violation)
                    self.assertEqual(result.trace, ())
                else:
                    self.assertIsNotNone(result.violation)
                    self.assertGreater(len(result.trace), 0)

    def test_fixed_model_closes_its_finite_reachable_graph(self) -> None:
        fixed, expected_pass = run_suite(depth_bound=12)[1]
        self.assertTrue(expected_pass)
        self.assertTrue(fixed.passed)
        self.assertEqual(fixed.states, 29)
        self.assertEqual(fixed.transitions, 46)
        self.assertEqual(fixed.max_depth, 7)


if __name__ == "__main__":
    unittest.main()

