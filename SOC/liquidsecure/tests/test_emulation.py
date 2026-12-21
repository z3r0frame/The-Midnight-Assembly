import json
import unittest

from liquidsecure.emulation import TECHNIQUES, run_emulation


class EmulationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_emulation(seed=1)

    def test_baseline_covers_every_technique(self):
        baseline = self.report["baseline"]
        self.assertEqual(baseline["techniques_total"], len(TECHNIQUES))
        self.assertEqual(baseline["coverage"], 1.0)
        self.assertEqual(baseline["false_positive_incidents"], 0)

    def test_delayed_and_renamed_variants_stay_covered(self):
        for variant in ("delayed_stages", "renamed_entities"):
            self.assertEqual(self.report[variant]["coverage"], 1.0, variant)
            self.assertIsNone(self.report[variant]["expected_gap"])

    def test_noise_flood_does_not_hide_the_chain(self):
        flood = self.report["noise_flood"]
        self.assertEqual(flood["coverage"], 1.0)
        self.assertLessEqual(flood["false_positive_incidents"], flood["incidents"] - 1)

    def test_missing_stage_alert_is_reported_as_gap(self):
        gap = self.report["missing_stage_alert"]
        self.assertTrue(gap["expected_gap_found"])
        self.assertEqual(gap["techniques_covered"], len(TECHNIQUES) - 1)
        self.assertFalse(gap["per_technique"][gap["expected_gap"]])

    def test_report_is_json_serializable(self):
        payload = json.dumps(self.report)
        self.assertIn("baseline", json.loads(payload))


if __name__ == "__main__":
    unittest.main()
