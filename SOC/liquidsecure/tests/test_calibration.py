import unittest

from liquidsecure.calibration import (
    attack_detection_power,
    conformal_quantile,
    mean_interval_width,
    min_calibration_samples,
    stability_stats,
    threshold_for_fpr,
)


class ConformalTests(unittest.TestCase):
    def test_conformal_quantile_small_sample(self):
        scores = [float(i) for i in range(19)]
        # n=19, alpha=0.1 -> k=ceil(20*0.9)=18 -> sorted[17]
        self.assertEqual(conformal_quantile(scores, 0.1), 17.0)

    def test_conformal_quantile_uses_max_when_too_few(self):
        self.assertEqual(conformal_quantile([1.0, 2.0, 3.0], 0.05), 3.0)

    def test_threshold_for_fpr(self):
        scores = [float(i) for i in range(100)]
        threshold = threshold_for_fpr(scores, 0.05)
        self.assertEqual(threshold, 95.0)
        exceedances = sum(1 for score in scores if score > threshold)
        self.assertLessEqual(exceedances / len(scores), 0.05)

    def test_threshold_strictly_above_max_for_small_sample(self):
        threshold = threshold_for_fpr([0.1, 0.2, 0.3, 0.4], 0.05)
        self.assertGreater(threshold, 0.4)
        self.assertTrue(threshold < float("inf"))

    def test_min_calibration_samples(self):
        self.assertEqual(min_calibration_samples(0.05), 19)
        self.assertEqual(min_calibration_samples(0.1), 9)
        self.assertEqual(min_calibration_samples(0.5), 1)
        with self.assertRaises(ValueError):
            min_calibration_samples(0.0)

    def test_validation_errors(self):
        with self.assertRaises(ValueError):
            conformal_quantile([], 0.1)
        with self.assertRaises(ValueError):
            conformal_quantile([1.0], 0.0)
        with self.assertRaises(ValueError):
            threshold_for_fpr([], 0.05)
        with self.assertRaises(ValueError):
            threshold_for_fpr([1.0], 1.0)


class DetectionPowerTests(unittest.TestCase):
    def test_adp_high_when_attack_outranks_benign(self):
        benign = [0.1, 0.2, 0.3, 0.4]
        self.assertEqual(attack_detection_power([0.9], benign), 1.0)
        self.assertEqual(attack_detection_power([0.05], benign), 0.0)
        self.assertAlmostEqual(attack_detection_power([0.35], benign), 0.75)

    def test_adp_edge_cases(self):
        self.assertEqual(attack_detection_power([], [0.1]), 0.0)
        self.assertEqual(attack_detection_power([0.1], []), 1.0)


class StabilityTests(unittest.TestCase):
    def test_stability_stats(self):
        stats = stability_stats([1.0, 2.0, 3.0])
        self.assertAlmostEqual(stats["mean"], 2.0)
        self.assertAlmostEqual(stats["min"], 1.0)
        self.assertAlmostEqual(stats["max"], 3.0)
        self.assertAlmostEqual(stats["std"], 0.816496580927726, places=6)

    def test_stability_empty(self):
        stats = stability_stats([])
        self.assertEqual(stats["mean"], 0.0)

    def test_mean_interval_width(self):
        self.assertAlmostEqual(mean_interval_width([(0.1, 0.5), (0.2, 0.6)]), 0.4)
        self.assertEqual(mean_interval_width([]), 0.0)


if __name__ == "__main__":
    unittest.main()
