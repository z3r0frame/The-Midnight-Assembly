import unittest

from liquidsecure.dependence import (
    LinkageAudit,
    bounded_or,
    noisy_or,
    or_fpr_interval,
    overlap_bounds,
    overlap_count_bounds,
    pairwise_union_interval,
    union_bounds,
    wilson_interval,
)


class UnionBoundsTests(unittest.TestCase):
    def test_frechet_bounds(self):
        self.assertEqual(union_bounds([0.2, 0.3]), (0.3, 0.5))
        self.assertEqual(union_bounds([0.7, 0.8]), (0.8, 1.0))
        self.assertEqual(union_bounds([]), (0.0, 0.0))
        self.assertEqual(union_bounds([0.5]), (0.5, 0.5))

    def test_noisy_or_sits_inside_bounds(self):
        probs = [0.2, 0.3, 0.4]
        point = noisy_or(probs)
        lo, hi = union_bounds(probs)
        self.assertAlmostEqual(point, 1.0 - 0.8 * 0.7 * 0.6)
        self.assertGreaterEqual(point, lo)
        self.assertLessEqual(point, hi)

    def test_pairwise_matches_general(self):
        self.assertEqual(pairwise_union_interval(0.2, 0.3), union_bounds([0.2, 0.3]))


class OverlapTests(unittest.TestCase):
    def test_overlap_bounds(self):
        self.assertEqual(overlap_bounds(0.8, 0.7), (0.5, 0.7))
        self.assertEqual(overlap_bounds(0.2, 0.3), (0.0, 0.2))

    def test_bounded_or(self):
        self.assertAlmostEqual(bounded_or(0.8, 0.7, 0.6), 0.9)
        with self.assertRaises(ValueError):
            bounded_or(0.2, 0.3, 0.9)

    def test_overlap_count_bounds(self):
        self.assertEqual(overlap_count_bounds(100, 20, 30), (0, 20))
        self.assertEqual(overlap_count_bounds(100, 80, 70), (50, 70))
        with self.assertRaises(ValueError):
            overlap_count_bounds(10, 20, 5)

    def test_or_fpr_interval(self):
        lo, hi = or_fpr_interval(1000, 100, 80, 20, 40)
        self.assertAlmostEqual(lo, 0.14)
        self.assertAlmostEqual(hi, 0.16)
        with self.assertRaises(ValueError):
            or_fpr_interval(0, 1, 1, 0, 1)

    def test_or_fpr_interval_clips_to_logical_overlap(self):
        lo, hi = or_fpr_interval(100, 20, 30, 0, 90)
        self.assertAlmostEqual(lo, (50 - 20) / 100)
        self.assertAlmostEqual(hi, 0.5)


class WilsonAndAuditTests(unittest.TestCase):
    def test_wilson_interval_bounds(self):
        lo, hi = wilson_interval(5, 10)
        self.assertLess(lo, 0.5)
        self.assertGreater(hi, 0.5)
        self.assertEqual(wilson_interval(0, 0), (0.0, 1.0))

    def test_audit_without_inspection_keeps_logical_bounds(self):
        audit = LinkageAudit(benign_records=1000, h_alarms=100, c_alarms=80)
        self.assertEqual(audit.overlap_bounds(), (0, 80))
        self.assertTrue(audit.unresolved())

    def test_audit_narrows_bounds(self):
        audit = LinkageAudit(benign_records=1000, h_alarms=100, c_alarms=80)
        audit.inspect_many(20, 10)
        lo, hi = audit.overlap_bounds()
        self.assertGreater(lo, 0)
        self.assertLess(hi, 80)
        self.assertLessEqual(lo, hi)
        fpr_lo, fpr_hi = audit.or_fpr_bounds()
        self.assertLessEqual(fpr_lo, fpr_hi)

    def test_audit_single_inspection(self):
        audit = LinkageAudit(benign_records=100, h_alarms=10, c_alarms=10)
        audit.inspect(1)
        audit.inspect(0)
        lo, hi = audit.overlap_bounds()
        self.assertLessEqual(lo, hi)
        with self.assertRaises(ValueError):
            audit.inspect(2)

    def test_audit_validation(self):
        audit = LinkageAudit(benign_records=100, h_alarms=10, c_alarms=10)
        with self.assertRaises(ValueError):
            audit.inspect_many(11, 0)
        with self.assertRaises(ValueError):
            audit.inspect_many(5, 6)
        with self.assertRaises(ValueError):
            audit.inspect_many(-1, 0)


if __name__ == "__main__":
    unittest.main()
