import unittest

from liquidsecure.drift import PageHinkleyDetector, blend_row
from liquidsecure.state_model import (
    EndpointStateSystem,
    HostStateFilter,
    MarkovStateModel,
    observation_for_action,
)
from liquidsecure.types import Event, event_token


def make_event(event_id="e1", ts=1.0, host="h1", subject="proc:a", action="exec", obj="file:/x"):
    return Event(event_id=event_id, ts=ts, host=host, subject=subject, action=action, obj=obj)


class MarkovStateModelTests(unittest.TestCase):
    def test_seen_transition_is_less_surprising_than_unseen(self):
        model = MarkovStateModel()
        model.update(make_event("e1", 1, action="exec", obj="file:/x"))
        model.update(make_event("e2", 2, action="read", obj="file:/y"))
        model.update(make_event("e3", 3, action="exec", obj="file:/x"))
        known = make_event("e4", 4, action="read", obj="file:/z")
        unseen = make_event("e5", 5, action="write_key", obj="file:/z")
        self.assertLess(model.surprise_bits(known), model.surprise_bits(unseen))
        self.assertLess(model.anomaly_score(known), model.anomaly_score(unseen))
        self.assertGreaterEqual(model.anomaly_score(unseen), 0.0)
        self.assertLessEqual(model.anomaly_score(unseen), 1.0)

    def test_observe_updates_model(self):
        model = MarkovStateModel()
        first = model.observe(make_event("e1", 1, action="exec", obj="file:/x"))
        model.observe(make_event("e2", 2, action="read", obj="file:/y"))
        model.observe(make_event("e3", 3, action="exec", obj="file:/x"))
        after = model.observe(make_event("e4", 4, action="read", obj="file:/y"))
        self.assertGreater(first, after)
        self.assertLessEqual(after, 1.0)

    def test_forgetting_changes_weights(self):
        fast = MarkovStateModel(forgetting=0.5)
        slow = MarkovStateModel(forgetting=1.0)
        for index in range(5):
            event = make_event(f"e{index}", index, action="read", obj="file:/y")
            fast.update(event)
            slow.update(event)
        probe = make_event("probe", 10, action="read", obj="file:/y")
        self.assertNotAlmostEqual(fast.transition_probability(probe), slow.transition_probability(probe))

    def test_invalid_parameters(self):
        with self.assertRaises(ValueError):
            MarkovStateModel(smoothing=0.0)
        with self.assertRaises(ValueError):
            MarkovStateModel(forgetting=1.5)

    def test_event_token(self):
        self.assertEqual(event_token(make_event(action="connect", obj="net:1.2.3.4:443")), "connect:net")


class HostStateFilterTests(unittest.TestCase):
    def test_exfil_observation_raises_state_probability(self):
        host_filter = HostStateFilter()
        before = host_filter.anomaly_score()
        posterior = host_filter.update("exfil")
        self.assertAlmostEqual(sum(posterior.values()), 1.0, places=6)
        self.assertGreater(host_filter.anomaly_score(), before)
        self.assertGreater(posterior["Exfil"], posterior["Normal"])

    def test_blend_transitions(self):
        host_filter = HostStateFilter()
        old_normal = host_filter.transitions["Normal"]["Normal"]
        host_filter.blend_transitions({"Normal": {"Normal": 0.5, "Recon": 0.5}}, learning_rate=0.5)
        row = host_filter.transitions["Normal"]
        self.assertAlmostEqual(sum(row.values()), 1.0, places=6)
        self.assertLess(row["Normal"], old_normal)
        self.assertGreater(row["Recon"], 0.0)

    def test_invalid_learning_rate(self):
        host_filter = HostStateFilter()
        with self.assertRaises(ValueError):
            host_filter.blend_transitions({}, learning_rate=2.0)

    def test_unknown_observation_falls_back(self):
        host_filter = HostStateFilter()
        posterior = host_filter.update("not-a-real-observation")
        self.assertAlmostEqual(sum(posterior.values()), 1.0, places=6)

    def test_observation_mapping(self):
        self.assertEqual(observation_for_action("exfil"), "exfil")
        self.assertEqual(observation_for_action("unknown-action"), "quiet")


class EndpointStateSystemTests(unittest.TestCase):
    def test_observe_returns_bounded_scores(self):
        system = EndpointStateSystem()
        benign = system.observe(make_event("e1", 1, action="read", obj="file:/x"))
        self.assertGreaterEqual(benign.anomaly_score, 0.0)
        self.assertLessEqual(benign.anomaly_score, 1.0)
        self.assertAlmostEqual(sum(benign.host_posterior.values()), 1.0, places=6)
        self.assertIn("h1", system.filters)

    def test_novel_sequence_is_more_anomalous(self):
        system = EndpointStateSystem()
        for index in range(6):
            system.observe(make_event(f"a{index}", index, action="read", obj="file:/x"))
        known = system.observe(make_event("b1", 10, action="read", obj="file:/x"))
        novel = system.observe(make_event("b2", 11, action="exfil", obj="net:1.1.1.1:443"))
        self.assertGreater(novel.anomaly_score, known.anomaly_score)


class DriftTests(unittest.TestCase):
    def test_page_hinkley_detects_shift(self):
        detector = PageHinkleyDetector(delta=0.001, threshold=0.1)
        for _ in range(30):
            self.assertFalse(detector.update(0.1))
        detected = False
        for _ in range(30):
            detected = detector.update(0.9) or detected
        self.assertTrue(detected)

    def test_page_hinkley_reset(self):
        detector = PageHinkleyDetector(delta=0.001, threshold=0.01)
        detector.update(0.1)
        detector.update(1.0)
        self.assertTrue(detector.drift_detected)
        detector.reset()
        self.assertFalse(detector.drift_detected)

    def test_invalid_detector_parameters(self):
        with self.assertRaises(ValueError):
            PageHinkleyDetector(delta=-1.0)
        with self.assertRaises(ValueError):
            PageHinkleyDetector(threshold=0.0)

    def test_blend_row_normalizes(self):
        row = blend_row({"a": 0.8, "b": 0.2}, {"a": 0.0, "b": 1.0}, learning_rate=0.5)
        self.assertAlmostEqual(row["a"], 0.4 / 1.0, places=6)
        self.assertAlmostEqual(row["b"], 0.6 / 1.0, places=6)
        self.assertAlmostEqual(sum(row.values()), 1.0, places=6)

    def test_blend_row_invalid_rate(self):
        with self.assertRaises(ValueError):
            blend_row({"a": 1.0}, {"a": 1.0}, learning_rate=-0.1)


if __name__ == "__main__":
    unittest.main()
