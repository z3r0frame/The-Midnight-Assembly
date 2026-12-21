import unittest

from liquidsecure.bayesian import (
    MAX_FALSE_POSITIVE,
    MIN_SENSITIVITY,
    BayesianAttackGraph,
    NoisyOrNode,
    SensorEvidence,
    SensorModel,
    SensorReliabilityTracker,
    observation_likelihood,
    posterior_with_sensor,
)


class SensorModelTests(unittest.TestCase):
    def test_observation_likelihood(self):
        model = SensorModel("edr", sensitivity=0.9, false_positive=0.1)
        self.assertAlmostEqual(observation_likelihood(True, SensorEvidence(True, model)), 0.9)
        self.assertAlmostEqual(observation_likelihood(False, SensorEvidence(True, model)), 0.1)
        self.assertAlmostEqual(observation_likelihood(True, SensorEvidence(False, model)), 0.1)
        self.assertAlmostEqual(observation_likelihood(False, SensorEvidence(False, model)), 0.9)

    def test_invalid_sensor_model(self):
        with self.assertRaises(ValueError):
            SensorModel("bad", sensitivity=0.0, false_positive=0.1)
        with self.assertRaises(ValueError):
            SensorModel("bad", sensitivity=0.9, false_positive=1.0)

    def test_posterior_with_sensor(self):
        model = SensorModel("edr", sensitivity=0.9, false_positive=0.1)
        self.assertAlmostEqual(posterior_with_sensor(0.1, SensorEvidence(True, model)), 0.5)
        missed = posterior_with_sensor(0.1, SensorEvidence(False, model))
        self.assertLess(missed, 0.1)
        self.assertAlmostEqual(missed, 0.01 / 0.82, places=6)

    def test_prior_extremes_do_not_break(self):
        model = SensorModel("edr", sensitivity=0.9, false_positive=0.05)
        self.assertGreaterEqual(posterior_with_sensor(0.0, SensorEvidence(True, model)), 0.0)
        self.assertLessEqual(posterior_with_sensor(1.0, SensorEvidence(True, model)), 1.0)


class BayesianAttackGraphTests(unittest.TestCase):
    def test_posterior_and_evidence(self):
        graph = BayesianAttackGraph()
        graph.add_node("A", leak=0.1)
        graph.add_node("B", leak=0.05, parents={"A": 0.8})
        prior = graph.posterior()
        self.assertAlmostEqual(prior["A"], 0.1, places=6)
        self.assertAlmostEqual(prior["B"], 0.126, places=6)
        evidence = {"A": SensorEvidence(True, SensorModel("s", 0.9, 0.05))}
        posterior = graph.posterior(evidence)
        self.assertAlmostEqual(posterior["A"], 2.0 / 3.0, places=5)
        self.assertGreater(posterior["B"], prior["B"])

    def test_missed_observation_lowers_posterior(self):
        graph = BayesianAttackGraph()
        graph.add_node("Recon", leak=0.2)
        model = SensorModel("net", 0.9, 0.05)
        observed = graph.posterior({"Recon": SensorEvidence(True, model)})
        missed = graph.posterior({"Recon": SensorEvidence(False, model)})
        self.assertGreater(observed["Recon"], 0.2)
        self.assertLess(missed["Recon"], 0.2)

    def test_unknown_parent_and_cycle(self):
        graph = BayesianAttackGraph()
        with self.assertRaises(ValueError):
            graph.add_node("B", leak=0.1, parents={"missing": 0.5})
        graph.add_node("B", leak=0.1)
        graph.add_node("A", leak=0.1, parents={"B": 0.5})
        with self.assertRaises(ValueError):
            graph.add_node("B", leak=0.1, parents={"A": 0.5})
        graph.nodes["B"].parents = {"A": 0.5}
        with self.assertRaises(ValueError):
            graph.posterior()

    def test_unknown_evidence_node_raises(self):
        graph = BayesianAttackGraph()
        graph.add_node("A", leak=0.1)
        with self.assertRaises(ValueError):
            graph.posterior({"Nope": SensorEvidence(True, SensorModel("s"))})

    def test_invalid_node_parameters(self):
        graph = BayesianAttackGraph()
        with self.assertRaises(ValueError):
            graph.add_node("A", leak=1.5)
        with self.assertRaises(ValueError):
            graph.add_node("A", leak=0.1, parents={"A": 0.5})
        graph.add_node("A", leak=0.1)
        with self.assertRaises(ValueError):
            graph.add_node("B", leak=-0.1)
        with self.assertRaises(ValueError):
            NoisyOrNode(name="C", leak=0.1, parents={"A": -0.5})

    def test_sampling_fallback_for_large_graph(self):
        graph = BayesianAttackGraph(sampling_seed=3, samples=1500)
        graph.add_node("N0", leak=0.01)
        for index in range(1, 16):
            graph.add_node(f"N{index}", leak=0.01, parents={f"N{index - 1}": 0.9})
        model = SensorModel("edr", 0.95, 0.01)
        posterior = graph.posterior({"N14": SensorEvidence(True, model)})
        self.assertEqual(len(posterior), 16)
        for value in posterior.values():
            self.assertGreaterEqual(value, 0.0)
            self.assertLessEqual(value, 1.0)
        self.assertGreater(posterior["N14"], 0.5)


class SensorReliabilityTrackerTests(unittest.TestCase):
    def test_feedback_lowers_sensitivity(self):
        priors = {"edr": SensorModel("edr", sensitivity=0.9, false_positive=0.05)}
        tracker = SensorReliabilityTracker(priors, prior_strength=2.0)
        for _ in range(10):
            tracker.record("edr", alert_fired=False, state_was_true=True)
        model = tracker.model("edr")
        self.assertLess(model.sensitivity, 0.5)
        self.assertAlmostEqual(model.sensitivity, (0.9 * 2.0) / (2.0 + 10.0))

    def test_feedback_raises_false_positive_rate_but_is_bounded(self):
        priors = {"net": SensorModel("net", sensitivity=0.8, false_positive=0.05)}
        tracker = SensorReliabilityTracker(priors, prior_strength=1.0)
        for _ in range(5):
            tracker.record("net", alert_fired=True, state_was_true=False)
        self.assertAlmostEqual(tracker.model("net").false_positive, MAX_FALSE_POSITIVE)

    def test_feedback_cannot_push_sensor_to_degenerate_values(self):
        priors = {"edr": SensorModel("edr", sensitivity=0.9, false_positive=0.05)}
        tracker = SensorReliabilityTracker(priors, prior_strength=2.0)
        for _ in range(500):
            tracker.record("edr", alert_fired=False, state_was_true=True)
            tracker.record("edr", alert_fired=True, state_was_true=False)
        model = tracker.model("edr")
        self.assertGreaterEqual(model.sensitivity, MIN_SENSITIVITY)
        self.assertLessEqual(model.false_positive, MAX_FALSE_POSITIVE)

    def test_unknown_sensor_raises(self):
        tracker = SensorReliabilityTracker({})
        with self.assertRaises(ValueError):
            tracker.record("nope", True, True)
        with self.assertRaises(ValueError):
            tracker.model("nope")


if __name__ == "__main__":
    unittest.main()
