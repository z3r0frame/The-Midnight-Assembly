import json
import unittest

from liquidsecure.engine import EngineConfig, LiquidSecureEngine
from liquidsecure.evaluation import evaluate
from liquidsecure.synthetic import generate_scenario


def run_pipeline(seed=1):
    scenario = generate_scenario(seed=seed)
    engine = LiquidSecureEngine()
    engine.fit(scenario.benign_events)
    threshold = engine.calibrate(scenario.benign_events, scenario.benign_alerts)
    result = engine.analyze(scenario.events, scenario.alerts)
    metrics = evaluate(result.incidents, scenario)
    return scenario, engine, threshold, result, metrics


class PipelineTests(unittest.TestCase):
    def test_demo_pipeline_detects_both_campaigns(self):
        scenario, engine, threshold, result, metrics = run_pipeline(seed=1)
        self.assertEqual(metrics["campaigns_total"], 2)
        self.assertEqual(metrics["campaigns_detected"], 2)
        self.assertGreaterEqual(metrics["incident_precision"], 0.5)
        self.assertGreater(metrics["attack_detection_power"], 0.5)
        self.assertEqual(metrics["campaign_alert_coverage"], 1.0)
        self.assertIsNotNone(threshold)
        self.assertGreaterEqual(engine.threshold, 0.0)
        self.assertGreater(len(result.incidents), 0)
        for incident in result.incidents:
            if incident.detected:
                self.assertGreaterEqual(incident.risk_score, threshold)
            self.assertGreaterEqual(incident.probability_interval[0], 0.0)
            self.assertLessEqual(incident.probability_interval[1], 1.0)
            self.assertLessEqual(len(incident.nodes), EngineConfig().max_chain_nodes)

    def test_output_is_json_serializable(self):
        _scenario, _engine, _threshold, result, metrics = run_pipeline(seed=2)
        payload = {
            "metrics": metrics,
            "incidents": [incident.to_dict() for incident in result.incidents],
        }
        text = json.dumps(payload)
        self.assertIn("incidents", json.loads(text))

    def test_seed_changes_but_result_is_stable(self):
        first = run_pipeline(seed=3)[4]
        second = run_pipeline(seed=3)[4]
        self.assertEqual(first["campaigns_detected"], second["campaigns_detected"])
        self.assertAlmostEqual(first["attack_detection_power"], second["attack_detection_power"])
        other = run_pipeline(seed=4)[4]
        self.assertEqual(other["campaigns_total"], 2)

    def test_feedback_updates_sensor_model(self):
        engine = LiquidSecureEngine()
        before = engine.correlator.sensor_models["edr"].sensitivity
        for _ in range(5):
            engine.record_feedback("edr", alert_fired=False, state_was_true=True)
        after = engine.correlator.sensor_models["edr"].sensitivity
        self.assertLess(after, before)
        self.assertNotEqual(engine.sensor_tracker.model("edr").sensitivity, before)

    def test_empty_analysis(self):
        engine = LiquidSecureEngine()
        result = engine.analyze([], [])
        self.assertEqual(result.incidents, [])
        self.assertEqual(result.mean_state_anomaly, 0.0)

    def test_default_threshold_before_calibration(self):
        scenario = generate_scenario(seed=1)
        engine = LiquidSecureEngine()
        result = engine.analyze(scenario.events, scenario.alerts)
        self.assertIsNone(result.threshold)
        self.assertTrue(all(incident.detected for incident in result.incidents))


if __name__ == "__main__":
    unittest.main()
