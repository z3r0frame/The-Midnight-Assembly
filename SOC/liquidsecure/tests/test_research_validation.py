"""Research-based validation tests.

These tests follow the evaluation practice from the security literature:
held-out calibration, non-mutating calibration, graceful degradation when
alerts are missed, evasion resistance (stage delay, alert injection, entity
renaming), provenance-free verification, bounded analyst feedback, and a
small scale regression check.
"""

import copy
import dataclasses
import time
import unittest

from liquidsecure.bayesian import MAX_FALSE_POSITIVE, MIN_SENSITIVITY
from liquidsecure.correlation import IncidentCorrelator
from liquidsecure.dependence import union_bounds
from liquidsecure.engine import LiquidSecureEngine
from liquidsecure.evaluation import evaluate
from liquidsecure.provenance import ProvenanceGraph
from liquidsecure.synthetic import generate_scenario


def fitted_engine(scenario):
    engine = LiquidSecureEngine()
    engine.fit(scenario.benign_events)
    engine.calibrate(scenario.benign_events, scenario.benign_alerts)
    return engine


def incident_for(incidents, alert_ids):
    wanted = set(alert_ids)
    return [incident for incident in incidents if wanted & set(incident.alerts)]


class HeldOutCalibrationTests(unittest.TestCase):
    def test_calibration_warns_when_sample_is_small(self):
        scenario = generate_scenario(seed=1)
        engine = fitted_engine(scenario)
        self.assertGreater(engine.calibration_samples, 0)
        self.assertFalse(engine.calibration_adequate)

    def test_held_out_false_positive_rate_stays_within_target(self):
        calibration = generate_scenario(seed=1)
        engine = fitted_engine(calibration)
        benign_incidents = 0
        false_detections = 0
        for seed in range(2, 7):
            scenario = generate_scenario(seed=seed)
            result = engine.analyze(scenario.events, scenario.alerts)
            metrics = evaluate(result.incidents, scenario)
            self.assertEqual(metrics["campaigns_detected"], 2)
            campaign_alert_ids = set().union(
                *[set(info["alert_ids"]) for info in scenario.campaigns.values()]
            )
            for incident in result.incidents:
                if set(incident.alerts) & campaign_alert_ids:
                    continue
                benign_incidents += 1
                if incident.detected:
                    false_detections += 1
        self.assertGreater(benign_incidents, 0)
        self.assertLessEqual(false_detections / benign_incidents, engine.config.target_fpr)

    def test_held_out_campaigns_are_detected_precisely(self):
        calibration = generate_scenario(seed=1)
        engine = fitted_engine(calibration)
        for seed in range(2, 5):
            scenario = generate_scenario(seed=seed)
            result = engine.analyze(scenario.events, scenario.alerts)
            metrics = evaluate(result.incidents, scenario)
            self.assertEqual(metrics["campaign_recall"], 1.0)
            self.assertEqual(metrics["incident_precision"], 1.0)


class CalibrationImmutabilityTests(unittest.TestCase):
    @staticmethod
    def markov_weight(engine):
        return sum(
            sum(sum(row.values()) for row in rows.values())
            for rows in engine.state.markov._counts.values()
        )

    def test_calibrate_does_not_retrain_state_models(self):
        scenario = generate_scenario(seed=1)
        engine = LiquidSecureEngine()
        engine.fit(scenario.benign_events)
        weight_before = self.markov_weight(engine)
        posteriors_before = {
            host: copy.deepcopy(host_filter.posterior)
            for host, host_filter in engine.state.filters.items()
        }
        drift_steps_before = engine.drift._n
        engine.calibrate(scenario.benign_events, scenario.benign_alerts)
        self.assertAlmostEqual(self.markov_weight(engine), weight_before)
        self.assertEqual(engine.drift._n, drift_steps_before)
        for host, host_filter in engine.state.filters.items():
            self.assertEqual(host_filter.posterior, posteriors_before[host])

    def test_repeated_calibrate_is_reproducible(self):
        scenario = generate_scenario(seed=1)
        engine = fitted_engine(scenario)
        first = engine.calibrate(scenario.benign_events, scenario.benign_alerts)
        second = engine.calibrate(scenario.benign_events, scenario.benign_alerts)
        self.assertEqual(first, second)
        self.assertEqual(engine.calibration_samples, 4)

    def test_score_without_update_leaves_state_unchanged(self):
        scenario = generate_scenario(seed=1)
        engine = fitted_engine(scenario)
        weight_before = self.markov_weight(engine)
        engine.analyze(scenario.benign_events, [], update_models=False)
        self.assertAlmostEqual(self.markov_weight(engine), weight_before)


class DegradationTests(unittest.TestCase):
    @staticmethod
    def correlator():
        return IncidentCorrelator()

    @staticmethod
    def graph_and_alerts(seed=1):
        scenario = generate_scenario(seed=seed)
        graph = ProvenanceGraph()
        for event in scenario.events:
            graph.add_event(event)
        alerts = [alert for alert in scenario.alerts if alert.attack_id == "C2"]
        return graph, alerts

    def test_missing_alert_lowers_risk_but_keeps_detection(self):
        graph, alerts = self.graph_and_alerts()
        correlator = self.correlator()
        full = correlator.correlate(alerts, graph)[0]
        reduced_alerts = [alert for alert in alerts if alert.stage != "LateralMovement"]
        reduced = correlator.correlate(reduced_alerts, graph)[0]
        self.assertLess(reduced.risk_score, full.risk_score)
        self.assertGreater(reduced.risk_score, 0.4)
        full_width = full.probability_interval[1] - full.probability_interval[0]
        reduced_width = reduced.probability_interval[1] - reduced.probability_interval[0]
        self.assertGreaterEqual(reduced_width, full_width)

    def test_single_remaining_alert_loses_confidence(self):
        graph, alerts = self.graph_and_alerts()
        correlator = self.correlator()
        only_initial = [alert for alert in alerts if alert.stage == "InitialAccess"]
        incident = correlator.correlate(only_initial, graph)[0]
        full = correlator.correlate(alerts, graph)[0]
        self.assertLess(incident.risk_score, full.risk_score)
        self.assertTrue(incident.needs_verification)
        self.assertGreaterEqual(
            incident.probability_interval[1] - incident.probability_interval[0],
            0.0,
        )

    def test_probability_interval_matches_dependence_bounds(self):
        graph, alerts = self.graph_and_alerts()
        incident = self.correlator().correlate(alerts, graph)[0]
        self.assertEqual(incident.probability_interval, union_bounds(list(incident.stages.values())))
        lo, hi = incident.probability_interval
        self.assertGreaterEqual(incident.probability, lo)
        self.assertLessEqual(incident.probability, hi)


class EvasionTests(unittest.TestCase):
    def test_delayed_stages_do_not_break_correlation(self):
        base = generate_scenario(seed=1)
        engine = fitted_engine(base)
        c2_alert_ids = base.campaigns["C2"]["alert_ids"]
        delay = 172800.0
        events = [
            dataclasses.replace(event, ts=event.ts + delay) if event.attack_id == "C2" else event
            for event in base.events
        ]
        alerts = [
            dataclasses.replace(alert, ts=alert.ts + delay) if alert.attack_id == "C2" else alert
            for alert in base.alerts
        ]
        result = engine.analyze(events, alerts)
        matches = incident_for(result.incidents, c2_alert_ids)
        self.assertEqual(len(matches), 1)
        incident = matches[0]
        self.assertTrue(set(c2_alert_ids).issubset(set(incident.alerts)))
        self.assertTrue(incident.detected)
        self.assertFalse(incident.needs_verification)

    def test_injected_noise_alert_does_not_split_incident(self):
        base = generate_scenario(seed=1)
        engine = fitted_engine(base)
        c2_alert_ids = base.campaigns["C2"]["alert_ids"]
        first = next(alert for alert in base.alerts if alert.attack_id == "C2")
        bogus = dataclasses.replace(
            first,
            alert_id="A-NOISE-1",
            rule="Admin-Script-Trigger",
            stage="Recon",
            severity=0.2,
            label="benign",
            attack_id=None,
        )
        alerts = list(base.alerts) + [bogus]
        result = engine.analyze(base.events, alerts)
        matches = incident_for(result.incidents, c2_alert_ids)
        self.assertEqual(len(matches), 1)
        incident = matches[0]
        self.assertTrue(incident.detected)
        self.assertIn("A-NOISE-1", incident.alerts)

    def test_entity_renaming_does_not_change_detection(self):
        base = generate_scenario(seed=1)
        engine = fitted_engine(base)
        c1_alert_ids = base.campaigns["C1"]["alert_ids"]
        replacements = [
            ("ws-07", "lab-z"),
            ("proc:powershell", "proc:updater"),
            ("proc:outlook", "proc:mail"),
            ("file:invoice.doc", "file:report.doc"),
            ("file:run_key", "file:profile_cfg"),
            ("net:203.0.113.9:443", "net:198.51.100.7:8443"),
            ("net:10.0.0.0/24", "net:10.20.30.0/24"),
        ]

        def rename(value):
            for old, new in replacements:
                value = value.replace(old, new)
            return value

        events = []
        for event in base.events:
            if event.attack_id == "C1":
                event = dataclasses.replace(
                    event,
                    host=rename(event.host),
                    subject=rename(event.subject),
                    obj=rename(event.obj),
                )
            events.append(event)
        alerts = []
        for alert in base.alerts:
            if alert.attack_id == "C1":
                alert = dataclasses.replace(
                    alert,
                    host=rename(alert.host),
                    subject=rename(alert.subject),
                    obj=rename(alert.obj),
                )
            alerts.append(alert)
        result = engine.analyze(events, alerts)
        matches = incident_for(result.incidents, c1_alert_ids)
        self.assertEqual(len(matches), 1)
        self.assertTrue(matches[0].detected)
        self.assertIn("lab-z", matches[0].hosts)

    def test_missing_provenance_forces_verification(self):
        base = generate_scenario(seed=1)
        engine = fitted_engine(base)
        c2_alerts = [alert for alert in base.alerts if alert.attack_id == "C2"]
        result = engine.analyze([], c2_alerts)
        matches = incident_for(result.incidents, base.campaigns["C2"]["alert_ids"])
        self.assertEqual(len(matches), 1)
        incident = matches[0]
        self.assertEqual(incident.nodes, [])
        self.assertTrue(incident.needs_verification)
        self.assertTrue(any("provenance" in line.lower() for line in incident.explanation))


class FeedbackPoisoningTests(unittest.TestCase):
    def test_mass_wrong_feedback_cannot_collapse_or_explode_sensors(self):
        engine = LiquidSecureEngine()
        for _ in range(300):
            engine.record_feedback("edr", alert_fired=False, state_was_true=True)
            engine.record_feedback("net", alert_fired=True, state_was_true=False)
        edr = engine.correlator.sensor_models["edr"]
        net = engine.correlator.sensor_models["net"]
        self.assertGreaterEqual(edr.sensitivity, MIN_SENSITIVITY)
        self.assertLess(edr.sensitivity, 0.1)
        self.assertLessEqual(net.false_positive, MAX_FALSE_POSITIVE)
        self.assertAlmostEqual(net.false_positive, MAX_FALSE_POSITIVE)
        self.assertGreaterEqual(edr.false_positive, 0.0)
        self.assertGreaterEqual(net.sensitivity, MIN_SENSITIVITY)
        self.assertLessEqual(net.sensitivity, 1.0)


class ScaleTests(unittest.TestCase):
    def test_five_thousand_events_finish_quickly(self):
        scenario = generate_scenario(seed=1)
        base_events = scenario.benign_events[:1000]
        events = []
        for repeat in range(5):
            for event in base_events:
                events.append(
                    dataclasses.replace(
                        event,
                        event_id=f"s{repeat}-{event.event_id}",
                        ts=event.ts + repeat * 100000.0,
                    )
                )
        engine = LiquidSecureEngine()
        started = time.perf_counter()
        engine.fit(events)
        result = engine.analyze(events, [])
        elapsed = time.perf_counter() - started
        self.assertEqual(len(result.state_observations), len(events))
        self.assertEqual(result.incidents, [])
        self.assertLess(elapsed, 10.0)


if __name__ == "__main__":
    unittest.main()
