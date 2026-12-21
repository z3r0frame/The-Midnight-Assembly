"""Regression tests for the six AI-scan code-scanning findings."""

import unittest

from liquidsecure.bayesian import SensorModel
from liquidsecure.correlation import IncidentCorrelator
from liquidsecure.engine import LiquidSecureEngine
from liquidsecure.provenance import ProvenanceGraph
from liquidsecure.state_model import EndpointStateSystem, MarkovStateModel
from liquidsecure.synthetic import generate_scenario
from liquidsecure.types import Alert, Event


def event(event_id, ts, host, subject, action, obj):
    return Event(event_id=event_id, ts=ts, host=host, subject=subject, action=action, obj=obj)


class CrossHostProvenanceTests(unittest.TestCase):
    def test_shared_network_endpoint_links_hosts(self):
        graph = ProvenanceGraph()
        graph.add_event(event("e1", 1.0, "web-01", "proc:nginx", "connect", "net:10.0.0.20:22"))
        graph.add_event(event("e2", 2.0, "db-01", "proc:sshd", "connect", "net:10.0.0.20:22"))
        self.assertEqual(len(graph.components()), 1)
        alerts = [
            Alert("A1", 1.1, "web-01", "net", "Rule-1", "proc:nginx", "net:10.0.0.20:22", "InitialAccess"),
            Alert("A2", 2.1, "db-01", "auth", "Rule-2", "proc:sshd", "net:10.0.0.20:22", "LateralMovement"),
        ]
        incidents = IncidentCorrelator().correlate(alerts, graph)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].hosts, ["db-01", "web-01"])

    def test_shared_user_links_hosts(self):
        graph = ProvenanceGraph()
        graph.add_event(event("e1", 1.0, "h1", "proc:login", "auth", "user:alice"))
        graph.add_event(event("e2", 2.0, "h2", "proc:login", "auth", "user:alice"))
        self.assertEqual(len(graph.components()), 1)

    def test_cidr_scan_range_stays_host_scoped(self):
        graph = ProvenanceGraph()
        graph.add_event(event("e1", 1.0, "h1", "proc:scanner", "scan", "net:10.0.0.0/24"))
        graph.add_event(event("e2", 2.0, "h2", "proc:scanner", "scan", "net:10.0.0.0/24"))
        self.assertEqual(len(graph.components()), 2)


class BoundedStateModelTests(unittest.TestCase):
    def test_entity_rows_and_tokens_are_bounded(self):
        model = MarkovStateModel(
            max_entities=4, max_rows_per_entity=2, max_tokens_per_entity=3, max_vocab=5
        )
        for i in range(20):
            for j in range(10):
                model.update(
                    event(f"e{i}-{j}", float(i * 100 + j), f"h{i}", f"proc:{i}:{j}", f"a{j}", "file:x")
                )
        self.assertLessEqual(len(model._counts), 4)
        self.assertLessEqual(len(model._totals), 4)
        self.assertLessEqual(len(model._last), 4)
        self.assertLessEqual(len(model._seen_tokens), 4)
        self.assertLessEqual(len(model._vocab), 5)
        for key, rows in model._counts.items():
            self.assertLessEqual(len(rows), 2)
            for row in rows.values():
                self.assertLessEqual(len(row), 3)
            self.assertLessEqual(len(model._seen_tokens[key]), 3)

    def test_scoring_unknown_entities_does_not_allocate(self):
        model = MarkovStateModel(max_entities=3)
        for i in range(10):
            model.surprise_bits(event(f"e{i}", float(i), f"unknown-{i}", "proc:x", "exec", "file:/x"))
        self.assertEqual(len(model._counts), 0)
        self.assertEqual(len(model._totals), 0)
        self.assertEqual(len(model._seen_tokens), 0)

    def test_host_filters_are_bounded(self):
        system = EndpointStateSystem(max_host_filters=3)
        for i in range(10):
            system.score(event(f"e{i}", float(i), f"host-{i}", "proc:x", "exec", "file:/x"))
        self.assertLessEqual(len(system.filters), 3)


class TemporalCorrelationTests(unittest.TestCase):
    @staticmethod
    def graph():
        graph = ProvenanceGraph()
        graph.add_event(event("e1", 1.0, "h1", "proc:web", "exploit", "file:/upload.php"))
        graph.add_event(event("e2", 1.5, "h1", "proc:web", "exec", "proc:sh"))
        graph.add_event(event("e3", 2.0, "h1", "proc:sh", "exfil", "net:203.0.113.9:443"))
        return graph

    def test_reverse_order_alerts_score_lower_and_need_verification(self):
        correlator = IncidentCorrelator()
        graph = self.graph()
        ordered = correlator.correlate(
            [
                Alert("A1", 1.1, "h1", "edr", "Web-Exploit", "proc:web", "file:/upload.php", "InitialAccess", severity=0.7),
                Alert("A2", 2.1, "h1", "net", "Data-Exfil", "proc:sh", "net:203.0.113.9:443", "Exfiltration", severity=0.7),
            ],
            graph,
        )[0]
        reverse = correlator.correlate(
            [
                Alert("A1", 1.1, "h1", "edr", "Web-Exploit", "proc:web", "file:/upload.php", "InitialAccess", severity=0.7),
                Alert("A2", 0.2, "h1", "net", "Data-Exfil", "proc:sh", "net:203.0.113.9:443", "Exfiltration", severity=0.7),
            ],
            graph,
        )[0]
        self.assertLess(reverse.risk_score, ordered.risk_score)
        self.assertEqual(len(reverse.chain), 1)
        self.assertTrue(reverse.needs_verification)
        self.assertTrue(any("order" in line.lower() for line in reverse.explanation))


class SensorReliabilityTests(unittest.TestCase):
    def test_noisy_high_severity_alert_does_not_replace_reliable_alert(self):
        graph = ProvenanceGraph()
        graph.add_event(event("e1", 1.0, "h1", "proc:web", "exploit", "file:/upload.php"))
        correlator = IncidentCorrelator(
            sensor_models={
                "clean": SensorModel("clean", 0.8, 0.02),
                "noisy": SensorModel("noisy", 0.9, 0.45),
            }
        )
        clean_alert = Alert("C1", 1.1, "h1", "clean", "Web", "proc:web", "file:/upload.php", "InitialAccess", severity=0.8)
        noisy_alert = Alert("N1", 1.1, "h1", "noisy", "Web", "proc:web", "file:/upload.php", "InitialAccess", severity=1.0)
        clean_only = correlator.correlate([clean_alert], graph)[0]
        noisy_only = correlator.correlate([noisy_alert], graph)[0]
        combined = correlator.correlate([clean_alert, noisy_alert], graph)[0]
        self.assertAlmostEqual(combined.risk_score, clean_only.risk_score)
        self.assertGreater(clean_only.risk_score, noisy_only.risk_score)


class ThresholdVerificationTests(unittest.TestCase):
    def test_below_threshold_incidents_are_queued_for_verification(self):
        scenario = generate_scenario(seed=1)
        engine = LiquidSecureEngine()
        engine.threshold = 2.0
        result = engine.analyze(scenario.events, scenario.alerts)
        self.assertTrue(result.incidents)
        for incident in result.incidents:
            self.assertFalse(incident.detected)
            self.assertTrue(incident.needs_verification)
            self.assertTrue(any("threshold" in line.lower() for line in incident.explanation))


class SafeLearningTests(unittest.TestCase):
    @staticmethod
    def markov_weight(engine):
        return sum(
            sum(sum(row.values()) for row in rows.values())
            for rows in engine.state.markov._counts.values()
        )

    def test_analyze_does_not_train_endpoint_model_by_default(self):
        scenario = generate_scenario(seed=1)
        engine = LiquidSecureEngine()
        engine.fit(scenario.benign_events)
        before = self.markov_weight(engine)
        engine.analyze(scenario.events, scenario.alerts)
        self.assertAlmostEqual(self.markov_weight(engine), before)

    def test_alert_linked_events_are_not_learned_even_when_update_enabled(self):
        engine = LiquidSecureEngine()
        event_at_alert = event("x1", 10.0, "evil-host", "proc:mal", "exec", "file:/tmp/x")
        alert = Alert("AX", 10.1, "evil-host", "edr", "Rule", "proc:mal", "file:/tmp/x", "Execution")
        engine.analyze([event_at_alert], [alert], update_models=True)
        self.assertNotIn("evil-host|proc:mal", engine.state.markov._counts)
        benign_event = event("x2", 20.0, "benign-new", "proc:ok", "exec", "file:/tmp/y")
        engine.analyze([benign_event], [], update_models=True)
        self.assertIn("benign-new|proc:ok", engine.state.markov._counts)


if __name__ == "__main__":
    unittest.main()
