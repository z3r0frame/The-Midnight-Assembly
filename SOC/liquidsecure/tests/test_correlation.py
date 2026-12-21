import unittest

from liquidsecure.correlation import (
    IncidentCorrelator,
    build_stage_graph,
    hypothesize_missing_steps,
)
from liquidsecure.provenance import ProvenanceGraph
from liquidsecure.types import Alert, Event, KILL_CHAIN


def event(event_id, ts, host, subject, action, obj):
    return Event(event_id=event_id, ts=ts, host=host, subject=subject, action=action, obj=obj)


def build_graph():
    graph = ProvenanceGraph()
    graph.add_event(event("e1", 1.0, "h1", "proc:web", "exploit", "file:/upload.php"))
    graph.add_event(event("e2", 2.0, "h1", "proc:web", "exec", "proc:sh"))
    graph.add_event(event("e3", 3.0, "h1", "proc:sh", "priv", "user:root"))
    graph.add_event(event("e4", 4.0, "h1", "proc:sh", "exfil", "file:/backup/db.dump"))
    graph.add_event(event("e5", 5.0, "h2", "proc:sshd", "auth", "user:ops"))
    graph.add_event(event("e6", 6.0, "h2", "proc:sshd", "read", "file:/etc/motd"))
    return graph


class ProvenanceTests(unittest.TestCase):
    def test_components_and_seed_chain(self):
        graph = build_graph()
        components = graph.components()
        self.assertEqual(len(components), 2)
        nodes = graph.compact_chain(["h1|proc:sh"], max_nodes=10)
        self.assertEqual(nodes[0], "h1|proc:sh")
        self.assertIn("h1|proc:web", nodes)
        self.assertIn("h1|proc:sh", nodes)

    def test_compact_chain_respects_cap(self):
        graph = build_graph()
        nodes = graph.compact_chain(["h1|file:/backup/db.dump"], max_nodes=2)
        self.assertEqual(len(nodes), 2)
        with self.assertRaises(ValueError):
            graph.compact_chain([], max_nodes=0)

    def test_ancestors_and_descendants(self):
        graph = build_graph()
        self.assertIn("h1|proc:web", graph.ancestors("h1|proc:sh"))
        self.assertIn("h1|proc:sh", graph.descendants("h1|proc:web"))
        self.assertEqual(graph.ancestors("missing"), [])
        self.assertEqual(graph.descendants("missing"), [])

    def test_summary(self):
        graph = build_graph()
        summary = graph.summary()
        self.assertEqual(summary["components"], 2)
        self.assertGreater(summary["nodes"], 0)


class StageGraphTests(unittest.TestCase):
    def test_stage_graph_posterior(self):
        network = build_stage_graph()
        self.assertEqual(set(network.nodes), set(KILL_CHAIN))
        posterior = network.posterior()
        for value in posterior.values():
            self.assertGreaterEqual(value, 0.0)
            self.assertLessEqual(value, 1.0)

    def test_hypothesize_missing_steps(self):
        posterior = {
            "Recon": 0.2,
            "InitialAccess": 0.9,
            "Execution": 0.6,
            "Persistence": 0.8,
            "PrivilegeEscalation": 0.1,
            "LateralMovement": 0.1,
            "Exfiltration": 0.1,
            "Impact": 0.05,
        }
        missing = hypothesize_missing_steps(posterior, {"InitialAccess", "Persistence"})
        self.assertEqual(len(missing), 1)
        self.assertTrue(missing[0].startswith("Execution"))
        self.assertEqual(hypothesize_missing_steps(posterior, set(KILL_CHAIN)), [])


class CorrelatorTests(unittest.TestCase):
    def test_single_stage_incident_needs_verification(self):
        graph = build_graph()
        alerts = [Alert("A1", 1.1, "h1", "net", "Port-Scan", "proc:web", "file:/upload.php", "Recon")]
        incidents = IncidentCorrelator().correlate(alerts, graph)
        self.assertEqual(len(incidents), 1)
        incident = incidents[0]
        self.assertTrue(incident.needs_verification)
        self.assertEqual(incident.alerts, ["A1"])
        self.assertEqual(incident.stages["Recon"] > incident.stages["Exfiltration"], True)

    def test_multi_stage_campaign_scores_higher(self):
        graph = build_graph()
        correlator = IncidentCorrelator()
        single = correlator.correlate(
            [Alert("A1", 1.1, "h1", "edr", "Web-Exploit", "proc:web", "file:/upload.php", "InitialAccess")],
            graph,
        )[0]
        multi_alerts = [
            Alert("A2", 1.2, "h1", "edr", "Web-Exploit", "proc:web", "file:/upload.php", "InitialAccess"),
            Alert("A3", 2.2, "h1", "edr", "Webshell-Exec", "proc:web", "proc:sh", "Execution"),
            Alert("A4", 3.2, "h1", "auth", "Sudo-Escalation", "proc:sh", "user:root", "PrivilegeEscalation"),
            Alert("A5", 4.2, "h1", "net", "Data-Exfil", "proc:sh", "file:/backup/db.dump", "Exfiltration"),
        ]
        incidents = correlator.correlate(multi_alerts, graph)
        self.assertEqual(len(incidents), 1)
        multi = incidents[0]
        self.assertGreater(multi.risk_score, single.risk_score)
        self.assertGreater(multi.stages["Exfiltration"], 0.5)
        self.assertEqual(len(multi.alerts), 4)
        self.assertGreaterEqual(len(multi.chain), 4)
        self.assertFalse(multi.needs_verification)
        self.assertTrue(multi.explanation)
        self.assertTrue(multi.nodes)
        self.assertLessEqual(len(multi.nodes), 100)

    def test_clusters_split_by_component(self):
        graph = build_graph()
        alerts = [
            Alert("A1", 1.1, "h1", "edr", "Web-Exploit", "proc:web", "file:/upload.php", "InitialAccess"),
            Alert("A2", 5.1, "h2", "auth", "Login-Failed", "proc:sshd", "user:ops", "Recon"),
        ]
        incidents = IncidentCorrelator().correlate(alerts, graph)
        self.assertEqual(len(incidents), 2)
        for incident in incidents:
            self.assertEqual(len(incident.alerts), 1)

    def test_no_alerts_returns_empty(self):
        self.assertEqual(IncidentCorrelator().correlate([], build_graph()), [])

    def test_unknown_alert_stage_is_ignored(self):
        graph = build_graph()
        alerts = [Alert("A1", 1.1, "h1", "edr", "Weird-Rule", "proc:web", "file:/upload.php", "NotAStage")]
        incidents = IncidentCorrelator().correlate(alerts, graph)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0].chain, [])
        self.assertTrue(incidents[0].alerts)

    def test_incident_id_is_stable(self):
        graph = build_graph()
        alerts = [Alert("A1", 1.1, "h1", "edr", "Web-Exploit", "proc:web", "file:/upload.php", "InitialAccess")]
        first = IncidentCorrelator().correlate(alerts, graph)[0].incident_id
        second = IncidentCorrelator().correlate(list(reversed(alerts)), graph)[0].incident_id
        self.assertEqual(first, second)
        self.assertTrue(first.startswith("INC-"))


if __name__ == "__main__":
    unittest.main()
