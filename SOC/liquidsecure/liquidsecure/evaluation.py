"""Evaluation metrics for correlated incidents."""

from __future__ import annotations

from .calibration import attack_detection_power, mean_interval_width
from .synthetic import Scenario
from .types import Incident


def evaluate(incidents: list[Incident], scenario: Scenario) -> dict:
    """Evaluate incidents against synthetic campaign ground truth.

    ``detected`` on each incident must already be set by the engine.
    """
    campaign_hits = {campaign_id: False for campaign_id in scenario.campaigns}
    campaign_scores: dict[str, float] = {}
    benign_scores: list[float] = []
    detected_incidents = 0
    true_positive_incidents = 0
    campaign_alert_ids = {
        campaign_id: set(info["alert_ids"]) for campaign_id, info in scenario.campaigns.items()
    }
    all_campaign_alerts = set().union(*campaign_alert_ids.values()) if campaign_alert_ids else set()
    covered_attack_alerts: set[str] = set()

    for incident in incidents:
        alert_ids = set(incident.alerts)
        covered_attack_alerts |= alert_ids & all_campaign_alerts
        matched = [
            campaign_id
            for campaign_id, ids in campaign_alert_ids.items()
            if alert_ids & ids
        ]
        if matched:
            if incident.detected:
                true_positive_incidents += 1
            for campaign_id in matched:
                campaign_hits[campaign_id] = campaign_hits[campaign_id] or incident.detected
                campaign_scores[campaign_id] = max(campaign_scores.get(campaign_id, 0.0), incident.risk_score)
        else:
            benign_scores.append(incident.risk_score)
        if incident.detected:
            detected_incidents += 1

    total_campaigns = len(scenario.campaigns)
    detected_campaigns = sum(1 for hit in campaign_hits.values() if hit)
    attack_scores = [campaign_scores.get(campaign_id, 0.0) for campaign_id in scenario.campaigns]
    precision = true_positive_incidents / detected_incidents if detected_incidents else 0.0
    coverage = len(covered_attack_alerts) / len(all_campaign_alerts) if all_campaign_alerts else 1.0

    return {
        "incidents": len(incidents),
        "campaigns_total": total_campaigns,
        "campaigns_detected": detected_campaigns,
        "campaign_recall": detected_campaigns / total_campaigns if total_campaigns else 0.0,
        "detected_incidents": detected_incidents,
        "true_positive_incidents": true_positive_incidents,
        "incident_precision": precision,
        "attack_detection_power": attack_detection_power(attack_scores, benign_scores),
        "campaign_alert_coverage": coverage,
        "mean_interval_width": mean_interval_width([incident.probability_interval for incident in incidents]),
        "verification_queue": sum(1 for incident in incidents if incident.needs_verification),
        "benign_only_incidents": len(benign_scores),
    }
