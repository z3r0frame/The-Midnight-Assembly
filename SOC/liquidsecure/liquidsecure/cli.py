"""Command line interface for LiquidSecure."""

from __future__ import annotations

import argparse
import json

from .calibration import stability_stats
from .emulation import run_emulation, technique_names
from .engine import LiquidSecureEngine
from .evaluation import evaluate
from .synthetic import generate_scenario


def _run_once(seed: int):
    scenario = generate_scenario(seed=seed)
    engine = LiquidSecureEngine()
    engine.fit(scenario.benign_events)
    engine.calibrate(scenario.benign_events, scenario.benign_alerts)
    result = engine.analyze(scenario.events, scenario.alerts)
    metrics = evaluate(result.incidents, scenario)
    return scenario, engine, result, metrics


def run_demo(seed: int, as_json: bool) -> int:
    scenario, engine, result, metrics = _run_once(seed)
    if as_json:
        payload = {
            "seed": seed,
            "threshold": engine.threshold,
            "metrics": metrics,
            "incidents": [incident.to_dict() for incident in result.incidents],
        }
        print(json.dumps(payload, indent=2))
        return 0

    print(f"LiquidSecure demo (seed={seed})")
    print(f"Events: {len(scenario.events)} | Alerts: {len(scenario.alerts)} | Threshold: {engine.threshold:.4f}")
    if not engine.calibration_adequate:
        print(
            f"Warning: only {engine.calibration_samples} benign incident score(s) for calibration; "
            "the target false-positive rate needs more benign history."
        )
    print("Metrics:")
    for key, value in metrics.items():
        if isinstance(value, float):
            print(f"  {key}: {value:.3f}")
        else:
            print(f"  {key}: {value}")
    print("Incidents (ranked by risk score):")
    for incident in result.incidents:
        lo, hi = incident.probability_interval
        flags = []
        if incident.detected:
            flags.append("DETECTED")
        if incident.needs_verification:
            flags.append("VERIFY")
        flag_text = " ".join(flags) if flags else "below-threshold"
        print(
            f"  {incident.incident_id} risk={incident.risk_score:.3f} "
            f"p={incident.probability:.3f} interval=[{lo:.3f}, {hi:.3f}] "
            f"hosts={','.join(incident.hosts)} alerts={len(incident.alerts)} [{flag_text}]"
        )
        for step in incident.chain:
            print(f"      - {step}")
        for line in incident.explanation:
            print(f"      * {line}")
    return 0


def run_benchmark(seeds: int) -> int:
    if seeds <= 0:
        print("seeds must be positive")
        return 2
    rows = []
    for seed in range(1, seeds + 1):
        _scenario, _engine, _result, metrics = _run_once(seed)
        rows.append(metrics)
    print(f"LiquidSecure stability benchmark across {seeds} seed(s)")
    keys = [
        "campaign_recall",
        "incident_precision",
        "attack_detection_power",
        "mean_interval_width",
        "verification_queue",
    ]
    for key in keys:
        stats = stability_stats([float(row[key]) for row in rows])
        print(
            f"  {key}: mean={stats['mean']:.3f} std={stats['std']:.3f} "
            f"min={stats['min']:.3f} max={stats['max']:.3f}"
        )
    return 0


def run_emulation_command(as_json: bool) -> int:
    report = run_emulation(seed=1)
    if as_json:
        print(json.dumps(report, indent=2))
        return 0
    names = technique_names()
    print("LiquidSecure ATT&CK emulation coverage (lab-only, in-process)")
    for variant, result in report.items():
        covered = result["techniques_covered"]
        total = result["techniques_total"]
        gap = ""
        if result["expected_gap"]:
            found = "found" if result["expected_gap_found"] else "not found"
            gap = f" | expected gap {result['expected_gap']} {found}"
        print(
            f"  {variant}: coverage {covered}/{total} "
            f"false_incidents={result['false_positive_incidents']} "
            f"detected_incidents={result['detected_incidents']}{gap}"
        )
        for technique_id, was_covered in result["per_technique"].items():
            if not was_covered:
                print(f"      missed: {technique_id} {names.get(technique_id, '')}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="liquidsecure",
        description="SOC incident correlation with endpoint state models and Bayesian attack graphs.",
    )
    subparsers = parser.add_subparsers(dest="command")
    demo = subparsers.add_parser("demo", help="run the synthetic lab scenario")
    demo.add_argument("--seed", type=int, default=1)
    demo.add_argument("--json", action="store_true")
    benchmark = subparsers.add_parser("benchmark", help="run across seeds and report stability")
    benchmark.add_argument("--seeds", type=int, default=5)
    emulation = subparsers.add_parser("emulation", help="run the lab-only ATT&CK emulation coverage suite")
    emulation.add_argument("--json", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "demo":
        return run_demo(args.seed, args.json)
    if args.command == "benchmark":
        return run_benchmark(args.seeds)
    if args.command == "emulation":
        return run_emulation_command(args.json)
    parser.print_help()
    return 0
