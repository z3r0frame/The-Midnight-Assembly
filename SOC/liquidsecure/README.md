# LiquidSecure

LiquidSecure is a small, dependency-free SOC correlation engine. It treats every endpoint as a state system and maps alerts into incidents by cause, not by time windows.

The tool follows an open research line: endpoint behavior is modeled with a first-order Markov chain over event tokens plus a hidden-Markov security-state filter ([Arnes et al., 2006](https://www.cs.ucr.edu/~cshelton/papers/docs/ecml08-ctbn.pdf)), alerts are mapped into a Bayesian attack graph with local observation models for noisy sensors ([Xie et al., 2010](https://cse.usf.edu/~xou/publications/dsn10.pdf)), and incidents are built from causal provenance chains with kill-chain stage scoring ([HOLMES, 2019](https://ieeexplore.ieee.org/document/8835390)).

## Overview

LiquidSecure has four layers:

1. **Endpoint state system** (`state_model.py`). Each entity (process, file, socket, user) has a learned transition model. Surprise of a new event is the negative log probability of its token given the previous token, plus a novelty penalty. Each host also runs a forward-filtered hidden Markov model over security states: Normal, Recon, Exploit, Persist, Exfil.
2. **Bayesian correlation** (`bayesian.py`). Kill-chain stages form a noisy-OR Bayesian attack graph. Each stage has a leak (background) probability and parent weights. A sensor observation is a separate likelihood node with its own sensitivity and false-positive rate, so a noisy or missed sensor does not silently corrupt the hidden state. Exact inference is used for small graphs and likelihood weighting for large graphs. A reliability tracker can blend sensor parameters with analyst feedback.
3. **Incident mapping** (`provenance.py`, `correlation.py`). Events form a provenance graph of causal information flow. Alerts that touch the same causal component join one incident. Each incident gets stage posteriors, a risk score, a compact causal chain (at most 100 nodes), a counterfactual explanation of the strongest evidence, and a check for missing middle steps.
4. **Fixes for known blind spots** (`dependence.py`, `calibration.py`, `drift.py`). The engine reports a probability interval under unknown dependence between sensors instead of one overconfident noisy-OR point. It reports a verification queue when uncertainty is too wide. Thresholds are calibrated on benign data only. A Page-Hinkley-style detector flags drift and the transition model supports forgetting.
5. **Real log ingestion** (`ingest.py`). Parsers convert Linux auditd lines, auth.log sshd/sudo lines, Sysmon XML, Windows Security EVTX XML, Snort alerts, LANL labelled auth rows, DARPA TC CDM JSON records, and PIDSMaker provenance rows into `Event`/`Alert` objects.
6. **Lab emulation and compliance tests** (`emulation.py`, `tests/test_emulation.py`, `tests/test_compliance.py`). An in-process ATT&CK-mapped technique chain with evasion variants measures behavior-level coverage; compliance tests mirror the Midnight Assembly contribution rules.

All data in the demo is synthetic and generated locally. Detectors never read the ground-truth `label` or `attack_id` fields.

## Setup

LiquidSecure needs Python 3.10 or newer and no third-party packages.

```bash
cd SOC/liquidsecure
python -m unittest discover -s tests -v
python -m liquidsecure demo
```

Optional editable install:

```bash
pip install -e .
liquidsecure demo
```

## Usage

Run the built-in synthetic lab scenario:

```bash
python -m liquidsecure demo
python -m liquidsecure demo --seed 7 --json
```

Run the multi-seed stability benchmark:

```bash
python -m liquidsecure benchmark --seeds 5
```

Run the lab-only ATT&CK emulation coverage suite:

```bash
python -m liquidsecure emulation
python -m liquidsecure emulation --json
```

Convert real logs into events with `liquidsecure.ingest`:

```python
from liquidsecure.ingest import parse_auth_log, parse_sysmon_xml

events = parse_auth_log(open("auth.log", encoding="utf-8").read())
sysmon_events = parse_sysmon_xml(open("sysmon.xml", encoding="utf-8").read())
```

Use it as a library:

```python
from liquidsecure import LiquidSecureEngine, generate_scenario

scenario = generate_scenario(seed=1)
engine = LiquidSecureEngine()
engine.fit([e for e in scenario.events if e.label == "benign"])
engine.calibrate(scenario.benign_events, scenario.benign_alerts)
result = engine.analyze(scenario.events, scenario.alerts)
for incident in result.incidents[:3]:
    print(incident.risk_score, incident.chain, incident.probability_interval)
```

## Blind spots and fixes

| Blind spot | Fix in LiquidSecure |
|---|---|
| Naive noisy-OR assumes sensors fail independently | `dependence.union_bounds` reports a Fréchet-style interval `[max(p), min(1, sum(p))]`; `LinkageAudit` and `wilson_interval` bound overlap from verified samples |
| Alert flooding and failed attempts dominate SOC queues | Cost-sensitive risk score plus a calibrated threshold from benign data; weak evidence goes to the verification queue, not the bin |
| Hidden-state parameters drift | `drift.PageHinkleyDetector` flags shift; `MarkovStateModel` supports a forgetting factor; `HostStateFilter.blend_transitions` re-estimates transitions |
| Fixed, arbitrary thresholds | `calibration.conformal_quantile` and `threshold_for_fpr` calibrate thresholds from benign scores only |
| Alert correlation by time window is easy to evade | Incidents are grouped by provenance connectivity and scored with kill-chain stage order; `hypothesize_missing_steps` flags gaps |
| Sensor errors and missed alerts | Local observation model (`SensorEvidence`) and `SensorReliabilityTracker` feedback with bounded sensitivity and false-positive values |
| Graph-level alerts bury analysts | Compact chains capped at 100 nodes and per-stage evidence explanations |
| Complex models can hide weak rigor | Threshold-free `attack_detection_power` and run-to-run stability stats from `evaluation.py` |

See `docs/RESEARCH.md` for the source papers and the reasoning behind each choice, `docs/VALIDATION_REPORT.md` for public-data, emulation, and compliance results, and `docs/PENETRATION_TEST.md` for the full local penetration test, fuzzing results, and taint analysis.

## Evaluation

The synthetic scenario contains two multi-stage campaigns, plus benign triggers and a failed attempt. The demo prints campaign recall, incident precision, threshold-free detection power (ADP), mean uncertainty width, and verification queue size. `benchmark` repeats the run across seeds and reports mean and standard deviation, so model instability is visible.

The test suite follows research-based validation practice:

- **Held-out calibration transfer:** fit and calibrate on one synthetic environment, then check the false-positive rate on other seeds. The threshold uses a strict `score > threshold` rule. When the benign calibration sample is too small to certify the target rate (`min_calibration_samples`), the threshold is placed strictly above the maximum benign score and the demo prints a warning.
- **Non-mutating calibration:** calibration scores events without learning, so the fitted state model and drift monitor do not change during threshold selection.
- **Missed-alert degradation:** removing a stage alert lowers risk and widens the probability interval. One weak alert stays in the verification queue.
- **Evasion resistance:** delayed attack stages, injected noise alerts, and renamed hosts/entities do not split or hide a campaign, because grouping uses provenance and stage order, not names or time windows.
- **Provenance-free verification:** alert-only clusters with no causal support are marked for verification.
- **Feedback poisoning bounds:** wrong analyst feedback cannot collapse sensor sensitivity below 0.05 or raise the false-positive rate above 0.5.
- **Scale regression:** 5,000 events fit and analyze within a generous time budget.

## Validation beyond synthetic lab data

`docs/VALIDATION_REPORT.md` records local tests on public sources:

- LogTriage paired real-format log samples (auditd, auth.log, Sysmon XML, EVTX XML): anomaly AUC 0.87 to 1.00 on small samples.
- LANL labelled authentication sample (252 attack rows, 34,643 benign rows): attack events scored higher, AUC 0.770.
- DARPA TC E3 CADETS day 1 (162,227 provenance events): parsed in 0.57 s; no labels were present, so no accuracy claim.
- Lab ATT&CK emulation: 8/8 techniques covered in baseline, delayed, noise-flood, and renamed variants; a missing alert was reported as a coverage gap.

These are small or narrow samples. They are not field accuracy estimates. Raw data is not stored in this repository.

## Responsible use

LiquidSecure is for education, defense, and authorized testing only. It is a research prototype. Every event, alert, and campaign in this repository is synthetic and generated by `liquidsecure/synthetic.py`. It contains no real victim data, credentials, or attack tools. Do not present these scores as proof of compromise; confirm any finding with human review.

## References

- Valdes and Skinner, *Probabilistic Alert Correlation*, RAID 2001. <https://www.csl.sri.com/papers/raid2001-pac/prob_corr.pdf>
- Xie et al., *Using Bayesian Networks for Cyber Security Analysis*, DSN 2010. <https://cse.usf.edu/~xou/publications/dsn10.pdf>
- Arnes et al., *Using Hidden Markov Models to Evaluate the Risks of Intrusions*, RAID 2006. <http://sites.cs.ucsb.edu/~vigna/publications/2006_arnes_valeur_vigna_kemmerer_RAID.pdf>
- Xu and Shelton, *Continuous Time Bayesian Networks for Host Level Network Intrusion Detection*, ECML 2008. <https://www.cs.ucr.edu/~cshelton/papers/docs/ecml08-ctbn.pdf>
- Ul Hassan et al., *NoDoze: Combatting Threat Alert Fatigue with Automated Provenance Triage*, NDSS 2019. <https://www.ndss-symposium.org/wp-content/uploads/2019/02/ndss2019_03B-1-3_UlHassan_paper.pdf>
- Milajerdi et al., *HOLMES: Real-Time APT Detection through Correlation of Suspicious Information Flows*, IEEE S&P 2019. <https://ieeexplore.ieee.org/document/8835390>
- Yang et al., *An Empirical Measurement of Network Alerts in a Security Operations Center*, USENIX Security 2024. <https://www.usenix.org/system/files/usenixsecurity24-yang-limin.pdf>
- Bilot et al., *Sometimes Simpler is Better: A Comprehensive Analysis of State-of-the-Art Provenance-Based Intrusion Detection Systems*, USENIX Security 2025. <https://www.usenix.org/conference/usenixsecurity25/presentation/bilot>
- *CROSS-TRACE: Cost-Sensitive Linkage Auditing for Heterogeneous Security Alerts under Uncertain Evidence*, 2026. <https://arxiv.org/html/2612.04900v1>
- This project is part of [The Midnight Assembly](https://github.com/z3r0frame/The-Midnight-Assembly) and is released under the [MIT License](https://opensource.org/license/mit).
