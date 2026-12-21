# Research notes: state-system + Bayesian SOC correlation

These notes summarize the literature review that shaped LiquidSecure. Each
design choice maps to a source and to code.

## Core idea and sources

### Endpoint as a state system

- **Hidden Markov Models over system calls and security states.** Arnes et al.
  (RAID 2006) model each host as an HMM with hidden security states and use
  filtered state probabilities to prioritize alerts. LiquidSecure implements
  this as `HostStateFilter` with states Normal, Recon, Exploit, Persist, Exfil.
  <http://sites.cs.ucsb.edu/~vigna/publications/2006_arnes_valeur_vigna_kemmerer_RAID.pdf>
- **Entity behavior consistency.** Systems such as Kairos (IEEE S&P 2024) and
  Orthrus (USENIX Security 2025) score each system event by how much it
  deviates from learned regularities of its endpoints. LiquidSecure uses a
  first-order Markov chain per entity and an emergency vocabulary penalty for
  unseen behavior (`MarkovStateModel`).
- **Continuous-time models.** Xu and Shelton (ECML 2008) use continuous-time
  Bayesian networks for irregular event timing. LiquidSecure keeps a discrete
  event-order model for simplicity; the extension point is the `HostStateFilter`
  transition matrix.

### Bayesian correlation

- **Probabilistic alert correlation.** Valdes and Skinner (RAID 2001) fuse
  alerts with similarity features. LiquidSecure uses kill-chain stages as
  discrete states instead of raw alert feature matching.
- **Bayesian attack graphs with local observation models.** Xie et al.
  (DSN 2010) add explicit Observation nodes so imperfect sensors do not
  directly set hidden state. LiquidSecure implements this with `SensorEvidence`
  and `observation_likelihood` in `bayesian.py`. It also supports inferring
  missed alerts: an observed False alert is evidence against the hidden state,
  with likelihood `1 - sensitivity`.
- **Noisy-OR attack graphs.** Noisy-OR is the standard compact parametrization
  for attack graphs. LiquidSecure uses it in `BayesianAttackGraph`.

### Incident mapping

- **Kill-chain scenario graphs.** HOLMES (IEEE S&P 2019) maps low-level events
  to TTPs and builds high-level scenario graphs with ancestral covers.
  LiquidSecure builds a provenance graph, groups alerts by causal component,
  and scores kill-chain stages with weights.
- **Provenance triage.** NoDoze (NDSS 2019) reduced false alarms by 84% using
  dependency graphs and anomaly diffusion. LiquidSecure's provenance graph and
  compact causal chain follow the same principle.

## Blind spots and fixes

### 1. Dependent evidence makes noisy-OR overconfident

Two sensors can fail together because they share logging, a host, or a
misconfiguration. The point estimate `1 - prod(1 - p_i)` is then too high.
CROSS-TRACE (2026) shows that without verified common-incident links, only
bounds are justified.

Fix: `dependence.union_bounds` returns `[max(p_i), min(1, sum(p_i))]`, the
Fréchet bounds for a union under arbitrary dependence. `LinkageAudit` uses
verified overlap samples with Wilson intervals to narrow the overlap count.
The incident reports both the point and the interval. Wide intervals go to the
verification queue.

### 2. Base-rate fallacy and alert noise

USENIX Security 2024 measured a real SOC: only about 0.01% of alerts were
successful attacks, about 49% were benign triggers, and about 27% were failed
attempts. A high posterior still yields many false alarms.

Fix: `calibration.threshold_for_fpr` sets the operating threshold from benign
scores only. `evaluation.attack_detection_power` is threshold-free. Incidents
below the threshold are not discarded; weak ones are marked
`needs_verification`.

### 3. Concept drift and instability

Hidden-state parameters become stale. Bilot et al. (USENIX Security 2025)
found that many provenance IDSs are unstable under identical configuration and
use brittle thresholds.

Fix: `drift.PageHinkleyDetector` detects score shifts. `MarkovStateModel`
supports a forgetting factor. `HostStateFilter.blend_transitions` re-estimates
transitions. `evaluation.stability_stats` reports mean and standard deviation
across seeds.

### 4. Alert correlation by time window is evasive

An attacker can delay a step or inject bogus alerts to leave the window.
LiquidSecure groups by provenance connectivity (causal information flow) and
checks kill-chain order. Missing middle steps are flagged as hypothesized.

### 5. Sensor errors, misses, and feedback

A missed alert breaks a chain, and an over-alerting sensor inflates scores.
`SensorReliabilityTracker` records analyst outcomes and blends sensitivity and
false-positive estimates with the prior. The local observation model handles
missed observations.

### 6. Attribution granularity and analyst load

Graph-level and neighborhood-level detection floods analysts with nodes;
practitioners want roughly 10 to 100 nodes. `ProvenanceGraph.compact_chain`
caps the evidence chain at 100 nodes and orders it by causal distance from the
seeded evidence.

### 7. Complex models are not automatically better

Bilot et al. (2025) show a simple model (Velox) matches much more complex
graph neural networks on most DARPA datasets, runs real-time on CPU, and uses
less memory. LiquidSecure therefore stays dependency-free and simple, and
invests in calibration, granularity, and uncertainty instead of model size.

## Validation tests and fixes applied

The validation tests in `tests/test_research_validation.py` follow evaluation
practice from the security literature:

- **Held-out calibration.** Calibrate on one synthetic environment and test
  false-positive rate on other seeds (CROSS-TRACE, 2026; Bilot et al., 2025).
  Two fixes came from this test: the detection rule is now strict
  `score > threshold`, and when the benign calibration sample is smaller than
  `ceil((1 - target_fpr) / target_fpr)` the threshold sits strictly above the
  maximum benign score and the CLI prints a warning. Before the fix, the
  held-out false-positive rate was 25% against a 5% target.
- **Non-mutating calibration.** `calibrate` now scores events without
  learning. Before the fix, calibration doubled the learned transition counts.
  It also no longer moves the drift detector.
- **Missed-alert degradation.** Dropping an alert lowers risk and widens the
  interval; a single weak alert stays in the verification queue.
- **Evasion tests.** Delayed stages (48 hours), injected noise alerts inside
  the incident component, and renamed hosts/entities do not break detection.
  This mirrors evasion tests such as mimicry attacks (NDSS 2023), SIEM rule
  evasion (AMIDES, USENIX Security 2024), and StealthCup.
- **Provenance-free verification.** A cluster with no provenance support is
  now flagged `needs_verification` and explained in the incident.
- **Poisoning bounds.** Sensor reliability feedback is clipped:
  sensitivity >= 0.05 and false-positive rate <= 0.5. Mass wrong feedback
  cannot collapse or explode a sensor model.
- **Scale check.** 5,000 events fit and analyze inside the test budget.

## Known limits of LiquidSecure

- The synthetic lab data is small; results do not prove field performance.
- Exact Bayesian inference grows exponentially; the graph has 8 stage nodes,
  which is fine, and larger graphs fall back to likelihood weighting.
- Provenance graphs in production need kernel-level collectors and
  tamper-evident storage; this project consumes events and does not collect
  them.
- Attacks inside encrypted traffic or identity systems need extra sensors;
  this project models host, network, auth, and state sensors only.
- The sensor reliability tracker needs analyst feedback. Without feedback it
  keeps the prior.
