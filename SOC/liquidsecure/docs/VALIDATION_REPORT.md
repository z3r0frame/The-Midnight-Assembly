# LiquidSecure validation report

Scope: testing beyond the built-in synthetic lab data, following the
evaluation practice in `docs/RESEARCH.md`. All downloads and experiments were
done locally. No third-party raw data is redistributed in this repository.

## 1. Automated test suite

Command: `python -m unittest discover -s tests`

Result: **136 tests passed** in about 1.8 seconds. This includes:

- original unit and pipeline tests (state models, Bayesian graph, calibration,
  provenance, correlation, engine),
- research validation tests (held-out calibration, degradation, evasion,
  poisoning bounds, scale),
- ingestion parser tests with synthetic fixtures in real log formats,
- lab emulation coverage tests,
- compliance and repository hygiene tests,
- input hardening tests for the penetration test findings
  (`docs/PENETRATION_TEST.md`).

## 2. Real-format log corpus (LogTriage security-log-samples)

Source: `logtriage-cyber/security-log-samples`, CC BY 4.0, paired benign and
malicious sample logs for many log formats. The corpus is small and uses
documentation IP ranges; it is a parser and detector sanity corpus, not live
production data. Raw files are not committed.

Method: parse the benign file, fit `EndpointStateSystem` on its events, score
the benign events and the malicious file(s) from the same format, and compute
mean anomaly and rank AUC (probability a malicious event scores above a benign
event).

| Format | Benign events | Malicious events | Benign mean | Malicious mean | AUC |
|---|---:|---:|---:|---:|---:|
| auditd | 26 | 42 | 0.085 | 0.366 | 0.914 |
| auth.log | 7 | 26 | 0.133 | 0.347 | 0.874 |
| Sysmon XML | 3 | 5 | 0.203 | 0.366 | 1.000 |
| Windows EVTX XML | 4 | 22 | 0.130 | 0.336 | 1.000 |

Snort fast alerts parsed: 9 alerts (Recon 4, InitialAccess 3, Execution 2).
Limitation: sample sizes are tiny, so the AUC numbers show the parsers and
state features behave in the expected direction; they are not field accuracy
estimates.

## 3. LANL labelled authentication sample (PIDSMaker LANL export)

Source: `pidsmaker/datasets`, LANL folder, converted from the public LANL
comprehensive cyber-security events dataset. Data was read from the Hugging
Face parquet table with HTTP range reads. Only the `lanl/event_table` LogOn
events were sampled; the full table has 49,341,299 rows.

Method: 8,012 benign LogOn rows from a benign-only time window trained the
state model. 34,895 rows around labelled events (252 labelled malicious rows
from five row groups, plus benign context) were scored.

| Metric | Value |
|---|---:|
| Attack rows | 252 |
| Benign rows | 34,643 |
| Mean anomaly, attack | 0.337 |
| Mean anomaly, benign | 0.188 |
| Rank AUC | 0.770 |

Limitation: the preprocessed LANL table in this dataset contains only LogOn
authentication events, so all rows share one operation family. The signal
comes from host/action sequence context; the result should not be generalised
to rich endpoint streams.

## 4. DARPA TC E3 CADETS provenance slice (PIDSMaker parquet)

Source: `pidsmaker/datasets`, `cadets_e3/event_table/part-2018-04-02.parquet`
(162,227 events, 5 MB). This is one day of real DARPA E3 provenance events
without the node metadata tables or ground-truth labels.

Method: `parse_provenance_rows` parsed rows into `Event` objects; the state
model learned on the first 20,000 events and scored early and late windows.

| Check | Result |
|---|---:|
| Parsed events | 162,227 |
| Parse time | 0.57 s |
| Fit 20,000 events | 0.24 s |
| Mean anomaly, early window | 0.155 |
| Mean anomaly, late window | 0.167 |

Limitation: no labels were present, so this run validates ingestion, scale,
and score stability only. It is not a detection accuracy result. Full DARPA
E3/OpTC datasets are multiple GB and were not downloaded; the adapter and
`parse_cdm_json_lines` are tested with a CDM fixture in `tests/test_ingest.py`.

## 5. ATT&CK-mapped adversarial event emulation (lab-only, in-process)

Command: `python -m liquidsecure emulation`

The harness builds eight techniques from Recon to Impact on one synthetic
endpoint, plus evasion variants. It does not execute tools on a real host.
Noise-flood adds 20 low-severity benign alerts across other hosts.

| Variant | Techniques covered | False-positive incidents | Notes |
|---|---:|---:|---|
| baseline | 8/8 | 0 | chain detected as one incident |
| delayed stages (one day apart) | 8/8 | 0 | provenance grouping ignores time windows |
| noise flood (20 extra alerts) | 8/8 | 0 | noise formed no detected incident |
| renamed entities and host | 8/8 | 0 | no reliance on names |
| missing Execution alert | 7/8 | 0 | T1059 correctly reported as a coverage gap |

Limitation: this is synthetic behavior, not real ATT&CK technique execution
and not host-level evasion such as log tampering. It validates correlation
logic under adversarial variation only.

## 6. Compliance and repository hygiene

`tests/test_compliance.py` checks the Midnight Assembly rules:

- required files exist: `README.md`, `project.json`, `LICENSE`,
  `pyproject.toml`, package, tests;
- metadata fields present, `category` is `SOC`, `github` matches `z3r0frame`;
- MIT license text present;
- README has 150+ words, Overview/Setup/Usage/Responsible use sections, a code
  block, and well-formed links;
- no symlinks, `.env` files, binaries, archives, or files over 5 MB;
- no secret-like tokens or private keys;
- Python and JSON files parse cleanly;
- package imports only Python standard-library modules and relative modules;
- responsible-use statement mentions synthetic data and authorized testing.

Result: all pass.

## 7. External grading bot

The repository has no `.github` workflows, and PR #1 has no check runs or bot
comments. The contribution guide says an external bot grades new pull
requests. A test pull request (PR #2, branch `validation/liquidsecure`) was
opened with only `SOC/liquidsecure/` changes. It was watched for about 40
seconds. No grading bot comment, review, or check appeared. The only check
was `github-advanced-security` (GitHub Actions app), which completed with
success. The external grading bot therefore appears not to be configured on
this repository at the time of this test. The documented scoring rules were
replicated locally in `tests/test_compliance.py` and pass (section 6).

## 8. AI code-scanning fixes

GitHub AI Scan reported six open alerts on `main`. `tests/test_security_fixes.py`
covers each fix:

- CWE-778 (high): shared user identities and concrete network endpoints now link
  provenance across hosts, so a multi-host intrusion stays in one incident.
  CIDR scan ranges stay host-scoped to avoid false merges.
- CWE-770: the Markov state model now limits entities, transition rows, tokens,
  and vocabulary size. Scoring unknown entities no longer allocates entries.
- CWE-682: stage evidence must move forward in time along the kill chain.
  Out-of-order alerts are removed from the evidence and sent to verification.
- CWE-778 (medium): stage evidence weights sensor false-positive rate, so a
  noisy high-severity alert cannot replace a more reliable alert.
- CWE-693 (threshold): below-threshold incidents are queued for verification
  and get an explanation line.
- CWE-693 (learning): analysis no longer trains the endpoint model by default.
  Even with `update_models=True`, events that touch alert entities are not
  learned.

## 9. Penetration test

A full local open-box test is recorded in `docs/PENETRATION_TEST.md`.
Tools: bandit, semgrep, ruff, mypy, vulture, radon, pip-audit, and
Hypothesis fuzzing, plus custom taint rules and a functional taint check.
It found and fixed ten issues across two rounds. Round one (commit
`2aad928`): quadratic auditd regex (high), auth.log/Snort date crashes
(medium), LANL bad-row crash (medium), non-finite timestamps (low), and
CDM record shape and recursion handling (low). Round two: huge-number
overflow crashes in CDM, LANL, and provenance rows (medium), Snort huge
priority crash (medium), deep CDM event field recursion (medium), XML DTD
and entity acceptance (hardened), infinite auditd timestamps (low), and
SHA-1 plus assert use in correlation (low). `tests/test_input_hardening.py`
covers the fixes. Taint analysis found no path from untrusted log data to
code, file, network, subprocess, or regex sinks, and detectors never read
the ground-truth fields.

## Data attribution and licenses

- LogTriage security-log-samples: CC BY 4.0,
  <https://github.com/logtriage-cyber/security-log-samples>
- PIDSMaker datasets (preprocessed DARPA TC E3 and LANL):
  <https://huggingface.co/datasets/pidsmaker/datasets>
- DARPA Transparent Computing E3 information:
  <https://github.com/darpa-i2o/Transparent-Computing>
- LANL Comprehensive Multi-Source Cyber-Security Events:
  <https://csr.lanl.gov/data/cyber1/>

No raw logs, labels, or parquet files are stored in this repository.
