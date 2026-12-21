# LiquidSecure penetration test

Date: 2026-12-21. Target: `SOC/liquidsecure` on `main` (commit `2aad928`,
which includes the earlier AI-scan fixes `46edb08`), Python 3.15.3 on Windows. This is a
local, open-box test. LiquidSecure is a library and CLI. It has no network
listener, no file writes, and no shell calls, so the attack surface is the
input path: untrusted log text and rows handed to `liquidsecure.ingest`, then
the engine, plus the CLI options. No live host was attacked. All payloads
were crafted locally against this code.

## Tools used

- Static analysis: `bandit 1.9.4`, `semgrep 1.190.0` (rules `p/python`,
  `p/security-audit`, `p/secrets`), `ruff 0.17.8` (rules `S` and `B` plus a
  broad pass), `mypy 2.5.0`, `vulture 2.16`, `radon 6.0.1`.
- Dependency audit: `pip-audit` against the project metadata.
- Fuzzing: `hypothesis 6.177.1` with 1,200 random texts per line parser, 400
  random row sets per row parser, and 150 random event/alert sets for the
  engine, with invariant checks on every incident.
- Custom checks: regex timing scaling from 10,000 to 160,000 characters,
  resource probes up to 50,000 events, canary strings for data flow, and
  custom Semgrep taint rules.
- All tools were installed into a temporary virtual environment, not into
  the project. They are not project dependencies.

## Static and dependency results

- `mypy`: no issues in 16 source files.
- `vulture`: no dead code at 70% confidence. Items at 60% are public helpers
  and dataclass fields.
- `radon`: average complexity A (4.75), highest block B (10).
- `pip-audit`: no known vulnerabilities. LiquidSecure has no runtime
  dependencies; build uses `setuptools>=68`.
- `bandit` / `semgrep` / `ruff` initial result: SHA-1 for incident IDs,
  `assert` in `_model_for`, and ElementTree use. No `eval`, `exec`,
  `pickle`, subprocess, shell, YAML, network, or file I/O calls exist.
- False positives explained:
  - `B104` / `S104` at `ingest.py` is the default destination IP string
    `"0.0.0.0"`, not a socket bind.
  - `B311` / `S311` is `random.Random` for synthetic data and deterministic
    likelihood-weighting sampling. It is not used for secrets or tokens.
  - `S314` is ElementTree. It stays because the project has no third-party
    dependencies. See PT-07 for the DTD block and the tested runtime
    protection.

## Findings

### PT-01 High: quadratic regex in auditd parsing (fixed in 2aad928)

`_audit_fields` used `(\w[\w-]*)=...` without a token boundary. On a long
word with no `=`, the engine retried from every character. Time grew with the
square of line length. One 1 MB `type=EXECVE` line did not finish in 120
seconds. Before fix: 5,000 chars = 0.20 s, 10,000 = 0.59 s, 20,000 = 2.46 s,
40,000 = 11.41 s. The `msg='...'` inner pattern had the same flaw. Fixed with
`(?<![\w-])`; 40,000 chars now takes 0.003 s and 160,000 chars 0.007 s.

### PT-02 Medium: bad dates in auth.log and Snort lines raise (fixed in 2aad928)

A line such as `Feb 31 ...` or Snort month `99` raised `ValueError` and
stopped the parse. Now skipped.

### PT-03 Medium: LANL rows with bad fields raise (fixed in 2aad928)

Non-numeric `timestamp_rec` or `label` raised `ValueError`. Now skipped.

### PT-04 Medium: overflow crashes on huge numbers and infinite labels (fixed)

Fuzzing found that `_finite_float` did not catch `OverflowError`. Payloads:

- CDM event with `"timestampNanos": 999...` (400 digits) -> `OverflowError`.
- Provenance row with `timestamp_rec = 10**400` -> `OverflowError`.
- LANL row with `label = Infinity` (JSON allows it) -> `OverflowError` from
  `int(inf)`.

Fix: `_finite_float` catches `OverflowError`; LANL label parsing catches
`OverflowError` too. Bad values fall back or skip the row.

### PT-05 Medium: Snort priority crash (fixed)

A Snort line with `[Priority: ` followed by 5,000 digits raised `ValueError`
from Python's integer string conversion limit. Fix: priorities longer than
four digits are ignored and the default priority 3 is used.

### PT-06 Medium: deep CDM event field recursion crash (fixed)

A CDM `Event` with a nested `subject` map 5,000 levels deep raised
`RecursionError`. The earlier fix only guarded property lookup and the first
record pass; `_cdm_value` in the event pass had no depth limit. Also
confirmed that `_cdm_prop` needed a limit. Fix: both helpers stop at depth 64,
and event construction catches unexpected record errors.

### PT-07 Medium: XML DTD and entity declarations accepted (hardened)

ElementTree on Python 3.15.3 blocked external entities and billion-laughs
payloads in probes (KILLED entity expansion returned a parse error), but it
still expanded small internal entities and parsed documents that declared a
DOCTYPE. Fix: `_xml_events` rejects any `<!DOCTYPE` or `<!ENTITY` before the
XML parser runs. Windows event log exports do not use DTDs. External DTD,
parameter entity, internal entity, and XInclude probes now produce no
attacker-controlled data.

### PT-08 Low: non-finite timestamps entered events (fixed)

`inf` and `nan` timestamps were accepted from CDM, LANL, provenance, and
auditd (a 400-digit auditd timestamp became `inf`). Fix: auditd now uses
`_finite_float` and skips bad lines; the other ingesters use it too.

### PT-09 Low: weak hash and `assert` in correlation (fixed)

- Incident IDs used SHA-1 and relied on a 40-bit prefix. Switched to SHA-256
  with a 16-hex prefix. Incident IDs are not secrets, but the change removes
  the finding and lowers collision risk.
- `_model_for` used `assert` for a runtime check that disappears with
  `python -O`. Replaced with a plain fallback.

### PT-10 Info: API input validation notes (not changed)

- `wilson_interval(5, 2)` raises a math domain `ValueError` because
  `successes > n` is not checked. It still fails closed; callers should pass
  valid counts.
- `LinkageAudit` clamps overlap bounds if you inspect more records than
  `h_alarms`; it does not corrupt results.
- Output fields can contain untrusted text from logs, such as host names,
  rule text, and entity IDs. This is expected for a library; callers must
  encode or escape these fields before printing them to a terminal or HTML
  page.
- Shared `user:` and concrete `net:` entities are global by design (AI-scan
  fix). A log source that can write events can try to merge unrelated alerts
  by reusing a common user or endpoint. Treat log integrity as part of the
  trust boundary.
- `benchmark --seeds N` is CPU-bound on caller input. It is a local CLI
  option, not a service endpoint.

## Dynamic and behavioral checks that passed

- Fuzzing with Hypothesis (after fixes): 0 failures in 1,200 random texts per
  line parser, 400 random row sets per row parser, and 150 random engine
  inputs. Checks included no exception, finite timestamps, finite scores,
  probability bounds, interval ordering, detected flag matching the
  threshold, and sorted incidents.
- Regex timing from 10,000 to 160,000 characters stayed about linear for
  auth.log, Snort rule/priority variants, suspicious-command matching, auditd
  inner messages, and auditd prefixes.
- Deep JSON: 1,000 to 100,000 nested levels did not crash either CDM pass.
- Alert flood: 20,000 alerts on one cluster took 0.05 s and one incident.
- Event volume grows linearly: 10,000 events about 2.1 s and 42 MB peak;
  50,000 events about 10 to 13 s and 130 MB peak.
- CLI probes: `--seed 0`, negative seed, invalid integer, unknown command,
  `benchmark --seeds 0` and `-1` all return clean errors or normal output.
- Ground-truth invariance: flipping all `label` and `attack_id` values gave
  identical incident IDs, scores, detected flags, and verification flags.
- Learning is off by default: the Markov vocabulary did not change during
  `analyze`.
- Reverse-order stage alerts scored 0.112 vs 0.332 for forward order and were
  marked for verification.
- Wrong analyst feedback could not push sensor sensitivity below 0.05 or
  false-positive rate above 0.5.
- XML payloads: external DTD, parameter entity, internal entity, XInclude,
  and billion laughs returned no expanded attacker data.

## Taint analysis

Three checks were used:

1. Custom Semgrep taint rules (`mode: taint`, 16 files):
   - Sources: all `parse_*` results, `Event(...)`, `Alert(...)`, and fields
     `host`, `subject`, `obj`, `action`, `rule`, `severity`.
   - Sinks: `eval`, `exec`, `compile`, `__import__`, `open`, `os.system`,
     `os.popen`, `subprocess.*`, `socket.*`, `requests.*`,
     `urllib.request.urlopen`, `pickle.*`, `yaml.load`, `ctypes.*`.
   - Second rule: the same sources into `re.*` calls (ReDoS check).
   - Result: 0 findings for both rules.
2. AST call scan of every module: no dangerous calls (code execution, file
   open, network, subprocess, deserialization) exist in the package.
3. Ground-truth flow check: `label` and `attack_id` are never read in
   `engine.py`, `correlation.py`, `provenance.py`, `state_model.py`,
   `bayesian.py`, `dependence.py`, `calibration.py`, or `drift.py`. Only
   `ingest.py`, `synthetic.py`, and `evaluation.py` read or set them, and the
   dynamic label-flip test confirms no effect on detection.

Taint flow summary for untrusted log data:

- `parse_*` text/rows -> `host`, `subject`, `obj`, `action`, `stage`,
  `severity`, `ts`, `event_id`, `alert_id` -> `Event`/`Alert`.
- `Event` -> `ProvenanceGraph` nodes/edges -> incident grouping, chain nodes,
  and explanations.
- `Event` -> Markov token (`action` + object prefix) and host filter
  observation -> state anomaly -> correlation evidence.
- `Alert` -> stage evidence, Bayesian posterior, risk score, verification
  flag.
- No tainted path reaches code, file, network, subprocess, or regex calls.
  Tainted text appears only as data in outputs, as noted in PT-10.

## Residual risks

- The library is an in-memory batch processor without input size limits.
  Parser time and memory grow with input size. Set line and file limits in
  the calling pipeline.
- XML safety depends on both the DTD block and the Python Expat version.
  Test the deployment runtime before you accept XML from untrusted sources.
- Shared global identities can merge unrelated incidents if a log source is
  compromised. Validate log authenticity upstream.
