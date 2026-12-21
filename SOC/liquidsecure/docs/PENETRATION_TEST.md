# LiquidSecure penetration test

Date: 2026-12-21. Target: `SOC/liquidsecure` on `main` (commit `46edb08`),
Python 3.15.3 on Windows. This was a local, open-box test of the library and
CLI. LiquidSecure has no network listener, no file writes, no shell calls, and
no third-party dependencies, so the test focused on the input path: untrusted
log text handed to `liquidsecure.ingest` and then to the engine.

No live system was attacked. All inputs were crafted locally.

## Method

1. Static review of every module. Searched for `eval`, `exec`, `pickle`,
   `subprocess`, `os.system`, `shell=True`, YAML loaders, `open()`, network
   modules, `importlib`, and `input()`.
2. Dynamic probes with hostile inputs to each parser: XML external entities,
   XML entity expansion, impossible dates, bad numeric fields, deep JSON,
   non-UTF-8 escapes, and very long lines.
3. Resource probes at several sizes to check time and memory growth: long
   auditd lines, 20,000 alerts on one cluster, and 10,000 to 50,000 events
   spread over distinct hosts.
4. Regression tests for each confirmed finding in
   `tests/test_input_hardening.py`.

## Findings

### PT-01 High: quadratic regex in auditd parsing (fixed)

`_audit_fields` used `(\w[\w-]*)=...` without a token boundary. On a long
word with no `=`, the engine retried from every character. Time grew with the
square of line length. One 1 MB `type=EXECVE` line did not finish in 120
seconds. Measured before the fix: 5,000 chars = 0.20 s, 10,000 = 0.59 s,
20,000 = 2.46 s, 40,000 = 11.41 s. The `msg='...'` inner pattern had the same
flaw.

Fix: both patterns now start with `(?<![\w-])`, so a long token is tried once.
After the fix, 40,000 chars takes 0.003 s and a 60,000-char line passes in a
test. Measured scaling is linear.

### PT-02 Medium: bad dates in auth.log and Snort lines raise (fixed)

`parse_auth_log` and `parse_snort_alerts` called `datetime(...)` without a
guard. A line such as `Feb 31 ...` or Snort month `99` raised `ValueError`
and stopped the whole parse, although the module promises to skip malformed
lines. Fix: invalid or unknown dates now skip the line.

### PT-03 Medium: LANL rows with bad fields raise (fixed)

`parse_lanl_rows` raised `ValueError` on a non-numeric `timestamp_rec` or
`label`. Fix: bad rows are skipped, and non-finite timestamps are skipped.

### PT-04 Low: non-finite timestamps entered events (fixed)

`float("nan")` and `float("inf")` were accepted from CDM, LANL, and
provenance rows. Non-finite timestamps can break sorting and ordering.
Fix: all ingesters now use `_finite_float` and replace or skip non-finite
values. `_iso_epoch` also rejects non-finite results.

### PT-05 Low: CDM record type and recursion (fixed)

A JSON line that was not an object stopped the parser with `AttributeError`,
and deep nested property maps could hit `RecursionError`. Fix: non-object
lines are skipped, deep JSON is caught, and property lookup guards recursion.

## Checks that passed

- XML external entity and "billion laughs" probes returned no events and no
  file content on Python 3.15.3. ElementTree does not expand these entities.
- Long `\s+` runs in the suspicious-command regex and 1 MB auth.log lines
  stayed linear (about 0.03 s).
- Alert flood: 20,000 alerts on one cluster took 0.05 s and made one incident.
- Event volume grows linearly: 10,000 events took about 2.1 s and 42 MB peak;
  50,000 events took 10.5 to 13.2 s and 130 MB peak.
- No `eval`, `exec`, `pickle`, subprocess, shell, YAML, network, or file I/O
  calls exist in the package.
- The CLI has no hidden options or state files. `benchmark --seeds N` is
  CPU-bound on user input only.

## Residual risks (not fixed by design)

- The library is an in-memory batch processor. Size limits (event count,
  provenance nodes, entity string length) belong to the calling pipeline.
  Check file size before you hand a log to a parser.
- XML entity behaviour depends on the Python runtime's Expat version. Test
  the deployment runtime before you accept XML from untrusted sources.
- A log line with a very large number of valid fields can still use
  proportional CPU and memory. The parsers do not cap line length.
