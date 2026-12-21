import time
import unittest

from liquidsecure.ingest import (
    parse_auditd,
    parse_auth_log,
    parse_cdm_json_lines,
    parse_lanl_rows,
    parse_provenance_rows,
    parse_snort_alerts,
    parse_sysmon_xml,
)


class InputHardeningTests(unittest.TestCase):
    def test_auditd_long_line_is_linear(self):
        line = "type=EXECVE msg=audit(1705329092.800:1): " + "a" * 60000
        start = time.perf_counter()
        parse_auditd(line)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 2.0)

    def test_auditd_long_inner_msg_is_linear(self):
        line = "type=SYSCALL msg=audit(1705329092.800:1): msg='" + "b" * 60000 + "'"
        start = time.perf_counter()
        events = parse_auditd(line)
        elapsed = time.perf_counter() - start
        self.assertEqual(events, [])
        self.assertLess(elapsed, 2.0)

    def test_auth_log_skips_impossible_date(self):
        text = (
            "Feb 31 02:00:01 web-01 sshd[1]: Failed password for root from 198.51.100.26 port 22 ssh2\n"
            "Foo 01 02:00:01 web-01 sshd[1]: Failed password for root from 198.51.100.26 port 22 ssh2\n"
            "Mar 15 02:00:01 web-01 sshd[1]: Failed password for root from 198.51.100.26 port 22 ssh2\n"
        )
        events = parse_auth_log(text)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].action, "auth_failed")

    def test_snort_skips_impossible_date(self):
        bad_month = "99/01-10:00:00.0  [**] [1:1:1] x [**] [Priority: 1] {TCP} 1.1.1.1:1 -> 2.2.2.2:2"
        bad_day = "02/31-10:00:00.0  [**] [1:1:1] x [**] [Priority: 1] {TCP} 1.1.1.1:1 -> 2.2.2.2:2"
        good = "01/15-10:00:00.0  [**] [1:1:1] x [**] [Priority: 1] {TCP} 1.1.1.1:1 -> 2.2.2.2:2"
        alerts = parse_snort_alerts("\n".join([bad_month, bad_day, good]))
        self.assertEqual(len(alerts), 1)

    def test_lanl_skips_bad_timestamp_and_label(self):
        rows = [
            {"src_node": "a", "dst_node": "b", "timestamp_rec": "not-a-number"},
            {"src_node": "a", "dst_node": "b", "timestamp_rec": "nan"},
            {"src_node": "a", "dst_node": "b", "timestamp_rec": 1, "label": "x"},
            {"src_node": "a", "dst_node": "b", "timestamp_rec": 1, "label": 1},
        ]
        events = parse_lanl_rows(rows)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].label, "malicious")

    def test_non_finite_timestamps_are_sanitized(self):
        cdm = (
            '{"datum":{"x.Event":{"uuid":"E1","type":"EVENT_READ","timestampNanos":"nan"}}}\n'
            '{"datum":{"x.Event":{"uuid":"E2","type":"EVENT_READ","timestampNanos":"inf"}}}\n'
        )
        events = parse_cdm_json_lines(cdm)
        self.assertEqual([event.ts for event in events], [0.0, 0.0])
        rows = [{"src_node": "a", "dst_node": "b", "operation": "x", "timestamp_rec": "nan"}]
        self.assertEqual(parse_provenance_rows(rows)[0].ts, 0.0)

    def test_cdm_skips_non_dict_and_deep_records(self):
        deep = (
            '{"datum":{"x.Subject":{"uuid":"S1","properties":'
            + '{"a":' * 5000
            + '1'
            + "}" * 5000
            + "}}}"
        )
        text = "[1,2,3]\n" + deep + "\n" + '{"datum":{"x.Event":{"uuid":"E1","type":"EVENT_READ"}}}'
        events = parse_cdm_json_lines(text)
        self.assertEqual(len(events), 1)

    def test_xml_entities_are_not_expanded(self):
        xxe = (
            '<?xml version="1.0"?>'
            '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            "<Event><System><EventID>1</EventID><Computer>&xxe;</Computer></System>"
            '<EventData><Data Name="Image">cmd.exe</Data></EventData></Event>'
        )
        self.assertEqual(parse_sysmon_xml(xxe), [])
        internal = (
            '<?xml version="1.0"?>'
            '<!DOCTYPE foo [<!ENTITY a "x"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>'
            "<Event><System><EventID>1</EventID><Computer>&b;</Computer></System>"
            '<EventData><Data Name="Image">&b;</Data></EventData></Event>'
        )
        self.assertEqual(parse_sysmon_xml(internal), [])

    def test_auditd_non_finite_timestamp_is_skipped(self):
        line = "type=USER_LOGIN msg=audit(" + "9" * 400 + ":1): acct=root res=success"
        self.assertEqual(parse_auditd(line), [])

    def test_snort_huge_priority_does_not_crash(self):
        line = (
            "01/15-10:00:00.0  [**] [1:1:1] x [**] [Priority: "
            + "9" * 5000
            + "] {TCP} 1.1.1.1:1 -> 2.2.2.2:2"
        )
        alerts = parse_snort_alerts(line)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].severity, 0.5)

    def test_cdm_huge_numbers_and_deep_event_subject(self):
        huge_int = "9" * 400
        text = (
            '{"datum":{"x.Event":{"uuid":"E1","type":"EVENT_READ","timestampNanos":'
            + huge_int
            + "}}}\n"
            + '{"datum":{"x.Event":{"uuid":"E2","type":"EVENT_READ","subject":'
            + '{"a":' * 5000
            + "1"
            + "}" * 5000
            + "}}}"
        )
        events = parse_cdm_json_lines(text)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0].ts, 0.0)
        self.assertEqual(events[1].subject, "proc:unknown")

    def test_lanl_infinite_label_and_huge_timestamp_are_skipped(self):
        rows = [
            {"src_node": "a", "dst_node": "b", "timestamp_rec": int("9" * 400)},
            {"src_node": "a", "dst_node": "b", "timestamp_rec": 1, "label": float("inf")},
            {"src_node": "a", "dst_node": "b", "timestamp_rec": "inf"},
        ]
        self.assertEqual(parse_lanl_rows(rows), [])

    def test_provenance_huge_integer_timestamp_is_sanitized(self):
        rows = [{"src_node": "a", "dst_node": "b", "operation": "x", "timestamp_rec": int("9" * 400)}]
        events = parse_provenance_rows(rows)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].ts, 0.0)


if __name__ == "__main__":
    unittest.main()
