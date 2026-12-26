"""Parser tests: Suricata eve.json + Linux auth.log."""
import json
import os

from soc.parsers import parse_auth_file, parse_auth_line, parse_eve_file, parse_eve_line

SAMPLE_DIR = os.path.join(os.path.dirname(__file__), "..", "sample_data")


def test_eve_alert_parsed_with_mitre_and_severity():
    line = json.dumps({
        "timestamp": "2026-12-26T05:02:11+0400", "event_type": "alert",
        "src_ip": "203.0.113.10", "dest_ip": "192.168.1.20", "proto": "TCP",
        "alert": {"signature": "ET SCAN Potential SSH Scan",
                  "category": "Attempted Information Leak", "severity": 2},
    })
    event = parse_eve_line(line)
    assert event["type"] == "ids_alert"
    assert event["severity"] == "medium"
    assert event["src_ip"] == "203.0.113.10"
    assert event["mitre"]["id"] == "T1046"


def test_eve_privilege_category_bumps_to_critical():
    line = json.dumps({
        "timestamp": "2026-12-26T05:16:40+0400", "event_type": "alert",
        "src_ip": "203.0.113.55", "dest_ip": "192.168.1.20", "proto": "TCP",
        "alert": {"signature": "ET EXPLOIT Possible SQL Injection Attempt in URI",
                  "category": "Attempted Administrator Privilege Gain", "severity": 1},
    })
    event = parse_eve_line(line)
    assert event["severity"] == "critical"
    assert event["mitre"]["id"] == "T1190"


def test_eve_corrupt_and_unknown_lines_skipped():
    assert parse_eve_line("not json at all") is None
    assert parse_eve_line("") is None
    assert parse_eve_line(json.dumps({"event_type": "stats"})) is None


def test_eve_sample_file_skips_corrupt_line():
    events = parse_eve_file(os.path.join(SAMPLE_DIR, "eve.json"))
    assert len(events) == 4  # 2 alerts + 1 dns + 1 flow; corrupt line skipped
    assert sum(1 for e in events if e["type"] == "ids_alert") == 2


def test_auth_failed_invalid_user():
    line = ("Dec 26 05:08:01 soc-lab sshd[1201]: Failed password for "
            "invalid user admin from 203.0.113.10 port 51234 ssh2")
    event = parse_auth_line(line, year=2026)
    assert event["type"] == "ssh_failed"
    assert event["src_ip"] == "203.0.113.10"
    assert event["user"] == "admin"
    assert event["timestamp"] == "2026-12-26T05:08:01"
    assert event["mitre"]["id"] == "T1110"


def test_auth_accepted_login():
    line = ("Dec 26 05:51:33 soc-lab sshd[1211]: Accepted password for "
            "mohamed from 192.168.1.5 port 51400 ssh2")
    event = parse_auth_line(line, year=2026)
    assert event["type"] == "ssh_success"
    assert event["severity"] == "info"


def test_auth_unrelated_line_ignored_and_sample_file_counts():
    assert parse_auth_line("Dec 26 05:52:01 soc-lab CRON[1300]: (root) CMD (x)") is None
    events = parse_auth_file(os.path.join(SAMPLE_DIR, "auth.log"))
    assert sum(1 for e in events if e["type"] == "ssh_failed") == 7
    assert sum(1 for e in events if e["type"] == "ssh_success") == 1


def test_missing_files_return_empty_not_crash():
    assert parse_eve_file("/nonexistent/eve.json") == []
    assert parse_auth_file("/nonexistent/auth.log") == []


def test_auth_iso8601_timestamp_kali_format():
    line = ("2026-12-26T13:55:01.123456+04:00 kali sshd[4321]: "
            "Failed password for invalid user attacker_test from 192.168.56.1 port 51234 ssh2")
    event = parse_auth_line(line)
    assert event is not None
    assert event["type"] == "ssh_failed"
    assert event["user"] == "attacker_test"
    assert event["src_ip"] == "192.168.56.1"
    assert event["timestamp"].startswith("2026-12-26T13:55:01")
