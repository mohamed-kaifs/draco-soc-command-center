"""Brute-force detector tests: threshold + sliding window behaviour."""
from datetime import datetime, timedelta

from soc.detector import detect_brute_force


def failures(ip, count, start, gap_seconds=30, user="admin"):
    return [{
        "timestamp": (start + timedelta(seconds=i * gap_seconds)).isoformat(),
        "type": "ssh_failed", "src_ip": ip, "user": user,
    } for i in range(count)]


BASE = datetime(2026, 12, 26, 5, 0, 0)


def test_at_threshold_is_flagged():
    events = failures("203.0.113.10", 5, BASE)
    candidates = detect_brute_force(events, threshold=5, window_seconds=300)
    assert len(candidates) == 1
    assert candidates[0]["ip"] == "203.0.113.10"
    assert candidates[0]["failed_count"] == 5
    assert candidates[0]["mitre"]["id"] == "T1110"


def test_below_threshold_not_flagged():
    events = failures("203.0.113.77", 4, BASE)
    assert detect_brute_force(events, threshold=5, window_seconds=300) == []


def test_spread_out_failures_outside_window_not_flagged():
    # 6 failures but 10 minutes apart: never 5 inside a 5-minute window.
    events = failures("203.0.113.10", 6, BASE, gap_seconds=600)
    assert detect_brute_force(events, threshold=5, window_seconds=300) == []


def test_only_offending_ip_flagged_and_users_collected():
    events = (
        failures("203.0.113.10", 3, BASE, user="root")
        + failures("203.0.113.10", 3, BASE + timedelta(seconds=100), user="admin")
        + failures("198.51.100.23", 2, BASE)
    )
    candidates = detect_brute_force(events, threshold=5, window_seconds=300)
    assert [c["ip"] for c in candidates] == ["203.0.113.10"]
    assert candidates[0]["users_targeted"] == ["admin", "root"]
