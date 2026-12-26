"""Detection logic: SSH brute-force detection with a sliding window.

Rule (configurable): if one source IP produces >= THRESHOLD failed SSH
logins inside any WINDOW_SECONDS window, it becomes a *block candidate*.
This mirrors how a SOC analyst would tune a SIEM correlation rule
(e.g. ">= 5 failed logins from same src_ip in 5 minutes").
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime


def _parse_ts(value: str):
    """Best-effort ISO timestamp parse; returns None if it fails."""
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
    except (ValueError, AttributeError):
        return None


def detect_brute_force(events, threshold: int = 5, window_seconds: int = 300):
    """Return a list of block candidates, one per offending source IP.

    Each candidate: {ip, failed_count, window_start, window_end, users,
    mitre}. failed_count is the largest number of failures seen inside any
    single window (not the all-time total), which is the honest number to
    show for "this rule fired".
    """
    failures_by_ip = defaultdict(list)
    for event in events:
        if event.get("type") != "ssh_failed" or not event.get("src_ip"):
            continue
        ts = _parse_ts(event.get("timestamp", ""))
        if ts is None:
            continue
        failures_by_ip[event["src_ip"]].append((ts, event.get("user", "unknown")))

    candidates = []
    for ip, failures in failures_by_ip.items():
        failures.sort(key=lambda item: item[0])
        best = None  # (count, start_ts, end_ts, users)
        # Sliding window: for each failure, count how many fall within
        # [t, t + window]. O(n^2) worst case, fine for lab-scale logs.
        for i, (start_ts, _user) in enumerate(failures):
            in_window = [
                (ts, user) for ts, user in failures[i:]
                if (ts - start_ts).total_seconds() <= window_seconds
            ]
            if best is None or len(in_window) > best[0]:
                best = (
                    len(in_window),
                    in_window[0][0],
                    in_window[-1][0],
                    sorted({user for _ts, user in in_window}),
                )
        if best and best[0] >= threshold:
            candidates.append({
                "ip": ip,
                "failed_count": best[0],
                "window_start": best[1].isoformat(),
                "window_end": best[2].isoformat(),
                "users_targeted": best[3],
                "mitre": {"id": "T1110", "name": "Brute Force"},
            })

    candidates.sort(key=lambda c: c["failed_count"], reverse=True)
    return candidates
