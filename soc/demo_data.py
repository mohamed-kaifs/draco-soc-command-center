"""Deterministic demo events.

Used when DEMO_MODE=1 or when the real log files are missing/empty, so the
dashboard works immediately on any PC - no Kali VM, no Suricata install,
no root. The *content* is fixed (same attackers, same story every run);
only the timestamps are anchored to "now" so the dashboard always looks
like the last hour of SOC activity.

Story being told:
  * 203.0.113.10  - port scan, then SSH brute force (8 failures) -> block
  * 198.51.100.23 - SSH brute force (6 failures)                  -> block
  * 203.0.113.77  - a few failed logins, below threshold          -> watch
  * 192.168.1.5   - Mohamed's own successful login (private IP)
  * assorted Suricata alerts (exploit attempt, possible C2, DNS)
  (203.0.113.0/24 and 198.51.100.0/24 are RFC 5737 documentation ranges,
  so these "attacker" IPs can never be real hosts.)
"""

from __future__ import annotations

from datetime import datetime, timedelta


def demo_events(now: datetime | None = None) -> list[dict]:
    now = now or datetime.now()

    def ts(minutes_ago: float) -> str:
        return (now - timedelta(minutes=minutes_ago)).isoformat(timespec="seconds")

    events: list[dict] = []

    # --- Suricata IDS alerts -------------------------------------------
    alerts = [
        (58, "high", "203.0.113.10", "ET SCAN Potential SSH Scan",
         {"id": "T1046", "name": "Network Service Discovery"}),
        (57, "medium", "203.0.113.10", "ET SCAN Nmap Scripting Engine User-Agent Detected",
         {"id": "T1046", "name": "Network Service Discovery"}),
        (44, "critical", "203.0.113.55", "ET EXPLOIT Possible SQL Injection Attempt in URI",
         {"id": "T1190", "name": "Exploit Public-Facing Application"}),
        (39, "high", "198.51.100.99", "ET MALWARE Possible C2 Beaconing over HTTP",
         {"id": "T1071", "name": "Application Layer Protocol"}),
        (31, "medium", "203.0.113.77", "ET DNS Query for Suspicious TLD",
         {"id": "T1071.004", "name": "Application Layer Protocol: DNS"}),
        (22, "low", "198.51.100.23", "ET POLICY curl User-Agent Outbound",
         {"id": "T1071.001", "name": "Application Layer Protocol: Web Protocols"}),
        (12, "medium", "203.0.113.10", "ET SCAN Potential Port Scan - SYN Stealth",
         {"id": "T1046", "name": "Network Service Discovery"}),
    ]
    for minutes_ago, severity, src, signature, mitre in alerts:
        events.append({
            "timestamp": ts(minutes_ago), "source": "suricata", "type": "ids_alert",
            "severity": severity, "src_ip": src, "dst_ip": "192.168.1.20",
            "message": signature, "mitre": mitre,
        })

    # --- Normal flow noise ----------------------------------------------
    flows = [
        (55, "192.168.1.5", "142.250.72.14", "FLOW TCP 192.168.1.5 -> 142.250.72.14 (www.google.com)"),
        (47, "192.168.1.5", "140.82.121.4", "FLOW TCP 192.168.1.5 -> 140.82.121.4 (github.com)"),
        (35, "192.168.1.20", "8.8.8.8", "DNS UDP 192.168.1.20 -> 8.8.8.8 (updates.ubuntu.com)"),
        (18, "192.168.1.5", "151.101.1.69", "FLOW TCP 192.168.1.5 -> 151.101.1.69 (pypi.org)"),
        (6, "192.168.1.20", "91.189.91.98", "FLOW TCP 192.168.1.20 -> 91.189.91.98 (archive.ubuntu.com)"),
    ]
    for minutes_ago, src, dst, message in flows:
        events.append({
            "timestamp": ts(minutes_ago), "source": "suricata", "type": "flow",
            "severity": "info", "src_ip": src, "dst_ip": dst,
            "message": message, "mitre": None,
        })

    # --- SSH brute force #1: 8 failures in ~3 minutes --------------------
    users_1 = ["admin", "root", "ubuntu", "admin", "root", "pi", "admin", "root"]
    for i, user in enumerate(users_1):
        events.append({
            "timestamp": ts(52 - i * 0.4), "source": "auth", "type": "ssh_failed",
            "severity": "medium", "src_ip": "203.0.113.10", "dst_ip": None,
            "message": f"SSH failed login for user '{user}' from 203.0.113.10",
            "mitre": {"id": "T1110", "name": "Brute Force"}, "user": user,
        })

    # --- SSH brute force #2: 6 failures in ~2 minutes --------------------
    users_2 = ["root", "admin", "test", "root", "oracle", "admin"]
    for i, user in enumerate(users_2):
        events.append({
            "timestamp": ts(27 - i * 0.35), "source": "auth", "type": "ssh_failed",
            "severity": "medium", "src_ip": "198.51.100.23", "dst_ip": None,
            "message": f"SSH failed login for user '{user}' from 198.51.100.23",
            "mitre": {"id": "T1110", "name": "Brute Force"}, "user": user,
        })

    # --- Below-threshold failures (should NOT be blocked) ----------------
    for i, user in enumerate(["mohamed", "admin", "mohamed"]):
        events.append({
            "timestamp": ts(15 - i * 2), "source": "auth", "type": "ssh_failed",
            "severity": "medium", "src_ip": "203.0.113.77", "dst_ip": None,
            "message": f"SSH failed login for user '{user}' from 203.0.113.77",
            "mitre": {"id": "T1110", "name": "Brute Force"}, "user": user,
        })

    # --- Legitimate successful login --------------------------------------
    events.append({
        "timestamp": ts(9), "source": "auth", "type": "ssh_success",
        "severity": "info", "src_ip": "192.168.1.5", "dst_ip": None,
        "message": "SSH successful login for user 'mohamed' from 192.168.1.5",
        "mitre": None, "user": "mohamed",
    })

    events.sort(key=lambda e: e["timestamp"], reverse=True)
    return events
