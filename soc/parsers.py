"""Log parsers for Draco SOC Command Center.

Two log sources are supported:

1. Suricata ``eve.json``  - one JSON object per line (alert / flow / dns ...).
2. Linux ``auth.log``     - syslog lines written by sshd.

Both parsers normalise every record into the same event dictionary so the
dashboard, detector and API never need to know which file an event came from:

    {
        "timestamp": "2026-12-26T05:10:00",   # ISO-8601 string
        "source":    "suricata" | "auth",
        "type":      "ids_alert" | "flow" | "ssh_failed" | "ssh_success",
        "severity":  "critical" | "high" | "medium" | "low" | "info",
        "src_ip":    "203.0.113.10",
        "dst_ip":    "192.168.1.20" or None,
        "message":   "human readable summary",
        "mitre":     {"id": "T1110", "name": "Brute Force"} or None,
    }
"""

from __future__ import annotations

import json
import re
from datetime import datetime

# --------------------------------------------------------------------------
# MITRE ATT&CK mapping
# --------------------------------------------------------------------------
# Simple keyword rules: if a Suricata signature contains one of these words,
# tag the event with the matching ATT&CK technique. This is deliberately
# transparent (easy to explain in an interview) rather than "clever".
MITRE_RULES = [
    (("scan", "portscan", "nmap", "recon"), ("T1046", "Network Service Discovery")),
    (("brute", "ssh", "login attempt", "password"), ("T1110", "Brute Force")),
    (("exploit", "injection", "overflow", "rce"), ("T1190", "Exploit Public-Facing Application")),
    (("malware", "trojan", "c2", "command and control", "beacon"),
     ("T1071", "Application Layer Protocol")),
    (("dns tunnel", "dns query"), ("T1071.004", "Application Layer Protocol: DNS")),
    (("http", "user-agent", "curl", "wget"), ("T1071.001", "Application Layer Protocol: Web Protocols")),
]

SSH_MITRE = {"id": "T1110", "name": "Brute Force"}


def mitre_for_signature(signature: str):
    """Return a MITRE technique dict for a Suricata signature, or None."""
    text = (signature or "").lower()
    for keywords, (tech_id, name) in MITRE_RULES:
        if any(word in text for word in keywords):
            return {"id": tech_id, "name": name}
    return None


# Suricata alert.severity: 1 = most severe, 3 = least.
_SEVERITY_MAP = {1: "high", 2: "medium", 3: "low"}


def parse_eve_line(line: str):
    """Parse one eve.json line. Returns an event dict or None if unusable."""
    line = line.strip()
    if not line:
        return None
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return None  # skip corrupt / partial lines instead of crashing

    event_type = record.get("event_type", "")
    timestamp = record.get("timestamp", "")
    src_ip = record.get("src_ip")
    dst_ip = record.get("dest_ip")

    if event_type == "alert":
        alert = record.get("alert", {})
        signature = alert.get("signature", "Suricata alert")
        severity = _SEVERITY_MAP.get(alert.get("severity"), "medium")
        # Category can hint at severity too, e.g. "Attempted Administrator
        # Privilege Gain" deserves a bump to critical.
        category = (alert.get("category") or "").lower()
        if "privilege" in category or "successful" in category:
            severity = "critical"
        return {
            "timestamp": timestamp,
            "source": "suricata",
            "type": "ids_alert",
            "severity": severity,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "message": signature,
            "mitre": mitre_for_signature(signature),
        }

    if event_type in ("flow", "dns", "http", "tls"):
        proto = record.get("proto", "").upper()
        detail = ""
        if event_type == "dns":
            detail = record.get("dns", {}).get("rrname", "")
        elif event_type == "http":
            http = record.get("http", {})
            detail = f"{http.get('http_method', '')} {http.get('hostname', '')}{http.get('url', '')}".strip()
        message = f"{event_type.upper()} {proto} {src_ip} -> {dst_ip}".strip()
        if detail:
            message = f"{message} ({detail})"
        return {
            "timestamp": timestamp,
            "source": "suricata",
            "type": "flow",
            "severity": "info",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "message": message,
            "mitre": mitre_for_signature(detail),
        }

    return None  # ignore stats/anomaly/etc. for this dashboard


def parse_eve_file(path: str):
    """Parse a whole eve.json file. Missing file -> empty list."""
    events = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                event = parse_eve_line(line)
                if event:
                    events.append(event)
    except FileNotFoundError:
        return []
    return events


# --------------------------------------------------------------------------
# auth.log parsing
# --------------------------------------------------------------------------
# Example lines:
#   Dec 26 05:10:01 kali sshd[1234]: Failed password for invalid user admin from 203.0.113.10 port 51234 ssh2
#   Dec 26 05:11:40 kali sshd[1235]: Accepted password for mohamed from 192.168.1.5 port 51240 ssh2
#   2026-12-26T05:10:01.123456+04:00 kali sshd[1234]: Failed password for ...
# Two timestamp styles are in the wild:
#   classic syslog : Dec 26 05:10:01 kali sshd[1234]: ...
#   ISO-8601 (Kali/Debian rsyslog default):
#                    2026-12-26T05:10:01.123456+04:00 kali sshd[1234]: ...
_TS_PREFIX = (
    r"^(?:(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
    r"|(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:[+-]\d{2}:\d{2}|Z)?)).*"
)
_FAILED_RE = re.compile(
    _TS_PREFIX
    + r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
_ACCEPTED_RE = re.compile(
    _TS_PREFIX
    + r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+"
)


def _match_timestamp(match, year: int) -> str:
    if match.groupdict().get("iso"):
        return match["iso"]
    return _syslog_timestamp(match["month"], match["day"], match["time"], year)


def _syslog_timestamp(month: str, day: str, time: str, year: int) -> str:
    """auth.log has no year; assume the current year and emit ISO format."""
    try:
        parsed = datetime.strptime(f"{year} {month} {day} {time}", "%Y %b %d %H:%M:%S")
        return parsed.isoformat()
    except ValueError:
        return f"{month} {day} {time}"


def parse_auth_line(line: str, year: int | None = None):
    """Parse one auth.log line. Returns an event dict or None."""
    year = year or datetime.now().year

    match = _FAILED_RE.search(line)
    if match:
        return {
            "timestamp": _match_timestamp(match, year),
            "source": "auth",
            "type": "ssh_failed",
            "severity": "medium",
            "src_ip": match["ip"],
            "dst_ip": None,
            "message": f"SSH failed login for user '{match['user']}' from {match['ip']}",
            "mitre": dict(SSH_MITRE),
            "user": match["user"],
        }

    match = _ACCEPTED_RE.search(line)
    if match:
        return {
            "timestamp": _match_timestamp(match, year),
            "source": "auth",
            "type": "ssh_success",
            "severity": "info",
            "src_ip": match["ip"],
            "dst_ip": None,
            "message": f"SSH successful login for user '{match['user']}' from {match['ip']}",
            "mitre": None,
            "user": match["user"],
        }

    return None


def parse_auth_file(path: str):
    """Parse a whole auth.log file. Missing file -> empty list."""
    events = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                event = parse_auth_line(line)
                if event:
                    events.append(event)
    except FileNotFoundError:
        return []
    return events
