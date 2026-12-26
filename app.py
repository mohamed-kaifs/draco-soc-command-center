"""Draco SOC Command Center - Flask entry point.

A lightweight SOC monitoring dashboard for a home lab:
  * Suricata eve.json  -> IDS alerts + flows
  * Linux auth.log     -> SSH failed / successful logins
  * Brute-force rule   -> block candidates
  * UFW blocker        -> DRY-RUN by default (records, never executes)

Configuration is via environment variables (see README.md):
  EVE_LOG_PATH          default /var/log/suricata/eve.json
  AUTH_LOG_PATH         default /var/log/auth.log
  DEMO_MODE             1 = always serve built-in demo events
  BRUTE_THRESHOLD       failures needed to flag an IP      (default 5)
  BRUTE_WINDOW_SECONDS  sliding window for the rule        (default 300)
  UFW_EXECUTE           1 = really run ufw (default: dry-run, safe)
  PORT                  default 5000

Run:  python app.py        then open http://127.0.0.1:5000
"""

from __future__ import annotations

import os
from collections import Counter

from flask import Flask, jsonify, render_template

from soc.blocker import UfwBlocker
from soc.demo_data import demo_events
from soc.detector import detect_brute_force
from soc.parsers import parse_auth_file, parse_eve_file

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def load_events():
    """Return (events, mode). Falls back to demo data when logs are absent.

    mode is "demo" or "live" so the UI can honestly label what it shows.
    """
    if os.environ.get("DEMO_MODE") == "1":
        return demo_events(), "demo"

    eve_path = os.environ.get("EVE_LOG_PATH", "/var/log/suricata/eve.json")
    auth_path = os.environ.get("AUTH_LOG_PATH", "/var/log/auth.log")
    events = parse_eve_file(eve_path) + parse_auth_file(auth_path)
    if not events:
        # No Suricata/auth.log on this machine (e.g. a Windows PC):
        # demo data keeps the dashboard useful instead of blank.
        return demo_events(), "demo"
    events.sort(key=lambda e: e["timestamp"], reverse=True)
    return events, "live"


def build_summary():
    """Everything the dashboard needs, in one JSON-friendly dict."""
    events, mode = load_events()
    threshold = _env_int("BRUTE_THRESHOLD", 5)
    window = _env_int("BRUTE_WINDOW_SECONDS", 300)

    candidates = detect_brute_force(events, threshold=threshold, window_seconds=window)
    blocker = UfwBlocker()  # dry-run unless UFW_EXECUTE=1
    actions = blocker.block_candidates(candidates)

    severity_counts = Counter(e["severity"] for e in events)
    top_ips = Counter(e["src_ip"] for e in events if e.get("src_ip")).most_common(8)

    return {
        "mode": mode,
        "ufw_mode": blocker.mode,
        "rule": {"threshold": threshold, "window_seconds": window},
        "kpis": {
            "total_events": len(events),
            "ids_alerts": sum(1 for e in events if e["type"] == "ids_alert"),
            "failed_logins": sum(1 for e in events if e["type"] == "ssh_failed"),
            "successful_logins": sum(1 for e in events if e["type"] == "ssh_success"),
            "block_candidates": len(candidates),
        },
        "severity": {
            level: severity_counts.get(level, 0)
            for level in ("critical", "high", "medium", "low", "info")
        },
        "top_source_ips": [{"ip": ip, "count": count} for ip, count in top_ips],
        "block_candidates": candidates,
        "block_actions": actions,
        "recent_events": events[:50],
    }


def create_app() -> Flask:
    app = Flask(__name__)

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/summary")
    def api_summary():
        return jsonify(build_summary())

    @app.route("/api/events")
    def api_events():
        events, mode = load_events()
        return jsonify({"mode": mode, "count": len(events), "events": events[:200]})

    @app.route("/healthz")
    def healthz():
        return jsonify({"status": "ok", "service": "draco-soc-command-center"})

    return app


app = create_app()

if __name__ == "__main__":
    port = _env_int("PORT", 5000)
    # 127.0.0.1 only: this is a lab dashboard, not a public web service.
    app.run(host="127.0.0.1", port=port, debug=False)
