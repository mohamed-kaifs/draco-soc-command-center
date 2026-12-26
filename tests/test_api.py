"""API tests using Flask's test client in forced demo mode."""
import os

os.environ["DEMO_MODE"] = "1"  # must be set before importing app

from app import create_app  # noqa: E402

client = create_app().test_client()


def test_healthz():
    res = client.get("/healthz")
    assert res.status_code == 200
    assert res.get_json()["status"] == "ok"


def test_dashboard_page_loads():
    res = client.get("/")
    assert res.status_code == 200
    assert b"Draco SOC Command Center" in res.data


def test_summary_shape_and_demo_story():
    data = client.get("/api/summary").get_json()
    assert data["mode"] == "demo"
    assert data["ufw_mode"] == "dry-run"          # safe default, always
    assert data["kpis"]["ids_alerts"] == 7
    assert data["kpis"]["failed_logins"] == 17    # 8 + 6 + 3
    assert data["kpis"]["successful_logins"] == 1
    # Two brute-force IPs cross the threshold; the 3-failure IP must not.
    ips = {c["ip"] for c in data["block_candidates"]}
    assert ips == {"203.0.113.10", "198.51.100.23"}
    # Every candidate got a recorded (not executed) dry-run action.
    assert all(a["status"] == "recorded" for a in data["block_actions"])
    assert data["top_source_ips"][0]["ip"] == "203.0.113.10"
    assert set(data["severity"]) == {"critical", "high", "medium", "low", "info"}
    assert data["recent_events"], "recent events must not be empty"
