# 🐉 Draco SOC Command Center

A lightweight Security Operations Center (SOC) monitoring dashboard built as a
**hands-on home-lab project** by **Mohamed Kaif** (SOC Analyst L1, INE eCIR
certified, Dubai).

> **Honest framing:** this is a lab/portfolio project built to practise SOC
> skills — log parsing, detection logic, MITRE ATT&CK mapping and safe
> response automation. It is **not** production SOC experience and does not
> claim to be.

![Live dashboard](screenshots/live-dashboard.png)

## Live lab result (26 Dec 2026)

Run on a Kali Linux VM (Suricata 8.0.9 on a host-only lab interface) with the
host PC as the simulated attacker. The dashboard ingested real Suricata
`eve.json` and SSH `auth.log` events (**LIVE LOGS** mode, not demo data):
24 total events, 4 IDS alerts, 9 SSH failed logins, and **1 brute-force block
candidate** — 7 failures in the detection window from the lab attacker IP,
mapped to **MITRE ATT&CK T1110**, with the UFW block proposed in dry-run mode
and skipped for the private lab address.

![Live events](screenshots/live-events.png)

## What it does

| Capability | Detail |
|---|---|
| **IDS monitoring** | Parses Suricata `eve.json` alert / flow / DNS / HTTP events |
| **Auth monitoring** | Parses Linux `auth.log` SSH failed & successful logins |
| **Brute-force detection** | Sliding-window rule: ≥ *N* failed logins from one IP in *T* seconds → block candidate |
| **Safe response** | UFW blocking is **dry-run by default** — it records `ufw deny from <ip>` instead of executing it |
| **Dashboard** | KPI cards, severity chart, top source IPs, block candidates, recent events, 10s auto-refresh |
| **MITRE ATT&CK** | Detections tagged T1110 Brute Force, T1046 Network Service Discovery, T1071 Application Layer Protocol, T1190 Exploit Public-Facing Application |
| **Demo mode** | Built-in deterministic sample data — runs on any PC with zero setup |

## Architecture

```
 Suricata eve.json ──► soc/parsers.py ──┐
                                        ├─► normalised events ─► soc/detector.py (brute-force rule)
 Linux auth.log ─────► soc/parsers.py ──┘                              │
                                                                       ▼
                                              soc/blocker.py (UFW, dry-run by default)
                                                                       │
                              Flask app.py ── /api/summary (JSON) ──► Chart.js dashboard
```

Every log line is normalised into one event shape
(`timestamp, source, type, severity, src_ip, dst_ip, message, mitre`), so the
detector and dashboard never care which file an event came from. Corrupt log
lines are skipped, never crash the app.

## Tech stack

Python 3 · Flask · HTML/CSS/JavaScript · Chart.js (vendored locally, works
offline) · Suricata · UFW · pytest (21 tests)

## Quick start (demo mode — any PC, ~1 minute)

```bash
cd soc-command-center
python -m venv .venv
# Windows:  .venv\Scripts\activate
# Linux:    source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>. With no Suricata/auth.log present the app
automatically serves demo data (badge shows **DEMO DATA**). Force it any time:

```bash
DEMO_MODE=1 python app.py          # Linux/macOS
$env:DEMO_MODE=1; python app.py    # Windows PowerShell
```

The demo tells a story: `203.0.113.10` port-scans then brute-forces SSH
(8 failures), `198.51.100.23` brute-forces (6 failures) — both become block
candidates — while `203.0.113.77` (3 failures) stays below threshold and a
legitimate login from `192.168.1.5` succeeds. Attacker IPs are RFC 5737
documentation ranges, so they can never be real hosts.

## Run the tests

```bash
pip install pytest
python -m pytest tests/ -q
```

Covers eve.json/auth.log parsing (including corrupt lines), the brute-force
threshold and sliding window, dry-run blocker safety (mocked `subprocess` —
tests never touch a real firewall), and the JSON API.

## Real lab setup (Kali / Ubuntu VM)

> Planned next step: run this against a live Kali/Ubuntu VM with real
> Suricata + sshd logs. Steps below are the standard setup.

```bash
sudo apt update
sudo apt install suricata ufw openssh-server
sudo suricata-update                 # download ET Open rules
sudo systemctl enable --now suricata ssh
```

Default log paths the app reads:

- Suricata: `/var/log/suricata/eve.json`
- SSH auth: `/var/log/auth.log` (Debian/Ubuntu; RHEL family uses `/var/log/secure`)

Point the app at them (or at copies, if you don't want to run as root):

```bash
EVE_LOG_PATH=/var/log/suricata/eve.json \
AUTH_LOG_PATH=/var/log/auth.log \
python app.py
```

Generate test traffic **inside your own isolated lab network only** — e.g.
from a second VM, run an `nmap` scan against the lab host and a few failed
`ssh` logins, then watch the dashboard react. Never scan or brute-force
systems you don't own.

### Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `EVE_LOG_PATH` | `/var/log/suricata/eve.json` | Suricata eve.json location |
| `AUTH_LOG_PATH` | `/var/log/auth.log` | Linux auth log location |
| `DEMO_MODE` | *(auto)* | `1` = always demo data; auto-demo if logs missing/empty |
| `BRUTE_THRESHOLD` | `5` | Failed logins needed to flag an IP |
| `BRUTE_WINDOW_SECONDS` | `300` | Sliding window for the rule |
| `UFW_EXECUTE` | `0` | `1` = really run UFW (see safety notes) |
| `PORT` | `5000` | Dashboard port (binds 127.0.0.1 only) |

Try the bundled sample logs without Suricata:

```bash
EVE_LOG_PATH=sample_data/eve.json AUTH_LOG_PATH=sample_data/auth.log python app.py
```

## ⚠️ UFW safety notes

- **Dry-run is the default and the recommended mode.** The dashboard shows the
  exact command it *would* run; nothing touches your firewall.
- Real execution needs **both** `UFW_EXECUTE=1` **and** the `ufw` binary
  present. Commands run as an argument list, never through a shell.
- Private, loopback, link-local and multicast addresses are **never**
  auto-blocked, so you can't lock yourself out of your own lab.
- Auto-blocking is risky in real networks (spoofed/shared IPs, NAT, cloud
  egress). In a real SOC this step stays analyst-approved — which is exactly
  why this project defaults to recording intent instead of acting.

## What I learned / interview talking points

- **Log normalisation:** two very different formats (Suricata JSON, syslog
  text) mapped to one schema — the same idea behind SIEM field extraction
  (Splunk CIM / Elastic ECS).
- **Detection tuning:** threshold + sliding window is the same logic as a
  SIEM correlation rule; lowering the threshold catches slow attacks but
  raises false positives (the 3-failure demo IP shows the trade-off).
- **MITRE ATT&CK mapping:** tagging detections (T1110, T1046, T1071, T1190)
  turns raw alerts into adversary behaviour an analyst can report on.
- **Safe automation:** response actions default to dry-run with guardrails
  (never block private IPs) — automation should be reversible and auditable.
- **Defensive coding:** corrupt log lines, missing files and missing binaries
  are handled gracefully; log text is HTML-escaped before rendering because
  log content is attacker-controlled.
- **Testing:** parsers, detector, blocker and API are unit-tested, with the
  firewall mocked so tests can never change a real system.

## Limitations & future work

- Reads whole log files per request — fine for a lab, not for production
  volume. Next: tail/stream parsing or shipping to Wazuh/Elastic.
- Keyword-based MITRE mapping is transparent but simple; signature-ID based
  mapping would be more precise.
- No authentication on the dashboard (binds localhost only). Next: add login
  before any network exposure.
- Future: GeoIP enrichment, alert severity trends over time, email/Telegram
  notifications, and feeding candidates into a Shuffle SOAR playbook with
  analyst approval.

## Project layout

```
app.py                  Flask entry point + JSON API
soc/parsers.py          eve.json + auth.log parsers, MITRE mapping
soc/detector.py         SSH brute-force sliding-window rule
soc/blocker.py          UFW blocker (dry-run by default)
soc/demo_data.py        deterministic demo events
templates/index.html    dashboard page
static/app.js           polling + Chart.js rendering
static/style.css        dark SOC theme
sample_data/            sample eve.json + auth.log
tests/                  pytest suite (21 tests)
screenshots/            dashboard screenshot
```

## Author

**Mohamed Kaif** — SOC Analyst L1 · INE eCIR Certified · Wazuh · Splunk · ELK ·
MITRE ATT&CK · Dubai, UAE
GitHub: <https://github.com/mohamed-kaifs> · LinkedIn: <https://linkedin.com/in/mohamed-kaifs>
