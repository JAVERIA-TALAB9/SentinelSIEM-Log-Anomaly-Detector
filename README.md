# SentinelSIEM-Log-Anomaly-Detector_AlchemistDigitalSolution

SentinelSIEM is a local SOC monitoring lab. It ingests SSH and web server logs, detects six attack patterns, maps each detection to MITRE ATT&CK, and gives analysts a dashboard for triage and firewall command review.

## Features

- Log ingestion by file upload (.log, .txt, .csv, 10 MB max) and by API key–protected `POST /api/logs/ingest`
- Parsers for Linux SSH auth logs and Apache/Nginx combined access logs; malformed lines are skipped and counted
- Six detection rules with sliding-window thresholds and one alert per detection window
- Attack simulator that generates clearly labeled SIMULATED events, with a dashboard button to run it
- Alert triage: status workflow (Open, Investigating, Mitigated, False Positive) and investigation notes
- Firewall command generator (UFW and iptables) for High and Critical alerts, shown for manual review only
- IP blocklist managed in SQLite
- JSON and CSV export of alerts and the blocklist, with severity and date filters

## Technology stack

Python FastAPI, SQLite (stdlib `sqlite3`), HTML with Tailwind CSS, Chart.js, Lucide icons, and REST polling every 5 seconds.

## Architecture

```
 logs (upload / API / simulator)
            │
            ▼
   parse_line()  ──►  logs table (SQLite)
                              │
                              ▼
                     run_detection()  ──►  alerts table (deduplicated by rule, IP, window)
                                                │
                     FastAPI REST  ◄────────────┤
                        │                       ▼
              dashboard (polls API)     blocklist · exports · firewall commands
```

## Installation

Requires Python 3.10 or newer.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env               # then set SENTINEL_API_KEY to a long random value
cd backend
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000, click **Run Attack Simulation**, and watch the alerts appear.

## Environment configuration

| Variable | Required | Purpose |
|---|---|---|
| `SENTINEL_API_KEY` | Yes, for ingestion | Value required in the `X-API-Key` header for `POST /api/logs/ingest` |
| `SENTINEL_DB` | No | SQLite file path (default `backend/sentinel.db`) |

## API

| Method | Path | Notes |
|---|---|---|
| POST | `/api/logs/ingest` | Requires `X-API-Key`. Body: `{"lines": [...], "simulated": false}` |
| POST | `/api/logs/upload` | Multipart file upload |
| GET | `/api/logs` | `page`, `size`, `ip`, `event_type`, `q` |
| GET | `/api/alerts` | `severity`, `status`, `limit` |
| GET | `/api/alerts/{id}` | Includes evidence, MITRE mapping, and firewall commands |
| PATCH | `/api/alerts/{id}` | Body: `{"status": "...", "notes": "..."}` |
| GET | `/api/metrics` | Totals, 24-hour timeline, distribution, top IPs |
| GET | `/api/blocklist` | List entries |
| POST | `/api/blocklist` | Body: `{"ip", "reason", "category", "severity"}` |
| DELETE | `/api/blocklist/{id}` | Remove entry |
| GET | `/api/reports/export` | `dataset=alerts|blocklist`, `format=json|csv`, `severity`, `start`, `end` |
| POST | `/api/simulation/run` | Body: `{"mode": "normal|attack|mixed"}` |

## Detection rules

| Rule | Threshold | MITRE ATT&CK | Severity |
|---|---|---|---|
| SSH brute force | 9 or more failed logins from one IP within 60 s | T1110 Brute Force | High |
| Password spraying | 5 or more distinct usernames failed from one IP within 300 s | T1110.003 Password Spraying | High |
| SQL injection | `UNION SELECT`, `' OR 1=1`, SQL comments in the request path | T1190 Exploit Public-Facing Application | Critical |
| Cross-site scripting | `<script`, `onerror=`, `javascript:` in the request path | T1190 | High |
| Path traversal | `../` sequences or `/etc/passwd` in the request path | T1190 | High |
| Vulnerability scanning | 20 or more 403/404 responses from one IP within 30 s | T1595 Active Scanning | Medium |
| Scanner user agent | Nikto, Gobuster, SQLMap, or Nmap user agent | T1595 Active Scanning | High |

Pattern rules are grouped per IP in 5-minute buckets. Request paths are URL-decoded before matching.

## Attack simulator

```bash
cd simulator
python simulate_attacks.py --mode mixed --key "$SENTINEL_API_KEY"
```

Modes are `normal`, `attack`, and `mixed`. Add `--out synthetic.log` to save the generated lines. The simulator uses only documentation and private IP ranges and posts only to the local API. It never scans external hosts.

## Screenshots

Add screenshots to a `docs/` folder and link them here.

## Not included in this build

This is a core build. The following are planned and not yet implemented: the Log Explorer page with its UI, the Threat Intelligence enrichment (AbuseIPDB or IP-API), the MITRE ATT&CK reference page, a separate incident table with its own page, the reports for detection statistics and attacker IPs, WebSocket push (the dashboard polls instead), and the Settings page.

## Ethical use

SentinelSIEM is for defending systems you own or are authorized to monitor. The simulator produces synthetic logs only. Do not point the detection rules or the simulator at systems or networks you do not have permission to test. Firewall commands are generated for review and must be run by an authorized analyst.
