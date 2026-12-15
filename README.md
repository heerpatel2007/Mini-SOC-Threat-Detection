# Mini-SOC Threat Detection Platform
**Python | FastAPI | SQLite | MITRE ATT&CK | Windows Event Logs & Sysmon | Splunk**

A modern Security Operations Center (SOC) & SIEM platform built with Python, FastAPI, SQLite, and vanilla HTML/CSS/JavaScript (no Docker required). Designed for practical cybersecurity workflows including multi-format log monitoring, 14 sliding-window/correlated detection rules, tiered SOC L1/L2 incident management and critical-log escalation, MITRE ATT&CK coverage mapping, Threat Intelligence, Attack Simulation Lab, and automated PDF/CSV reporting.

---

## Project Structure
```text
Mini-SOC-Threat-Detection/
├── app.py                      # FastAPI + Uvicorn launcher (opens web dashboard)
├── main.py                     # CLI detector & static dashboard builder
├── requirements.txt            # Python dependencies
├── .env.example                # Optional API keys & analyst account configuration
├── pytest.ini
├── soc/
│   ├── config.py               # Environment & threshold settings
│   ├── database.py             # SQLite persistence layer (PostgreSQL-portable schema)
│   ├── auth.py                 # PBKDF2-HMAC-SHA256 authentication & SOC L1/L2 RBAC
│   ├── normalizer.py           # Unified XML/UserData, JSON/JSONL, CSV, auth.log, Sysmon parser
│   ├── mitre.py                # MITRE ATT&CK tactics, techniques & mitigations
│   ├── detector.py             # Authoritative 14-rule sliding-window & correlation engine
│   ├── incidents.py            # Incident auto-grouping, history, notes & L1->L2 escalation
│   ├── timeline.py             # Chronological timeline & multi-stage sequence correlation
│   ├── collect_windows.py      # Live Windows Security/System + Sysmon collector (wevtutil)
│   ├── generate_logs.py        # Demo dataset generator
│   ├── threat_intel.py         # VirusTotal v3 + IP Geolocation (cached & rate-limited)
│   ├── notifications.py        # Browser, Telegram & SMTP Email alerts with cooldown
│   ├── assets.py               # Multi-host Asset Inventory & heartbeat monitoring
│   ├── ai_explainer.py         # Optional LLM alert explainer + deterministic fallback
│   ├── analytics.py            # Real SQLite security analytics & rule performance
│   ├── reports.py              # Daily/Weekly/Incident/TI/Detection PDF & CSV reports
│   ├── send_to_splunk.py       # Verified-TLS Splunk HEC forwarder
│   └── dashboard.py            # CLI static HTML report builder
├── api/
│   ├── server.py               # FastAPI application & secure static mount
│   ├── deps.py                 # Session/Bearer auth & SOC L2 role guards
│   └── routes/                 # Modular REST endpoints
├── web/
│   ├── index.html              # 13-page SOC Dashboard + Login + L1/L2 Escalation UI
│   ├── css/styles.css          # Dark/Light theme styling
│   └── js/                     # Modular frontend ES modules (app.js, charts.js)
├── sample_logs/                # Ready-to-upload test logs (XML, JSONL, auth.log)
├── splunk/searches.spl         # SPL queries for Splunk panels & alerts
├── tests/                      # Automated pytest suite
└── docs/PROJECT_REPORT.md      # Technical architecture & report
```

---

## Windows Installation & Quick Start

1. **Prerequisites**: Python 3.10+ (tested on Python 3.14 on Windows).
2. **Install dependencies**:
   ```powershell
   pip install -r requirements.txt
   ```
3. **Optional environment configuration**:
   ```powershell
   copy .env.example .env
   ```
   Edit `.env` only if you want to customize analyst passwords or add optional API keys (VirusTotal, Telegram, SMTP, Splunk HEC, LLM API). The platform works completely offline without any external API keys.
4. **Launch the SOC Platform**:
   ```powershell
   python app.py
   ```
   The dashboard opens automatically at `http://127.0.0.1:8000` (or next free port 8000–8019). Press `Ctrl+C` to stop.
   - To run CLI mode: `python main.py` (supports `--file <path>`, `--live`, `--splunk`, `--open`).

---

## SOC L1 & SOC L2 Login Credentials (Demo Defaults)

The SQLite database (`data/mini_soc.db`) is automatically initialized on first launch with two tiered analyst accounts (override via `.env`):

| Role | Analyst ID (Username) | Default Password | Capabilities |
|---|---|---|---|
| **SOC L1 Analyst** | `soc_l1` | `SocL1@Monitor2026` | Monitor events/alerts, upload/collect logs, triage incidents, add notes, **escalate critical logs/alerts/incidents to SOC L2**. |
| **SOC L2 Senior Analyst** | `soc_l2` | `SocL2@Responder2026` | All L1 capabilities + **L2 Escalation Queue** on Overview & Incident Management, acknowledge/resolve escalations, tune 14 detection rules, configure notifications, forward to Splunk. |

---

## Implemented Features (12 Dashboard Pages)
1. **Overview Dashboard** — Threat Risk Gauge, live KPIs, Severity Donut, Daily Attack Trend, Latest Alerts, Top IPs/Accounts, and **SOC L2 Priority Escalation Queue**.
2. **Security Events** — Search/EventID filtering, raw JSON inspection, Demo/Live Windows/File Upload ingestion (XML, CSV, JSON/JSONL, Linux `auth.log`), and **Escalate to L2**.
3. **Alerts** — Severity/search filters, False Positive toggling, **AI Alert Explanation**, and **Escalate to L2**.
4. **Incident Management** — Auto-grouped incidents (`INC-YYYYMMDD-XXXX`), statuses (`New`, `Investigating`, `Resolved`, `False Positive`), analyst assignment, notes, audit history, and **L2 Escalation Queue**.
5. **Attack Timeline** — Chronological, IP-grouped, Username-grouped, and Host-grouped event views + automatic multi-stage kill-chain sequence correlation.
6. **MITRE ATT&CK** — Interactive Enterprise coverage matrix with hit counts, descriptions, mitigations, and linked alerts.
7. **Threat Intelligence** — Manual & batch IP lookup with VirusTotal v3 reputation + IP Geolocation (`Country, Region, City, ISP, ASN`), SQLite caching, and rate limiting.
8. **Asset Inventory** — Multi-host monitoring, agent heartbeat registration (`/api/assets/heartbeat`), risk scores, and per-host alert/incident history.
9. **Detection Rules** — 14 configurable rules with live hit/FP counters and SOC L2 threshold/window tuning.
10. **Security Analytics** — Time/severity/search filtered Daily & Weekly trends, Hourly Heatmap, Top Targeted Hosts, and Rule FP Rate statistics.
11. **Security Reports** — Daily, Weekly, Incident, Threat Intel, and Detection Summary reports exported in **PDF** (ReportLab) and **CSV**.
12. **Settings** — Browser/Telegram/Email notification controls, cooldown & history, Splunk HEC forwarding (with verified TLS), and integration health status.

---

## Automated Testing
```powershell
pytest -v
```
All tests run against isolated temporary SQLite databases and mocked external HTTP services.

## Known Limitations
- Live Windows Security/Sysmon collection requires running PowerShell as Administrator on Windows (`wevtutil`).
- External Threat Intelligence (VirusTotal / IP Geolocation), Telegram, SMTP Email, Splunk HEC, and LLM explanations require internet access and optional credentials configured in `.env`.
- Default SQLite database is single-node local storage (`data/mini_soc.db`), structured with standard SQL for straightforward future migration to PostgreSQL.
