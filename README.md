# Mini SOC Monitoring & Threat Detection System
Python | Splunk | Windows Event Logs

Monitors system logs, detects suspicious logins and brute-force attacks, generates security alerts and displays everything on a dashboard.

## Project structure
```
Mini-SOC/
├── app.py                   START HERE: opens the web dashboard in your browser
├── main.py                  command-line version (prints alerts in the terminal)
├── requirements.txt
├── soc/                     core package
│   ├── generate_logs.py     simulated Windows logs (demo)
│   ├── collect_windows.py   real Windows Security log collector
│   ├── detector.py          detection rules + alert generation
│   ├── dashboard.py         HTML dashboard builder
│   └── send_to_splunk.py    Splunk HEC forwarder
├── web/index.html           upload-a-log-file analyser (open in browser)
├── sample_logs/             ready-to-upload test files (XML, JSONL, auth.log)
├── splunk/searches.spl      SPL queries for Splunk panels and alerts
├── docs/PROJECT_REPORT.md   abstract, architecture, rules, testing
├── data/  output/           generated events, alerts and dashboard
```

## Quick start (2 commands)
```
cd "path\to\Mini-SOC"
python app.py
```
The dashboard opens in your browser automatically (http://127.0.0.1:8000). Press Ctrl+C in the terminal to stop.

Inside the dashboard:
- **Demo attack data** - simulated brute-force, password-spraying and privilege-escalation attacks.
- **Live Windows logs** - your real Security log (start PowerShell as Administrator). Use `python app.py --live` to start on it, and tick *Auto-refresh* for a live view.
- **Upload a log file** (or drag and drop one anywhere on the page) - Windows Event Viewer XML/CSV, JSON / JSON Lines, Linux auth.log. Try the files in `sample_logs/`.
- Overview with threat-level gauge, timeline, heatmap, alerts, source IP summary, event explorer, CSV export, detection settings and light/dark theme.

Command-line version: `python main.py` (also `--file`, `--live`, `--splunk`, `--open`).
To export real logs for upload: `wevtutil qe Security /f:xml > security.xml` (Administrator).

## Splunk setup
1. Install Splunk Enterprise, then Settings > Data Inputs > HTTP Event Collector > New Token.
2. `set SPLUNK_HEC_URL=https://localhost:8088` and `set SPLUNK_HEC_TOKEN=<token>`, then run with `--splunk`.
3. Use the queries in `splunk/searches.spl` as dashboard panels; save the brute-force and spraying queries as scheduled alerts.

Full details of the design and detection rules: `docs/PROJECT_REPORT.md`.
