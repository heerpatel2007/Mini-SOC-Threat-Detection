# Mini SOC Monitoring & Threat Detection System

## 1. Abstract
A Security Operations Centre (SOC) watches system logs to spot attacks early. This project is a small SOC that collects Windows Event Logs, detects suspicious logins and brute-force attacks, raises severity-rated alerts, and shows everything on a dashboard. It also integrates with Splunk and includes a browser tool where any log file can be uploaded and analysed.

## 2. Objectives
- Monitor system logs.  - Detect suspicious login attempts.  - Identify brute-force attacks.  - Generate security alerts.  - Display everything in a dashboard.

## 3. Technology
Python 3 (standard library), Windows Event Logs (`wevtutil`), Splunk Enterprise (HTTP Event Collector + SPL), HTML/CSS/JavaScript (upload analyser).

## 4. Architecture
```
 Windows Event Log / log file / simulator
              |
        [ Collector ]  soc/collect_windows.py, soc/generate_logs.py
              |   normalised events (JSON Lines)
        [ Detection engine ]  soc/detector.py  -> alerts.json / alerts.csv
              |                         |
   [ Dashboard ] soc/dashboard.py   [ Splunk ] soc/send_to_splunk.py + splunk/searches.spl
   output/dashboard.html            web/index.html = upload-and-analyse tool
```

## 5. Windows event IDs used
| ID | Meaning |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4740 | Account locked out |
| 4720 | User account created |
| 4732 | Member added to a security-enabled local group |

## 6. Detection rules
| Rule | Logic | Severity | MITRE ATT&CK |
|---|---|---|---|
| Brute force | 5+ failed logins, same IP and account, 5 min | High | T1110.001 |
| Password spraying | 4+ different accounts from one IP, 10 min | High | T1110.003 |
| Login after brute force | Success within 10 min of a brute-force burst | Critical | T1078 |
| Account lockout | Event 4740 | Medium | T1110 |
| New user / admin group add | Events 4720 / 4732 | High | T1136.001 / T1098 |
| Off-hours login | Successful logon before 05:00 | Low | T1078 |

## 7. Modules
- `soc/generate_logs.py` - simulated normal and attack traffic for testing.
- `soc/collect_windows.py` - reads the real Security log.
- `soc/detector.py` - sliding-window detection rules, writes alerts.
- `soc/dashboard.py` - generates the HTML dashboard.
- `soc/send_to_splunk.py` - forwards data to Splunk HEC.
- `app.py` - local web server that opens the dashboard.
- `web/index.html` - dashboard UI: threat gauge, timeline, heatmap, alerts, upload-a-log-file analysis (Windows XML/CSV, JSON, auth.log), live Windows logs, CSV export.

## 8. Testing
Using the simulator and `sample_logs/`, the system detects: a brute-force attack on `administrator`, the compromise that followed, an account lockout, a password-spraying run, creation of a new admin user, and a 3 AM login.

## 9. Future scope
Email/SMS alerting, automatic IP blocking, GeoIP lookup, machine-learning anomaly detection, more log sources (firewall, web server).
