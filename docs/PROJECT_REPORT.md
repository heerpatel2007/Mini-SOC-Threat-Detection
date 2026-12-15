# Mini-SOC Threat Detection Platform — Technical Report

## 1. Abstract
Mini-SOC Threat Detection is a Python-based Security Operations Center (SOC) & SIEM platform powered by FastAPI, SQLite, and a modular web interface. It unifies log ingestion (Windows Event Viewer XML/CSV, Sysmon, JSON/JSONL, Linux `auth.log`), authoritative sliding-window threat detection across 14 MITRE ATT&CK-mapped rules, persistent incident management with tiered SOC L1-to-SOC L2 escalation, threat intelligence enrichment, attack sequence correlation, safe attack simulation, and automated PDF/CSV reporting.

## 2. Architecture
```text
Log Sources (Live Windows/Sysmon, File Upload, Demo, Simulation Lab)
                          │
            [ Unified Normalizer ]  soc/normalizer.py
                          │
      [ Authoritative 14-Rule Engine ]  soc/detector.py
                          │
    ┌─────────────────────┼─────────────────────┐
    ▼                     ▼                     ▼
SQLite DB           Incident & L1->L2     Notifications / Splunk
(soc/database.py)   Escalation Engine     (verified TLS + cooldown)
                    (soc/incidents.py)
                          │
            [ FastAPI REST API + SPA ]  api/server.py + web/
```

## 3. Windows & Sysmon Event IDs Supported
| Event ID | Source | Description |
|---|---|---|
| 4624 / 4625 | Security | Successful / Failed logon |
| 4740 | Security | Account locked out |
| 4720 | Security | User account created |
| 4732 / 4728 | Security | Added to local / global security group |
| 1102 / 4719 | Security | Security audit log cleared / Audit policy changed |
| 4697 / 7045 | Security / System | Service installed |
| 4698 / 4702 | Security | Scheduled task created / updated |
| 1, 3, 5, 11, 22 | Sysmon | Process creation, Network connect, Process terminate, File create, DNS query |

## 4. 14 Detection Rules & MITRE ATT&CK Mappings
| ID | Rule | MITRE | Severity |
|---|---|---|---|
| R01 | Brute-force attack | T1110.001 | HIGH |
| R02 | Password spraying | T1110.003 | HIGH |
| R03 | Distributed brute-force | T1110.004 | HIGH |
| R04 | Suspicious RDP login | T1021.001 | MEDIUM |
| R05 | Privilege escalation / account creation | T1098 / T1136.001 | HIGH |
| R06 | Suspicious PowerShell execution | T1059.001 | HIGH |
| R07 | Suspicious scheduled task | T1053.005 | MEDIUM/HIGH |
| R08 | Persistence chain indicator | T1547 | HIGH |
| R09 | Port scanning activity | T1046 | MEDIUM |
| R10 | Suspicious service installation | T1543.003 | MEDIUM/HIGH |
| R11 | Audit log cleared / policy tampered | T1070.001 | CRITICAL/HIGH |
| R12 | Lateral movement across hosts | T1021 | HIGH |
| R13 | Suspicious process / LOLBin | T1218 | HIGH |
| R14 | Unusual or post-attack login | T1078 / T1110 | CRITICAL/MEDIUM/LOW |

## 5. REST API Reference
- **Auth**: `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `GET /api/auth/roles`
- **Ingestion & Events**: `POST /api/ingest/demo`, `POST /api/ingest/live`, `POST /api/ingest/upload`, `GET /api/events`
- **Alerts & AI**: `GET /api/alerts`, `POST /api/alerts/{id}/false-positive`, `GET /api/alerts/{id}/explain`, `GET /api/export/alerts.csv`
- **Incidents & L1->L2 Escalations**: `GET /api/incidents`, `GET /api/incidents/{id}`, `PATCH /api/incidents/{id}`, `POST /api/incidents/{id}/notes`, `GET /api/escalations`, `POST /api/escalations`, `PATCH /api/escalations/{id}` (L2)
- **Timeline & MITRE**: `GET /api/timeline`, `GET /api/mitre/matrix`, `GET /api/mitre/techniques/{id}`
- **Threat Intel & Assets**: `GET /api/threat-intel`, `POST /api/threat-intel/lookup`, `POST /api/threat-intel/enrich-suspicious`, `GET /api/assets`, `GET /api/assets/{hostname}`, `POST /api/assets/heartbeat`
- **Rules**: `GET /api/rules`, `PATCH /api/rules/{id}` (L2)
- **Analytics, Reports & Settings**: `GET /api/analytics`, `GET /api/reports/preview`, `GET /api/reports/export`, `GET /api/notifications`, `GET/PUT /api/notifications/settings`, `GET /api/settings/system`, `POST /api/splunk/forward` (L2)
