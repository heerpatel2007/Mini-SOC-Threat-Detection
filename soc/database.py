"""SQLite persistence layer for Mini-SOC Threat Detection Platform.

Designed with standard SQL and explicit connection helpers so the schema can be
migrated to PostgreSQL later without changing caller business logic.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

from soc.config import settings

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('SOC_L1', 'SOC_L2')),
    password_hash TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_hash TEXT UNIQUE NOT NULL,
    time TEXT NOT NULL,
    ts_epoch REAL NOT NULL,
    event_id INTEGER NOT NULL,
    channel TEXT NOT NULL DEFAULT 'Security',
    account TEXT NOT NULL DEFAULT '-',
    source_ip TEXT NOT NULL DEFAULT '-',
    dest_ip TEXT NOT NULL DEFAULT '-',
    dest_port INTEGER NOT NULL DEFAULT 0,
    logon_type INTEGER NOT NULL DEFAULT 0,
    host TEXT NOT NULL DEFAULT '-',
    process_name TEXT NOT NULL DEFAULT '',
    command_line TEXT NOT NULL DEFAULT '',
    parent_process TEXT NOT NULL DEFAULT '',
    service_name TEXT NOT NULL DEFAULT '',
    task_name TEXT NOT NULL DEFAULT '',
    target_group TEXT NOT NULL DEFAULT '',
    target_sid TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    sub_status TEXT NOT NULL DEFAULT '',
    dns_query TEXT NOT NULL DEFAULT '',
    target_filename TEXT NOT NULL DEFAULT '',
    raw_json TEXT NOT NULL DEFAULT '{}',
    source_type TEXT NOT NULL DEFAULT 'upload',
    is_simulated INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_epoch);
CREATE INDEX IF NOT EXISTS idx_events_eid ON events(event_id);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_acct ON events(account);
CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
CREATE INDEX IF NOT EXISTS idx_events_sim ON events(is_simulated);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_code TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    status TEXT NOT NULL CHECK (status IN ('New', 'Investigating', 'Resolved', 'False Positive')) DEFAULT 'New',
    assigned_to TEXT NOT NULL DEFAULT 'Unassigned',
    source_ips_json TEXT NOT NULL DEFAULT '[]',
    affected_accounts_json TEXT NOT NULL DEFAULT '[]',
    affected_hosts_json TEXT NOT NULL DEFAULT '[]',
    alert_count INTEGER NOT NULL DEFAULT 0,
    event_count INTEGER NOT NULL DEFAULT 0,
    escalated_to_l2 INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT,
    is_simulated INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_sev ON incidents(severity);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_fingerprint TEXT UNIQUE NOT NULL,
    time TEXT NOT NULL,
    ts_epoch REAL NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    mitre_tactic TEXT NOT NULL DEFAULT '',
    mitre_technique TEXT NOT NULL DEFAULT '',
    source_ip TEXT NOT NULL DEFAULT '-',
    account TEXT NOT NULL DEFAULT '-',
    host TEXT NOT NULL DEFAULT '-',
    message TEXT NOT NULL,
    explanation TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0.8,
    status TEXT NOT NULL DEFAULT 'New',
    incident_id INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
    is_simulated INTEGER NOT NULL DEFAULT 0,
    false_positive INTEGER NOT NULL DEFAULT 0,
    event_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts_epoch);
CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_inc ON alerts(incident_id);
CREATE INDEX IF NOT EXISTS idx_alerts_sim ON alerts(is_simulated);

CREATE TABLE IF NOT EXISTS incident_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    author TEXT NOT NULL,
    author_role TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    actor TEXT NOT NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS escalations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    escalation_code TEXT UNIQUE NOT NULL,
    target_type TEXT NOT NULL CHECK (target_type IN ('event', 'alert', 'incident')),
    event_id INTEGER REFERENCES events(id) ON DELETE SET NULL,
    alert_id INTEGER REFERENCES alerts(id) ON DELETE SET NULL,
    incident_id INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    summary TEXT NOT NULL,
    reason TEXT NOT NULL,
    l1_analyst TEXT NOT NULL,
    l2_assignee TEXT NOT NULL DEFAULT 'SOC L2 Queue',
    status TEXT NOT NULL CHECK (status IN ('Pending Review', 'Acknowledged', 'Investigating', 'Resolved', 'Returned to L1')) DEFAULT 'Pending Review',
    l2_notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_escalations_status ON escalations(status);

CREATE TABLE IF NOT EXISTS detection_rules (
    rule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
    mitre_tactic TEXT NOT NULL,
    mitre_technique TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    threshold INTEGER NOT NULL DEFAULT 1,
    window_sec INTEGER NOT NULL DEFAULT 300,
    hits INTEGER NOT NULL DEFAULT 0,
    false_positives INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    hostname TEXT PRIMARY KEY,
    ip_address TEXT NOT NULL DEFAULT '-',
    os_name TEXT NOT NULL DEFAULT 'Windows',
    device_info_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'Observed',
    last_heartbeat TEXT,
    last_activity TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    total_alerts INTEGER NOT NULL DEFAULT 0,
    total_incidents INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threat_intel_cache (
    ip_address TEXT PRIMARY KEY,
    vt_malicious INTEGER,
    vt_suspicious INTEGER,
    vt_harmless INTEGER,
    vt_undetected INTEGER,
    vt_reputation INTEGER,
    vt_raw_json TEXT NOT NULL DEFAULT '{}',
    country TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    city TEXT NOT NULL DEFAULT '',
    isp TEXT NOT NULL DEFAULT '',
    asn TEXT NOT NULL DEFAULT '',
    network TEXT NOT NULL DEFAULT '',
    geo_raw_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notification_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    dedup_key TEXT NOT NULL,
    status TEXT NOT NULL,
    error_message TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS simulation_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scenario_id TEXT NOT NULL,
    scenario_name TEXT NOT NULL,
    events_generated INTEGER NOT NULL,
    alerts_triggered INTEGER NOT NULL,
    detected INTEGER NOT NULL,
    max_severity TEXT NOT NULL DEFAULT 'NONE',
    detection_ms REAL NOT NULL DEFAULT 0.0,
    triggered_rules_json TEXT NOT NULL DEFAULT '[]',
    summary TEXT NOT NULL,
    run_by TEXT NOT NULL DEFAULT 'analyst',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Create a configured SQLite connection with row_factory=sqlite3.Row."""
    target = Path(db_path) if db_path else settings.db_path
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), check_same_thread=False, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


@contextmanager
def db_session(db_path: Optional[Path] = None) -> Iterator[sqlite3.Connection]:
    """Context manager yielding a SQLite connection with automatic commit/rollback."""
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Optional[Path] = None) -> None:
    """Initialize all database tables and indexes idempotently."""
    with db_session(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
