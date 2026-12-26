"""SQLite persistence for analysis runs, events, and alerts.

Every query uses bound parameters. The schema is intentionally small so
it can be sketched during an interview: one run has many events and many
alerts.
"""

from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS analysis_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    total_events INTEGER NOT NULL DEFAULT 0,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    successful_logins INTEGER NOT NULL DEFAULT 0,
    unique_attacking_ips INTEGER NOT NULL DEFAULT 0,
    critical_alerts INTEGER NOT NULL DEFAULT 0,
    high_alerts INTEGER NOT NULL DEFAULT 0,
    medium_alerts INTEGER NOT NULL DEFAULT 0,
    low_alerts INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    timestamp TEXT,
    hostname TEXT,
    process TEXT,
    pid INTEGER,
    event_type TEXT,
    username TEXT,
    source_ip TEXT,
    port INTEGER,
    success INTEGER NOT NULL DEFAULT 0,
    is_failure INTEGER NOT NULL DEFAULT 0,
    is_invalid_user INTEGER NOT NULL DEFAULT 0,
    is_privileged INTEGER NOT NULL DEFAULT 0,
    raw_line TEXT,
    FOREIGN KEY (run_id) REFERENCES analysis_runs(id)
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    explanation TEXT NOT NULL,
    source_ip TEXT,
    username TEXT,
    event_count INTEGER,
    first_seen TEXT,
    last_seen TEXT,
    evidence_json TEXT,
    FOREIGN KEY (run_id) REFERENCES analysis_runs(id)
);

CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_run ON alerts(run_id);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
"""


def default_db_path() -> str:
    override = os.environ.get("AUTH_LOG_DB_PATH")
    if override:
        return override
    # Vercel mounts the app at a read-only /var/task, so SQLite must live in /tmp.
    if os.environ.get("VERCEL"):
        return "/tmp/auth_analyzer.db"
    data_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")
    os.makedirs(data_dir, exist_ok=True)
    return os.path.join(data_dir, "analyzer.db")


def connect(db_path: str | None = None) -> sqlite3.Connection:
    path = db_path or default_db_path()
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: str | None = None) -> None:
    with connect(db_path) as conn:
        conn.executescript(SCHEMA)


def _row_to_dict(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    return dict(row)


def save_run(
    source_name: str,
    events: list[dict],
    alerts: list[dict],
    db_path: str | None = None,
) -> int:
    """Insert a full analysis run and return its id."""
    init_db(db_path)
    failed = sum(1 for event in events if event.get("is_failure"))
    successful = sum(1 for event in events if event.get("success"))
    attacking_ips = {
        event["source_ip"]
        for event in events
        if event.get("is_failure") and event.get("source_ip")
    }
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for alert in alerts:
        severity_counts[alert["severity"]] = severity_counts.get(alert["severity"], 0) + 1

    created_at = datetime.now(timezone.utc).isoformat(sep=" ", timespec="seconds")

    with connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO analysis_runs (
                source_name, created_at, total_events, failed_logins,
                successful_logins, unique_attacking_ips, critical_alerts,
                high_alerts, medium_alerts, low_alerts
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                source_name,
                created_at,
                len(events),
                failed,
                successful,
                len(attacking_ips),
                severity_counts["CRITICAL"],
                severity_counts["HIGH"],
                severity_counts["MEDIUM"],
                severity_counts["LOW"],
            ),
        )
        run_id = cursor.lastrowid

        conn.executemany(
            """
            INSERT INTO events (
                run_id, timestamp, hostname, process, pid, event_type,
                username, source_ip, port, success, is_failure,
                is_invalid_user, is_privileged, raw_line
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    run_id,
                    event.get("timestamp"),
                    event.get("hostname"),
                    event.get("process"),
                    event.get("pid"),
                    event.get("event_type"),
                    event.get("username"),
                    event.get("source_ip"),
                    event.get("port"),
                    1 if event.get("success") else 0,
                    1 if event.get("is_failure") else 0,
                    1 if event.get("is_invalid_user") else 0,
                    1 if event.get("is_privileged") else 0,
                    event.get("raw_line"),
                )
                for event in events
            ],
        )

        conn.executemany(
            """
            INSERT INTO alerts (
                run_id, rule_id, severity, title, explanation, source_ip,
                username, event_count, first_seen, last_seen, evidence_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    run_id,
                    alert["rule_id"],
                    alert["severity"],
                    alert["title"],
                    alert["explanation"],
                    alert.get("source_ip"),
                    alert.get("username"),
                    alert.get("event_count"),
                    alert.get("first_seen"),
                    alert.get("last_seen"),
                    json.dumps(alert.get("evidence") or {}),
                )
                for alert in alerts
            ],
        )
        conn.commit()
        return run_id


def get_run(run_id: int, db_path: str | None = None) -> dict | None:
    init_db(db_path)
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM analysis_runs WHERE id = ?", (run_id,)
        ).fetchone()
        return _row_to_dict(row)


def get_latest_run(db_path: str | None = None) -> dict | None:
    init_db(db_path)
    with connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM analysis_runs ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return _row_to_dict(row)


def list_runs(limit: int = 20, db_path: str | None = None) -> list[dict]:
    init_db(db_path)
    with connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM analysis_runs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(row) for row in rows]


def get_alerts(
    run_id: int,
    severity: str | None = None,
    query: str | None = None,
    db_path: str | None = None,
) -> list[dict]:
    init_db(db_path)
    sql = "SELECT * FROM alerts WHERE run_id = ?"
    params: list = [run_id]

    if severity:
        sql += " AND severity = ?"
        params.append(severity.upper())
    if query:
        sql += " AND (title LIKE ? OR explanation LIKE ? OR source_ip LIKE ? OR username LIKE ?)"
        like = f"%{query}%"
        params.extend([like, like, like, like])

    sql += """
        ORDER BY CASE severity
            WHEN 'CRITICAL' THEN 0
            WHEN 'HIGH' THEN 1
            WHEN 'MEDIUM' THEN 2
            ELSE 3
        END, id ASC
    """

    with connect(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
        alerts = []
        for row in rows:
            item = dict(row)
            item["evidence"] = json.loads(item.pop("evidence_json") or "{}")
            alerts.append(item)
        return alerts


def get_events(
    run_id: int,
    limit: int = 200,
    db_path: str | None = None,
) -> list[dict]:
    init_db(db_path)
    with connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT * FROM events
            WHERE run_id = ?
            ORDER BY timestamp ASC, id ASC
            LIMIT ?
            """,
            (run_id, limit),
        ).fetchall()
        return [dict(row) for row in rows]


def top_attacking_ips(run_id: int, limit: int = 10, db_path: str | None = None) -> list[dict]:
    """Count failed logins per source IP for the dashboard breakdown."""
    init_db(db_path)
    with connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT source_ip,
                   COUNT(*) AS failure_count,
                   COUNT(DISTINCT username) AS distinct_users,
                   MIN(timestamp) AS first_seen,
                   MAX(timestamp) AS last_seen
            FROM events
            WHERE run_id = ? AND is_failure = 1 AND source_ip IS NOT NULL AND source_ip != ''
            GROUP BY source_ip
            ORDER BY failure_count DESC, source_ip ASC
            LIMIT ?
            """,
            (run_id, limit),
        ).fetchall()
        return [dict(row) for row in rows]


def export_alerts_json(run_id: int, db_path: str | None = None) -> str:
    run = get_run(run_id, db_path=db_path)
    alerts = get_alerts(run_id, db_path=db_path)
    payload = {"run": run, "alerts": alerts}
    return json.dumps(payload, indent=2)


def export_alerts_csv(run_id: int, db_path: str | None = None) -> str:
    alerts = get_alerts(run_id, db_path=db_path)
    buffer = io.StringIO()
    fieldnames = [
        "id",
        "run_id",
        "rule_id",
        "severity",
        "title",
        "explanation",
        "source_ip",
        "username",
        "event_count",
        "first_seen",
        "last_seen",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for alert in alerts:
        writer.writerow(alert)
    return buffer.getvalue()
