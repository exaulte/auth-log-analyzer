import os

from analyzer.db import (
    default_db_path,
    export_alerts_csv,
    export_alerts_json,
    get_alerts,
    get_events,
    get_run,
    save_run,
    top_attacking_ips,
)
from analyzer.detector import detect_threats
from analyzer.parser import parse_log_text


def test_default_db_path_prefers_env_override(monkeypatch):
    monkeypatch.setenv("AUTH_LOG_DB_PATH", "/custom/override.db")
    monkeypatch.setenv("VERCEL", "1")
    assert default_db_path() == "/custom/override.db"


def test_default_db_path_uses_tmp_on_vercel(monkeypatch):
    monkeypatch.delenv("AUTH_LOG_DB_PATH", raising=False)
    monkeypatch.setenv("VERCEL", "1")
    assert default_db_path() == "/tmp/auth_analyzer.db"


def test_default_db_path_uses_local_data_dir(monkeypatch):
    monkeypatch.delenv("AUTH_LOG_DB_PATH", raising=False)
    monkeypatch.delenv("VERCEL", raising=False)
    path = default_db_path()
    expected = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "data",
        "analyzer.db",
    )
    assert path == expected


SAMPLE = """
Mar 15 02:14:07 web-prod-01 sshd[1842]: Failed password for root from 203.0.113.45 port 54321 ssh2
Mar 15 02:14:14 web-prod-01 sshd[1843]: Failed password for root from 203.0.113.45 port 54322 ssh2
Mar 15 02:14:21 web-prod-01 sshd[1844]: Failed password for root from 203.0.113.45 port 54323 ssh2
Mar 15 02:14:28 web-prod-01 sshd[1845]: Failed password for root from 203.0.113.45 port 54324 ssh2
Mar 15 02:14:35 web-prod-01 sshd[1846]: Failed password for root from 203.0.113.45 port 54325 ssh2
Mar 15 02:14:50 web-prod-01 sshd[1847]: Accepted password for root from 203.0.113.45 port 54340 ssh2
""".strip()


def test_save_run_persists_events_and_alerts(db_path):
    events = parse_log_text(SAMPLE)
    alerts = detect_threats(events)
    run_id = save_run("unit-test.log", events, alerts, db_path=db_path)

    run = get_run(run_id, db_path=db_path)
    stored_events = get_events(run_id, db_path=db_path)
    stored_alerts = get_alerts(run_id, db_path=db_path)

    assert run["source_name"] == "unit-test.log"
    assert run["total_events"] == 6
    assert run["failed_logins"] == 5
    assert len(stored_events) == 6
    assert stored_alerts
    assert stored_alerts[0]["severity"] in {"CRITICAL", "HIGH"}
    assert "evidence" in stored_alerts[0]


def test_alert_filter_uses_bound_parameters(db_path):
    events = parse_log_text(SAMPLE)
    alerts = detect_threats(events)
    run_id = save_run("unit-test.log", events, alerts, db_path=db_path)

    critical = get_alerts(run_id, severity="CRITICAL", db_path=db_path)
    searched = get_alerts(run_id, query="203.0.113.45", db_path=db_path)
    missing = get_alerts(run_id, query="no-such-host", db_path=db_path)

    assert critical
    assert all(alert["severity"] == "CRITICAL" for alert in critical)
    assert searched
    assert missing == []


def test_top_attacking_ips_and_exports(db_path):
    events = parse_log_text(SAMPLE)
    alerts = detect_threats(events)
    run_id = save_run("unit-test.log", events, alerts, db_path=db_path)

    top = top_attacking_ips(run_id, db_path=db_path)
    json_body = export_alerts_json(run_id, db_path=db_path)
    csv_body = export_alerts_csv(run_id, db_path=db_path)

    assert top[0]["source_ip"] == "203.0.113.45"
    assert top[0]["failure_count"] == 5
    assert "success_after_brute_force" in json_body
    assert "severity,title" in csv_body.replace(" ", "")
    assert "CRITICAL" in csv_body
