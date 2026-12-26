from datetime import datetime, timedelta

from analyzer.detector import (
    detect_brute_force,
    detect_compromise,
    detect_credential_stuffing,
    detect_privileged_targeting,
    detect_threats,
)
from analyzer.config import DEFAULT_CONFIG
from analyzer.parser import parse_log_file, parse_log_text
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _event(ts, ip, user, event_type="failed_password"):
    success = event_type.startswith("accepted")
    failure = event_type in {
        "failed_password",
        "failed_publickey",
        "authentication_failure",
        "max_auth_attempts",
    }
    return {
        "timestamp": ts.isoformat(sep=" "),
        "timestamp_dt": ts,
        "hostname": "testhost",
        "process": "sshd",
        "pid": 1,
        "event_type": event_type,
        "username": user,
        "source_ip": ip,
        "port": 40000,
        "success": success,
        "is_failure": failure,
        "is_invalid_user": False,
        "is_privileged": user in {"root", "admin"},
        "raw_line": "",
    }


def test_brute_force_flags_ip_over_threshold():
    start = datetime(2026, 3, 15, 2, 0, 0)
    events = [_event(start + timedelta(minutes=i), "203.0.113.45", "root") for i in range(5)]
    alerts = detect_brute_force(events, DEFAULT_CONFIG)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "brute_force"
    assert alerts[0]["source_ip"] == "203.0.113.45"
    assert alerts[0]["severity"] in {"HIGH", "CRITICAL"}


def test_brute_force_ignores_failures_outside_window():
    start = datetime(2026, 3, 15, 2, 0, 0)
    events = [
        _event(start + timedelta(minutes=i * 15), "203.0.113.45", "root") for i in range(5)
    ]
    alerts = detect_brute_force(events, DEFAULT_CONFIG)
    assert alerts == []


def test_password_spray_many_usernames():
    start = datetime(2026, 3, 16, 4, 0, 0)
    users = ["alice", "bob", "carol", "dave", "erin"]
    events = [
        _event(start + timedelta(seconds=i * 5), "192.0.2.77", user)
        for i, user in enumerate(users)
    ]
    alerts = detect_credential_stuffing(events, DEFAULT_CONFIG)
    spray = [alert for alert in alerts if alert["rule_id"] == "password_spray"]
    assert len(spray) == 1
    assert spray[0]["source_ip"] == "192.0.2.77"


def test_distributed_targeting_many_ips_one_account():
    start = datetime(2026, 3, 16, 4, 20, 0)
    events = [
        _event(start + timedelta(seconds=i * 4), f"203.0.113.{10+i}", "deploy")
        for i in range(5)
    ]
    alerts = detect_credential_stuffing(events, DEFAULT_CONFIG)
    distributed = [alert for alert in alerts if alert["rule_id"] == "distributed_targeting"]
    assert len(distributed) == 1
    assert distributed[0]["username"] == "deploy"
    assert distributed[0]["severity"] == "HIGH"


def test_privileged_targeting_root_and_admin():
    start = datetime(2026, 3, 15, 3, 0, 0)
    events = [_event(start + timedelta(seconds=i * 8), "203.0.113.80", "admin") for i in range(3)]
    alerts = detect_privileged_targeting(events, DEFAULT_CONFIG)
    assert len(alerts) == 1
    assert alerts[0]["username"] == "admin"
    assert alerts[0]["severity"] == "HIGH"


def test_compromise_success_after_consecutive_failures():
    start = datetime(2026, 3, 15, 2, 14, 0)
    events = [_event(start + timedelta(seconds=i * 6), "203.0.113.45", "root") for i in range(4)]
    events.append(
        _event(start + timedelta(seconds=40), "203.0.113.45", "root", "accepted_password")
    )
    alerts = detect_compromise(events, DEFAULT_CONFIG)
    assert len(alerts) == 1
    assert alerts[0]["severity"] == "CRITICAL"
    assert alerts[0]["rule_id"] == "success_after_brute_force"


def test_compromise_requires_failure_streak():
    start = datetime(2026, 3, 15, 2, 14, 0)
    events = [
        _event(start, "198.51.100.10", "alice"),
        _event(start + timedelta(seconds=5), "198.51.100.10", "alice", "accepted_publickey"),
    ]
    assert detect_compromise(events, DEFAULT_CONFIG) == []


def test_sample_bruteforce_log_raises_compromise_alert():
    events = parse_log_file(os.path.join(ROOT, "sample_logs", "auth_sample.log"))
    alerts = detect_threats(events)
    rule_ids = {alert["rule_id"] for alert in alerts}
    assert "brute_force" in rule_ids
    assert "privileged_targeting" in rule_ids
    assert "success_after_brute_force" in rule_ids
    assert any(alert["severity"] == "CRITICAL" for alert in alerts)


def test_sample_stuffing_log_raises_spray_and_distributed_alerts():
    events = parse_log_file(os.path.join(ROOT, "sample_logs", "credential_stuffing.log"))
    alerts = detect_threats(events)
    rule_ids = {alert["rule_id"] for alert in alerts}
    assert "password_spray" in rule_ids
    assert "distributed_targeting" in rule_ids
    assert "privileged_targeting" in rule_ids
