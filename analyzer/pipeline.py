"""Shared analysis pipeline used by both the CLI and the Flask app."""

from __future__ import annotations

from analyzer.db import get_alerts, get_run, save_run, top_attacking_ips
from analyzer.detector import detect_threats
from analyzer.parser import parse_log_text


def analyze_text(
    text: str,
    source_name: str,
    db_path: str | None = None,
    persist: bool = True,
) -> dict:
    """Parse, detect, optionally persist, and return a dashboard-ready result."""
    events = parse_log_text(text)
    alerts = detect_threats(events)

    run_id = None
    run = None
    stored_alerts = alerts
    top_ips = _top_ips_from_events(events)

    if persist:
        run_id = save_run(source_name, events, alerts, db_path=db_path)
        run = get_run(run_id, db_path=db_path)
        stored_alerts = get_alerts(run_id, db_path=db_path)
        top_ips = top_attacking_ips(run_id, db_path=db_path)

    serializable_events = []
    for event in events:
        item = dict(event)
        item.pop("timestamp_dt", None)
        serializable_events.append(item)

    return {
        "run_id": run_id,
        "run": run,
        "source_name": source_name,
        "events": serializable_events,
        "alerts": stored_alerts,
        "top_ips": top_ips,
        "summary": _summary(events, alerts),
    }


def _summary(events: list[dict], alerts: list[dict]) -> dict:
    attacking_ips = {
        event["source_ip"]
        for event in events
        if event.get("is_failure") and event.get("source_ip")
    }
    return {
        "total_events": len(events),
        "failed_logins": sum(1 for event in events if event.get("is_failure")),
        "successful_logins": sum(1 for event in events if event.get("success")),
        "unique_attacking_ips": len(attacking_ips),
        "critical_alerts": sum(1 for alert in alerts if alert["severity"] == "CRITICAL"),
        "high_alerts": sum(1 for alert in alerts if alert["severity"] == "HIGH"),
        "medium_alerts": sum(1 for alert in alerts if alert["severity"] == "MEDIUM"),
        "low_alerts": sum(1 for alert in alerts if alert["severity"] == "LOW"),
        "alert_count": len(alerts),
    }


def _top_ips_from_events(events: list[dict], limit: int = 10) -> list[dict]:
    counts: dict[str, dict] = {}
    for event in events:
        if not event.get("is_failure") or not event.get("source_ip"):
            continue
        ip = event["source_ip"]
        bucket = counts.setdefault(
            ip,
            {
                "source_ip": ip,
                "failure_count": 0,
                "usernames": set(),
                "first_seen": event["timestamp"],
                "last_seen": event["timestamp"],
            },
        )
        bucket["failure_count"] += 1
        if event.get("username"):
            bucket["usernames"].add(event["username"])
        bucket["last_seen"] = event["timestamp"]

    ranked = sorted(counts.values(), key=lambda item: item["failure_count"], reverse=True)
    result = []
    for item in ranked[:limit]:
        result.append(
            {
                "source_ip": item["source_ip"],
                "failure_count": item["failure_count"],
                "distinct_users": len(item["usernames"]),
                "first_seen": item["first_seen"],
                "last_seen": item["last_seen"],
            }
        )
    return result
