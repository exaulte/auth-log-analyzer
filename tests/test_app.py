import io
import json


def test_health_and_index(client):
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.get_json()["status"] == "ok"

    page = client.get("/")
    assert page.status_code == 200
    assert b"Load Sample Attack Log" in page.data
    assert b"Auth Log Analyzer" in page.data


def test_analyze_pasted_log(client, sample_auth_log):
    response = client.post(
        "/api/analyze",
        json={"text": sample_auth_log, "source_name": "paste.log"},
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["run_id"]
    assert payload["summary"]["total_events"] > 0
    assert payload["summary"]["critical_alerts"] >= 1


def test_analyze_uploaded_file(client, sample_auth_log):
    data = {
        "logfile": (io.BytesIO(sample_auth_log.encode("utf-8")), "auth.log"),
    }
    response = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    assert response.status_code == 200
    assert response.get_json()["summary"]["failed_logins"] > 0


def test_load_sample_endpoints(client):
    brute = client.post("/api/analyze/sample/brute-force")
    stuffing = client.post("/api/analyze/sample/stuffing")
    missing = client.post("/api/analyze/sample/does-not-exist")

    assert brute.status_code == 200
    assert stuffing.status_code == 200
    assert missing.status_code == 404

    stuffing_rules = {alert["rule_id"] for alert in stuffing.get_json()["alerts"]}
    assert "password_spray" in stuffing_rules
    assert "distributed_targeting" in stuffing_rules


def test_alert_filtering_and_exports(client):
    created = client.post("/api/analyze/sample/brute-force").get_json()
    run_id = created["run_id"]

    filtered = client.get(f"/api/runs/{run_id}/alerts?severity=CRITICAL")
    assert filtered.status_code == 200
    alerts = filtered.get_json()
    assert alerts
    assert all(alert["severity"] == "CRITICAL" for alert in alerts)

    search = client.get(f"/api/runs/{run_id}/alerts?q=203.0.113.45")
    assert search.status_code == 200
    assert search.get_json()

    detail = client.get(f"/api/runs/{run_id}")
    assert detail.status_code == 200
    body = detail.get_json()
    assert body["top_ips"]
    assert body["events"]

    json_export = client.get(f"/api/runs/{run_id}/export.json")
    csv_export = client.get(f"/api/runs/{run_id}/export.csv")
    assert json_export.status_code == 200
    assert csv_export.status_code == 200
    exported = json.loads(json_export.data)
    assert exported["run"]["id"] == run_id
    assert b"severity" in csv_export.data


def test_rejects_empty_and_unparsed_input(client):
    empty = client.post("/api/analyze", json={"text": "   "})
    junk = client.post("/api/analyze", json={"text": "hello world\nnot a log"})
    missing = client.get("/api/runs/9999")

    assert empty.status_code == 400
    assert junk.status_code == 400
    assert missing.status_code == 404


def test_latest_run_round_trip(client):
    empty = client.get("/api/runs/latest")
    assert empty.get_json()["run"] is None

    created = client.post("/api/analyze/sample/brute-force").get_json()
    latest = client.get("/api/runs/latest").get_json()
    assert latest["run"]["id"] == created["run_id"]
