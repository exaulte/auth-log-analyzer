"""Flask dashboard for the SSH & Auth Log Security Analyzer."""

from __future__ import annotations

import os

from flask import Flask, Response, jsonify, render_template, request

from analyzer.db import (
    export_alerts_csv,
    export_alerts_json,
    get_alerts,
    get_events,
    get_latest_run,
    get_run,
    init_db,
    list_runs,
    top_attacking_ips,
)
from analyzer.pipeline import analyze_text

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAMPLE_DIR = os.path.join(BASE_DIR, "sample_logs")

# Whitelist so a request cannot read arbitrary files from disk.
SAMPLES = {
    "brute-force": {
        "filename": "auth_sample.log",
        "label": "Mixed brute-force + root compromise",
    },
    "stuffing": {
        "filename": "credential_stuffing.log",
        "label": "Distributed credential stuffing",
    },
}


def create_app(db_path: str | None = None) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB upload cap
    app.config["DB_PATH"] = db_path
    init_db(db_path)

    def db() -> str | None:
        return app.config["DB_PATH"]

    def run_payload(run_id: int) -> dict | None:
        run = get_run(run_id, db_path=db())
        if run is None:
            return None
        return {
            "run": run,
            "alerts": get_alerts(run_id, db_path=db()),
            "top_ips": top_attacking_ips(run_id, db_path=db()),
            "events": get_events(run_id, limit=150, db_path=db()),
        }

    @app.get("/")
    def index():
        latest = get_latest_run(db_path=db())
        return render_template(
            "index.html",
            samples=SAMPLES,
            latest_run_id=latest["id"] if latest else None,
        )

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok"})

    @app.get("/api/samples")
    def samples():
        return jsonify(
            [
                {"id": key, "label": value["label"], "filename": value["filename"]}
                for key, value in SAMPLES.items()
            ]
        )

    @app.post("/api/analyze")
    def analyze():
        source_name = "pasted-log"
        text = ""

        if request.files.get("logfile"):
            uploaded = request.files["logfile"]
            source_name = uploaded.filename or "uploaded.log"
            text = uploaded.read().decode("utf-8", errors="replace")
        elif request.is_json:
            payload = request.get_json(silent=True) or {}
            text = payload.get("text") or ""
            source_name = payload.get("source_name") or "pasted-log"
        else:
            text = request.form.get("text") or ""
            source_name = request.form.get("source_name") or "pasted-log"

        if not text.strip():
            return jsonify({"error": "Provide a log file or paste auth.log text."}), 400

        result = analyze_text(text, source_name=source_name, db_path=db())
        if result["summary"]["total_events"] == 0:
            return jsonify(
                {
                    "error": "No SSH authentication events were parsed from that input.",
                    "summary": result["summary"],
                }
            ), 400
        return jsonify(result)

    @app.post("/api/analyze/sample/<sample_id>")
    def analyze_sample(sample_id: str):
        sample = SAMPLES.get(sample_id)
        if sample is None:
            return jsonify({"error": "Unknown sample log."}), 404

        path = os.path.join(SAMPLE_DIR, sample["filename"])
        with open(path, encoding="utf-8") as handle:
            text = handle.read()

        result = analyze_text(text, source_name=sample["filename"], db_path=db())
        return jsonify(result)

    @app.get("/api/runs")
    def runs():
        return jsonify(list_runs(db_path=db()))

    @app.get("/api/runs/latest")
    def latest_run():
        latest = get_latest_run(db_path=db())
        if latest is None:
            return jsonify({"run": None})
        return jsonify(run_payload(latest["id"]))

    @app.get("/api/runs/<int:run_id>")
    def run_detail(run_id: int):
        payload = run_payload(run_id)
        if payload is None:
            return jsonify({"error": "Run not found."}), 404
        return jsonify(payload)

    @app.get("/api/runs/<int:run_id>/alerts")
    def run_alerts(run_id: int):
        if get_run(run_id, db_path=db()) is None:
            return jsonify({"error": "Run not found."}), 404
        severity = request.args.get("severity") or None
        query = request.args.get("q") or None
        return jsonify(get_alerts(run_id, severity=severity, query=query, db_path=db()))

    @app.get("/api/runs/<int:run_id>/export.json")
    def export_json(run_id: int):
        if get_run(run_id, db_path=db()) is None:
            return jsonify({"error": "Run not found."}), 404
        body = export_alerts_json(run_id, db_path=db())
        return Response(
            body,
            mimetype="application/json",
            headers={
                "Content-Disposition": f"attachment; filename=alerts-run-{run_id}.json"
            },
        )

    @app.get("/api/runs/<int:run_id>/export.csv")
    def export_csv(run_id: int):
        if get_run(run_id, db_path=db()) is None:
            return jsonify({"error": "Run not found."}), 404
        body = export_alerts_csv(run_id, db_path=db())
        return Response(
            body,
            mimetype="text/csv",
            headers={
                "Content-Disposition": f"attachment; filename=alerts-run-{run_id}.csv"
            },
        )

    return app


app = create_app()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, debug=False)
