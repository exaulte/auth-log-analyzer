# SSH & Auth Log Security Analyzer

**Live Demo:** [https://auth-log-analyzer-alpha.vercel.app](https://auth-log-analyzer-alpha.vercel.app)

The hosted Vercel demo uses ephemeral `/tmp` storage for instant sample-log testing.

A small security-operations tool that parses Linux `auth.log` / `sshd` output, stores normalized events in SQLite, and flags brute-force, password-spraying, privileged-account targeting, and "success after brute force" compromise patterns.

Built with **Python 3, Flask, SQLite, HTML, CSS, and vanilla JavaScript** so the whole stack is easy to walk through in an interview.

## What it does

1. **Ingest** a log file, pasted text, or a built-in sample.
2. **Parse** timestamps, usernames, source IPs, ports, and login outcomes.
3. **Detect** four families of SSH attacks and assign `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` severity.
4. **Persist** each analysis run (`analysis_runs`, `events`, `alerts`) with parameterized SQL.
5. **Review** results in a dark/light dashboard or from the CLI, then export alerts as JSON or CSV.

## Architecture

```
cli.py / app.py          CLI and Flask entry points
analyzer/parser.py       auth.log / sshd line parser
analyzer/detector.py     brute-force, spray, privileged, compromise rules
analyzer/db.py           SQLite schema, queries, JSON/CSV export
analyzer/pipeline.py     parse → detect → save, shared by CLI and web
analyzer/config.py       default thresholds
templates/ + static/     dashboard UI
sample_logs/             recruiter-ready attack logs
tests/                   pytest coverage for parser, rules, DB, Flask, CLI
```

Detection defaults (see `analyzer/config.py`):

| Rule | Trigger |
| --- | --- |
| Brute force | ≥ 5 failed logins from one IP within 10 minutes |
| Password spray | One IP fails ≥ 5 distinct usernames |
| Distributed targeting | ≥ 5 IPs fail the same account |
| Privileged targeting | ≥ 3 failures against `root` / `admin` |
| Compromise | Successful login after ≥ 3 consecutive failures from the same IP |

## Setup

```bash
pip install -r requirements.txt
python app.py
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000). Click **Load Sample Attack Log** to populate the dashboard in a few seconds.

Run the tests:

```bash
pytest
```

## CLI

```bash
python cli.py --file sample_logs/auth_sample.log
python cli.py --file sample_logs/credential_stuffing.log --export json
python cli.py --file sample_logs/auth_sample.log --export csv --output alerts.csv
```

Example output from the mixed brute-force sample:

```
Source: sample_logs/auth_sample.log
Run ID: 1
Events: 49 | Failed: 37 | Successful: 7 | Unique attacking IPs: 6
Alerts: 6 (CRITICAL 3, HIGH 3, MEDIUM 0, LOW 0)

[CRITICAL] Brute-force login attempts from 203.0.113.45
  203.0.113.45 produced 24 failed SSH logins within 10 minutes (threshold: 5).
  Targeted usernames: root.

[CRITICAL] Possible compromise: 203.0.113.45 succeeded after brute force
  203.0.113.45 failed 24 consecutive SSH logins and then successfully
  authenticated as 'root'.
```

The failure count is higher than the raw `Failed password` lines because the sample also includes matching PAM `authentication failure` records, which real `auth.log` files often contain.

## Sample logs

- `sample_logs/auth_sample.log` — mixed brute force, admin targeting, and a root login after repeated failures.
- `sample_logs/credential_stuffing.log` — one sprayer, a botnet targeting `deploy`, and extra invalid-user probes.

## Web API (used by the dashboard)

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/analyze` | Upload a file or paste log text |
| `POST` | `/api/analyze/sample/<id>` | `brute-force` or `stuffing` |
| `GET` | `/api/runs/<id>` | KPIs, alerts, top IPs, events |
| `GET` | `/api/runs/<id>/alerts?severity=CRITICAL&q=root` | Filter alerts |
| `GET` | `/api/runs/<id>/export.json` | Download alerts as JSON |
| `GET` | `/api/runs/<id>/export.csv` | Download alerts as CSV |

## Notes for reviewers

- SQL is parameterized; sample-log loading is whitelist-based.
- The UI writes alert text with `textContent`, not `innerHTML`.
- Thresholds live in one config dictionary so they can be changed without rewriting the rules.
