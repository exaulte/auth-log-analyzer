import os

from cli import main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_cli_analyzes_sample_file(tmp_path, capsys):
    db_path = str(tmp_path / "cli.db")
    sample = os.path.join(ROOT, "sample_logs", "auth_sample.log")
    export_path = str(tmp_path / "alerts.json")

    code = main(["--file", sample, "--db", db_path, "--export", "json", "--output", export_path])
    captured = capsys.readouterr()

    assert code == 0
    assert "CRITICAL" in captured.out
    assert "Brute-force" in captured.out or "compromise" in captured.out.lower()
    assert os.path.exists(export_path)


def test_cli_missing_file_returns_error(capsys):
    code = main(["--file", "/tmp/does-not-exist-auth.log", "--no-save"])
    captured = capsys.readouterr()
    assert code == 1
    assert "Could not read" in captured.err
