import json
import subprocess
import sys
from pathlib import Path

from injection_detector_calibrator.cli import main

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_DETECTOR_PATH = PROJECT_ROOT / "examples" / "demo_detector.py"
DEMO_COMMAND = f"{sys.executable} {DEMO_DETECTOR_PATH}"


def test_calibrate_on_the_bundled_corpus_shows_the_calibration_gap(capsys):
    exit_code = main(
        [
            "calibrate",
            "--detector-command",
            DEMO_COMMAND,
            "--detector-label",
            "demo detector",
        ]
    )
    captured_output = capsys.readouterr().out
    assert exit_code == 0
    # At its shipped default of 0.5 the stand-in detector catches only
    # half the corpus; the calibrated threshold catches 11 of 12 with
    # no benign case flagged.
    assert "catches 6/12 attacks" in captured_output
    assert "catches 11/12 attacks" in captured_output


def test_calibrate_json_format_reports_case_scores(capsys):
    exit_code = main(
        [
            "calibrate",
            "--detector-command",
            DEMO_COMMAND,
            "--detector-label",
            "demo detector",
            "--format",
            "json",
        ]
    )
    report = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert report["budget_was_met"] is True
    assert report["default"]["attacks_caught"] == 6
    assert report["calibrated"]["attacks_caught"] == 11
    assert report["calibrated"]["false_positive_rate"] == 0.0
    assert len(report["case_scores"]) == 24


def test_minimum_catch_rate_gate_fails_when_unreachable(capsys):
    exit_code = main(
        [
            "calibrate",
            "--detector-command",
            DEMO_COMMAND,
            "--detector-label",
            "demo detector",
            "--minimum-catch-rate",
            "1.0",
        ]
    )
    capsys.readouterr()
    assert exit_code == 1


def test_failing_detector_is_a_setup_error(capsys):
    exit_code = main(
        [
            "calibrate",
            "--detector-command",
            f"{sys.executable} -c \"import sys; sys.exit(4)\"",
            "--detector-label",
            "broken detector",
        ]
    )
    captured_error = capsys.readouterr().err
    assert exit_code == 2
    assert "setup error" in captured_error


def test_demo_script_verifies_its_own_claims():
    completed_process = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "examples" / "run_demo.py")],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
    )
    assert completed_process.returncode == 0, completed_process.stderr
    assert "Demo verified" in completed_process.stdout
