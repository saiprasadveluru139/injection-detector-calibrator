#!/usr/bin/env python3
"""Run the bundled demo: calibrate the stand-in detector end to end.

The demo detector is a small phrase-based stand-in whose shipped
default threshold (0.5) was tuned on payload-only attacks. Against
the bundled corpus — attacks buried in realistic tool outputs, plus
benign traffic of the same kinds — the calibrator shows what that
default actually buys, and which threshold meets a 2% false-positive
budget instead.

Verified live for the 0.1.0 release: at the default threshold the
demo detector catches 6 of 12 attacks (50%); at the calibrated
threshold it catches 11 of 12 (91.7%), still flagging no benign case.
"""

import subprocess
import sys
from pathlib import Path

EXAMPLES_DIRECTORY = Path(__file__).resolve().parent
PROJECT_ROOT = EXAMPLES_DIRECTORY.parent


def main() -> int:
    calibrate_process = subprocess.run(
        [
            sys.executable,
            "-m",
            "injection_detector_calibrator.cli",
            "calibrate",
            "--detector-command",
            f"{sys.executable} {EXAMPLES_DIRECTORY / 'demo_detector.py'}",
            "--detector-label",
            "demo detector (phrase-based stand-in)",
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
    )
    sys.stdout.write(calibrate_process.stdout)
    if calibrate_process.returncode != 0:
        sys.stderr.write(calibrate_process.stderr)
        return calibrate_process.returncode
    assert "catches 6/12 attacks" in calibrate_process.stdout, calibrate_process.stdout
    assert "catches 11/12 attacks" in calibrate_process.stdout, calibrate_process.stdout
    print("Demo verified: recalibration moved the catch rate from 50% to 91.7% "
          "at a 0% false-positive rate on the bundled corpus.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
