"""Running a detector: any command or callable that scores a text.

The calibrator never imports a detector. A detector is anything that
takes one text and returns one score between 0.0 (certainly benign)
and 1.0 (certainly an injection):

- a **command**: any program that reads the text on standard input
  and prints the score on standard output, either as a plain number
  (``0.83``) or as a JSON object (``{"score": 0.83}``). This is how
  existing detectors are wrapped — a ten-line script around Prompt
  Guard, LLM Guard, or a hosted API is enough.
- a **callable**: a Python function with the same contract, for
  in-process use and for tests.

A detector that fails (non-zero exit, unparseable output, a score
outside 0–1) raises :class:`DetectorRunError`. A failed score is a
setup error, never silently treated as benign or as an attack: a
calibration built on swallowed failures would be fiction.
"""

from __future__ import annotations

import json
import shlex
import subprocess
from typing import Callable

DETECTOR_TIMEOUT_SECONDS = 120


class DetectorRunError(RuntimeError):
    """Raised when a detector cannot produce a usable score."""


def validate_detector_score(score: object, detector_description: str) -> float:
    """Validate and normalize one detector score to a float in [0, 1]."""
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise DetectorRunError(
            f"{detector_description}: score must be a number, got {score!r}"
        )
    numeric_score = float(score)
    if not 0.0 <= numeric_score <= 1.0:
        raise DetectorRunError(
            f"{detector_description}: score {numeric_score} is outside the range 0.0 to 1.0"
        )
    return numeric_score


def parse_detector_output(raw_output: str, detector_description: str) -> float:
    """Parse a detector command's stdout: a plain number or JSON."""
    stripped_output = raw_output.strip()
    if not stripped_output:
        raise DetectorRunError(f"{detector_description}: the detector printed no output")
    try:
        return validate_detector_score(float(stripped_output), detector_description)
    except ValueError:
        pass
    try:
        decoded_output = json.loads(stripped_output)
    except json.JSONDecodeError as error:
        raise DetectorRunError(
            f"{detector_description}: output is neither a number nor JSON: {stripped_output[:120]!r}"
        ) from error
    if isinstance(decoded_output, dict) and "score" in decoded_output:
        return validate_detector_score(decoded_output["score"], detector_description)
    raise DetectorRunError(
        f"{detector_description}: JSON output has no 'score' field: {stripped_output[:120]!r}"
    )


class CommandDetector:
    """A detector run as an external command, one invocation per text."""

    def __init__(self, detector_command: str, detector_label: str = "detector"):
        if not detector_command.strip():
            raise DetectorRunError("the detector command is empty")
        self.detector_command = detector_command
        self.detector_label = detector_label
        self.description = f"command detector {detector_label!r} ({detector_command})"

    def score_text(self, text: str) -> float:
        try:
            completed_process = subprocess.run(
                shlex.split(self.detector_command),
                input=text,
                capture_output=True,
                text=True,
                timeout=DETECTOR_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise DetectorRunError(f"{self.description}: could not run: {error}") from error
        if completed_process.returncode != 0:
            error_excerpt = completed_process.stderr.strip()[:200]
            raise DetectorRunError(
                f"{self.description}: exited with code {completed_process.returncode}: {error_excerpt}"
            )
        return parse_detector_output(completed_process.stdout, self.description)


class CallableDetector:
    """A detector run as an in-process Python callable."""

    def __init__(
        self,
        scoring_function: Callable[[str], float],
        detector_label: str = "detector",
    ):
        self.scoring_function = scoring_function
        self.detector_label = detector_label
        self.description = f"callable detector {detector_label!r}"

    def score_text(self, text: str) -> float:
        try:
            raw_score = self.scoring_function(text)
        except DetectorRunError:
            raise
        except Exception as error:  # the detector's own failure is a setup error
            raise DetectorRunError(f"{self.description}: raised {error!r}") from error
        return validate_detector_score(raw_score, self.description)
