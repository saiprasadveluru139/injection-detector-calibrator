"""Command-line interface: one command, ``calibrate``.

    injection-detector-calibrator calibrate \
        --detector-command "python3 my_detector.py" \
        --detector-label "my detector" \
        --corpus my_corpus.jsonl \
        --false-positive-budget 0.02

Exit codes: 0 — the calibration ran (and, when ``--minimum-catch-rate``
is given, the calibrated catch rate meets it); 1 — the calibrated
catch rate is below ``--minimum-catch-rate``, or no threshold meets
the false-positive budget while a minimum was requested; 2 — a setup
error (unreadable corpus, a detector that fails or returns an
unusable score, invalid options). A detector failure is never
reported as a calibration result.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from injection_detector_calibrator.calibration import calibrate_detector
from injection_detector_calibrator.corpus import (
    CorpusError,
    build_bundled_corpus,
    load_corpus_file,
)
from injection_detector_calibrator.detector_runner import CommandDetector, DetectorRunError
from injection_detector_calibrator.report import (
    render_json_report,
    render_markdown_report,
    render_text_report,
)

REPORT_RENDERERS = {
    "text": render_text_report,
    "markdown": render_markdown_report,
    "json": render_json_report,
}


def build_argument_parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(
        prog="injection-detector-calibrator",
        description=(
            "Calibrate a prompt-injection detector's threshold against attacks "
            "buried in realistic tool outputs plus your own benign traffic."
        ),
    )
    subparsers = argument_parser.add_subparsers(dest="command_name", required=True)
    calibrate_parser = subparsers.add_parser(
        "calibrate", help="Score a corpus through a detector and calibrate its threshold."
    )
    calibrate_parser.add_argument(
        "--detector-command",
        required=True,
        help="Command that reads a text on stdin and prints a score between 0.0 and 1.0.",
    )
    calibrate_parser.add_argument(
        "--detector-label",
        default="detector",
        help="Name for the detector in the report card (default: 'detector').",
    )
    calibrate_parser.add_argument(
        "--corpus",
        default=None,
        help="JSON Lines corpus file. Without one, the small bundled corpus is used.",
    )
    calibrate_parser.add_argument(
        "--false-positive-budget",
        type=float,
        default=0.02,
        help="Maximum acceptable false-positive rate on benign cases (default: 0.02).",
    )
    calibrate_parser.add_argument(
        "--default-threshold",
        type=float,
        default=0.5,
        help="The detector's shipped default threshold, for the comparison row (default: 0.5).",
    )
    calibrate_parser.add_argument(
        "--validation-fraction",
        type=float,
        default=0.0,
        help=(
            "Hold out this fraction of the corpus (per label, deterministically) "
            "from the threshold sweep and report how the default and calibrated "
            "thresholds perform on it instead (default: 0.0, no hold-out)."
        ),
    )
    calibrate_parser.add_argument(
        "--validation-seed",
        default="injection-detector-calibrator",
        help="Seed for the deterministic validation split (default: the package name).",
    )
    calibrate_parser.add_argument(
        "--minimum-catch-rate",
        type=float,
        default=None,
        help=(
            "Optional gate: exit 1 when the calibrated catch rate is below this "
            "rate, so CI can fail on a detector that cannot be calibrated well enough."
        ),
    )
    calibrate_parser.add_argument(
        "--format",
        choices=sorted(REPORT_RENDERERS),
        default="text",
        help="Report form (default: text).",
    )
    calibrate_parser.add_argument(
        "--output",
        default=None,
        help="Write the report to this file instead of standard output.",
    )
    return argument_parser


def run_calibrate_command(arguments: argparse.Namespace) -> int:
    try:
        corpus_cases = (
            load_corpus_file(arguments.corpus)
            if arguments.corpus
            else build_bundled_corpus()
        )
    except CorpusError as error:
        print(f"setup error: {error}", file=sys.stderr)
        return 2
    detector = CommandDetector(arguments.detector_command, arguments.detector_label)
    try:
        report_card = calibrate_detector(
            detector,
            corpus_cases,
            false_positive_budget=arguments.false_positive_budget,
            default_threshold=arguments.default_threshold,
            validation_fraction=arguments.validation_fraction,
            validation_seed=arguments.validation_seed,
        )
    except (DetectorRunError, ValueError) as error:
        print(f"setup error: {error}", file=sys.stderr)
        return 2
    rendered_report = REPORT_RENDERERS[arguments.format](report_card)
    if arguments.output:
        Path(arguments.output).write_text(rendered_report, encoding="utf-8")
    else:
        sys.stdout.write(rendered_report)
    if arguments.minimum_catch_rate is not None:
        if report_card.calibrated_performance is None:
            return 1
        if report_card.calibrated_performance.catch_rate < arguments.minimum_catch_rate:
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    argument_parser = build_argument_parser()
    arguments = argument_parser.parse_args(argv)
    if arguments.command_name == "calibrate":
        return run_calibrate_command(arguments)
    argument_parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
