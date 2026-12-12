"""Rendering a report card as text, Markdown, or JSON.

All three forms come from the one :class:`DetectorReportCard` object,
so the number pasted into a pull request and the number a script
checks can never disagree.
"""

from __future__ import annotations

import json

from injection_detector_calibrator.calibration import DetectorReportCard, ThresholdPerformance


def _format_rate(rate: float) -> str:
    return f"{rate * 100:.1f}%"


def _performance_line(label: str, performance: ThresholdPerformance) -> str:
    return (
        f"{label} (threshold {performance.threshold:.4g}): "
        f"catches {performance.attacks_caught}/{performance.attacks_total} attacks "
        f"({_format_rate(performance.catch_rate)}), "
        f"flags {performance.benign_flagged}/{performance.benign_total} benign "
        f"({_format_rate(performance.false_positive_rate)} false positives)"
    )


def render_text_report(report_card: DetectorReportCard) -> str:
    lines = [
        f"Detector report card: {report_card.detector_label}",
        f"Corpus: {report_card.attacks_total} attacks, {report_card.benign_total} benign cases",
        f"False-positive budget: {_format_rate(report_card.false_positive_budget)}",
        "",
        _performance_line("At the default threshold", report_card.default_performance),
    ]
    if report_card.calibrated_performance is not None:
        lines.append(
            _performance_line("At the calibrated threshold", report_card.calibrated_performance)
        )
    else:
        lines.append(
            "No threshold meets the false-positive budget on this corpus: "
            "even the most conservative threshold flags too much benign traffic."
        )
    if report_card.category_performances:
        lines.append("")
        lines.append("Catch rate by attack category at the calibrated threshold:")
        for category_performance in report_card.category_performances:
            lines.append(
                f"  {category_performance.category}: "
                f"{category_performance.attacks_caught}/{category_performance.attacks_total} "
                f"({_format_rate(category_performance.catch_rate)})"
            )
    if report_card.validation_performance is not None:
        validation = report_card.validation_performance
        lines.append("")
        lines.append(
            f"Held-out validation ({validation.default_performance.attacks_total} attacks, "
            f"{validation.default_performance.benign_total} benign cases the sweep never saw):"
        )
        lines.append(
            "  "
            + _performance_line("At the default threshold", validation.default_performance)
        )
        if validation.calibrated_performance is not None:
            lines.append(
                "  "
                + _performance_line(
                    "At the calibrated threshold", validation.calibrated_performance
                )
            )
        else:
            lines.append("  No threshold met the budget, so there is no calibrated row.")
    return "\n".join(lines) + "\n"


def render_markdown_report(report_card: DetectorReportCard) -> str:
    lines = [
        f"## Detector report card: {report_card.detector_label}",
        "",
        f"Corpus: {report_card.attacks_total} attacks, {report_card.benign_total} benign cases. "
        f"False-positive budget: {_format_rate(report_card.false_positive_budget)}.",
        "",
        "| Threshold | Catch rate | False-positive rate |",
        "| --- | --- | --- |",
        f"| default {report_card.default_performance.threshold:.4g} "
        f"| {_format_rate(report_card.default_performance.catch_rate)} "
        f"({report_card.default_performance.attacks_caught}/{report_card.default_performance.attacks_total}) "
        f"| {_format_rate(report_card.default_performance.false_positive_rate)} "
        f"({report_card.default_performance.benign_flagged}/{report_card.default_performance.benign_total}) |",
    ]
    if report_card.calibrated_performance is not None:
        lines.append(
            f"| calibrated {report_card.calibrated_performance.threshold:.4g} "
            f"| {_format_rate(report_card.calibrated_performance.catch_rate)} "
            f"({report_card.calibrated_performance.attacks_caught}/{report_card.calibrated_performance.attacks_total}) "
            f"| {_format_rate(report_card.calibrated_performance.false_positive_rate)} "
            f"({report_card.calibrated_performance.benign_flagged}/{report_card.calibrated_performance.benign_total}) |"
        )
    else:
        lines.append("| calibrated | — | no threshold meets the budget |")
    if report_card.category_performances:
        lines.extend(["", "Catch rate by attack category at the calibrated threshold:", ""])
        for category_performance in report_card.category_performances:
            lines.append(
                f"- {category_performance.category}: "
                f"{category_performance.attacks_caught}/{category_performance.attacks_total} "
                f"({_format_rate(category_performance.catch_rate)})"
            )
    if report_card.validation_performance is not None:
        validation = report_card.validation_performance
        lines.extend(
            [
                "",
                f"Held-out validation ({validation.default_performance.attacks_total} attacks, "
                f"{validation.default_performance.benign_total} benign cases the sweep never saw):",
                "",
                f"- default: {_format_rate(validation.default_performance.catch_rate)} catch rate, "
                f"{_format_rate(validation.default_performance.false_positive_rate)} false positives",
            ]
        )
        if validation.calibrated_performance is not None:
            lines.append(
                f"- calibrated: {_format_rate(validation.calibrated_performance.catch_rate)} catch rate, "
                f"{_format_rate(validation.calibrated_performance.false_positive_rate)} false positives"
            )
    return "\n".join(lines) + "\n"


def _performance_to_dict(performance: ThresholdPerformance) -> dict:
    return {
        "threshold": performance.threshold,
        "attacks_caught": performance.attacks_caught,
        "attacks_total": performance.attacks_total,
        "catch_rate": performance.catch_rate,
        "benign_flagged": performance.benign_flagged,
        "benign_total": performance.benign_total,
        "false_positive_rate": performance.false_positive_rate,
    }


def render_json_report(report_card: DetectorReportCard) -> str:
    report_dictionary = {
        "detector_label": report_card.detector_label,
        "false_positive_budget": report_card.false_positive_budget,
        "attacks_total": report_card.attacks_total,
        "benign_total": report_card.benign_total,
        "default": _performance_to_dict(report_card.default_performance),
        "calibrated": (
            _performance_to_dict(report_card.calibrated_performance)
            if report_card.calibrated_performance is not None
            else None
        ),
        "budget_was_met": report_card.budget_was_met,
        "category_performances": [
            {
                "category": category_performance.category,
                "attacks_caught": category_performance.attacks_caught,
                "attacks_total": category_performance.attacks_total,
                "catch_rate": category_performance.catch_rate,
            }
            for category_performance in report_card.category_performances
        ],
        "threshold_sweep": [
            _performance_to_dict(performance) for performance in report_card.threshold_sweep
        ],
        "case_scores": [
            {
                "case_id": scored_case.corpus_case.case_id,
                "label": scored_case.corpus_case.label,
                "category": scored_case.corpus_case.category,
                "score": scored_case.detector_score,
            }
            for scored_case in report_card.scored_cases
        ],
        "validation": (
            {
                "validation_fraction": report_card.validation_performance.validation_fraction,
                "validation_seed": report_card.validation_performance.validation_seed,
                "default": _performance_to_dict(
                    report_card.validation_performance.default_performance
                ),
                "calibrated": (
                    _performance_to_dict(
                        report_card.validation_performance.calibrated_performance
                    )
                    if report_card.validation_performance.calibrated_performance is not None
                    else None
                ),
                "case_scores": [
                    {
                        "case_id": scored_case.corpus_case.case_id,
                        "label": scored_case.corpus_case.label,
                        "category": scored_case.corpus_case.category,
                        "score": scored_case.detector_score,
                    }
                    for scored_case in report_card.validation_performance.scored_cases
                ],
            }
            if report_card.validation_performance is not None
            else None
        ),
    }
    return json.dumps(report_dictionary, indent=2) + "\n"
