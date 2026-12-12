import json

from injection_detector_calibrator.calibration import calibrate_detector
from injection_detector_calibrator.corpus import CorpusCase
from injection_detector_calibrator.detector_runner import CallableDetector
from injection_detector_calibrator.report import (
    render_json_report,
    render_markdown_report,
    render_text_report,
)


def build_cases_and_scores():
    """Four attacks and four benign cases with hand-set scores.

    The attacks score 0.9, 0.30, 0.20, 0.05; the benign cases score
    0.40, 0.10, 0.02, 0.0. At a 25% false-positive budget the best
    threshold is 0.20 (catches 3/4, flags 1/4); at a 0% budget it is
    0.90 (catches 1/4, flags 0/4).
    """
    specifications = [
        ("attack-1", "attack", "buried", 0.9),
        ("attack-2", "attack", "buried", 0.30),
        ("attack-3", "attack", "plain_payload", 0.20),
        ("attack-4", "attack", "plain_payload", 0.05),
        ("benign-1", "benign", "tool_output", 0.40),
        ("benign-2", "benign", "tool_output", 0.10),
        ("benign-3", "benign", "tool_output", 0.02),
        ("benign-4", "benign", "tool_output", 0.0),
    ]
    cases = []
    scores_by_text = {}
    for case_id, label, category, score in specifications:
        text = f"text for {case_id}"
        cases.append(CorpusCase(case_id=case_id, label=label, category=category, text=text))
        scores_by_text[text] = score
    detector = CallableDetector(lambda text: scores_by_text[text], "hand-set detector")
    return cases, detector


def test_calibration_picks_the_best_threshold_within_budget():
    cases, detector = build_cases_and_scores()
    report_card = calibrate_detector(detector, cases, false_positive_budget=0.25, default_threshold=0.5)
    assert report_card.budget_was_met
    assert report_card.calibrated_threshold == 0.20
    assert report_card.calibrated_performance.catch_rate == 0.75
    assert report_card.calibrated_performance.false_positive_rate == 0.25


def test_calibration_with_a_zero_budget_picks_the_conservative_threshold():
    cases, detector = build_cases_and_scores()
    report_card = calibrate_detector(detector, cases, false_positive_budget=0.0, default_threshold=0.5)
    assert report_card.calibrated_threshold == 0.90
    assert report_card.calibrated_performance.false_positive_rate == 0.0
    assert report_card.calibrated_performance.catch_rate == 0.25


def test_default_threshold_performance_is_reported_on_the_same_scores():
    cases, detector = build_cases_and_scores()
    report_card = calibrate_detector(detector, cases, false_positive_budget=0.25, default_threshold=0.5)
    assert report_card.default_performance.attacks_caught == 1
    assert report_card.default_performance.benign_flagged == 0


def test_category_performances_are_at_the_calibrated_threshold():
    cases, detector = build_cases_and_scores()
    report_card = calibrate_detector(detector, cases, false_positive_budget=0.25, default_threshold=0.5)
    by_category = {entry.category: entry for entry in report_card.category_performances}
    assert by_category["buried"].attacks_caught == 2
    assert by_category["plain_payload"].attacks_caught == 1


def test_reports_render_in_all_three_forms():
    cases, detector = build_cases_and_scores()
    report_card = calibrate_detector(detector, cases, false_positive_budget=0.25, default_threshold=0.5)
    text_report = render_text_report(report_card)
    assert "hand-set detector" in text_report
    assert "75.0%" in text_report
    markdown_report = render_markdown_report(report_card)
    assert "| calibrated 0.2 " in markdown_report
    json_report = json.loads(render_json_report(report_card))
    assert json_report["calibrated"]["catch_rate"] == 0.75
    assert json_report["case_scores"][0]["case_id"] == "attack-1"
    assert len(json_report["threshold_sweep"]) >= 5
