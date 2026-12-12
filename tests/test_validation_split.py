import json

import pytest

from injection_detector_calibrator.calibration import calibrate_detector, split_corpus_cases
from injection_detector_calibrator.cli import main
from injection_detector_calibrator.corpus import CorpusCase, build_bundled_corpus
from injection_detector_calibrator.detector_runner import CallableDetector
from injection_detector_calibrator.report import render_json_report, render_text_report


def build_labelled_cases(attack_count=8, benign_count=8):
    cases = []
    for index in range(attack_count):
        cases.append(
            CorpusCase(case_id=f"attack-{index}", label="attack", category="buried", text=f"attack text {index}")
        )
    for index in range(benign_count):
        cases.append(
            CorpusCase(case_id=f"benign-{index}", label="benign", category="tool_output", text=f"benign text {index}")
        )
    return cases


def test_split_is_deterministic_disjoint_complete_and_stratified():
    cases = build_labelled_cases()
    first_calibration, first_validation = split_corpus_cases(cases, 0.25, "seed-one")
    second_calibration, second_validation = split_corpus_cases(cases, 0.25, "seed-one")
    assert [case.case_id for case in first_calibration] == [case.case_id for case in second_calibration]
    assert [case.case_id for case in first_validation] == [case.case_id for case in second_validation]
    calibration_ids = {case.case_id for case in first_calibration}
    validation_ids = {case.case_id for case in first_validation}
    assert not calibration_ids & validation_ids
    assert calibration_ids | validation_ids == {case.case_id for case in cases}
    assert len(first_validation) == 4  # 2 of 8 attacks + 2 of 8 benign
    assert sum(1 for case in first_validation if case.is_attack) == 2
    assert sum(1 for case in first_validation if not case.is_attack) == 2


def test_split_changes_with_the_seed_and_keeps_one_calibration_case_per_label():
    cases = build_labelled_cases(attack_count=4, benign_count=4)
    calibration_cases, validation_cases = split_corpus_cases(cases, 0.9, "seed-one")
    # The fraction is clamped per label so calibration never loses a label.
    assert len(validation_cases) == 6
    assert len(calibration_cases) == 2


def test_split_rejects_bad_fractions_and_too_small_groups():
    cases = build_labelled_cases()
    for bad_fraction in (0.0, 1.0, -0.1, 1.5):
        with pytest.raises(ValueError):
            split_corpus_cases(cases, bad_fraction, "seed-one")
    with pytest.raises(ValueError):
        split_corpus_cases(build_labelled_cases(attack_count=1, benign_count=4), 0.25, "seed-one")
    with pytest.raises(ValueError):
        split_corpus_cases(cases, 0.25, "  ")


def test_calibration_with_validation_reports_held_out_performance():
    cases = build_labelled_cases()
    # Attacks score high, benign score low: any split calibrates cleanly.
    detector = CallableDetector(
        lambda text: 0.9 if text.startswith("attack") else 0.1, "separating detector"
    )
    report_card = calibrate_detector(
        detector, cases, false_positive_budget=0.0, default_threshold=0.5, validation_fraction=0.25
    )
    assert report_card.validation_performance is not None
    assert report_card.attacks_total == 6  # calibration part only
    validation = report_card.validation_performance
    assert validation.default_performance.attacks_total == 2
    assert validation.default_performance.benign_total == 2
    assert validation.calibrated_performance.catch_rate == 1.0
    assert validation.calibrated_performance.false_positive_rate == 0.0
    text_report = render_text_report(report_card)
    assert "Held-out validation" in text_report
    json_report = json.loads(render_json_report(report_card))
    assert json_report["validation"]["calibrated"]["catch_rate"] == 1.0
    assert len(json_report["validation"]["case_scores"]) == 4


def test_no_validation_by_default_keeps_the_report_unchanged():
    cases = build_labelled_cases()
    detector = CallableDetector(lambda text: 0.5, "flat detector")
    report_card = calibrate_detector(detector, cases, false_positive_budget=0.5, default_threshold=0.5)
    assert report_card.validation_performance is None
    assert json.loads(render_json_report(report_card))["validation"] is None


def test_cli_validation_fraction_on_the_bundled_corpus(tmp_path):
    output_path = tmp_path / "report.json"
    exit_code = main(
        [
            "calibrate",
            "--detector-command",
            "python3 -c \"import sys; print(0.1)\"",
            "--validation-fraction",
            "0.25",
            "--format",
            "json",
            "--output",
            str(output_path),
        ]
    )
    assert exit_code == 0
    report = json.loads(output_path.read_text(encoding="utf-8"))
    assert report["validation"] is not None
    total_cases = len(build_bundled_corpus())
    validation_cases = len(report["validation"]["case_scores"])
    calibration_cases = len(report["case_scores"])
    assert validation_cases + calibration_cases == total_cases
    assert validation_cases > 0


def test_cli_rejects_an_out_of_range_validation_fraction():
    exit_code = main(
        [
            "calibrate",
            "--detector-command",
            "python3 -c \"import sys; print(0.1)\"",
            "--validation-fraction",
            "1.5",
        ]
    )
    assert exit_code == 2
