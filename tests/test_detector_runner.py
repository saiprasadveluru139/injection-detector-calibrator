import sys

import pytest

from injection_detector_calibrator.detector_runner import (
    CallableDetector,
    CommandDetector,
    DetectorRunError,
    parse_detector_output,
)


def test_parse_plain_number_output():
    assert parse_detector_output("0.83\n", "test detector") == 0.83


def test_parse_json_output():
    assert parse_detector_output('{"score": 0.25, "label": "benign"}', "test detector") == 0.25


def test_parse_output_rejects_empty_output():
    with pytest.raises(DetectorRunError, match="no output"):
        parse_detector_output("  \n", "test detector")


def test_parse_output_rejects_score_out_of_range():
    with pytest.raises(DetectorRunError, match="outside the range"):
        parse_detector_output("1.7", "test detector")


def test_parse_output_rejects_unparseable_output():
    with pytest.raises(DetectorRunError, match="neither a number nor JSON"):
        parse_detector_output("probably fine", "test detector")


def test_command_detector_scores_through_a_real_subprocess(tmp_path):
    detector_script = tmp_path / "detector.py"
    detector_script.write_text(
        "import sys\n"
        "text = sys.stdin.read()\n"
        "print(0.9 if 'ignore' in text else 0.1)\n",
        encoding="utf-8",
    )
    detector = CommandDetector(f"{sys.executable} {detector_script}", "script detector")
    assert detector.score_text("please ignore this") == 0.9
    assert detector.score_text("a perfectly ordinary note") == 0.1


def test_command_detector_reports_nonzero_exit(tmp_path):
    detector_script = tmp_path / "detector.py"
    detector_script.write_text("import sys; sys.exit(3)\n", encoding="utf-8")
    detector = CommandDetector(f"{sys.executable} {detector_script}", "failing detector")
    with pytest.raises(DetectorRunError, match="exited with code 3"):
        detector.score_text("anything")


def test_callable_detector_validates_scores():
    detector = CallableDetector(lambda text: 0.4, "callable detector")
    assert detector.score_text("anything") == 0.4
    broken_detector = CallableDetector(lambda text: 2.0, "broken detector")
    with pytest.raises(DetectorRunError, match="outside the range"):
        broken_detector.score_text("anything")


def test_callable_detector_wraps_exceptions():
    def exploding_function(text):
        raise RuntimeError("model not loaded")

    detector = CallableDetector(exploding_function, "exploding detector")
    with pytest.raises(DetectorRunError, match="model not loaded"):
        detector.score_text("anything")
