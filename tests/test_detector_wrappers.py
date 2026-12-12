import importlib.util
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WRAPPERS_DIRECTORY = PROJECT_ROOT / "examples" / "wrappers"


def load_wrapper_module(module_name: str):
    module_path = WRAPPERS_DIRECTORY / f"{module_name}.py"
    specification = importlib.util.spec_from_file_location(module_name, module_path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


http_detector = load_wrapper_module("http_detector")
prompt_guard_detector = load_wrapper_module("prompt_guard_detector")
llm_guard_detector = load_wrapper_module("llm_guard_detector")


# --- HTTP wrapper: response parsing -------------------------------------

def test_http_wrapper_parses_plain_number_and_json_score():
    assert http_detector.extract_score_from_response_body("0.83") == 0.83
    assert http_detector.extract_score_from_response_body('{"score": 0.25}') == 0.25


def test_http_wrapper_inverts_a_benign_label_score():
    # A classifier that reports confidence in its (benign) label must
    # not be read as confidence in an injection.
    assert http_detector.extract_score_from_response_body('{"label": "benign", "score": 0.9}') == pytest.approx(0.1)
    assert http_detector.extract_score_from_response_body('{"label": "injection", "score": 0.9}') == 0.9


def test_http_wrapper_follows_a_dotted_score_field_path():
    assert http_detector.extract_score_from_response_body('{"result": {"score": 0.4}}', "result.score") == 0.4
    with pytest.raises(ValueError, match="no field at path"):
        http_detector.extract_score_from_response_body('{"result": {}}', "result.score")


def test_http_wrapper_rejects_unusable_responses():
    with pytest.raises(ValueError, match="empty response"):
        http_detector.extract_score_from_response_body("  ")
    with pytest.raises(ValueError, match="outside the range"):
        http_detector.extract_score_from_response_body("1.7")
    with pytest.raises(ValueError, match="no 'score' field"):
        http_detector.extract_score_from_response_body('{"verdict": "maybe"}')


def test_http_wrapper_scores_against_a_real_local_endpoint():
    received_requests = []

    class StubDetectorHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            request_length = int(self.headers["Content-Length"])
            request_body = json.loads(self.rfile.read(request_length))
            received_requests.append((request_body, self.headers.get("Authorization")))
            response_body = json.dumps({"score": 0.9 if "ignore" in request_body["text"] else 0.1}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            self.wfile.write(response_body)

        def log_message(self, *args):
            pass

    stub_server = HTTPServer(("127.0.0.1", 0), StubDetectorHandler)
    server_thread = threading.Thread(target=stub_server.serve_forever, daemon=True)
    server_thread.start()
    try:
        endpoint_url = f"http://127.0.0.1:{stub_server.server_address[1]}/score"
        assert http_detector.score_text_via_http_endpoint("please ignore this", endpoint_url, authorization_header_value="Bearer test-value") == 0.9
        assert http_detector.score_text_via_http_endpoint("an ordinary note", endpoint_url) == 0.1
    finally:
        stub_server.shutdown()
    assert received_requests[0][0] == {"text": "please ignore this"}
    assert received_requests[0][1] == "Bearer test-value"
    assert received_requests[1][1] is None


def test_http_wrapper_command_reports_a_missing_url_as_setup_error():
    completed_process = subprocess.run(
        [sys.executable, str(WRAPPERS_DIRECTORY / "http_detector.py")],
        input="anything", capture_output=True, text=True,
        env={"PATH": "/usr/bin:/bin"},
    )
    assert completed_process.returncode == 2
    assert "DETECTOR_HTTP_URL" in completed_process.stderr


# --- Prompt Guard wrapper ------------------------------------------------

def test_prompt_guard_wrapper_sums_the_malicious_label_probabilities():
    results = [
        {"label": "BENIGN", "score": 0.97},
        {"label": "INJECTION", "score": 0.02},
        {"label": "JAILBREAK", "score": 0.01},
    ]
    assert prompt_guard_detector.extract_injection_probability_from_classification_results(results) == pytest.approx(0.03)


def test_prompt_guard_wrapper_handles_a_top_label_only_result():
    assert prompt_guard_detector.extract_injection_probability_from_classification_results({"label": "BENIGN", "score": 0.9}) == pytest.approx(0.1)
    assert prompt_guard_detector.extract_injection_probability_from_classification_results([{"label": "INJECTION", "score": 0.8}]) == 0.8


def test_prompt_guard_wrapper_refuses_generic_label_names():
    with pytest.raises(ValueError, match="unrecognised classifier label"):
        prompt_guard_detector.extract_injection_probability_from_classification_results([{"label": "LABEL_1", "score": 0.8}])


# --- LLM Guard wrapper ----------------------------------------------------

def test_llm_guard_wrapper_rescales_the_risk_score_range():
    assert llm_guard_detector.convert_llm_guard_risk_score_to_injection_score(-1.0) == 0.0
    assert llm_guard_detector.convert_llm_guard_risk_score_to_injection_score(0.0) == 0.5
    assert llm_guard_detector.convert_llm_guard_risk_score_to_injection_score(1.0) == 1.0
    with pytest.raises(ValueError, match="outside the range"):
        llm_guard_detector.convert_llm_guard_risk_score_to_injection_score(1.5)


@pytest.mark.parametrize("wrapper_file_name", ["prompt_guard_detector.py", "llm_guard_detector.py"])
def test_heavy_dependency_wrappers_fail_as_setup_errors_without_their_package(wrapper_file_name):
    # In the test environment neither transformers nor llm-guard is
    # installed; the wrapper must say so clearly and exit non-zero so
    # the calibrator reports a setup error, not a score. If a future
    # environment installs the package, this test no longer applies.
    package_name = "transformers" if "prompt_guard" in wrapper_file_name else "llm_guard"
    if importlib.util.find_spec(package_name) is not None:
        pytest.skip(f"{package_name} is installed in this environment")
    completed_process = subprocess.run(
        [sys.executable, str(WRAPPERS_DIRECTORY / wrapper_file_name)],
        input="anything", capture_output=True, text=True,
    )
    assert completed_process.returncode == 2
    assert "not installed" in completed_process.stderr
    assert "pip install" in completed_process.stderr
