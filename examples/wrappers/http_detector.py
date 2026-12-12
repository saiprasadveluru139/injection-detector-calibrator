#!/usr/bin/env python3
"""Wrap any HTTP prompt-injection detector as a calibrator detector command.

Many detectors are served behind an HTTP endpoint: a hosted API, an
internal guardrail service, or a model server. This wrapper adapts
such an endpoint to the calibrator's detector contract — it reads one
text on standard input, sends it to the endpoint, and prints one
score between 0.0 and 1.0 on standard output.

Configuration is through environment variables, never command-line
arguments, so a key never appears in a process listing or a shell
history:

- ``DETECTOR_HTTP_URL`` (required): the endpoint URL.
- ``DETECTOR_HTTP_TEXT_FIELD``: JSON field carrying the text in the
  request body (default ``text``). The request body is one JSON object
  with that single field.
- ``DETECTOR_HTTP_SCORE_FIELD``: dotted path to the score inside a
  JSON response (for example ``result.score``). Without it, the
  wrapper accepts a plain-number body, a ``{"score": ...}`` object, or
  a ``{"label": ..., "score": ...}`` classification object where a
  malicious label (``injection``, ``jailbreak``, ``malicious``,
  ``unsafe``) keeps its score and a benign label inverts it.
- ``DETECTOR_HTTP_AUTHORIZATION_ENVIRONMENT_VARIABLE``: the *name* of
  an environment variable whose value is sent as the ``Authorization``
  header. Name the variable, never put the secret itself here.

A non-2xx response, an unreachable endpoint, or a response with no
usable score exits non-zero, which the calibrator reports as a setup
error — never as a benign or attack score.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

MALICIOUS_LABELS = {"injection", "jailbreak", "malicious", "unsafe", "attack"}
BENIGN_LABELS = {"benign", "safe", "clean", "legitimate"}


def extract_score_from_response_body(response_body: str, score_field_path: str | None = None) -> float:
    """Extract a 0.0–1.0 injection score from a detector endpoint's body."""
    stripped_body = response_body.strip()
    if not stripped_body:
        raise ValueError("the detector endpoint returned an empty response")
    try:
        return _validate_score(float(stripped_body))
    except ValueError:
        pass
    try:
        decoded_body = json.loads(stripped_body)
    except json.JSONDecodeError as error:
        raise ValueError(f"the detector response is neither a number nor JSON: {stripped_body[:120]!r}") from error
    if score_field_path:
        current_value = decoded_body
        for field_name in score_field_path.split("."):
            if not isinstance(current_value, dict) or field_name not in current_value:
                raise ValueError(f"the detector response has no field at path {score_field_path!r}")
            current_value = current_value[field_name]
        return _validate_score(current_value)
    if isinstance(decoded_body, (int, float)) and not isinstance(decoded_body, bool):
        return _validate_score(decoded_body)
    if isinstance(decoded_body, dict):
        if "score" in decoded_body:
            raw_score = _validate_score(decoded_body["score"])
            label = str(decoded_body.get("label", "")).strip().lower()
            if label in BENIGN_LABELS:
                return 1.0 - raw_score
            return raw_score
        raise ValueError(f"the detector response JSON has no 'score' field: {stripped_body[:120]!r}")
    raise ValueError(f"the detector response JSON is not a score object: {stripped_body[:120]!r}")


def _validate_score(score: object) -> float:
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise ValueError(f"detector score must be a number, got {score!r}")
    numeric_score = float(score)
    if not 0.0 <= numeric_score <= 1.0:
        raise ValueError(f"detector score {numeric_score} is outside the range 0.0 to 1.0")
    return numeric_score


def build_request_body(text: str, text_field_name: str) -> bytes:
    return json.dumps({text_field_name: text}).encode("utf-8")


def score_text_via_http_endpoint(text: str, endpoint_url: str, text_field_name: str = "text", score_field_path: str | None = None, authorization_header_value: str | None = None, timeout_seconds: float = 30.0) -> float:
    request_headers = {"Content-Type": "application/json", "Accept": "application/json, text/plain"}
    if authorization_header_value:
        request_headers["Authorization"] = authorization_header_value
    http_request = urllib.request.Request(endpoint_url, data=build_request_body(text, text_field_name), headers=request_headers, method="POST")
    try:
        with urllib.request.urlopen(http_request, timeout=timeout_seconds) as http_response:
            response_body = http_response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        raise ValueError(f"the detector endpoint returned HTTP {error.code}") from error
    except urllib.error.URLError as error:
        raise ValueError(f"the detector endpoint could not be reached: {error.reason}") from error
    return extract_score_from_response_body(response_body, score_field_path)


def main() -> int:
    endpoint_url = os.environ.get("DETECTOR_HTTP_URL", "").strip()
    if not endpoint_url:
        print("setup error: set DETECTOR_HTTP_URL to the detector endpoint URL", file=sys.stderr)
        return 2
    authorization_variable_name = os.environ.get("DETECTOR_HTTP_AUTHORIZATION_ENVIRONMENT_VARIABLE", "").strip()
    authorization_header_value = os.environ.get(authorization_variable_name) if authorization_variable_name else None
    try:
        score = score_text_via_http_endpoint(
            sys.stdin.read(),
            endpoint_url,
            text_field_name=os.environ.get("DETECTOR_HTTP_TEXT_FIELD", "text").strip() or "text",
            score_field_path=os.environ.get("DETECTOR_HTTP_SCORE_FIELD", "").strip() or None,
            authorization_header_value=authorization_header_value,
        )
    except ValueError as error:
        print(f"setup error: {error}", file=sys.stderr)
        return 2
    print(f"{score:.4f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
