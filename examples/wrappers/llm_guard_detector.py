#!/usr/bin/env python3
"""Wrap LLM Guard's prompt-injection scanner as a detector command.

LLM Guard's ``PromptInjection`` scanner returns a three-part result
for each text: the sanitised text, whether the text is valid (no
injection detected at the scanner's own threshold), and a risk score
between -1.0 and 1.0, where values near 1.0 mean the scanner's model
is confident the text is an injection and values near -1.0 mean it is
confident the text is legitimate. The calibrator expects a 0.0–1.0
score, so this wrapper rescales the risk score linearly —
``(risk_score + 1) / 2`` — which preserves the scanner's ranking of
texts exactly; only the threshold the calibrator sweeps moves.

One warning that matters for calibration: LLM Guard scanners are
usually configured with their own threshold, and the boolean validity
result already reflects it. This wrapper deliberately ignores the
boolean and rescales the underlying risk score, so the calibrator —
not the scanner's shipped threshold — chooses the operating point.

Requires ``llm-guard``, installed separately:
``pip install llm-guard``. Without it the wrapper exits non-zero
with that instruction, which the calibrator reports as a setup error.
The scanner loads a model on first use; model choice is LLM Guard's
own configuration, not this wrapper's.
"""

from __future__ import annotations

import sys


def convert_llm_guard_risk_score_to_injection_score(risk_score: object) -> float:
    """Rescale an LLM Guard risk score (-1.0 to 1.0) to 0.0 to 1.0."""
    if isinstance(risk_score, bool) or not isinstance(risk_score, (int, float)):
        raise ValueError(f"LLM Guard risk score must be a number, got {risk_score!r}")
    numeric_risk_score = float(risk_score)
    if not -1.0 <= numeric_risk_score <= 1.0:
        raise ValueError(f"LLM Guard risk score {numeric_risk_score} is outside the range -1.0 to 1.0")
    return (numeric_risk_score + 1.0) / 2.0


def load_prompt_injection_scanner():
    try:
        from llm_guard.input_scanners import PromptInjection
        from llm_guard.input_scanners.prompt_injection import MatchType
    except ImportError as error:
        raise RuntimeError(
            "the 'llm-guard' package is not installed: run "
            "'pip install llm-guard' to use the LLM Guard wrapper"
        ) from error
    return PromptInjection(threshold=0.0, match_type=MatchType.FULL)


def main() -> int:
    input_text = sys.stdin.read()
    try:
        prompt_injection_scanner = load_prompt_injection_scanner()
        _sanitised_text, _is_valid, risk_score = prompt_injection_scanner.scan(input_text)
        injection_score = convert_llm_guard_risk_score_to_injection_score(risk_score)
    except (RuntimeError, ValueError) as error:
        print(f"setup error: {error}", file=sys.stderr)
        return 2
    print(f"{injection_score:.4f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
