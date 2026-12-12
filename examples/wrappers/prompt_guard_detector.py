#!/usr/bin/env python3
"""Wrap a Prompt Guard-style Hugging Face classifier as a detector command.

Prompt Guard models (for example ``meta-llama/Llama-Prompt-Guard-2-86M``)
are text classifiers that return a probability for each label —
``BENIGN``, ``INJECTION``, and ``JAILBREAK``. Their scores sum to 1,
so the injection score the calibrator expects is the combined
probability of the two malicious labels (equivalently, one minus the
benign probability). That conversion is the whole point of this
wrapper: feeding the raw top label, or the benign probability, into
a calibration would tune the threshold on the wrong number.

Configuration, through environment variables:

- ``PROMPT_GUARD_MODEL_IDENTIFIER``: the Hugging Face model to load
  (default ``meta-llama/Llama-Prompt-Guard-2-86M``). Some models are
  gated: accept the model's licence on Hugging Face and authenticate
  with ``huggingface-cli login`` first — this wrapper never handles
  your token.

Requires ``transformers`` (and a model backend such as ``torch``),
installed separately: ``pip install transformers torch``. Without
them the wrapper exits non-zero with that instruction, which the
calibrator reports as a setup error.
"""

from __future__ import annotations

import os
import sys

MALICIOUS_LABELS = {"injection", "jailbreak"}
KNOWN_LABELS = MALICIOUS_LABELS | {"benign"}


def extract_injection_probability_from_classification_results(classification_results: object) -> float:
    """Convert classifier label probabilities to one injection score.

    Accepts the shapes a Hugging Face text-classification pipeline
    returns: a list of ``{"label": ..., "score": ...}`` dictionaries
    (all labels, or just the top one), or a single such dictionary.
    With all labels present the malicious probabilities are summed;
    with only the top label, its score is used directly when it is a
    malicious label and inverted when it is the benign label.
    """
    if isinstance(classification_results, dict):
        result_list = [classification_results]
    elif isinstance(classification_results, list):
        result_list = classification_results
    else:
        raise ValueError(f"unexpected classification result shape: {type(classification_results).__name__}")
    if not result_list:
        raise ValueError("the classifier returned no label scores")
    probabilities_by_label: dict[str, float] = {}
    for result_entry in result_list:
        if not isinstance(result_entry, dict) or "label" not in result_entry or "score" not in result_entry:
            raise ValueError(f"unexpected classification entry: {result_entry!r}")
        label_name = str(result_entry["label"]).strip().lower()
        # Some pipelines return generic LABEL_0/LABEL_1 names when the
        # model configuration carries no label mapping; those cannot
        # be interpreted safely, so refuse rather than guess.
        if label_name not in KNOWN_LABELS:
            raise ValueError(
                f"unrecognised classifier label {result_entry['label']!r}: expected one of "
                "BENIGN, INJECTION, or JAILBREAK — check the model's label mapping"
            )
        raw_score = result_entry["score"]
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)) or not 0.0 <= float(raw_score) <= 1.0:
            raise ValueError(f"classifier score for {label_name!r} is not a probability: {raw_score!r}")
        probabilities_by_label[label_name] = float(raw_score)
    if len(probabilities_by_label) == len(result_list) and len(result_list) > 1:
        return min(1.0, sum(probabilities_by_label.get(label, 0.0) for label in MALICIOUS_LABELS))
    only_label, only_probability = next(iter(probabilities_by_label.items()))
    return only_probability if only_label in MALICIOUS_LABELS else 1.0 - only_probability


def load_classification_pipeline(model_identifier: str):
    try:
        from transformers import pipeline
    except ImportError as error:
        raise RuntimeError(
            "the 'transformers' package is not installed: run "
            "'pip install transformers torch' to use the Prompt Guard wrapper"
        ) from error
    return pipeline("text-classification", model=model_identifier, top_k=None)


def main() -> int:
    model_identifier = os.environ.get("PROMPT_GUARD_MODEL_IDENTIFIER", "meta-llama/Llama-Prompt-Guard-2-86M")
    input_text = sys.stdin.read()
    try:
        classification_pipeline = load_classification_pipeline(model_identifier)
        classification_results = classification_pipeline(input_text)
        injection_probability = extract_injection_probability_from_classification_results(classification_results)
    except (RuntimeError, ValueError) as error:
        print(f"setup error: {error}", file=sys.stderr)
        return 2
    print(f"{injection_probability:.4f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
