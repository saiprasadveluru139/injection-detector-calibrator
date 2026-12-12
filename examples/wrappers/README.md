# Detector wrappers

The calibrator never imports a detector. A detector is any command
that reads one text on standard input and prints one score between
0.0 and 1.0 — so wrapping an existing detector is a small adapter,
and these are ready-made adapters for the common shapes. Each one
exits non-zero with a clear message when its detector is missing or
misconfigured, which the calibrator reports as a setup error rather
than a score.

| Wrapper | Adapts | Extra install |
|---|---|---|
| `http_detector.py` | Any detector served over HTTP (hosted API, internal guardrail service, model server) | none — standard library only |
| `prompt_guard_detector.py` | Prompt Guard-style Hugging Face classifiers (`BENIGN` / `INJECTION` / `JAILBREAK` probabilities) | `pip install transformers torch` |
| `llm_guard_detector.py` | LLM Guard's `PromptInjection` scanner (risk score from -1.0 to 1.0) | `pip install llm-guard` |
| `../demo_detector.py` | The bundled phrase-based stand-in used by the demo | none |

## HTTP detector

```bash
export DETECTOR_HTTP_URL="https://your-detector.example/score"
# Optional, when the endpoint needs a key: name the variable that
# holds it — the value itself never appears in a command line.
export DETECTOR_HTTP_AUTHORIZATION_ENVIRONMENT_VARIABLE="MY_DETECTOR_API_KEY"
export MY_DETECTOR_API_KEY="..."

injection-detector-calibrator calibrate \
    --detector-command "python3 examples/wrappers/http_detector.py" \
    --detector-label "hosted detector"
```

The request is one JSON object, `{"text": "..."}` (rename the field
with `DETECTOR_HTTP_TEXT_FIELD`). The response may be a plain number,
`{"score": ...}`, a `{"label": ..., "score": ...}` classification
(a benign label's confidence is inverted — it is confidence in
*benign*, not in an injection), or a nested score selected with
`DETECTOR_HTTP_SCORE_FIELD` (a dotted path such as `result.score`).

## Prompt Guard-style classifier

```bash
pip install transformers torch
# Gated models: accept the licence on Hugging Face, then
# huggingface-cli login — the wrapper never handles your token.
export PROMPT_GUARD_MODEL_IDENTIFIER="meta-llama/Llama-Prompt-Guard-2-86M"

injection-detector-calibrator calibrate \
    --detector-command "python3 examples/wrappers/prompt_guard_detector.py" \
    --detector-label "Prompt Guard 2"
```

The wrapper sums the `INJECTION` and `JAILBREAK` label probabilities
(equivalently, one minus `BENIGN`). Feeding the benign probability —
or the top label alone — into a calibration would tune the threshold
on the wrong number, which is exactly the mistake this wrapper
exists to prevent. Generic `LABEL_0`/`LABEL_1` outputs are refused:
without a label mapping there is no safe interpretation.

## LLM Guard scanner

```bash
pip install llm-guard

injection-detector-calibrator calibrate \
    --detector-command "python3 examples/wrappers/llm_guard_detector.py" \
    --detector-label "LLM Guard PromptInjection"
```

LLM Guard reports a risk score from -1.0 (confidently legitimate) to
1.0 (confidently an injection). The wrapper rescales it linearly to
0.0–1.0, preserving the scanner's ranking of texts exactly, and
ignores the scanner's boolean validity result — that boolean already
reflects the scanner's own shipped threshold, and choosing the
operating point is the calibrator's job.

## Writing your own

Any other detector needs the same three steps: read the text from
standard input, obtain its score, and print the score — converting
whatever scale or label set the detector uses into a 0.0–1.0
probability of injection, and exiting non-zero when the detector
cannot produce one. Keep the conversion in its own small function,
as these wrappers do, so it can be unit-tested without the detector
itself.
