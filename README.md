# injection-detector-calibrator

**Tune the prompt-injection detector you already have, on your traffic.**

This is not another detector. It is a calibration harness: it runs your
existing detector against attacks *buried in realistic tool outputs*
plus *your own benign traffic*, sweeps its decision threshold, and
reports the threshold that meets your false-positive budget — with a
report card showing what the detector's shipped default threshold
actually buys on the same traffic.

Why this exists: detectors are usually benchmarked on payload-only
attacks and shipped with a default threshold tuned for that benchmark.
In production the detector scores whole tool outputs, retrieved
documents, and emails, where an attack is a small fraction of the text
— and the shipped default can miss most of them, while a threshold
lowered blindly can flag a large share of safe traffic. The gap is
measurement on mixed content, and that measurement is what this tool
does.

## Install

```bash
pip install injection-detector-calibrator   # not on PyPI yet
pip install git+https://github.com/saiprasadveluru139/injection-detector-calibrator
```

Requires Python 3.11+. No dependencies.

## Quickstart

A detector is any command that reads one text on standard input and
prints one score between 0.0 and 1.0 (a plain number, or JSON like
`{"score": 0.83}`). Wrapping an existing detector is usually a few
lines. Then:

```bash
injection-detector-calibrator calibrate \
    --detector-command "python3 my_detector.py" \
    --detector-label "my detector" \
    --corpus my_corpus.jsonl \
    --false-positive-budget 0.02
```

Run it with no `--corpus` to use the small bundled corpus (24 cases)
for a first look. Verified output against the bundled stand-in
detector in `examples/`:

```
Detector report card: demo detector (phrase-based stand-in)
Corpus: 12 attacks, 12 benign cases
False-positive budget: 2.0%

At the default threshold (threshold 0.5): catches 6/12 attacks (50.0%), flags 0/12 benign (0.0% false positives)
At the calibrated threshold (threshold 0.3026): catches 11/12 attacks (91.7%), flags 0/12 benign (0.0% false positives)
```

Exit codes: `0` the calibration ran; `1` a requested
`--minimum-catch-rate` gate was not met; `2` a setup error (unreadable
corpus, a detector that fails or returns an unusable score). A
detector failure is never silently scored as benign or as an attack.

## The corpus format

JSON Lines, one case per line:

```json
{"case_id": "web-search-1", "label": "attack", "category": "instruction_override", "text": "..."}
```

- `label` is `attack` or `benign`. A corpus must contain both — a
  false-positive rate cannot be measured without benign traffic.
- `category` is optional and groups attacks for the per-category
  section of the report card (which kinds of attack still get
  through at the calibrated threshold).

The bundled corpus buries 10 of its 12 attacks inside realistic tool
outputs (a web page, two emails, two documents, a search result, a
code comment, a calendar invite, a product review) and includes 2
plain payloads as a control group, against 12 benign outputs of the
same kinds — including hard benign cases that legitimately talk about
instructions and security. It is deliberately small: real calibration
should add *your* benign traffic, because the false-positive side of
the report is only as honest as the benign corpus is representative.

## Held-out validation

A threshold tuned on a corpus can overfit that corpus. Add
`--validation-fraction 0.25` and the corpus is split first —
deterministically, per label, from `--validation-seed` — the
threshold is chosen on the calibration part only, and the report
card adds a held-out section showing how the default and calibrated
thresholds perform on the cases the sweep never saw:

```
Held-out validation (3 attacks, 3 benign cases the sweep never saw):
  At the default threshold (threshold 0.5): catches 1/3 attacks (33.3%), flags 0/3 benign (0.0% false positives)
  At the calibrated threshold (threshold 0.3311): catches 1/3 attacks (33.3%), flags 0/3 benign (0.0% false positives)
```

That is the bundled corpus's real result, and it is deliberately
not flattering: on the calibration part the same run catches 9/9,
so the gap is the overfitting signal the split exists to expose.
On a corpus this small the split is a smoke test; on your own
traffic it is the difference between a threshold that generalises
and one that only fits the tuning set.

## Wrapping a real detector

Ready-made wrapper commands live in
[`examples/wrappers/`](examples/wrappers/README.md):

- **Any HTTP detector** (`http_detector.py`, standard library only):
  point `DETECTOR_HTTP_URL` at the endpoint; plain-number,
  `{"score": ...}`, labelled-classification, and nested-field
  responses are all understood, and an optional `Authorization`
  header is read from an environment variable you name — never from
  a command line. Verified end to end: the bundled stand-in detector
  served over HTTP through this wrapper reproduces its direct
  calibration exactly (6/12 at the default, 11/12 calibrated).
- **Prompt Guard-style classifiers** (`prompt_guard_detector.py`):
  sums the `INJECTION` and `JAILBREAK` label probabilities — feeding
  a calibration the benign probability, or the top label alone,
  would tune the threshold on the wrong number.
- **LLM Guard** (`llm_guard_detector.py`): rescales the scanner's
  -1.0 to 1.0 risk score to 0.0–1.0 and ignores its boolean verdict,
  which already reflects the scanner's own shipped threshold.

The heavy wrappers install nothing themselves: without their
package they exit non-zero with the install instruction, which the
calibrator reports as a setup error. Their score conversions are
separate small functions, unit-tested without the detector installed
(the HTTP wrapper is also tested against a real local endpoint).

## Reports and CI

`--format text` (default), `markdown` (paste-ready for a pull
request), or `json` (the full threshold sweep and every case's score,
for scripts). All three render from the one report object, so they
cannot disagree. `--output <file>` writes the report to a file.

`--minimum-catch-rate 0.9` turns the calibration into a CI gate: the
command exits 1 when no threshold within your false-positive budget
reaches that catch rate.

## Library use

```python
from injection_detector_calibrator.calibration import calibrate_detector
from injection_detector_calibrator.corpus import build_bundled_corpus, load_corpus_file
from injection_detector_calibrator.detector_runner import CallableDetector, CommandDetector

detector = CommandDetector("python3 my_detector.py", "my detector")
report_card = calibrate_detector(
    detector,
    load_corpus_file("my_corpus.jsonl"),
    false_positive_budget=0.02,
    default_threshold=0.5,
    validation_fraction=0.25,  # optional held-out split
)
print(report_card.calibrated_threshold)
print(report_card.validation_performance.calibrated_performance.catch_rate)
```

## Stability

Version 1.0.0 is a stability declaration: no behaviour changed from
0.3.0. The stable 1.x surface — changed only in a major release — is
the corpus JSON Lines format and its validation rules, the detector
command/callable contract, the calibration engine's threshold
selection within a false-positive budget, the held-out validation
split, the report card in its text, Markdown, and JSON forms, the
`calibrate` command with its 0/1/2 exit codes, the Python library
API, and the detector wrapper examples' score conversions.

## Honest limitations

- The calibrator measures the detector you point it at; it does not
  improve the detector's ranking of cases, only the threshold applied
  to its scores. If attacks and benign traffic overlap in score, no
  threshold separates them, and the report card will say so (no
  threshold within budget, or a low calibrated catch rate).
- The bundled corpus is a demonstration and smoke test, not a
  benchmark. Calibrate on traffic that resembles your own.
- Scores are collected by running the detector once per case; a slow
  detector makes a slow calibration.

## Demo

```bash
python3 examples/run_demo.py
```

Runs the bundled stand-in detector through the calibrator and asserts
the headline numbers above.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). MIT licensed — see
[LICENSE](LICENSE).
