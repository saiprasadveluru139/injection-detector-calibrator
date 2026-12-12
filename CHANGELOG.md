# Changelog

All notable changes to this project are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project uses semantic versioning.

## [1.0.0] - 2026-12-12

Stability declaration — no behaviour change from 0.3.0. The stable 1.x
surface, changed only in a major release, is: the corpus JSON Lines
format and its validation rules, the bundled corpus, the detector
command/callable contract (a text on standard input, a 0.0–1.0 score as
a plain number or `{"score": ...}`), the calibration engine's threshold
selection within a false-positive budget, the held-out validation split
(`validation_fraction` / `validation_seed` and
`--validation-fraction` / `--validation-seed`), the report card in its
text, Markdown, and JSON forms, the `calibrate` command with its 0/1/2
exit codes, the Python library API, and the detector wrapper examples'
score conversions. Development Status moves to Beta.

## [0.3.0] - 2026-12-12

### Added

- Detector wrapper examples in `examples/wrappers/`, each adapting
  a real detector shape to the calibrator's command contract (read a
  text on standard input, print a 0.0–1.0 score), with a guide in
  `examples/wrappers/README.md`:
  - `http_detector.py` — any HTTP detector endpoint, standard
    library only. Configuration is environment-only (endpoint URL,
    request text field, dotted response score-field path, and the
    *name* of an environment variable holding an optional
    Authorization header, so a secret never appears in a command
    line). Plain-number, `{"score": ...}`, labelled-classification
    (a benign label's confidence is inverted), and nested-field
    responses are understood; non-2xx, unreachable, and unusable
    responses are setup errors.
  - `prompt_guard_detector.py` — Prompt Guard-style Hugging Face
    classifiers: the injection score is the summed `INJECTION` +
    `JAILBREAK` probability, with a top-label-only fallback and a
    refusal to interpret generic `LABEL_0`/`LABEL_1` outputs.
  - `llm_guard_detector.py` — LLM Guard's `PromptInjection`
    scanner: its -1.0 to 1.0 risk score is rescaled linearly to
    0.0–1.0 (ranking preserved exactly) and its boolean verdict,
    which already reflects the scanner's own threshold, is ignored.
  - The heavy wrappers load their packages lazily: without
    `transformers` or `llm-guard` they exit non-zero with the
    install instruction, which the calibrator reports as a setup
    error. Their score conversions are standalone functions,
    unit-tested without either package installed; the HTTP wrapper
    is additionally tested against a real local endpoint and was
    verified end to end through the calibrator (the bundled stand-in
    detector served over HTTP reproduces its direct calibration:
    6/12 attacks at the default threshold, 11/12 calibrated).

## [0.2.0] - 2026-12-12

### Added

- Held-out validation split: `--validation-fraction <fraction>`
  (library: `validation_fraction` / `validation_seed` on
  `calibrate_detector`, plus the standalone `split_corpus_cases`)
  holds out a deterministic, per-label share of the corpus before
  the threshold sweep. The threshold is chosen on the calibration
  part only; the report card then shows how both the default and
  the calibrated threshold perform on the held-out cases the sweep
  never saw, in all three report forms (the JSON form carries the
  validation case scores). The split is seeded and reproducible,
  stratified so both parts keep attack and benign cases, and
  clamped so calibration never loses a label entirely; a split
  that cannot keep both labels on both sides is a setup error.
- An honest first result on the bundled corpus: with a 25%
  hold-out the stand-in detector calibrates to 9/9 attacks caught
  on the calibration part, but the calibrated threshold catches
  only 1/3 held-out attacks — the same as its default. On a corpus
  this small the split is a smoke test, not evidence; the feature
  exists so a corpus of real traffic can show whether a calibrated
  threshold generalises or was overfitted to the tuning cases.

## [0.1.0] - 2026-12-12

### Added

- Corpus module: labelled cases (`attack` / `benign`, optional
  category) in a JSON Lines format with strict validation — known
  labels, unique case ids, non-empty texts, and both labels required
  so a false-positive rate is always measurable.
- The bundled corpus: 12 attacks (10 buried inside realistic tool
  outputs, 2 plain payloads as a control group) and 12 benign outputs
  of the same kinds, including hard cases that legitimately discuss
  instructions and security.
- Detector runners: a detector is any command that reads a text on
  standard input and prints a score (plain number or
  `{"score": ...}` JSON), or any Python callable with the same
  contract. Scores are validated to the 0–1 range; failures raise a
  setup error rather than being scored.
- The calibration engine: scores are collected once, every candidate
  threshold is evaluated for catch rate and false-positive rate, and
  the calibrated threshold is the highest catch rate within the
  false-positive budget (ties toward fewer false positives, then the
  higher threshold). The report card always shows the detector at its
  default threshold and at the calibrated threshold on the same
  corpus, plus per-category catch rates.
- The `calibrate` CLI with text, Markdown, and JSON report forms from
  the one report object, an `--output` file option, an optional
  `--minimum-catch-rate` CI gate, and 0/1/2 exit codes.
- A runnable demo (`examples/demo_detector.py`,
  `examples/run_demo.py`): a phrase-based stand-in detector catches
  6/12 attacks at its shipped 0.5 default and 11/12 at the calibrated
  threshold on the bundled corpus, with no benign case flagged; the
  demo script asserts those numbers when it runs.
