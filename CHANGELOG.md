# Changelog

All notable changes to this project are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project uses semantic versioning.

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
