# Changelog

All notable changes to this project are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project uses semantic versioning.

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
