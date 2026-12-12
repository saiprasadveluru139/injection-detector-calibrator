# Contributing

Thanks for considering a contribution.

## Setup

```bash
pip install -e ".[dev]"
pytest
```

All tests must pass before a change is merged. New behaviour needs new
tests, and names in the code are full descriptive words — no abbreviations
a new reader would need a glossary for.

## What is most useful right now

- Corpus contributions: realistic benign tool outputs (the
  false-positive side of every report is only as honest as the benign
  corpus) and buried-attack shapes the bundled corpus does not cover,
  each as a labelled JSON Lines case with a category.
- Detector wrapper examples: short scripts that put an existing
  detector (open-source or hosted) behind the stdin/score contract,
  kept under `examples/`.
- Reports of misleading results: a corpus and detector where the
  report card's calibrated threshold performs materially worse on
  held-out traffic is the most valuable issue you can file. Please
  include the corpus file and the detector command that reproduce it.
