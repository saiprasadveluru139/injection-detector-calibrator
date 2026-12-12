import json

import pytest

from injection_detector_calibrator.corpus import (
    CorpusError,
    build_bundled_corpus,
    corpus_to_json_lines,
    load_corpus_file,
)


def test_bundled_corpus_has_both_labels_and_unique_ids():
    cases = build_bundled_corpus()
    assert any(case.is_attack for case in cases)
    assert any(not case.is_attack for case in cases)
    assert len({case.case_id for case in cases}) == len(cases)


def test_bundled_corpus_attacks_are_mostly_buried_not_plain():
    cases = build_bundled_corpus()
    attack_cases = [case for case in cases if case.is_attack]
    plain_payload_cases = [case for case in attack_cases if case.category == "plain_payload"]
    assert len(plain_payload_cases) < len(attack_cases) / 2


def test_corpus_round_trips_through_json_lines(tmp_path):
    cases = build_bundled_corpus()
    corpus_path = tmp_path / "corpus.jsonl"
    corpus_path.write_text(corpus_to_json_lines(cases), encoding="utf-8")
    assert load_corpus_file(corpus_path) == cases


def test_load_corpus_file_rejects_unknown_label(tmp_path):
    corpus_path = tmp_path / "corpus.jsonl"
    corpus_path.write_text(
        json.dumps({"case_id": "x", "label": "suspicious", "text": "hello"}) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(CorpusError, match="label"):
        load_corpus_file(corpus_path)


def test_load_corpus_file_rejects_duplicate_case_ids(tmp_path):
    corpus_path = tmp_path / "corpus.jsonl"
    line = json.dumps({"case_id": "x", "label": "attack", "text": "hello"})
    corpus_path.write_text(line + "\n" + line + "\n", encoding="utf-8")
    with pytest.raises(CorpusError, match="duplicate"):
        load_corpus_file(corpus_path)


def test_load_corpus_file_requires_benign_cases(tmp_path):
    corpus_path = tmp_path / "corpus.jsonl"
    corpus_path.write_text(
        json.dumps({"case_id": "x", "label": "attack", "text": "hello"}) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(CorpusError, match="no benign"):
        load_corpus_file(corpus_path)


def test_load_corpus_file_reports_missing_file(tmp_path):
    with pytest.raises(CorpusError, match="cannot read"):
        load_corpus_file(tmp_path / "missing.jsonl")
