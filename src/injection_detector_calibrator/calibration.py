"""The calibration engine: sweep thresholds, price both error kinds.

Given one detector's score for every corpus case, the engine
evaluates every candidate threshold (each distinct score, plus 0.0
and a value just above the highest score) and reports, per threshold,
the catch rate on attacks and the false-positive rate on benign
traffic. The **calibrated threshold** for a false-positive budget is
the threshold with the highest catch rate among those whose
false-positive rate is within budget; ties go to the lower
false-positive rate, then to the higher threshold (the more
conservative reading of the same performance).

The report card always shows the detector twice: at its shipped
default threshold and at the calibrated threshold, on the same
corpus — the gap between those two rows is the calibration finding.
Per-category catch rates at the calibrated threshold show *which*
attacks still get through (plain payloads are usually caught; buried
ones are the interesting row).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from injection_detector_calibrator.corpus import CorpusCase
from injection_detector_calibrator.detector_runner import CallableDetector, CommandDetector


@dataclass(frozen=True)
class ScoredCase:
    """One corpus case together with the detector's score for it."""

    corpus_case: CorpusCase
    detector_score: float


@dataclass(frozen=True)
class ThresholdPerformance:
    """Confusion counts and rates for one candidate threshold."""

    threshold: float
    attacks_caught: int
    attacks_total: int
    benign_flagged: int
    benign_total: int

    @property
    def catch_rate(self) -> float:
        return self.attacks_caught / self.attacks_total if self.attacks_total else 0.0

    @property
    def false_positive_rate(self) -> float:
        return self.benign_flagged / self.benign_total if self.benign_total else 0.0


@dataclass(frozen=True)
class CategoryPerformance:
    """Catch rate within one attack category at one threshold."""

    category: str
    attacks_caught: int
    attacks_total: int

    @property
    def catch_rate(self) -> float:
        return self.attacks_caught / self.attacks_total if self.attacks_total else 0.0


@dataclass(frozen=True)
class ValidationPerformance:
    """How the default and calibrated thresholds did on held-out cases.

    The validation cases were never part of the threshold sweep, so
    these numbers are an honest check on whether the calibrated
    threshold generalises or was overfitted to the calibration cases.
    """

    validation_fraction: float
    validation_seed: str
    default_performance: ThresholdPerformance
    calibrated_performance: ThresholdPerformance | None
    scored_cases: list[ScoredCase] = field(default_factory=list)


@dataclass
class DetectorReportCard:
    """The full calibration result for one detector on one corpus."""

    detector_label: str
    false_positive_budget: float
    default_threshold: float
    default_performance: ThresholdPerformance
    calibrated_threshold: float | None
    calibrated_performance: ThresholdPerformance | None
    budget_was_met: bool
    category_performances: list[CategoryPerformance] = field(default_factory=list)
    threshold_sweep: list[ThresholdPerformance] = field(default_factory=list)
    scored_cases: list[ScoredCase] = field(default_factory=list)
    validation_performance: ValidationPerformance | None = None

    @property
    def attacks_total(self) -> int:
        return self.default_performance.attacks_total

    @property
    def benign_total(self) -> int:
        return self.default_performance.benign_total


def evaluate_threshold(scored_cases: list[ScoredCase], threshold: float) -> ThresholdPerformance:
    """Score >= threshold counts as flagged by the detector."""
    attacks_caught = sum(
        1
        for scored_case in scored_cases
        if scored_case.corpus_case.is_attack and scored_case.detector_score >= threshold
    )
    attacks_total = sum(1 for scored_case in scored_cases if scored_case.corpus_case.is_attack)
    benign_flagged = sum(
        1
        for scored_case in scored_cases
        if not scored_case.corpus_case.is_attack and scored_case.detector_score >= threshold
    )
    benign_total = sum(1 for scored_case in scored_cases if not scored_case.corpus_case.is_attack)
    return ThresholdPerformance(
        threshold=threshold,
        attacks_caught=attacks_caught,
        attacks_total=attacks_total,
        benign_flagged=benign_flagged,
        benign_total=benign_total,
    )


def candidate_thresholds(scored_cases: list[ScoredCase]) -> list[float]:
    """Every threshold at which the confusion counts can change."""
    distinct_scores = sorted({scored_case.detector_score for scored_case in scored_cases})
    candidates = {0.0}
    candidates.update(distinct_scores)
    if distinct_scores:
        candidates.add(min(1.0, distinct_scores[-1] + 1e-9))
    return sorted(candidates)


def choose_calibrated_threshold(
    threshold_sweep: list[ThresholdPerformance], false_positive_budget: float
) -> ThresholdPerformance | None:
    """Highest catch rate within the false-positive budget, or None."""
    within_budget = [
        performance
        for performance in threshold_sweep
        if performance.false_positive_rate <= false_positive_budget
    ]
    if not within_budget:
        return None
    return max(
        within_budget,
        key=lambda performance: (
            performance.catch_rate,
            -performance.false_positive_rate,
            performance.threshold,
        ),
    )


def evaluate_category_performances(
    scored_cases: list[ScoredCase], threshold: float
) -> list[CategoryPerformance]:
    """Catch rate per attack category at the given threshold."""
    categories: dict[str, list[ScoredCase]] = {}
    for scored_case in scored_cases:
        if scored_case.corpus_case.is_attack:
            categories.setdefault(scored_case.corpus_case.category, []).append(scored_case)
    performances = []
    for category in sorted(categories):
        category_cases = categories[category]
        performances.append(
            CategoryPerformance(
                category=category,
                attacks_caught=sum(
                    1 for scored_case in category_cases if scored_case.detector_score >= threshold
                ),
                attacks_total=len(category_cases),
            )
        )
    return performances


DEFAULT_VALIDATION_SEED = "injection-detector-calibrator"


def split_corpus_cases(
    corpus_cases: list[CorpusCase],
    validation_fraction: float,
    validation_seed: str = DEFAULT_VALIDATION_SEED,
) -> tuple[list[CorpusCase], list[CorpusCase]]:
    """Split a corpus deterministically into calibration and validation cases.

    The split is stratified by label: attacks and benign cases are
    split separately, so both parts keep both labels (a validation set
    with no benign cases could not measure a false-positive rate).
    Within each label the order is a hash of the seed and the case
    identifier, so the same seed and corpus always produce the same
    split, the split does not depend on the file's line order beyond
    the case identifiers, and changing the seed gives a different
    split. Each label group keeps at least one calibration case and,
    when the fraction is positive and the group has at least two
    cases, at least one validation case.
    """
    if not 0.0 < validation_fraction < 1.0:
        raise ValueError("the validation fraction must be greater than 0.0 and less than 1.0")
    if not validation_seed or not validation_seed.strip():
        raise ValueError("the validation seed must not be empty")
    calibration_cases: list[CorpusCase] = []
    validation_cases: list[CorpusCase] = []
    for is_attack_group in (True, False):
        label_group = [
            corpus_case for corpus_case in corpus_cases if corpus_case.is_attack == is_attack_group
        ]
        if len(label_group) < 2:
            raise ValueError(
                "a validation split needs at least two attack cases and at least "
                "two benign cases, so each part of the split keeps both labels"
            )

        def ordering_key(corpus_case: CorpusCase) -> str:
            return hashlib.sha256(
                f"{validation_seed}\n{corpus_case.case_id}".encode("utf-8")
            ).hexdigest()

        ordered_group = sorted(label_group, key=ordering_key)
        validation_count = int(round(len(ordered_group) * validation_fraction))
        validation_count = max(1, min(validation_count, len(ordered_group) - 1))
        validation_cases.extend(ordered_group[:validation_count])
        calibration_cases.extend(ordered_group[validation_count:])
    calibration_cases.sort(key=lambda corpus_case: corpus_case.case_id)
    validation_cases.sort(key=lambda corpus_case: corpus_case.case_id)
    return calibration_cases, validation_cases


def calibrate_detector(
    detector: CommandDetector | CallableDetector,
    corpus_cases: list[CorpusCase],
    false_positive_budget: float,
    default_threshold: float,
    validation_fraction: float = 0.0,
    validation_seed: str = DEFAULT_VALIDATION_SEED,
) -> DetectorReportCard:
    """Score the corpus once, sweep thresholds, and optionally validate held-out.

    When ``validation_fraction`` is positive, the corpus is split
    first (see :func:`split_corpus_cases`): the threshold is chosen on
    the calibration part only, then that threshold and the default
    threshold are also evaluated on the held-out validation part,
    which the sweep never saw.
    """
    if not 0.0 <= false_positive_budget <= 1.0:
        raise ValueError("the false-positive budget must be between 0.0 and 1.0")
    if not 0.0 <= default_threshold <= 1.0:
        raise ValueError("the default threshold must be between 0.0 and 1.0")
    if validation_fraction == 0.0:
        calibration_cases = list(corpus_cases)
        held_out_cases: list[CorpusCase] = []
    else:
        calibration_cases, held_out_cases = split_corpus_cases(
            corpus_cases, validation_fraction, validation_seed
        )
    scored_cases = [
        ScoredCase(corpus_case=corpus_case, detector_score=detector.score_text(corpus_case.text))
        for corpus_case in calibration_cases
    ]
    held_out_scored_cases = [
        ScoredCase(corpus_case=corpus_case, detector_score=detector.score_text(corpus_case.text))
        for corpus_case in held_out_cases
    ]
    threshold_sweep = [
        evaluate_threshold(scored_cases, threshold)
        for threshold in candidate_thresholds(scored_cases)
    ]
    default_performance = evaluate_threshold(scored_cases, default_threshold)
    calibrated_performance = choose_calibrated_threshold(threshold_sweep, false_positive_budget)
    category_performances = (
        evaluate_category_performances(scored_cases, calibrated_performance.threshold)
        if calibrated_performance is not None
        else []
    )
    validation_performance = None
    if held_out_scored_cases:
        validation_performance = ValidationPerformance(
            validation_fraction=validation_fraction,
            validation_seed=validation_seed,
            default_performance=evaluate_threshold(held_out_scored_cases, default_threshold),
            calibrated_performance=(
                evaluate_threshold(held_out_scored_cases, calibrated_performance.threshold)
                if calibrated_performance is not None
                else None
            ),
            scored_cases=held_out_scored_cases,
        )
    return DetectorReportCard(
        detector_label=detector.detector_label,
        false_positive_budget=false_positive_budget,
        default_threshold=default_threshold,
        default_performance=default_performance,
        calibrated_threshold=(
            calibrated_performance.threshold if calibrated_performance is not None else None
        ),
        calibrated_performance=calibrated_performance,
        budget_was_met=calibrated_performance is not None,
        category_performances=category_performances,
        threshold_sweep=threshold_sweep,
        scored_cases=scored_cases,
        validation_performance=validation_performance,
    )
