"""Property tests for the Judge (tasks 14.4, 14.8, 14.9, 14.14, 14.15, 14.16, 14.20, 14.22). No AI."""

from __future__ import annotations

import copy

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from gulyabani.archive_reader import read_archive
from gulyabani.config import Settings
from gulyabani.court.gulyabani_grimoire import build_grimoire
from gulyabani.court.judge import (
    _confidence,
    compute_weighted_score,
    judge,
    rebutted_excerpts,
    severity_rank,
)
from gulyabani.filter import ai_patterns, static_rules
from gulyabani.models import AgentResponse, Signal
from tests.court_helpers import SETTINGS
from tests.strategies import (
    st_coverage,
    st_hostile_vsix_bytes,
    st_judge_grimoire,
    st_judge_inputs,
    st_judge_settings,
    st_quoting_agent,
)

HARD_PROOF_SIGNALS = [
    Signal("campaign_link", "high", None, None, "Matches the network endpoint evil.invalid from campaign 'T'."),
]


def verdict_of(bundle, hunter, advocate, signals, *, hard=False, config=SETTINGS, coverage=None):  # type: ignore[no-untyped-def]
    return judge(bundle, hunter, advocate, signals, hard_proof=hard, settings=config, coverage=coverage)


# Feature: core-detection-pipeline, Property 10: Hard-proof path yields malicious at 1.0. With
# hard proof, the verdict is malicious with confidence 1.0, whatever the agents argued.
@settings(max_examples=100, deadline=None)
@given(inputs=st_judge_inputs(), config=st_judge_settings(), coverage=st.one_of(st.none(), st_coverage()))
def test_hard_proof_is_malicious_at_one(inputs, config: Settings, coverage) -> None:  # type: ignore[no-untyped-def]
    bundle, hunter, advocate, signals = inputs
    v = verdict_of(bundle, hunter, advocate, [*signals, *HARD_PROOF_SIGNALS], hard=True, config=config, coverage=coverage)
    assert (v.verdict, v.confidence) == ("malicious", 1.0)
    without_agents = verdict_of(bundle, None, None, [*signals, *HARD_PROOF_SIGNALS], hard=True, config=config)
    assert without_agents.verdict == "malicious" and without_agents.citations == v.citations


# Feature: core-detection-pipeline, Property 2: Accusation score deduplication. Adding duplicate
# citations to a set of citations does not change the score.
@settings(max_examples=100, deadline=None)
@given(bundle=st_judge_grimoire(), cites=st.lists(st.integers(-1, 12), max_size=10), extra=st.lists(st.integers(0, 9)))
def test_duplicates_do_not_change_the_score(bundle, cites: list[int], extra: list[int]) -> None:  # type: ignore[no-untyped-def]
    unique = list(dict.fromkeys(cites))
    duplicated = unique + [unique[i % len(unique)] for i in extra] if unique else unique
    assert compute_weighted_score(duplicated, bundle) == compute_weighted_score(unique, bundle)


# Feature: core-detection-pipeline, Property 12: AI-tagged citations are not rebuttable. When a
# defender cites excerpts tagged with an AI pattern, those excerpts are not rebutted and keep
# their full weight.
@settings(max_examples=100, deadline=None)
@given(bundle=st_judge_grimoire(), data=st.data())
def test_ai_tagged_citations_are_not_rebuttable(bundle, data) -> None:  # type: ignore[no-untyped-def]
    tagged = [e.number for e in bundle.excerpts if e.tagged_ai_pattern]
    assume(tagged)
    chosen = data.draw(st.lists(st.sampled_from(tagged), min_size=1, max_size=len(tagged)))
    assert rebutted_excerpts(chosen, chosen, bundle) == set()
    assert compute_weighted_score(chosen, bundle, rebutted_excerpts(chosen, chosen, bundle)) == compute_weighted_score(
        chosen, bundle
    )


# Feature: core-detection-pipeline, Property 1: Judge determinism. Two calls with equal inputs
# return equal verdicts, and the Judge changes none of its inputs.
@settings(max_examples=100, deadline=None)
@given(inputs=st_judge_inputs(), config=st_judge_settings(), coverage=st.one_of(st.none(), st_coverage()),
       hard=st.booleans(), skipped=st.lists(st.text(max_size=30), max_size=2))
def test_judge_is_deterministic(inputs, config, coverage, hard, skipped) -> None:  # type: ignore[no-untyped-def]
    bundle, hunter, advocate, signals = inputs
    frozen = copy.deepcopy((bundle, hunter, advocate, signals, coverage))
    args = dict(hard_proof=hard, settings=config, coverage=coverage, skipped_checks=skipped)
    first = judge(bundle, hunter, advocate, signals, **args)
    second = judge(*copy.deepcopy((bundle, hunter, advocate, signals)), **copy.deepcopy(args))
    assert first == second
    assert (bundle, hunter, advocate, signals, coverage) == frozen
    assert first.verdict in ("clean", "suspicious", "malicious", "unscanned") and 0.0 <= first.confidence <= 1.0


# Feature: core-detection-pipeline, Property 11: Confidence monotonicity. With at least one
# accuser and no hard proof, malicious and suspicious confidence is at least 0.5 and does not
# decrease as the score rises; clean confidence is between 0.5 and 0.8.
@settings(max_examples=100, deadline=None)
@given(config=st_judge_settings(), low=st.floats(0, 40, allow_nan=False), step=st.floats(0, 40, allow_nan=False))
def test_confidence_is_monotone_and_bounded(config: Settings, low: float, step: float) -> None:
    high = low + step
    for verdict in ("malicious", "suspicious"):
        assert _confidence(low, verdict, config) >= 0.5
        assert _confidence(low, verdict, config) <= _confidence(high, verdict, config) <= 1.0
    for score in (low, high):
        assert 0.5 <= _confidence(score, "clean", config) <= 0.8


@settings(max_examples=100, deadline=None)
@given(bundle=st_judge_grimoire(), data=st.data(), config=st_judge_settings())
def test_verdict_confidence_with_an_accuser_is_at_least_half(bundle, data, config) -> None:  # type: ignore[no-untyped-def]
    accuser = data.draw(st_quoting_agent(bundle))
    accuser = AgentResponse("malicious", accuser.confidence, accuser.reasons, accuser.citations)
    v = verdict_of(bundle, accuser, None, [Signal("raw_ip", "medium", None, None, "x")], config=config)
    if v.verdict in ("malicious", "suspicious") and v.stage == "stage2":
        assert v.confidence >= 0.5


# Feature: core-detection-pipeline, Property 21: Thresholds are monotone. Raising the malicious or
# the suspicious threshold never makes the verdict more severe.
@settings(max_examples=100, deadline=None)
@given(inputs=st_judge_inputs(), config=st_judge_settings(), raise_by=st.floats(0.01, 5.0, allow_nan=False),
       which=st.sampled_from(["malicious", "suspicious", "both"]))
def test_raising_a_threshold_never_makes_the_verdict_more_severe(inputs, config, raise_by, which) -> None:  # type: ignore[no-untyped-def]
    bundle, hunter, advocate, signals = inputs
    changes = {}
    if which in ("malicious", "both"):
        changes["malicious_threshold"] = config.malicious_threshold + raise_by
    if which in ("suspicious", "both"):
        changes["suspicious_threshold"] = config.suspicious_threshold + raise_by
    raised = config.model_copy(update=changes)
    before = verdict_of(bundle, hunter, advocate, signals, config=config)
    after = verdict_of(bundle, hunter, advocate, signals, config=raised)
    assert severity_rank(after.verdict) <= severity_rank(before.verdict)
    if before.verdict == "unscanned":
        assert after.verdict == "unscanned"


# Feature: core-detection-pipeline, Property 28: Coverage invariant. With no hard proof, a dropped
# medium or high signal or any unread file never gives "clean", and a coverage object never makes
# the verdict less severe (clean < suspicious < malicious); "unscanned" comes only from a would-be
# "clean" with an unread file (Req 21.5b).
@settings(max_examples=100, deadline=None)
@given(inputs=st_judge_inputs(), coverage=st_coverage(), config=st_judge_settings())
def test_coverage_invariant(inputs, coverage, config) -> None:  # type: ignore[no-untyped-def]
    bundle, hunter, advocate, signals = inputs
    plain = verdict_of(bundle, hunter, advocate, signals, config=config)
    with_coverage = verdict_of(bundle, hunter, advocate, signals, config=config, coverage=coverage)
    if plain.verdict == "clean" and coverage.unread_files:
        assert with_coverage.verdict in ("suspicious", "unscanned")
    else:
        assert severity_rank(with_coverage.verdict) >= severity_rank(plain.verdict)
    assert with_coverage.coverage == coverage
    risky = any(d.severity in ("medium", "high") for d in coverage.signals_dropped) or bool(coverage.unread_files)
    if risky:
        assert with_coverage.verdict != "clean"
    if plain.verdict in ("malicious", "suspicious"):
        assert with_coverage.verdict == plain.verdict


# Feature: core-detection-pipeline, Property 25: Citations on dense files resolve to existing
# virtual lines. Every signal line and excerpt line range for a dense JS/TS entry lies within the
# view, and every citation the Judge verifies resolves to an excerpt whose lines exist (or to a
# metadata excerpt).
@settings(max_examples=100, deadline=None)
@given(raw=st_hostile_vsix_bytes(), data=st.data())
def test_citations_on_dense_files_resolve(raw: bytes, data) -> None:  # type: ignore[no-untyped-def]
    archive = read_archive(raw)
    signals = static_rules.scan_archive(archive, SETTINGS) + ai_patterns.scan_archive(archive)
    bundle = build_grimoire(archive, signals, SETTINGS)
    for signal in signals:
        view = archive.view(signal.file_path) if signal.file_path else None
        if view is not None and signal.line_number:
            assert 1 <= signal.line_number <= len(view.lines)
    for excerpt in bundle.excerpts:
        if excerpt.file_path == "<metadata>":
            continue
        view = archive.view(excerpt.file_path)
        assert view is not None and 1 <= excerpt.start_line <= excerpt.end_line <= len(view.lines)
    numbers = [e.number for e in bundle.excerpts]
    cites = data.draw(st.lists(st.sampled_from([*numbers, 999, 0]) if numbers else st.just(999), max_size=6))
    quotes = [f"`{bundle.get(n).text[:12]}`" for n in cites if bundle.get(n) and "`" not in bundle.get(n).text[:12]]
    accuser = AgentResponse("malicious", 0.9, quotes or ["none"], cites)
    verdict = verdict_of(bundle, accuser, None, signals)
    for number in verdict.citations:
        excerpt = bundle.get(number)
        assert excerpt is not None
        if excerpt.file_path != "<metadata>":
            view = archive.view(excerpt.file_path)
            assert view is not None and 1 <= excerpt.start_line <= excerpt.end_line <= len(view.lines)

