"""Unit tests for models.py."""

import json

from gulyabani.models import (
    AgentResponse,
    ArchiveContents,
    ArchiveEntry,
    EvidenceBundle,
    Excerpt,
    Fingerprint,
    GulyabaniError,
    Signal,
    Verdict,
    XRayCard,
)


def make_bundle() -> EvidenceBundle:
    return EvidenceBundle(
        excerpts=[
            Excerpt(1, "extension/a.js", 3, 5, "line three\nline four"),
            Excerpt(
                2,
                "extension/b.js",
                10,
                10,
                "decoded text",
                reachability="reachable",
                stage1_severity="high",
                is_decoded=True,
                tagged_ai_pattern=True,
            ),
        ],
        total_chars=123,
    )


def test_construction_and_defaults() -> None:
    entry = ArchiveEntry("extension/a.js", "x")
    contents = ArchiveContents({entry.path: entry}, b"zip", 3)
    assert contents.entries["extension/a.js"].content == "x"
    signal = Signal("child_process", "high", "a.js", 1, "spawn(")
    assert signal.extra == {}
    excerpt = Excerpt(1, "a.js", 1, 1, "t")
    assert excerpt.reachability is None
    assert excerpt.is_decoded is False
    fingerprint = Fingerprint("ns.name@1.0.0", [], [], [], [], False, False, True)
    assert fingerprint.published_with_trusted_publishing
    response = AgentResponse("clean", 0.5, ["ok"], [1])
    assert response.citations == [1]


def test_signal_extra_is_not_shared_between_instances() -> None:
    first = Signal("a", "low", None, None, "")
    second = Signal("b", "low", None, None, "")
    first.extra["k"] = 1
    assert second.extra == {}


def test_get_hit_and_miss() -> None:
    bundle = make_bundle()
    hit = bundle.get(2)
    assert hit is not None and hit.file_path == "extension/b.js"
    assert bundle.get(3) is None
    assert bundle.get(0) is None


def test_json_round_trip() -> None:
    bundle = make_bundle()
    text = bundle.to_json()
    assert json.loads(text)["total_chars"] == 123
    assert EvidenceBundle.from_json(text) == bundle


def test_empty_bundle_round_trip() -> None:
    empty = EvidenceBundle(excerpts=[])
    assert EvidenceBundle.from_json(empty.to_json()) == empty


def test_xray_card_fields() -> None:
    verdict = Verdict("clean", 0.9, [], [], "stage1")
    card = XRayCard("ns.name", "Name", "1.0.0", verdict, "Looks fine.", None, None)
    assert card.ai_unavailable is False
    assert card.verdict.stage1_signals_note == ""


def test_base_error_is_an_exception() -> None:
    assert issubclass(GulyabaniError, Exception)
    assert str(GulyabaniError("plain message")) == "plain message"
