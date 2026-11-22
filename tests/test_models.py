"""Unit tests for models.py."""

import json

import pytest

from gulyabani.models import (
    AgentResponse,
    ArchiveContents,
    ArchiveEntry,
    Coverage,
    DroppedSignal,
    GulyabaniGrimoire,
    UnreadFile,
    Excerpt,
    Fingerprint,
    GulyabaniError,
    Signal,
    Verdict,
    XRayCard,
)


def make_grimoire() -> GulyabaniGrimoire:
    return GulyabaniGrimoire(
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
    bundle = make_grimoire()
    hit = bundle.get(2)
    assert hit is not None and hit.file_path == "extension/b.js"
    assert bundle.get(3) is None
    assert bundle.get(0) is None


def test_json_round_trip() -> None:
    bundle = make_grimoire()
    text = bundle.to_json()
    assert json.loads(text)["total_chars"] == 123
    assert GulyabaniGrimoire.from_json(text) == bundle


def test_empty_bundle_round_trip() -> None:
    empty = GulyabaniGrimoire(excerpts=[])
    assert GulyabaniGrimoire.from_json(empty.to_json()) == empty


def test_xray_card_fields() -> None:
    verdict = Verdict("clean", 0.9, [], [], "stage1")
    card = XRayCard("ns.name", "Name", "1.0.0", verdict, "Looks fine.", None, None)
    assert card.ai_unavailable is False
    assert card.verdict.stage1_signals_note == ""


# --- Requirements 19-22 additions (task 1.13) ------------------------------


def make_coverage() -> Coverage:
    return Coverage(
        code_bytes_total=4096,
        sensitive_lines_total=7,
        sensitive_lines_shown=5,
        signals_dropped=[DroppedSignal("child_process", "high", "extension/a.js", 12)],
        unread_files=[UnreadFile("extension/blob.bin", "binary", False)],
        stage1_only=True,
    )


def test_new_fields_have_defaults() -> None:
    excerpt = Excerpt(1, "a.js", 1, 1, "t")
    assert excerpt.kind == "code"
    assert excerpt.is_diff is False and excerpt.dense is False
    assert excerpt.physical_line is None
    assert excerpt.col_start is None and excerpt.col_end is None
    bundle = GulyabaniGrimoire(excerpts=[])
    assert bundle.header == "" and bundle.coverage is None
    assert Verdict("clean", 1.0, [], [], "stage1").coverage is None
    assert Coverage(0, 0, 0, [], []).stage1_only is False


def test_archive_views_not_in_equality_or_repr() -> None:
    a = ArchiveContents({}, b"", 0)
    b = ArchiveContents({}, b"", 0, views={"x.js": object()})
    assert a == b
    assert "views" not in repr(b)


def test_round_trip_with_every_new_field() -> None:
    bundle = GulyabaniGrimoire(
        excerpts=[
            Excerpt(1, "extension/package.json", 1, 3, "{}", kind="manifest"),
            Excerpt(2, "extension/a.js", 4, 4, "+ spawn()", kind="diff", is_diff=True),
            Excerpt(
                3,
                "extension/dist/min.js",
                10,
                12,
                "x();y();",
                kind="sensitive",
                dense=True,
                physical_line=1,
                col_start=200,
                col_end=260,
                stage1_severity="medium",
            ),
            Excerpt(4, "extension/b.js", 2, 2, "decoded", kind="decoded"),
        ],
        header="Extension: demo\nFiles: 3",
        coverage=make_coverage(),
        total_chars=321,
    )
    assert GulyabaniGrimoire.from_json(bundle.to_json()) == bundle


def test_old_json_without_new_fields_still_loads() -> None:
    old = json.dumps(
        {
            "excerpts": [
                {
                    "number": 1,
                    "file_path": "extension/a.js",
                    "start_line": 1,
                    "end_line": 2,
                    "text": "x",
                    "reachability": None,
                    "stage1_severity": None,
                    "is_decoded": True,
                    "tagged_ai_pattern": False,
                }
            ],
            "total_chars": 10,
        }
    )
    bundle = GulyabaniGrimoire.from_json(old)
    excerpt = bundle.excerpts[0]
    assert excerpt.kind == "decoded" and excerpt.is_decoded
    assert excerpt.is_diff is False and excerpt.dense is False
    assert bundle.header == "" and bundle.coverage is None


def test_coverage_and_verdict_round_trip() -> None:
    coverage = make_coverage()
    assert Coverage.from_dict(coverage.to_dict()) == coverage
    verdict = Verdict("suspicious", 0.5, ["r"], [2], "stage2", "note", coverage)
    assert Verdict.from_json(verdict.to_json()) == verdict
    plain = Verdict("unscanned", 0.0, [], [], "stage1")
    assert Verdict.from_json(plain.to_json()) == plain


def test_old_verdict_json_without_coverage_loads() -> None:
    old = json.dumps(
        {
            "verdict": "clean",
            "confidence": 0.9,
            "reasons": [],
            "citations": [],
            "stage": "stage1",
            "stage1_signals_note": "",
        }
    )
    assert Verdict.from_json(old).coverage is None


@pytest.mark.parametrize(
    "kind", ["code", "metadata", "manifest", "diff", "decoded", "sensitive"]
)
def test_flag_invariants_follow_kind(kind: str) -> None:
    excerpt = Excerpt(1, "a.js", 1, 1, "t", kind=kind)
    assert excerpt.is_diff == (kind == "diff")
    assert excerpt.is_decoded == (kind == "decoded")


def test_flag_sets_kind_when_kind_is_default() -> None:
    assert Excerpt(1, "a.js", 1, 1, "t", is_diff=True).kind == "diff"
    assert Excerpt(1, "a.js", 1, 1, "t", is_decoded=True).kind == "decoded"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"kind": "manifest", "is_diff": True},
        {"kind": "diff", "is_decoded": True},
        {"is_diff": True, "is_decoded": True},
    ],
)
def test_contradictory_flags_rejected(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        Excerpt(1, "a.js", 1, 1, "t", **kwargs)


def test_base_error_is_an_exception() -> None:
    assert issubclass(GulyabaniError, Exception)
    assert str(GulyabaniError("plain message")) == "plain message"
