"""Tests for the rendered bundle text (task 12.20)."""

from __future__ import annotations

from gulyabani.court.render import excerpt_cost, label_line, render_grimoire, short_name
from gulyabani.models import GulyabaniGrimoire, Excerpt


def test_exact_output_for_a_small_bundle() -> None:
    bundle = GulyabaniGrimoire(
        excerpts=[
            Excerpt(1, "<metadata>", 0, 0, "Prior version used trusted publishing.", kind="metadata"),
            Excerpt(2, "extension/a.js", 3, 4, "one\ntwo"),
        ],
        header="HEADER\n",
    )
    assert render_grimoire(bundle) == (
        "HEADER\n"
        "[#1] metadata <metadata> metadata\nPrior version used trusted publishing.\n\n"
        "[#2] code extension/a.js lines 3-4\none\ntwo\n\n"
    )


def test_a_60_character_path_is_unchanged_and_61_is_shortened_to_60() -> None:
    assert short_name("a" * 60) == "a" * 60
    shortened = short_name("a" * 61)
    assert shortened == "a" * 59 + "…" and len(shortened) == 60


def test_unicode_paths_are_counted_in_code_points() -> None:
    path = "字" * 61
    assert short_name(path) == "字" * 59 + "…"


def test_stored_path_is_not_changed_by_rendering() -> None:
    excerpt = Excerpt(1, "p" * 80, 1, 1, "x")
    label_line(excerpt)
    assert excerpt.file_path == "p" * 80
    assert "p" * 59 + "…" in label_line(excerpt)


def test_cost_equals_the_rendered_length() -> None:
    excerpt = Excerpt(0, "extension/" + "d" * 70 + ".js", 10, 12, "héllo\nwörld\n字字")
    bundle = GulyabaniGrimoire(excerpts=[Excerpt(7, excerpt.file_path, 10, 12, excerpt.text)])
    assert excerpt_cost(excerpt, 7) == len(render_grimoire(bundle))


def test_total_chars_invariant_for_a_hand_built_bundle() -> None:
    bundle = GulyabaniGrimoire(excerpts=[Excerpt(1, "a.js", 1, 1, "x"), Excerpt(2, "b.js", 2, 2, "y")], header="H\n")
    bundle.total_chars = len(render_grimoire(bundle))
    assert bundle.total_chars == len("H\n") + excerpt_cost(bundle.excerpts[0], 1) + excerpt_cost(bundle.excerpts[1], 2)
