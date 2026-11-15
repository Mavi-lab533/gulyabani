"""Property tests for text_view.py."""

from hypothesis import given, settings

from gulyabani.text_view import build_view, physical_lines, restore, to_physical, to_virtual
from tests.strategies import st_dense_text


# Feature: core-detection-pipeline, Property 23: Dense-file virtual lines are deterministic and lossless
@settings(max_examples=100)
@given(st_dense_text())
def test_virtual_lines_are_deterministic_and_lossless(text: str) -> None:
    view = build_view("dist/min.js", text)
    assert build_view("dist/min.js", text) == view
    assert restore(view) == text

    physical = physical_lines(text)
    for number, (content, _break) in enumerate(physical, start=1):
        parts = [v.text for v in view.lines if v.physical_line == number]
        assert "".join(parts) == content
        assert parts == [""] or "" not in parts  # no empty pieces, except an empty line
    assert sum(len(v.text) for v in view.lines) == sum(len(c) for c, _ in physical)
    assert [v.number for v in view.lines] == list(range(1, len(view.lines) + 1))

    for v in view.lines:
        for col in {1, len(v.text) // 2 + 1, len(v.text)}:
            if not 1 <= col <= len(v.text):
                continue
            p_line, p_col = to_physical(view, v.number, col)
            assert physical[p_line - 1][0][p_col - 1] == v.text[col - 1]
            assert to_virtual(view, p_line, p_col) == (v.number, col)
