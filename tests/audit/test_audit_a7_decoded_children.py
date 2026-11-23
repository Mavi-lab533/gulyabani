"""A7: decoded children vanish when a diff excerpt already covers the signal.

Code path: gulyabani/court/gulyabani_grimoire.py `Admission.offer_candidate`
returns early when `offer(candidate.excerpt)` is False. `offer` is False for a
"contained" excerpt (already shown by a diff excerpt), so the decoded children
of that candidate are never offered. `build_grimoire` offers children only
through `offer_candidate`, so the decoded payload is lost from the grimoire.
"""

from __future__ import annotations

import pytest

from gulyabani.court.gulyabani_grimoire import Admission, Candidate
from gulyabani.court.windows import DIFF_NOTE
from gulyabani.models import Excerpt

PATH = "extension/src/main.js"


@pytest.mark.xfail(strict=True, reason="A7: claim not yet fixed")
def test_decoded_child_is_offered_when_its_origin_is_inside_a_diff_excerpt() -> None:
    admission = Admission(budget=100_000)
    diff_lines = [f"added{i}" for i in range(1, 11)]
    diff = Excerpt(
        number=0, file_path=PATH, start_line=1, end_line=10,
        text=DIFF_NOTE + "\n" + "\n".join(diff_lines), kind="diff",
    )
    assert admission.offer(diff)  # setup: the diff excerpt is admitted

    origin = Excerpt(number=0, file_path=PATH, start_line=3, end_line=4, text="added3\nadded4", kind="code")
    child = Excerpt(
        number=0, file_path=PATH, start_line=3, end_line=4, text="decoded payload: http://localhost/x",
        kind="decoded",
    )
    admission.offer_candidate(Candidate(origin, match_count=1, children=[child]))

    assert child in admission.admitted, "the decoded payload must still reach the grimoire"
