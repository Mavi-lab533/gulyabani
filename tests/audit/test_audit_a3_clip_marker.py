"""A3: text that is shortened must end with the "…" (U+2026) marker.

Claim: `first_quote_line` returns one line, so `xray_card._clip_quote` never sees that more lines were
dropped and the card quote lacks the marker. The same check was asked for `cap_strings`,
`static_rules._clip_evidence`, `identity._clip` and `fingerprint._possession_text`.

Code paths:
- gulyabani/xray_card.py: first_quote_line (148), _clip_quote (114), finding_from_excerpt, render_card
- gulyabani/ai_adapter.py: cap_strings (185)
- gulyabani/filter/static_rules.py: _clip_evidence (228)
- gulyabani/filter/identity.py: _clip (26) cuts with ASCII "..." instead of "…"
- gulyabani/filter/fingerprint.py: _possession_text (486) is NOT affected (text never exceeds 200
  characters), so it has no test.
"""

from __future__ import annotations

import pytest

from gulyabani.ai_adapter import cap_strings
from gulyabani.filter import identity, static_rules
from gulyabani.models import Excerpt, GulyabaniGrimoire, Verdict
from gulyabani.xray_card import card_to_text, render_card

MARK = "\u2026"


@pytest.mark.xfail(strict=True, reason="A3: claim not yet fixed")
def test_card_quote_of_a_multi_line_excerpt_ends_with_the_marker() -> None:
    excerpt = Excerpt(
        number=1, file_path="extension/src/main.js", start_line=1, end_line=2,
        text="alpha_call();\nbeta_call();",
    )
    verdict = Verdict("malicious", 0.9, [], [1], "stage2")
    card = render_card("acme.tool", "Tool", "1.0.0", verdict, bundle=GulyabaniGrimoire(excerpts=[excerpt]))
    assert [f.quote for f in card.findings] == ["alpha_call();" + MARK]
    assert '"alpha_call();' + MARK + '"' in card_to_text(card)


@pytest.mark.xfail(strict=True, reason="A3: claim not yet fixed")
def test_cap_strings_marks_a_cut_string() -> None:
    out = cap_strings("x" * 50, {"type": "string"}, 10)
    assert len(out) <= 10
    assert out.endswith(MARK)


@pytest.mark.xfail(strict=True, reason="A3: claim not yet fixed")
def test_static_rules_clip_evidence_marks_a_cut_line() -> None:
    out = static_rules._clip_evidence("a" * 300, 0)
    assert len(out) <= static_rules.EVIDENCE_MAX_CHARS
    assert out.endswith(MARK)


@pytest.mark.xfail(strict=True, reason="A3: claim not yet fixed")
def test_identity_clip_marks_a_cut_text_with_the_unicode_marker() -> None:
    out = identity._clip("a" * 300)
    assert len(out) <= identity.EVIDENCE_MAX_CHARS
    assert out.endswith(MARK)
