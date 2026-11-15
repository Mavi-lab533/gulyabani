"""Shared Hypothesis strategies."""

from hypothesis import strategies as st

from gulyabani.models import EvidenceBundle, Excerpt

MAX_EXCERPT_CHARS = 800
MAX_BUNDLE_CHARS = 8000

_text = st.text(max_size=MAX_EXCERPT_CHARS)
_path = st.text(min_size=1, max_size=40)
_reach = st.sampled_from(["reachable", "not-reachable", "indeterminate", None])
_severity = st.sampled_from(["high", "medium", "low", None])


@st.composite
def st_excerpt(draw, number: int, text: str) -> Excerpt:
    start = draw(st.integers(min_value=1, max_value=10_000))
    length = draw(st.integers(min_value=0, max_value=200))
    return Excerpt(
        number=number,
        file_path=draw(_path),
        start_line=start,
        end_line=start + length,
        text=text,
        reachability=draw(_reach),
        stage1_severity=draw(_severity),
        is_decoded=draw(st.booleans()),
        tagged_ai_pattern=draw(st.booleans()),
    )


@st.composite
def st_evidence_bundle(draw) -> EvidenceBundle:
    """Bundles with sequential numbers, texts of at most 800 chars, total at most 8,000."""
    texts = draw(st.lists(_text, max_size=10))
    kept: list[str] = []
    total = 0
    for text in texts:
        if total + len(text) > MAX_BUNDLE_CHARS:
            break
        kept.append(text)
        total += len(text)
    excerpts = [draw(st_excerpt(i, t)) for i, t in enumerate(kept, start=1)]
    return EvidenceBundle(excerpts=excerpts, total_chars=total)
