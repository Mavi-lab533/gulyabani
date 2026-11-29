"""Stage 1 identity checks: who published this version, and does it look like a copy?

Every check returns a `Signal` (or `None`). Metadata signals have no file path
and no line number. Nothing here runs extension code.
"""

from __future__ import annotations

import re
from typing import Any

from rapidfuzz import fuzz

from gulyabani.filter.popular import PopularExtension
from gulyabani.ingester import IngestResult
from gulyabani.models import Signal

EVIDENCE_MAX_CHARS = 200

TRUSTED_PUBLISHING_TEXT = "Prior version used trusted publishing; this version did not."

_GITHUB_OWNER = re.compile(r"github\.com[/:]+([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)/", re.I)
_LOW_VERSION = re.compile(r"^0\.0\.(\d{1,3})$")


def _clip(text: str) -> str:
    """At most EVIDENCE_MAX_CHARS characters; a cut text ends with `…`."""
    from gulyabani.quotes import clip_head

    return clip_head(text, EVIDENCE_MAX_CHARS)


def _metadata_signal(signal_type: str, severity: str, text: str, **extra: Any) -> Signal:
    return Signal(signal_type, severity, None, None, _clip(text), dict(extra))  # type: ignore[arg-type]


def _same_account(a: str, b: str) -> bool:
    return a.strip().casefold() == b.strip().casefold()


def publisher_change(result: IngestResult) -> Signal | None:
    """Medium signal when a non-verified namespace is published by a different account."""
    if result.meta.verified or result.prior is None:
        return None
    new, old = result.target.publisher, result.prior.publisher
    if not new or not old or _same_account(new, old):
        return None
    text = f"Published by '{new.strip()}'; the previous version was published by '{old.strip()}'."
    return _metadata_signal(
        "publisher_change", "medium", text, new_publisher=new.strip(), prior_publisher=old.strip()
    )


def trusted_publishing_dropped(result: IngestResult) -> Signal | None:
    """Medium signal when the prior version used trusted publishing and this one does not."""
    if result.prior is None:
        return None
    was = result.prior.meta.published_with_trusted_publishing
    now = result.target.meta.published_with_trusted_publishing
    if was and not now:
        return _metadata_signal("trusted_publishing_dropped", "medium", TRUSTED_PUBLISHING_TEXT)
    return None


def github_owner(repository_url: str | None) -> str | None:
    """The GitHub user or organisation in a repository URL, or None if it is not GitHub."""
    if not repository_url:
        return None
    match = _GITHUB_OWNER.search(repository_url.strip())
    return match.group(1) if match else None


def manifest_repository_url(manifest: dict[str, Any] | None) -> str | None:
    """The `repository` of a package.json: either a string or an object with `url`."""
    if not manifest:
        return None
    repo = manifest.get("repository")
    if isinstance(repo, str):
        return repo
    if isinstance(repo, dict) and isinstance(repo.get("url"), str):
        return repo["url"]
    return None


def github_owner_mismatch(
    namespace: str, api_repository: str | None, manifest: dict[str, Any] | None = None
) -> Signal | None:
    """Low signal when the GitHub owner differs from the Open VSX namespace.

    The repository comes from the Open VSX API field, or from package.json when
    the API has none. Non-GitHub URLs are ignored.
    """
    url = api_repository or manifest_repository_url(manifest)
    owner = github_owner(url)
    if owner is None or owner.casefold() == namespace.casefold():
        return None
    text = f"Namespace '{namespace}' differs from the GitHub owner '{owner}' of the repository."
    return _metadata_signal(
        "github_owner_mismatch", "low", text, namespace=namespace, github_owner=owner
    )


def name_collision(
    namespace: str,
    name: str,
    display_name: str,
    description: str,
    publisher: str | None,
    popular: list[PopularExtension],
    threshold: float,
) -> Signal | None:
    """Medium signal when another publisher's popular extension looks the same.

    Display name, namespace and description are each compared with the same field
    of every cached popular extension (`rapidfuzz.fuzz.token_set_ratio / 100`).
    The best score at or above `threshold` wins. Extensions from the same
    namespace are never compared with themselves.

    An extension that is itself on the popular list is never compared at all. That is
    decided by the id only: `namespace.name` equals a popular id when both are casefolded.
    The display name, the description and the score never grant it.
    """
    own_id = f"{namespace}.{name}".casefold()
    if any(entry.id.casefold() == own_id for entry in popular):
        return None
    best: tuple[float, str, PopularExtension] | None = None
    for entry in popular:
        if entry.namespace.casefold() == namespace.casefold():
            continue
        pairs = (
            ("display name", display_name, entry.display_name),
            ("namespace", namespace, entry.namespace),
            ("description", description, entry.description),
        )
        for field_name, mine, theirs in pairs:
            if not mine.strip() or not theirs.strip():
                continue
            score = fuzz.token_set_ratio(mine, theirs) / 100
            if score >= threshold and (best is None or score > best[0]):
                best = (score, field_name, entry)
    if best is None:
        return None
    score, field_name, entry = best
    text = (
        f"Its {field_name} is {score:.0%} similar to '{entry.id}' (publisher '{entry.namespace}'); "
        f"this extension is from '{namespace}' (published by '{publisher or 'unknown'}')."
    )
    return _metadata_signal(
        "name_collision", "medium", text, similar_to=entry.id, score=round(score, 3), field=field_name
    )


def low_version_signal(version: str, has_history: bool) -> Signal | None:
    """Low signal for a 0.0.x version (x up to 999) on an extension with no earlier versions."""
    if has_history or not _LOW_VERSION.match(version):
        return None
    return _metadata_signal(
        "low_version_number", "low", f"Version {version} is the first and has a very low number."
    )
