"""Shared data models and the base error type.

Plain dataclasses only. No logic beyond small helpers and JSON conversion.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["high", "medium", "low"]
Reachability = Literal["reachable", "not-reachable", "indeterminate"]


class GulyabaniError(Exception):
    """Base class for every error Gulyabani raises on purpose.

    Messages are plain English and never include a stack trace.
    """


@dataclass
class ArchiveEntry:
    path: str
    content: str | bytes  # str for text files, bytes for binary files


@dataclass
class ArchiveContents:
    entries: dict[str, ArchiveEntry]  # file path -> entry
    raw_bytes: bytes  # original .vsix bytes (for SHA-256 hashing)
    size_bytes: int


@dataclass
class Signal:
    signal_type: str  # "evil_twin", "possession", "child_process", ...
    severity: Severity
    file_path: str | None
    line_number: int | None
    evidence_text: str  # capped at 200 characters by the code that creates it
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Fingerprint:
    extension_id: str  # "namespace.name@semver"
    network_refs: list[str]
    file_path_refs: list[str]
    child_process_calls: list[str]
    activation_events: list[str]
    has_obfuscation: bool
    has_native_binary: bool
    published_with_trusted_publishing: bool


@dataclass
class Excerpt:
    number: int  # sequential, starting at 1
    file_path: str
    start_line: int
    end_line: int
    text: str  # capped at 800 characters by the code that creates it
    reachability: Reachability | None = None
    stage1_severity: Severity | None = None
    is_decoded: bool = False  # True if produced by the decoder tool
    tagged_ai_pattern: bool = False  # True if the range holds an AI-injection signal


@dataclass
class EvidenceBundle:
    excerpts: list[Excerpt]
    total_chars: int = 0

    def get(self, number: int) -> Excerpt | None:
        """Return the excerpt with this number, or None if there is none."""
        for excerpt in self.excerpts:
            if excerpt.number == number:
                return excerpt
        return None

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

    @classmethod
    def from_json(cls, data: str) -> EvidenceBundle:
        raw = json.loads(data)
        excerpts = [Excerpt(**item) for item in raw.get("excerpts", [])]
        return cls(excerpts=excerpts, total_chars=raw.get("total_chars", 0))


@dataclass
class AgentResponse:
    verdict: Literal["malicious", "clean"]
    confidence: float  # 0.0 to 1.0
    reasons: list[str]  # at most 5 items, each at most 300 characters
    citations: list[int]  # excerpt numbers, at most 10


@dataclass
class Verdict:
    verdict: Literal["clean", "suspicious", "malicious", "unscanned"]
    confidence: float  # 0.0 to 1.0
    reasons: list[str]
    citations: list[int]  # verified excerpt numbers
    stage: Literal["stage1", "stage2"]
    stage1_signals_note: str = ""  # set when Stage 2 judged Stage 1 signals benign


@dataclass
class XRayCard:
    """Fields only. Text and JSON conversion are added in task 15.5."""

    extension_id: str
    display_name: str
    version: str
    verdict: Verdict
    plain_summary: str
    what_to_do: str | None  # present when the verdict is not "clean"
    debate_summary: str | None  # present when Stage 2 ran
    ai_unavailable: bool = False  # True when Stage 2 was tried but the AI failed
