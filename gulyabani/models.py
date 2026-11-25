"""Shared data models and the base error type.

Plain dataclasses only. No logic beyond small helpers and JSON conversion.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["high", "medium", "low"]
Reachability = Literal["reachable", "not-reachable", "indeterminate"]
# How the stored verdict "unscanned" is written in user-facing JSON (CLI and API).
OUTPUT_VERDICT_COULD_NOT_BE_CHECKED = "could_not_be_checked"
# Added to user-facing JSON so `verdict.confidence` is never read as a probability (task 24.5).
INTERNAL_SCORE_NOTE = (
    "verdict.confidence is an internal evidence-strength score made by the Judge's fixed rules. "
    "It is not a probability and is never shown on the card; see evidence_strength instead."
)


class GulyabaniError(Exception):
    """Base class for every error Gulyabani raises on purpose.

    Messages are plain English and never include a stack trace.
    """


@dataclass
class ArchiveEntry:
    path: str
    content: str | bytes  # str for decoded text files, bytes for everything else

    @property
    def is_text(self) -> bool:
        return isinstance(self.content, str)


class NotFoundType:
    """Explicit "no such entry" value returned by ArchiveContents.get."""

    _instance: NotFoundType | None = None

    def __new__(cls) -> NotFoundType:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __bool__(self) -> bool:
        return False

    def __repr__(self) -> str:
        return "NotFound"


NotFound = NotFoundType()


ExcerptKind = Literal["code", "metadata", "manifest", "diff", "decoded", "sensitive"]


@dataclass
class EntryProblem:
    """Something odd about one entry name in the ZIP directory, found while reading (task 24.4).

    `kind` is "duplicate" (the same name more than once), "unsafe_path" (../, an absolute path or a
    drive letter) or "symlink" (a symbolic link entry). Nothing is ever extracted or followed.
    """

    kind: Literal["duplicate", "unsafe_path", "symlink"]
    path: str  # the entry name as written in the archive
    detail: str  # plain words: the reason, the link target, or the names the copies were read as
    other_paths: list[str] = field(default_factory=list)  # duplicates: the names the other copies were read as


@dataclass
class ArchiveContents:
    entries: dict[str, ArchiveEntry]  # file path -> entry
    raw_bytes: bytes  # original .vsix bytes (for SHA-256 hashing)
    size_bytes: int
    # path -> TextView (Req 19). A lazy cache built from decoded text only. It never
    # changes entries or raw_bytes and is not part of equality or serialization.
    # Values are text_view.TextView (typed Any to keep models free of imports).
    views: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    # Odd entry names found while reading: duplicates, unsafe paths, symbolic links (task 24.4).
    problems: list[EntryProblem] = field(default_factory=list)

    def get(self, path: str) -> ArchiveEntry | NotFoundType:
        """The entry at `path` (text or binary), or NotFound."""
        return self.entries.get(path, NotFound)

    def view(self, path: str) -> Any:
        """The TextView of a text entry, built on first use and cached (Req 19.1, 19.8).

        Built from the decoded text only; entries and raw_bytes are never changed.
        Returns None for binary entries and missing paths.
        """
        if path in self.views:
            return self.views[path]
        entry = self.entries.get(path)
        if entry is None or not entry.is_text:
            return None
        from gulyabani.text_view import build_view

        self.views[path] = build_view(path, entry.content)
        return self.views[path]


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
    is_decoded: bool = False  # True iff kind == "decoded"
    tagged_ai_pattern: bool = False  # True if the range holds an AI-injection signal
    # Added by Requirements 19-22. All have defaults, so older JSON still loads.
    kind: ExcerptKind = "code"
    is_diff: bool = False  # True iff kind == "diff" (Req 20.4)
    dense: bool = False  # built from a dense (minified) file (Req 19.7)
    physical_line: int | None = None  # physical line of the first hit (dense files)
    col_start: int | None = None  # physical column, 1-based, inclusive (dense files)
    col_end: int | None = None
    # For an excerpt made of selected lines that are not next to each other (the manifest excerpt):
    # the line numbers whose whole text is in `text`. Empty means "every line from start_line to
    # end_line" (audit A8). Has a default, so older JSON still loads.
    shown_lines: list[int] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Keep `kind`, `is_decoded` and `is_diff` consistent.

        `kind` is the source of truth. If `kind` is left at "code" but a flag is
        set (as in JSON written before `kind` existed), the flag decides the kind.
        Contradictory values raise ValueError.
        """
        if self.kind == "code":
            if self.is_decoded and self.is_diff:
                raise ValueError("An excerpt cannot be both decoded and a diff.")
            if self.is_decoded:
                self.kind = "decoded"
            elif self.is_diff:
                self.kind = "diff"
        for flag, flag_kind in (("is_decoded", "decoded"), ("is_diff", "diff")):
            wanted = self.kind == flag_kind
            if getattr(self, flag) and not wanted:
                raise ValueError(f"{flag}=True does not match kind={self.kind!r}.")
            setattr(self, flag, wanted)


@dataclass
class UnreadFile:  # Req 21.4
    path: str
    reason: Literal["binary", "too_large", "undecodable"]
    is_entry_file: bool  # named by main/browser or statically reachable from them


@dataclass
class DroppedSignal:  # Req 21.4
    signal_type: str
    severity: Severity
    file_path: str | None
    line_number: int | None


@dataclass
class Coverage:  # Req 21.4; stored with the Verdict
    code_bytes_total: int  # original byte size of all executable-code files
    sensitive_lines_total: int  # unique (file_path, line) pairs
    sensitive_lines_shown: int  # unique pairs fully inside an admitted excerpt
    signals_dropped: list[DroppedSignal]  # severity high->low, signal_type, path, line
    unread_files: list[UnreadFile]  # sorted by path
    # True when no bundle was given to AI reviewers: --no-ai, Stage 2 not run,
    # or the AI-unavailable fallback (Req 21.4, 21.6).
    stage1_only: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Coverage:
        return cls(
            code_bytes_total=raw["code_bytes_total"],
            sensitive_lines_total=raw["sensitive_lines_total"],
            sensitive_lines_shown=raw["sensitive_lines_shown"],
            signals_dropped=[DroppedSignal(**s) for s in raw.get("signals_dropped", [])],
            unread_files=[UnreadFile(**u) for u in raw.get("unread_files", [])],
            stage1_only=raw.get("stage1_only", False),
        )


def _coverage_or_none(raw: dict[str, Any] | None) -> Coverage | None:
    return None if raw is None else Coverage.from_dict(raw)


@dataclass
class GulyabaniGrimoire:
    excerpts: list[Excerpt]  # numbered from 1 in the order admitted
    header: str = ""  # rendered header, at most HEADER_MAX_CHARS (Req 21.1, 21.4)
    coverage: Coverage | None = None
    # len(render_grimoire(self)); must stay <= evidence_bundle_max_chars.
    # render_grimoire is added in court/render.py by a later task.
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
    def from_json(cls, data: str) -> GulyabaniGrimoire:
        raw = json.loads(data)
        return cls(
            excerpts=[Excerpt(**item) for item in raw.get("excerpts", [])],
            header=raw.get("header", ""),
            coverage=_coverage_or_none(raw.get("coverage")),
            total_chars=raw.get("total_chars", 0),
        )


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
    coverage: Coverage | None = None  # attached by the Judge; None for "unscanned"

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Verdict:
        data = dict(raw)
        data["coverage"] = _coverage_or_none(data.get("coverage"))
        return cls(**data)

    @classmethod
    def from_json(cls, data: str) -> Verdict:
        return cls.from_dict(json.loads(data))


@dataclass
class Finding:
    """One finding shown on the X-Ray Card. It always carries evidence: a place and a quote.

    `file_path` is `<metadata>` (lines 0 to 0) for facts from the registry, such as the publisher.
    """

    file_path: str
    start_line: int
    end_line: int
    quote: str  # verbatim text from the evidence; never empty
    severity: Severity | None
    phrase: str  # what it does, in everyday words
    technical: str  # the technical name, shown after the everyday words
    excerpt_number: int | None = None
    # Contract Gate cards only (left empty for extension cards): how sure the rule is ("likely" or
    # "uncertain"), and the line number of each line in `quote` (quote.split("\n") has the same length).
    confidence: str | None = None
    line_numbers: list[int] = field(default_factory=list)
    # Extension cards (tasks 24.1, 24.4, 24.6): set when the quote was re-verified against the file.
    column: int | None = None  # 1-based column of the quote's match; shown for cut quotes and dense files
    physical_line: int | None = None  # physical line of a virtual line (dense JS/TS); None otherwise
    location_label: str | None = None  # a place that is not a line, e.g. "extension/a.png, first bytes"


@dataclass
class MaliciousListInfo:
    """Result of the Open VSX malicious-list check, with where it came from and how old it is."""

    status: Literal["listed", "not_listed", "not_checked"]
    source: str | None = None  # address of the list file
    fetched_at: str | None = None  # ISO time the saved copy was downloaded
    age_seconds: int | None = None  # age of that copy when the card was made
    stale: bool = False  # True when the copy is older than the allowed age
    entry: str | None = None  # the matching list entry, when listed
    note: str | None = None  # plain-language reason, when not checked


@dataclass
class ChainReference:
    """A blockchain-related piece of text in an extension (task 25a.5). Informational, never a finding.

    `kind` is "evm_address" (0x and 40 hex digits) or "wallet_keyword" (for example "mnemonic").
    `line` is the physical line in the file; `column` is the 1-based column of the match.
    Gulyabani never looks an address up on any chain.
    """

    kind: Literal["evm_address", "wallet_keyword"]
    file_path: str
    line: int
    quote: str  # verbatim, cut only by gulyabani/quotes.py (with "…" marks)
    match: str  # the matched text itself
    column: int | None = None


GATES = ("extension", "contract")


@dataclass
class XRayCard:
    """The plain-language safety label of one extension version."""

    extension_id: str
    display_name: str
    version: str
    verdict: Verdict
    plain_summary: str
    what_to_do: str | None  # present when the verdict is malicious or suspicious
    debate_summary: str | None  # present when Stage 2 ran
    ai_unavailable: bool = False  # True when Stage 2 was tried but the AI failed
    findings: list[Finding] = field(default_factory=list)  # cited evidence only
    unproven_claims: list[str] = field(default_factory=list)  # claims dropped for lack of evidence
    skipped_checks: list[str] = field(default_factory=list)  # checks that did not run, and why
    malicious_list: MaliciousListInfo | None = None  # None: the check was not run
    notes: list[str] = field(default_factory=list)
    # Why the AI court (Hunter, Gulyabani, AI-assisted Judge) did not run, in plain words. None when it ran.
    ai_court_note: str | None = None
    # "high", "medium" or "low", from fixed rules (task 24.5). None for "clean" and "could not be checked".
    evidence_strength: str | None = None
    # What the card is about. "extension" cards use extension_id and version. "contract" cards (Contract
    # Gate) leave those two empty and put the source name in display_name.
    subject_kind: Literal["extension", "contract"] = "extension"
    contract_verdict: str | None = None  # the Contract Gate verdict word; contract cards only
    coverage_notes: list[str] = field(default_factory=list)  # what was and was not checked; contract cards only
    # Extension cards only (task 25a.5): addresses and wallet words found in text files. Informational.
    chain_references: list[ChainReference] = field(default_factory=list)
    # Extension cards only (task 25a.5): the Contract Gate card of a contract source the user supplied.
    attached_contract: XRayCard | None = None

    @property
    def gate(self) -> str:
        """Which gate made this card: "extension" or "contract" (task 25a.1). Written into every JSON form."""
        return self.subject_kind

    def to_output_json(self) -> str:
        """The JSON shown to users (CLI `--output json`, `POST /scan`).

        The same as `to_json`, except that an extension card whose verdict is stored as
        "unscanned" says "could_not_be_checked", the meaning of "Could not be checked" on the
        card. The stored form keeps "unscanned" so saved rows still load.
        """
        text = self.to_json()
        if self.subject_kind != "extension":
            return text
        if self.verdict.verdict != "unscanned":
            return text
        raw = json.loads(text)
        raw["verdict"]["verdict"] = OUTPUT_VERDICT_COULD_NOT_BE_CHECKED
        return json.dumps(raw, sort_keys=True)

    def to_json(self) -> str:
        attached = self.attached_contract
        raw = asdict(replace_attached(self))
        if self.subject_kind == "extension":
            # Keep the extension JSON as it was before contract cards existed; the new keys appear only when set.
            for key in ("subject_kind", "contract_verdict", "coverage_notes"):
                del raw[key]
            for finding in raw["findings"]:
                del finding["confidence"], finding["line_numbers"]
            raw["internal_score_note"] = INTERNAL_SCORE_NOTE  # task 24.5: the score is labelled, never shown
            if not self.chain_references:
                del raw["chain_references"]
            if attached is None:
                del raw["attached_contract"]
            else:
                raw["attached_contract"] = json.loads(attached.to_json())
        else:
            for finding in raw["findings"]:
                del finding["column"], finding["physical_line"], finding["location_label"]
            del raw["chain_references"], raw["attached_contract"]  # never set on a contract card
        raw["gate"] = self.gate
        return json.dumps(raw, sort_keys=True)

    @classmethod
    def from_json(cls, data: str) -> XRayCard:
        raw = json.loads(data)
        raw.pop("internal_score_note", None)  # a fixed label, not a card field
        raw.pop("version_diff", None)  # output-only field of the MCP scan_archive tool
        raw.pop("gate", None)  # derived from subject_kind
        raw["chain_references"] = [ChainReference(**c) for c in raw.get("chain_references", [])]
        attached = raw.get("attached_contract")
        raw["attached_contract"] = XRayCard.from_json(json.dumps(attached)) if attached else None
        verdict = dict(raw["verdict"])
        if verdict.get("verdict") == OUTPUT_VERDICT_COULD_NOT_BE_CHECKED:  # the output form (to_output_json)
            verdict["verdict"] = "unscanned"
        raw["verdict"] = Verdict.from_dict(verdict)
        raw["findings"] = [Finding(**f) for f in raw.get("findings", [])]
        listed = raw.get("malicious_list")
        raw["malicious_list"] = MaliciousListInfo(**listed) if listed else None
        return cls(**raw)

    def to_text(self) -> str:
        from gulyabani.xray_card import card_to_text

        return card_to_text(self)


def replace_attached(card: XRayCard) -> XRayCard:
    """A shallow copy without the attached card, so `asdict` does not walk into it (it is written by its own `to_json`)."""
    import dataclasses

    return dataclasses.replace(card, attached_contract=None)
