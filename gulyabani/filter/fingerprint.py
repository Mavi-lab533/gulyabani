"""Stage 1 behavior fingerprint: what does this version of the extension do?

The fingerprint is a small, stable summary of one extension version: which hosts
its code mentions, which file paths, whether it starts processes, when it
activates, whether it hides data in large encoded blobs, and whether it ships a
native binary. Two versions are compared later (Possession, task 7).

Everything here reads text only. Nothing is executed or written to disk.

Known limits (also listed in the docs):
- Only text entries are read. A source file that was kept as bytes (too large or
  not UTF-8) adds nothing to the fingerprint. The Coverage report lists such files.
- Hosts and paths are found with plain patterns. Names built at run time
  (`"ht" + "tp://"`) are not seen.
- A bare dotted quad such as a four-part version number (`10.0.19041.0`) looks
  like an IPv4 address and is recorded as one.
- Large encoded data that is legitimate (an embedded image or font) counts as a blob.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from gulyabani.archive_reader import MANIFEST_PATH, extension_of
from gulyabani.config import Settings
from gulyabani.constants import MAX_LOCATIONS_PER_CLASS, MAX_LOCATIONS_TOTAL
from gulyabani.models import ArchiveContents, Fingerprint, GulyabaniError, Signal

if TYPE_CHECKING:
    from gulyabani.version_diff import AddedLine

log = logging.getLogger(__name__)

# Files whose code is scanned (Req 5.3 list).
EXECUTABLE_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".py", ".sh", ".ps1"})
# child_process calls are a Node.js feature, so only JavaScript and TypeScript are checked.
SCRIPT_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"})
# Req 3.1. Images, fonts and other assets never count.
NATIVE_BINARY_EXTENSIONS = frozenset({".node", ".exe", ".dll", ".so", ".dylib", ".wasm"})

BLOB_MIN_CHARS = 64
BLOB_MIN_DISTINCT_CHARS = 8  # a run of "=====" or "/////" is a banner, not data
MAX_PATH_REF_CHARS = 260
CHILD_PROCESS_NAMES = frozenset({"spawn", "exec", "execFile", "fork"})

_ID = re.compile(r"^([^@\s]+)@([^@\s]+)$")


class FingerprintError(GulyabaniError):
    """A fingerprint could not be computed or stored."""


# --- hosts and IP addresses (shared with campaign memory, task 9.4) --------------

_URL_HOST = re.compile(
    r"\b(?:https?|wss?|ftps?)://"
    r"(?:[^\s/?#'\"`<>\\@]*@)?"  # optional user:password@
    r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)",
    re.IGNORECASE,
)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_BARE_IPV4 = re.compile(rf"(?<![\w.])(?:{_OCTET}\.){{3}}{_OCTET}(?!\d|\.\d)")


# Public names, shared with the static rules.
URL_HOST_PATTERN = _URL_HOST
BARE_IPV4_PATTERN = _BARE_IPV4


def extract_endpoints(text: str) -> list[str]:
    """Hostnames and IP addresses mentioned in `text`, lower-cased, sorted, no duplicates.

    Finds hosts in `http`, `https`, `ws`, `wss`, `ftp` and `ftps` URLs (ports and
    user names are dropped, IPv6 keeps its brackets removed) and bare IPv4
    addresses. A URL whose host is built at run time (`http://${host}`) has no
    host to report and is skipped.
    """
    found: set[str] = set()
    for match in _URL_HOST.finditer(text):
        host = match.group(1).lower()
        found.add(host[1:-1] if host.startswith("[") else host)
    for match in _BARE_IPV4.finditer(text):
        found.add(match.group())
    return sorted(found)


# --- file paths -------------------------------------------------------------------

_STRING_LITERAL = re.compile(r"'((?:[^'\\\n]|\\.)*)'|\"((?:[^\"\\\n]|\\.)*)\"|`((?:[^`\\\n]|\\.)*)`")
_POSIX_PATH = re.compile(r"^(?:~(?:[/\\]\S*)?|/[A-Za-z0-9_.~$-]\S*)$")
_WINDOWS_PATH = re.compile(r"^[A-Za-z]:[\\/]")


def _unescape_backslashes(value: str) -> str:
    return value.replace("\\\\", "\\")


def extract_file_paths(text: str) -> list[str]:
    """String literals that look like file paths: `/etc/x`, `~/x`, `C:\\x`. Sorted, unique."""
    found: set[str] = set()
    for match in _STRING_LITERAL.finditer(text):
        value = _unescape_backslashes(match.group(1) or match.group(2) or match.group(3) or "")
        if not value or len(value) > MAX_PATH_REF_CHARS:
            continue
        if _POSIX_PATH.match(value) or _WINDOWS_PATH.match(value):
            found.add(value)
    return sorted(found)


# --- child_process ----------------------------------------------------------------

_CP_MODULE = r"""['"](?:node:)?child_process['"]"""
_CP_DESTRUCTURE = re.compile(
    r"(?:const|let|var)?\s*\{([^{}]*)\}\s*=\s*require\(\s*" + _CP_MODULE + r"\s*\)"
    r"|import\s*\{([^{}]*)\}\s*from\s*" + _CP_MODULE
)
_CP_NAMESPACE = re.compile(
    r"([A-Za-z_$][\w$]*)\s*=\s*require\(\s*" + _CP_MODULE + r"\s*\)"
    r"|import\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s*" + _CP_MODULE
)
_CP_INLINE = re.compile(
    r"require\(\s*" + _CP_MODULE + r"\s*\)\s*\.\s*(spawn|exec|execFile|fork)(?:Sync)?\s*\("
)


def _import_item(item: str) -> tuple[str, str] | None:
    """`exec`, `exec: run` or `exec as run` -> ("exec", "run"). Other names -> None."""
    parts = [p for p in re.split(r"\s*(?::|\bas\b)\s*", item.strip()) if p]
    if not parts:
        return None
    original = _base_name(parts[0])  # `execSync` is reported as `exec`
    alias = parts[1] if len(parts) > 1 else parts[0]
    return (original, alias) if original in CHILD_PROCESS_NAMES else None


def _base_name(name: str) -> str:
    return name[:-4] if name.endswith("Sync") else name


def find_child_process_call_spans(text: str) -> list[tuple[str, int, int]]:
    """Where child_process functions are called: (name, start, end) offsets in `text`.

    Same rules as `find_child_process_calls`. `name` is the original function
    name (spawn, exec, execFile, fork) without a `Sync` suffix. Sorted by start
    offset. The static rules use this to report line numbers.
    """
    if "child_process" not in text:
        return []
    spans: set[tuple[str, int, int]] = set()
    function_aliases: dict[str, str] = {}
    for match in _CP_DESTRUCTURE.finditer(text):
        for item in (match.group(1) or match.group(2) or "").split(","):
            parsed = _import_item(item)
            if parsed:
                function_aliases[parsed[1]] = parsed[0]
    for match in _CP_INLINE.finditer(text):
        spans.add((match.group(1), match.start(), match.end()))
    for name, original in function_aliases.items():
        for call in re.finditer(rf"(?<![\w$.]){re.escape(name)}\s*\(", text):
            spans.add((original, call.start(), call.end()))
    namespaces = {m.group(1) or m.group(2) for m in _CP_NAMESPACE.finditer(text)}
    for space in namespaces:
        pattern = rf"(?<![\w$.]){re.escape(space)}\s*\.\s*(spawn|exec|execFile|fork)(Sync)?\s*\("
        for call in re.finditer(pattern, text):
            spans.add((call.group(1), call.start(), call.end()))
    return sorted(spans, key=lambda s: (s[1], s[0], s[2]))


def find_child_process_calls(text: str) -> list[str]:
    """Names of child_process functions that this source calls: spawn, exec, execFile, fork.

    A call counts only when the file imports Node's `child_process` module, so
    `regex.exec(...)` in an unrelated file is not reported. Names imported with
    a new name (`{ exec: run }`, `{ exec as run }`) and namespace imports
    (`const cp = require("child_process")`, then `cp.spawn(...)`) are followed.
    The `Sync` variants are reported under the base name. Sorted, unique.
    """
    return sorted({name for name, _, _ in find_child_process_call_spans(text)})


# --- obfuscation ------------------------------------------------------------------

_BLOB = re.compile(r"[A-Za-z0-9+/]{%d,}={0,2}" % BLOB_MIN_CHARS)
_HEX_ONLY = re.compile(r"^[0-9A-Fa-f]+$")


def blob_decoded_size(run: str) -> int:
    """Bytes a base64 or hex run would decode to. A run of only hex digits counts as hex."""
    body = run.rstrip("=")
    if _HEX_ONLY.match(body):
        return len(body) // 2
    return len(body) * 3 // 4


def has_encoded_blob(text: str, min_decoded_bytes: int) -> bool:
    """True if `text` holds a contiguous base64 or hex string that is long enough.

    The string needs at least 64 characters, at least 8 different characters
    (so a banner like `//////` never counts) and a decoded size of MORE than
    `min_decoded_bytes` (Req 5.2: "exceeds"; the same rule as `static_rules.blob_hits`
    and the Decoder_Tool, audit A12).
    """
    for match in _BLOB.finditer(text):
        run = match.group()
        if len(set(run)) >= BLOB_MIN_DISTINCT_CHARS and blob_decoded_size(run) > min_decoded_bytes:
            return True
    return False


_EVAL_CALL = re.compile(r"(?<![\w$])eval\s*\(")
_EVAL_TOKEN = re.compile(r"(?<![\w$])eval\s*\(|[()'\"`]")
_STRING_END = {
    "'": re.compile(r"(?:[^'\\\n]|\\.)*'"),
    '"': re.compile(r'(?:[^"\\\n]|\\.)*"'),
    "`": re.compile(r"(?:[^`\\]|\\.)*`", re.DOTALL),
}


def has_eval_chain(text: str) -> bool:
    """True if one `eval(` call sits inside another (2 or more levels).

    Brackets are counted outside string literals, so a `)` inside a string does
    not close a call. An `eval(` written inside a string that is itself inside
    an `eval(` call (`eval("eval('x')")`) also counts. One linear pass.
    """
    stack: list[bool] = []  # one entry per open "(": True for an eval call
    evals_open = 0
    pos = 0
    while True:
        match = _EVAL_TOKEN.search(text, pos)
        if match is None:
            return False
        token = match.group()
        pos = match.end()
        if len(token) == 1 and token in "'\"`":
            string = _STRING_END[token].match(text, pos)
            if string is not None:
                if evals_open and _EVAL_CALL.search(text, pos, string.end()):
                    return True
                pos = string.end()
        elif token == "(":
            stack.append(False)
        elif token == ")":
            if stack and stack.pop():
                evals_open -= 1
        else:  # "eval("
            if evals_open:
                return True
            stack.append(True)
            evals_open += 1


# --- manifest ---------------------------------------------------------------------


def read_activation_events(archive: ArchiveContents) -> list[str]:
    """The `activationEvents` strings of package.json, in manifest order, without duplicates.

    Raises FingerprintError if the manifest is missing or is not a JSON object,
    because a fingerprint without it would be partial.
    """
    entry = archive.entries.get(MANIFEST_PATH)
    if entry is None:
        raise FingerprintError(f"The archive has no {MANIFEST_PATH}.")
    try:
        raw = entry.content if entry.is_text else entry.content.decode("utf-8-sig")  # type: ignore[union-attr]
        manifest: Any = json.loads(raw.lstrip("\ufeff"))
    except (UnicodeDecodeError, ValueError):
        raise FingerprintError(f"The archive's {MANIFEST_PATH} is not valid JSON.") from None
    if not isinstance(manifest, dict):
        raise FingerprintError(f"The archive's {MANIFEST_PATH} is not a JSON object.")
    events = manifest.get("activationEvents")
    if not isinstance(events, list):
        return []
    return list(dict.fromkeys(e for e in events if isinstance(e, str)))


# --- the fingerprint --------------------------------------------------------------


def has_native_binary(archive: ArchiveContents) -> bool:
    """True if any entry (text or bytes) has a native or executable extension."""
    return any(extension_of(path) in NATIVE_BINARY_EXTENSIONS for path in archive.entries)


def _executable_texts(archive: ArchiveContents) -> Iterator[tuple[str, str]]:
    """(path, text) of every decoded executable-code entry, in path order."""
    for path in sorted(archive.entries):
        entry = archive.entries[path]
        if entry.is_text and extension_of(path) in EXECUTABLE_EXTENSIONS:
            yield path, entry.content  # type: ignore[misc]


def compute_fingerprint(
    extension_id: str,
    archive: ArchiveContents,
    *,
    published_with_trusted_publishing: bool = False,
    min_blob_decoded_bytes: int = 512,
) -> Fingerprint:
    """Build the fingerprint of one version from its archive. Pure and deterministic.

    `extension_id` is `namespace.name@semver`. Raises FingerprintError when the
    fingerprint cannot be built; nothing partial is returned.
    """
    try:
        events = read_activation_events(archive)
        hosts: set[str] = set()
        paths: set[str] = set()
        calls: set[str] = set()
        obfuscated = False
        for path, text in _executable_texts(archive):
            hosts.update(extract_endpoints(text))
            paths.update(extract_file_paths(text))
            if extension_of(path) in SCRIPT_EXTENSIONS:
                calls.update(f"{path}:{name}" for name in find_child_process_calls(text))
                obfuscated = obfuscated or has_eval_chain(text)
            obfuscated = obfuscated or has_encoded_blob(text, min_blob_decoded_bytes)
        return Fingerprint(
            extension_id=extension_id,
            network_refs=sorted(hosts),
            file_path_refs=sorted(paths),
            child_process_calls=sorted(calls),
            activation_events=events,
            has_obfuscation=obfuscated,
            has_native_binary=has_native_binary(archive),
            published_with_trusted_publishing=published_with_trusted_publishing,
        )
    except FingerprintError:
        raise
    except Exception as exc:  # keep the promise: never return a partial fingerprint
        raise FingerprintError(
            f"Could not compute the fingerprint of {extension_id}: {type(exc).__name__}: {exc}"
        ) from None


# --- storage ----------------------------------------------------------------------


def split_version_id(version_id: str) -> tuple[str, str]:
    """`namespace.name@semver` -> (`namespace.name`, `semver`). Raises FingerprintError."""
    match = _ID.match(version_id)
    if match is None or "." not in match.group(1):
        raise FingerprintError(
            f"'{version_id}' is not a version id. Expected 'namespace.name@semver'."
        )
    return match.group(1), match.group(2)


@contextmanager
def _transaction(conn: sqlite3.Connection) -> Iterator[None]:
    """One atomic write. Joins a transaction the caller already started."""
    if conn.in_transaction:
        yield
        return
    conn.execute("BEGIN")
    try:
        yield
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


def ensure_version_rows(conn: sqlite3.Connection, version_id: str) -> None:
    """Create the `extensions` and `extension_versions` rows if they are missing.

    Existing rows are left unchanged (a minimal upsert, never an overwrite).
    """
    extension_id, semver = split_version_id(version_id)
    stamp = datetime.now(UTC).isoformat()
    with _transaction(conn):
        conn.execute(
            "INSERT OR IGNORE INTO extensions (id, fetched_at) VALUES (?, ?)", (extension_id, stamp)
        )
        conn.execute(
            "INSERT OR IGNORE INTO extension_versions (id, extension_id, semver, fetched_at) "
            "VALUES (?, ?, ?, ?)",
            (version_id, extension_id, semver, stamp),
        )


def store_fingerprint(
    conn: sqlite3.Connection,
    version_id: str,
    fp: Fingerprint,
    *,
    archive_sha256: str | None = None,
    min_blob_decoded_bytes: int | None = None,
) -> None:
    """Save `fp` for `version_id`, replacing an older row. All-or-nothing.

    `archive_sha256` and `min_blob_decoded_bytes` record what the fingerprint was computed from, so
    it is reused only for the same inputs (audit A12). A row without them is never reused.
    """
    split_version_id(version_id)
    payload = json.dumps(asdict(fp), sort_keys=True)
    with _transaction(conn):
        ensure_version_rows(conn, version_id)
        conn.execute(
            "INSERT OR REPLACE INTO fingerprints "
            "(version_id, fingerprint_json, computed_at, archive_sha256, min_blob_decoded_bytes) "
            "VALUES (?, ?, ?, ?, ?)",
            (version_id, payload, datetime.now(UTC).isoformat(), archive_sha256, min_blob_decoded_bytes),
        )


def _stored_inputs(conn: sqlite3.Connection, version_id: str) -> tuple[str | None, int | None]:
    """(archive SHA-256, blob threshold) that the stored fingerprint was computed from, or (None, None)."""
    row = conn.execute(
        "SELECT archive_sha256, min_blob_decoded_bytes FROM fingerprints WHERE version_id = ?", (version_id,)
    ).fetchone()
    return (row[0], row[1]) if row is not None else (None, None)


def archive_sha256(archive: ArchiveContents) -> str:
    """SHA-256 of the archive bytes, as lowercase hex."""
    return hashlib.sha256(archive.raw_bytes).hexdigest()


def load_fingerprint(conn: sqlite3.Connection, version_id: str) -> Fingerprint | None:
    """The stored fingerprint, or None if there is none or the row cannot be read."""
    row = conn.execute(
        "SELECT fingerprint_json FROM fingerprints WHERE version_id = ?", (version_id,)
    ).fetchone()
    if row is None:
        return None
    try:
        return Fingerprint(**json.loads(row[0]))
    except (ValueError, TypeError):
        log.warning("The stored fingerprint of %s is unreadable and will be recomputed.", version_id)
        return None


# --- Possession: capability classes (Req 3.3, 3.4, 20.5) ---------------------------

CAPABILITY_CLASSES: tuple[str, ...] = (
    "new_network_host",
    "new_child_process",
    "new_obfuscation",
    "new_wildcard_activation",
    "new_native_binary",
)
WILDCARD_ACTIVATION_EVENTS = frozenset({"*", "onStartupFinished"})

_CLASS_PHRASES = {
    "new_network_host": "contacts a new network host",
    "new_child_process": "starts other programs",
    "new_obfuscation": "hides data in encoded blobs",
    "new_wildcard_activation": "runs at every start",
    "new_native_binary": "ships a native binary",
}


def _default_allowlist() -> frozenset[str]:
    from gulyabani.filter.static_rules import DEFAULT_URL_ALLOWLIST

    return frozenset(DEFAULT_URL_ALLOWLIST)


def _outside(hosts: Iterable[str], allowlist: Iterable[str] | None) -> set[str]:
    allowed = _default_allowlist() if allowlist is None else {h.lower() for h in allowlist}
    return {h for h in hosts if h.lower() not in allowed}


def capability_classes(fp: Fingerprint, allowlist: Iterable[str] | None = None) -> frozenset[str]:
    """The capability classes a fingerprint shows on its own, in the sense of Req 3.3.

    `new_network_host` here means "has a host outside the allowlist". Whether that
    host is new is decided by `gained_classes`. `allowlist=None` uses the default list.
    """
    present: set[str] = set()
    if _outside(fp.network_refs, allowlist):
        present.add("new_network_host")
    if fp.child_process_calls:
        present.add("new_child_process")
    if fp.has_obfuscation:
        present.add("new_obfuscation")
    if WILDCARD_ACTIVATION_EVENTS & set(fp.activation_events):
        present.add("new_wildcard_activation")
    if fp.has_native_binary:
        present.add("new_native_binary")
    return frozenset(present)


def gained_classes(
    prior: Fingerprint, target: Fingerprint, allowlist: Iterable[str] | None = None
) -> list[str]:
    """Classes present in `target` and absent in `prior`, in the fixed class order.

    A network host is new when it is outside the allowlist and not among the
    prior version's hosts (allowlisted or not).
    """
    now = capability_classes(target, allowlist)
    before = capability_classes(prior, allowlist)
    gained = now - before
    if _outside(target.network_refs, allowlist) - set(prior.network_refs):
        gained = gained | {"new_network_host"}
    else:
        gained = gained - {"new_network_host"}
    return [c for c in CAPABILITY_CLASSES if c in gained]


def _possession_text(gained: list[str]) -> str:
    phrases = ", ".join(_CLASS_PHRASES[c] for c in gained)
    from gulyabani.quotes import clip_head

    return clip_head(f"New in this version, not in the previous one: {phrases}.", 200)


def detect_possession(
    prior_fp: Fingerprint | None,
    target_fp: Fingerprint | None,
    *,
    allowlist: Iterable[str] | None = None,
    added_lines: list[AddedLine] | None = None,
    target_archive: ArchiveContents | None = None,
    prior_archive: ArchiveContents | None = None,
    settings: Settings | None = None,
) -> Signal | None:
    """The Possession signal for a version pair, or None (Req 3.3, 3.4, 3.6, 20.5).

    Skipped (None) when either fingerprint is missing. One gained class gives
    "medium", two or more give "high", none gives no signal. The signal has no
    file path (it is a metadata signal). `extra` holds `gained_classes`,
    `divergence_metric` (display only, never used for severity) and
    `locations`: `{class: [[path, line], ...]}` with at most 3 per class and 15
    in total, from `added_lines`. A class with no introducing line gets [].
    """
    if prior_fp is None or target_fp is None:
        return None
    from gulyabani.version_diff import locate_class_lines, url_allowlist

    hosts = url_allowlist(target_archive, prior=prior_archive) if allowlist is None else frozenset(h.lower() for h in allowlist)
    gained = gained_classes(prior_fp, target_fp, hosts)
    if not gained:
        return None
    locations: dict[str, list[list[Any]]] = {c: [] for c in gained}
    if added_lines and target_archive is not None:
        active = settings or Settings()
        budget = MAX_LOCATIONS_TOTAL
        for cls in gained:
            found = locate_class_lines(cls, added_lines, target_archive, prior_fp, active, allowlist=hosts)
            chosen = found[: min(MAX_LOCATIONS_PER_CLASS, budget)]
            locations[cls] = [[path, line] for path, line in chosen]
            budget -= len(chosen)
    return Signal(
        signal_type="possession",
        severity="medium" if len(gained) == 1 else "high",
        file_path=None,
        line_number=None,
        evidence_text=_possession_text(gained),
        extra={
            "gained_classes": gained,
            "divergence_metric": len(gained) / len(CAPABILITY_CLASSES),
            "locations": locations,
        },
    )


@dataclass
class FingerprintResult:
    """Outcome for one version. `error` is set when no fingerprint could be made."""

    version_id: str
    fingerprint: Fingerprint | None
    error: str | None = None
    reused: bool = False  # True when the stored fingerprint was used

    @property
    def excluded_from_possession(self) -> bool:
        """A version without a fingerprint takes no part in divergence scoring (Req 3.6)."""
        return self.fingerprint is None


def fingerprint_for_version(
    conn: sqlite3.Connection,
    version_id: str,
    archive: ArchiveContents,
    *,
    published_with_trusted_publishing: bool = False,
    min_blob_decoded_bytes: int = 512,
) -> FingerprintResult:
    """Use the stored fingerprint if it was made from the same inputs, else compute and store it.

    The stored fingerprint is reused only when its archive SHA-256, its `min_blob_decoded_bytes`
    and its trusted-publishing flag match this call (audit A12). A row saved before migration 004
    has no recorded inputs and is computed again.
    If computation fails, the error is logged and returned, nothing is stored,
    and the result is excluded from Possession scoring.
    """
    sha = archive_sha256(archive)
    stored = load_fingerprint(conn, version_id)
    if (
        stored is not None
        and _stored_inputs(conn, version_id) == (sha, min_blob_decoded_bytes)
        and stored.published_with_trusted_publishing == published_with_trusted_publishing
    ):
        return FingerprintResult(version_id, stored, reused=True)
    try:
        fp = compute_fingerprint(
            version_id,
            archive,
            published_with_trusted_publishing=published_with_trusted_publishing,
            min_blob_decoded_bytes=min_blob_decoded_bytes,
        )
    except FingerprintError as exc:
        log.warning("Fingerprint failed for %s: %s", version_id, exc)
        return FingerprintResult(version_id, None, error=str(exc))
    store_fingerprint(conn, version_id, fp, archive_sha256=sha, min_blob_decoded_bytes=min_blob_decoded_bytes)
    return FingerprintResult(version_id, fp)
