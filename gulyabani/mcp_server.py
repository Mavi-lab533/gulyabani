"""A local, read-only MCP server over stdio: `python -m gulyabani.mcp_server`.

The Model Context Protocol is implemented by hand (no SDK): JSON-RPC 2.0 messages, one per line,
on stdin and stdout. Supported methods: `initialize`, the `notifications/initialized` notification
(no reply), `ping`, `tools/list` and `tools/call`. stdout carries only protocol messages; logs go
to stderr.

Tools (none of them uses the network or an AI model):
- `scan_archive(path, previous_path=None)`: scan a local .vsix/.zip file with the normal pipeline,
  offline and with Stage 1 only, and return the X-Ray Card as JSON. A file that cannot be read gives
  the verdict "could_not_be_checked" with the reason, never "clean". The result always has a
  `version_diff` field: "compared" with an earlier version, or "skipped" with the reason ("version
  diff skipped: no earlier version available"), which is also listed in `skipped_checks`.
- `scan_contract(path)`: scan one local .sol file as text with the deterministic Contract Gate and
  return the contract card as JSON. A source pattern scanner, not protocol security. An unreadable
  file gives the contract verdict "could_not_be_checked" with the reason. Nothing is stored.
- `list_malicious_entries()`: the entries of the saved copy of the Open VSX malicious list, with
  `stale` when the copy is out of date and a note when the database cannot be read.
- `explain_verdict(verdict)`: a short plain-English explanation of a verdict value.

Known limits (also listed in docs/mcp-server.md):
- Offline means the Evil Twin, popular-list and malicious-list refresh checks cannot run, so a scan
  with no findings is "could_not_be_checked", not "clean".
- The scan uses a temporary database that is deleted afterwards; nothing is cached between calls.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import sqlite3
import sys
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from gulyabani.archive_reader import MANIFEST_PATH, ArchiveReadError, read_archive
from gulyabani.config import Settings
from gulyabani.db import open_db, run_migrations
from gulyabani.ingester import ExtensionMeta, IngestError, IngestResult, VersionRecord
from gulyabani.malicious_list import MALICIOUS_LIST_URL, load_cached, store_list
from gulyabani.models import GulyabaniError, Verdict, XRayCard
from gulyabani.pipeline import EXTENSION_ID, PipelineDeps, PipelineError, run_scan

log = logging.getLogger("gulyabani.mcp_server")

SERVER_NAME = "gulyabani"
SERVER_VERSION = "0.1.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = frozenset({"2024-11-05", "2025-03-26", "2025-06-18"})
ARCHIVE_SUFFIXES = (".vsix", ".zip")
VERSION_DIFF_SKIPPED = "version diff skipped: no earlier version available"
OFFLINE_AI_REASON = "the MCP server works offline and never calls an AI model"

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERROR = (
    -32700, -32600, -32601, -32602, -32603,
)

EXPLANATIONS = {
    "malicious": (
        "Malicious: the evidence shows harmful behavior, or the extension is on a hard-proof list "
        "(the Open VSX malicious list or campaign memory). Do not install it; remove it if it is installed."
    ),
    "suspicious": (
        "Suspicious: Gulyabani found proven findings that a person should review before installing. "
        "Read the flagged lines on the X-Ray Card."
    ),
    "clean": (
        "Clean: nothing suspicious was found in the parts of the extension that were read. "
        "This is not a safety guarantee."
    ),
    "could_not_be_checked": (
        "Could not be checked: some part of the extension could not be checked (a file that could not "
        "be read, a skipped check, a missing or out-of-date malicious-list copy, or an AI failure). "
        "Nothing is known. Treat the extension as untrusted until a person reviews it. It is never 'clean'."
    ),
}
VERDICT_ALIASES = {"unscanned": "could_not_be_checked"}


# --- offline helpers ------------------------------------------------------------------------------------------


class OfflineHttp:
    """Stands in for SafeHttp. Every request fails at once, so no check can reach the network."""

    def get(self, url: str, max_bytes: int | None = None) -> Any:
        raise IngestError(f"offline: no network access in the MCP server ({url})")

    def post_json(self, url: str, payload: Any) -> Any:
        raise IngestError(f"offline: no network access in the MCP server ({url})")

    def close(self) -> None:
        return None


def _could_not_be_checked(reason: str, name: str = "unknown") -> dict[str, Any]:
    """A card dict with the output verdict "could_not_be_checked" and the reason."""
    from gulyabani.xray_card import render_card

    verdict = Verdict("unscanned", 0.0, [reason], [], "stage1")
    card = render_card("", name, "", verdict, unscanned_reason=reason)
    return json.loads(card.to_output_json())


def _meta_from_manifest(manifest: dict[str, Any]) -> ExtensionMeta | None:
    publisher = str(manifest.get("publisher") or "").strip()
    name = str(manifest.get("name") or "").strip()
    version = str(manifest.get("version") or "").strip()
    if not EXTENSION_ID.match(f"{publisher}.{name}") or not version:
        return None
    return ExtensionMeta(
        namespace=publisher, name=name, version=version,
        display_name=str(manifest.get("displayName") or name), description=str(manifest.get("description") or ""),
        verified=False, published_by=None, published_with_trusted_publishing=False, timestamp=None,
        repository=None, download_url=None, sha256_url=None, all_versions={},
    )


def _copy_saved_list(source_db: str, target_db: Path) -> None:
    """Copy the saved malicious list (if any) from the user's database into the temporary one, read-only."""
    saved = _load_saved_list(source_db)
    if saved is None:
        return
    conn = open_db(target_db)
    try:
        run_migrations(conn)
        store_list(conn, saved[0], saved[1])
    finally:
        conn.close()


def _load_saved_list(database_path: str, *, strict: bool = False) -> tuple[list[str], Any] | None:
    """(ids, fetched_at) from the database at `database_path`, opened read-only, or None when there is none.

    With `strict`, a database that exists but cannot be read raises sqlite3.Error, so the caller can
    say so instead of reporting "no saved copy". A database without the list table has no copy.
    """
    path = Path(database_path).expanduser()
    if not path.is_file():
        return None
    try:
        conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    except sqlite3.Error:
        if strict:
            raise
        return None
    try:
        return load_cached(conn)
    except sqlite3.OperationalError as error:
        if strict and "no such table" not in str(error):
            raise
        return None
    except sqlite3.Error:
        if strict:
            raise
        return None
    finally:
        conn.close()


# --- tools ------------------------------------------------------------------------------------------------------


class _Unreadable(Exception):
    """A local archive that cannot be scanned. The message is the plain reason."""


def _read_local(path: str, settings: Settings) -> tuple[bytes, ExtensionMeta]:
    """(raw bytes, manifest data) of a local archive. Raises _Unreadable with the plain reason."""
    file = Path(path).expanduser()
    if not file.is_file():
        raise _Unreadable(f"the file {path} does not exist or is not a file")
    if file.suffix.lower() not in ARCHIVE_SUFFIXES:
        raise _Unreadable(f"the file {path} is not a .vsix or .zip archive")
    try:
        if file.stat().st_size > settings.max_archive_size_mb * 1024 * 1024:
            raise _Unreadable(f"Archive too large to scan (over {settings.max_archive_size_mb} MB)")
        raw = file.read_bytes()
    except OSError as error:
        raise _Unreadable(f"the file {path} could not be read ({error.strerror or type(error).__name__})") from None
    try:
        manifest = json.loads(read_archive(raw).entries[MANIFEST_PATH].content)  # type: ignore[arg-type]
    except (ArchiveReadError, KeyError, TypeError, ValueError) as error:
        raise _Unreadable(f"the archive could not be read ({error})") from None
    meta = _meta_from_manifest(manifest if isinstance(manifest, dict) else {})
    if meta is None:
        raise _Unreadable("package.json has no valid publisher, name and version")
    return raw, meta


def _record(raw: bytes, meta: ExtensionMeta) -> VersionRecord:
    return VersionRecord(meta.version, meta, hashlib.sha256(raw).hexdigest(), raw)


def _earlier_version(
    previous_path: str | None, meta: ExtensionMeta, settings: Settings
) -> tuple[VersionRecord | None, dict[str, str]]:
    """(the earlier version's record or None, the `version_diff` result). A skip always says why."""
    if previous_path is None:
        return None, {"status": "skipped", "note": VERSION_DIFF_SKIPPED}
    try:
        raw, earlier = _read_local(previous_path, settings)
    except _Unreadable as error:
        return None, {"status": "skipped", "note": f"{VERSION_DIFF_SKIPPED} ({error})"}
    if (earlier.namespace, earlier.name) != (meta.namespace, meta.name):
        why = f"the earlier archive is a different extension, {earlier.namespace}.{earlier.name}"
        return None, {"status": "skipped", "note": f"{VERSION_DIFF_SKIPPED} ({why})"}
    if earlier.version == meta.version:
        why = f"the earlier archive has the same version, {earlier.version}"
        return None, {"status": "skipped", "note": f"{VERSION_DIFF_SKIPPED} ({why})"}
    return _record(raw, earlier), {"status": "compared", "note": f"compared with version {earlier.version}"}


def _with_diff(card: dict[str, Any], diff: dict[str, str]) -> dict[str, Any]:
    card["version_diff"] = diff
    if diff["status"] == "skipped" and diff["note"] not in card.get("skipped_checks", []):
        card.setdefault("skipped_checks", []).append(diff["note"])
    return card


def scan_archive(path: str, settings: Settings, previous_path: str | None = None) -> dict[str, Any]:
    """Scan a local archive offline (Stage 1 only) and return the X-Ray Card as a JSON object.

    `previous_path` is an optional earlier version of the same extension, for the version diff
    (Possession). Without a usable one, the card says "version diff skipped: no earlier version
    available" and why; it is never left out silently and never read as "no changes".
    """
    no_diff = {"status": "skipped", "note": VERSION_DIFF_SKIPPED}
    try:
        raw, meta = _read_local(path, settings)
    except _Unreadable as error:
        return _with_diff(_could_not_be_checked(str(error)), no_diff)
    prior, diff = _earlier_version(previous_path, meta, settings)
    skipped = [diff["note"]] if diff["status"] == "skipped" else []
    result = IngestResult(meta, _record(raw, meta), prior)
    with tempfile.TemporaryDirectory(prefix="gulyabani-mcp-") as folder:
        database = Path(folder) / "scan.db"
        _copy_saved_list(settings.database_path, database)
        offline = settings.model_copy(update={"database_path": str(database)})
        deps = PipelineDeps(ingest=lambda *args, **kwargs: result, http_factory=lambda _s: OfflineHttp())  # type: ignore[arg-type,return-value]
        try:
            card = run_scan(f"{meta.namespace}.{meta.name}", None, True, offline, deps=deps,
                            ai_skip_reason=OFFLINE_AI_REASON, extra_skipped=skipped)
        except (PipelineError, GulyabaniError) as error:
            return _with_diff(_could_not_be_checked(f"the scan could not finish ({error})", meta.display_name), diff)
    return _with_diff(json.loads(card.to_output_json()), diff)


def _contract_unreadable(path: str, reason: str) -> dict[str, Any]:
    """A contract card with the verdict "could_not_be_checked" and the reason. Never "no findings"."""
    from gulyabani.contract_gate import ScanResult, Verdict as GateVerdict
    from gulyabani.contract_pipeline import build_contract_card

    unreadable = ScanResult(path, GateVerdict.COULD_NOT_BE_CHECKED, reason=reason)
    card = build_contract_card(None, path, Settings(_env_file=None), no_ai=True, skip_reason=OFFLINE_AI_REASON,
                               unreadable=unreadable)
    return json.loads(card.to_output_json())


def scan_contract(path: str, settings: Settings) -> dict[str, Any]:
    """Scan one local .sol file as text with the deterministic Contract Gate and return its card as JSON.

    A source pattern scanner, not protocol security. Nothing is compiled, run, fetched or stored, and
    the AI court never runs. A path that cannot be scanned gives verdict could_not_be_checked with
    the reason, never a result that looks clean.
    """
    from gulyabani.contract_pipeline import build_contract_card, read_source

    file = Path(path).expanduser()
    if not file.is_file():
        return _contract_unreadable(path, f"the file {path} does not exist or is not a file")
    if file.suffix.lower() != ".sol":
        return _contract_unreadable(path, f"the file {path} is not a .sol file")
    try:
        if file.stat().st_size > settings.max_archive_size_mb * 1024 * 1024:
            return _contract_unreadable(path, f"File too large to scan (over {settings.max_archive_size_mb} MB)")
    except OSError as error:
        return _contract_unreadable(path, f"the file {path} could not be read ({error.strerror or type(error).__name__})")
    text, unreadable = read_source(str(file))
    card = build_contract_card(text, path, settings, no_ai=True, skip_reason=OFFLINE_AI_REASON, unreadable=unreadable)
    return json.loads(card.to_output_json())


def list_malicious_entries(settings: Settings) -> dict[str, Any]:
    """The saved copy of the Open VSX malicious list, read-only. Nothing is downloaded.

    Says plainly when there is no saved copy, when the database cannot be read, and when the copy is
    older than MALICIOUS_LIST_MAX_AGE_S (`stale`). An empty list is never shown without a reason.
    """
    try:
        saved = _load_saved_list(settings.database_path, strict=True)
    except sqlite3.Error as error:
        return {
            "entries": [], "source": MALICIOUS_LIST_URL, "fetched_at": None, "stale": None,
            "note": f"The saved copy could not be read ({type(error).__name__}). Nothing was fetched.",
        }
    if saved is None:
        return {
            "entries": [], "source": MALICIOUS_LIST_URL, "fetched_at": None, "stale": None,
            "note": "There is no saved copy of the list. Run a normal scan once to download it. Nothing was fetched.",
        }
    ids, fetched = saved
    age = int((datetime.now(UTC) - fetched).total_seconds())
    stale = age >= settings.malicious_list_max_age_s  # same boundary as malicious_list_info
    note = "This is the saved copy. Nothing was fetched."
    if stale:
        note = (
            f"The saved copy is out of date: it was saved {age} seconds ago and the limit is "
            f"{settings.malicious_list_max_age_s} seconds. Nothing was fetched."
        )
    return {
        "entries": [{"id": entry, "source": MALICIOUS_LIST_URL} for entry in sorted(ids)],
        "source": MALICIOUS_LIST_URL,
        "fetched_at": fetched.isoformat(),
        "age_seconds": age,
        "stale": stale,
        "note": note,
    }


def explain_verdict(verdict: str) -> dict[str, Any]:
    key = VERDICT_ALIASES.get(verdict.strip().lower(), verdict.strip().lower())
    if key not in EXPLANATIONS:
        raise ToolInputError(f"Unknown verdict '{verdict}'. Use one of: {', '.join(EXPLANATIONS)}.")
    return {"verdict": key, "explanation": EXPLANATIONS[key]}


class ToolInputError(ValueError):
    """Bad arguments for a tool. Reported as a tool result with isError true."""


TOOLS: list[dict[str, Any]] = [
    {
        "name": "scan_archive",
        "description": (
            "Scan a local .vsix or .zip extension archive offline (Stage 1 only, no network, no AI) and "
            "return its X-Ray Card as JSON. An unreadable file gives verdict could_not_be_checked."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to a local .vsix or .zip file."},
                "previous_path": {
                    "type": "string",
                    "description": (
                        "Optional path to an earlier version of the same extension, for the version diff. "
                        "Without it the card says the version diff was skipped."
                    ),
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "scan_contract",
        "description": (
            "Scan one local Solidity .sol file as text with the deterministic Contract Gate (no network, no AI, "
            "nothing is compiled or run) and return its contract card as JSON. This is a source pattern scanner, "
            "not protocol security: it never says a contract is clean or safe. An unreadable file gives "
            "contract verdict could_not_be_checked."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Path to a local .sol file."}},
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "list_malicious_entries",
        "description": "List the entries of the saved copy of the Open VSX malicious list, with their source. Nothing is downloaded.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "explain_verdict",
        "description": "Explain a verdict value (malicious, suspicious, clean, could_not_be_checked) in plain English.",
        "inputSchema": {
            "type": "object",
            "properties": {"verdict": {"type": "string", "enum": list(EXPLANATIONS)}},
            "required": ["verdict"],
            "additionalProperties": False,
        },
    },
]


def _run_tool(name: str, arguments: dict[str, Any], settings_factory: Callable[[], Settings]) -> dict[str, Any]:
    if name == "scan_archive":
        path = arguments.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ToolInputError("scan_archive needs a 'path' string.")
        previous = arguments.get("previous_path")
        if previous is not None and (not isinstance(previous, str) or not previous.strip()):
            raise ToolInputError("scan_archive 'previous_path' must be a non-empty string when given.")
        return scan_archive(path, settings_factory(), previous)
    if name == "scan_contract":
        path = arguments.get("path")
        if not isinstance(path, str) or not path.strip():
            raise ToolInputError("scan_contract needs a 'path' string.")
        return scan_contract(path, settings_factory())
    if name == "list_malicious_entries":
        return list_malicious_entries(settings_factory())
    if name == "explain_verdict":
        verdict = arguments.get("verdict")
        if not isinstance(verdict, str):
            raise ToolInputError("explain_verdict needs a 'verdict' string.")
        return explain_verdict(verdict)
    raise KeyError(name)


# --- JSON-RPC ---------------------------------------------------------------------------------------------------


def _error(message_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": message_id, "error": {"code": code, "message": message}}


def _result(message_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": message_id, "result": result}


def _text_result(payload: dict[str, Any], is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}], "isError": is_error}


def handle_message(message: Any, settings_factory: Callable[[], Settings] = Settings) -> dict[str, Any] | None:
    """The reply to one JSON-RPC message, or None for a notification."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        return _error(message.get("id") if isinstance(message, dict) else None, INVALID_REQUEST, "Invalid request.")
    method, params = message["method"], message.get("params") or {}
    if "id" not in message:  # a notification, such as notifications/initialized: never answered
        return None
    message_id = message["id"]
    if not isinstance(params, dict):
        return _error(message_id, INVALID_PARAMS, "params must be an object.")
    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
        return _result(message_id, {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        })
    if method == "ping":
        return _result(message_id, {})
    if method == "tools/list":
        return _result(message_id, {"tools": TOOLS})
    if method == "tools/call":
        name, arguments = params.get("name"), params.get("arguments") or {}
        if not isinstance(name, str) or not isinstance(arguments, dict):
            return _error(message_id, INVALID_PARAMS, "tools/call needs a 'name' string and an 'arguments' object.")
        try:
            return _result(message_id, _text_result(_run_tool(name, arguments, settings_factory)))
        except KeyError:
            return _error(message_id, INVALID_PARAMS, f"Unknown tool '{name}'.")
        except ToolInputError as error:
            return _result(message_id, _text_result({"error": str(error)}, is_error=True))
        except Exception as error:  # a bug: the type only, never a stack trace on stdout
            log.exception("tool %s failed", name)
            return _result(message_id, _text_result({"error": f"The tool failed ({type(error).__name__})."}, is_error=True))
    return _error(message_id, METHOD_NOT_FOUND, f"Method not found: {method}")


def handle_line(line: str, settings_factory: Callable[[], Settings] = Settings) -> str | None:
    """The reply line (JSON, no newline) to one input line, or None when nothing is sent."""
    if not line.strip():
        return None
    try:
        message = json.loads(line)
    except ValueError:
        return json.dumps(_error(None, PARSE_ERROR, "Parse error: the line is not valid JSON."))
    reply = handle_message(message, settings_factory)
    return None if reply is None else json.dumps(reply)


def serve(stdin: IO[str], stdout: IO[str], settings_factory: Callable[[], Settings] = Settings) -> None:
    """Read messages until stdin closes. Anything a tool prints goes to stderr, never to `stdout`."""
    for line in stdin:
        with contextlib.redirect_stdout(sys.stderr):
            reply = handle_line(line, settings_factory)
        if reply is not None:
            stdout.write(reply + "\n")
            stdout.flush()


def main() -> None:
    logging.basicConfig(stream=sys.stderr, level=os.environ.get("GULYABANI_MCP_LOG", "WARNING"))
    for stream in (sys.stdin, sys.stdout):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8")
    serve(sys.stdin, sys.stdout)


if __name__ == "__main__":
    main()
