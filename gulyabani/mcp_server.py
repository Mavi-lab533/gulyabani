"""A local, read-only MCP server over stdio: `python -m gulyabani.mcp_server`.

The Model Context Protocol is implemented by hand (no SDK): JSON-RPC 2.0 messages, one per line,
on stdin and stdout. Supported methods: `initialize`, the `notifications/initialized` notification
(no reply), `ping`, `tools/list` and `tools/call`. stdout carries only protocol messages; logs go
to stderr.

Tools (none of them uses the network or an AI model):
- `scan_archive(path)`: scan a local .vsix/.zip file with the normal pipeline, offline and with
  Stage 1 only, and return the X-Ray Card as JSON. A file that cannot be read gives the verdict
  "could_not_be_checked" with the reason, never "clean".
- `list_malicious_entries()`: the entries of the saved copy of the Open VSX malicious list.
- `explain_verdict(verdict)`: a short plain-English explanation of a verdict value.

Known limits (also listed in docs/mcp-server.md):
- Offline means the Evil Twin, popular-list and malicious-list refresh checks cannot run, so a scan
  with no findings is "could_not_be_checked", not "clean".
- The scan uses a temporary database that is deleted afterwards; nothing is cached between calls.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import sqlite3
import sys
import tempfile
from collections.abc import Callable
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


def _load_saved_list(database_path: str) -> tuple[list[str], Any] | None:
    """(ids, fetched_at) from the database at `database_path`, opened read-only, or None."""
    path = Path(database_path).expanduser()
    if not path.is_file():
        return None
    try:
        conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    except sqlite3.Error:
        return None
    try:
        return load_cached(conn)
    except sqlite3.Error:
        return None
    finally:
        conn.close()


# --- tools ------------------------------------------------------------------------------------------------------


def scan_archive(path: str, settings: Settings) -> dict[str, Any]:
    """Scan a local archive offline (Stage 1 only) and return the X-Ray Card as a JSON object."""
    file = Path(path).expanduser()
    if not file.is_file():
        return _could_not_be_checked(f"the file {path} does not exist or is not a file")
    if file.suffix.lower() not in ARCHIVE_SUFFIXES:
        return _could_not_be_checked(f"the file {path} is not a .vsix or .zip archive")
    try:
        if file.stat().st_size > settings.max_archive_size_mb * 1024 * 1024:
            return _could_not_be_checked(f"Archive too large to scan (over {settings.max_archive_size_mb} MB)")
        raw = file.read_bytes()
    except OSError as error:
        return _could_not_be_checked(f"the file {path} could not be read ({error.strerror or type(error).__name__})")
    try:
        manifest = json.loads(read_archive(raw).entries[MANIFEST_PATH].content)  # type: ignore[arg-type]
    except (ArchiveReadError, KeyError, TypeError, ValueError) as error:
        return _could_not_be_checked(f"the archive could not be read ({error})")
    meta = _meta_from_manifest(manifest if isinstance(manifest, dict) else {})
    if meta is None:
        return _could_not_be_checked("package.json has no valid publisher, name and version")
    import hashlib

    record = VersionRecord(meta.version, meta, hashlib.sha256(raw).hexdigest(), raw)
    result = IngestResult(meta, record, None)
    with tempfile.TemporaryDirectory(prefix="gulyabani-mcp-") as folder:
        database = Path(folder) / "scan.db"
        _copy_saved_list(settings.database_path, database)
        offline = settings.model_copy(update={"database_path": str(database)})
        deps = PipelineDeps(ingest=lambda *args, **kwargs: result, http_factory=lambda _s: OfflineHttp())  # type: ignore[arg-type,return-value]
        try:
            card = run_scan(f"{meta.namespace}.{meta.name}", None, True, offline, deps=deps)
        except (PipelineError, GulyabaniError) as error:
            return _could_not_be_checked(f"the scan could not finish ({error})", meta.display_name)
    return json.loads(card.to_output_json())


def list_malicious_entries(settings: Settings) -> dict[str, Any]:
    """The saved copy of the Open VSX malicious list, read-only. Nothing is downloaded."""
    saved = _load_saved_list(settings.database_path)
    if saved is None:
        return {
            "entries": [], "source": MALICIOUS_LIST_URL, "fetched_at": None,
            "note": "There is no saved copy of the list. Run a normal scan once to download it. Nothing was fetched.",
        }
    ids, fetched = saved
    return {
        "entries": [{"id": entry, "source": MALICIOUS_LIST_URL} for entry in sorted(ids)],
        "source": MALICIOUS_LIST_URL,
        "fetched_at": fetched.isoformat(),
        "note": "This is the saved copy; it may be out of date. Nothing was fetched.",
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
            "properties": {"path": {"type": "string", "description": "Path to a local .vsix or .zip file."}},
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
        return scan_archive(path, settings_factory())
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
