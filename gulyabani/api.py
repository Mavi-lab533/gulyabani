"""A minimal HTTP wrapper around the scan: `POST /scan` (Requirement 12.5, 13.1).

It adds no detection logic. It checks the request the same way the command line does, calls
`run_scan`, and returns the X-Ray Card as JSON. Failures are a short JSON `{"error": "..."}` with a
fitting status code, never a stack trace. Everything returned is scrubbed of secret values.

Known limits (also listed in docs/what-it-does-not-cover.md):
- There is no login, no rate limit and no request queue. Run it only on a machine you control and
  do not expose it to the internet: a scan makes outgoing requests and can spend AI credits.
- A scan blocks one worker until it finishes, which can take a while with the AI review on.
- Request validation errors name the field and the rule, not the value that was sent.
"""

from __future__ import annotations

import re
import sqlite3

from fastapi import FastAPI, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from gulyabani.cli import load_settings
from gulyabani.config import Settings
from gulyabani.ingester import parse_semver
from gulyabani.models import GulyabaniError
from gulyabani.pipeline import (
    EXTENSION_ID,
    ChecksumMismatch,
    ConfigError,
    DatabaseFailure,
    ExtensionNotFound,
    InvalidExtensionId,
    MigrationFailure,
    NetworkProblem,
    PipelineError,
    VersionProblem,
    map_exception,
    run_scan,
)
from gulyabani.scrub import scrub

app = FastAPI(title="Gulyabani", description="Scan an Open VSX extension and get its X-Ray Card.")

# Most specific first. A PipelineError that is none of these is a server error.
STATUS_BY_ERROR: tuple[tuple[type[PipelineError], int], ...] = (
    (InvalidExtensionId, 422),
    (ExtensionNotFound, 404),
    (VersionProblem, 404),
    (ConfigError, 400),
    (ChecksumMismatch, 502),
    (NetworkProblem, 502),
    (DatabaseFailure, 500),
    (MigrationFailure, 500),
)


class ScanRequest(BaseModel):
    """The body of `POST /scan`. The same rules as the command line."""

    model_config = ConfigDict(extra="forbid")

    extension_id: str
    version: str | None = None
    no_ai: bool = False

    @field_validator("extension_id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        if not EXTENSION_ID.match(value):
            raise ValueError("Use <namespace>.<name>, with letters, digits, '-' or '_' (1 to 128 characters each).")
        return value

    @field_validator("version")
    @classmethod
    def _check_version(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                parse_semver(value)
            except GulyabaniError:
                raise ValueError("Use a semver version such as 1.2.3.") from None
        return value


def status_for(error: PipelineError) -> int:
    for kind, status in STATUS_BY_ERROR:
        if isinstance(error, kind):
            return status
    return 500


def _error(status: int, message: str, settings: Settings | None = None) -> JSONResponse:
    return JSONResponse({"error": scrub(message, settings)}, status_code=status)


def _plain_message(message: str) -> str:
    return message.removeprefix("Value error, ")


@app.exception_handler(RequestValidationError)
async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    """422 with the field and the rule only. The value that was sent is not echoed."""
    parts = [
        f"{'.'.join(str(p) for p in e['loc'] if p != 'body')}: {_plain_message(e['msg'])}" for e in exc.errors()
    ]
    return _error(422, "The request is not valid. " + "; ".join(parts))


# --- Contract Gate (task 25a.2) -------------------------------------------------------------------------------

MAX_CONTRACT_BYTES = 2_000_000  # the same limit as the Contract Gate file reader
MAX_JSON_BODY_BYTES = 2 * MAX_CONTRACT_BYTES + 4096  # escaping can grow the source inside JSON
API_NO_AI_REASON = "no_ai was requested"
_NAME = re.compile(r"^[^\x00-\x1f\x7f]{1,200}\Z")


class ContractScanRequest(BaseModel):
    """The JSON body of `POST /scan/contract`. The source is text; nothing is fetched."""

    model_config = ConfigDict(extra="forbid")

    source: str
    name: str = "contract.sol"
    no_ai: bool = False

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        if not _NAME.match(value):
            raise ValueError("Use 1 to 200 characters with no control characters.")
        return value


async def _read_limited(request: Request, limit: int) -> bytes | None:
    """The body, or None when it is longer than `limit` bytes (reading stops there)."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        return None
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _too_large() -> JSONResponse:
    return _error(413, f"The contract source is larger than {MAX_CONTRACT_BYTES} bytes.")


def _contract_request(content_type: str, body: bytes, query: dict[str, str]) -> ContractScanRequest | JSONResponse:
    """Parse a JSON body or a raw text/plain body. A bad request is a 4xx response, never a scan."""
    if content_type == "application/json":
        try:
            return ContractScanRequest.model_validate_json(body)
        except ValidationError as error:
            parts = [f"{'.'.join(str(p) for p in e['loc'])}: {_plain_message(e['msg'])}" for e in error.errors()]
            return _error(422, "The request is not valid. " + "; ".join(parts))
    if content_type == "text/plain":
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return _error(422, "The body is not UTF-8 text.")
        flag = query.get("no_ai", "false").lower()
        if flag not in ("true", "false", "1", "0"):
            return _error(422, "The request is not valid. no_ai: use true or false.")
        try:
            return ContractScanRequest(source=text, name=query.get("name", "contract.sol"), no_ai=flag in ("true", "1"))
        except ValidationError:
            return _error(422, "The request is not valid. name: use 1 to 200 characters with no control characters.")
    return _error(415, "Send the source as application/json ({\"source\": ...}) or as text/plain.")


@app.post("/scan/contract")
async def scan_contract(request: Request) -> Response:
    """Scan Solidity source text with the Contract Gate (and the AI court when allowed) and return its card.

    Offline: the source is taken from the request and nothing is fetched. The card is stored in the history.
    """
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    limit = MAX_JSON_BODY_BYTES if content_type == "application/json" else MAX_CONTRACT_BYTES
    body = await _read_limited(request, limit)
    if body is None:
        return _too_large()
    parsed = _contract_request(content_type, body, dict(request.query_params))
    if isinstance(parsed, JSONResponse):
        return parsed
    if len(parsed.source.encode("utf-8")) > MAX_CONTRACT_BYTES:
        return _too_large()
    if "\x00" in parsed.source:
        return _error(422, "The source must be text; it contains a NUL character.")
    try:
        settings = load_settings()
    except ValidationError as error:
        parts = [f"{'.'.join(str(p) for p in e['loc']).upper()}: {e['msg']}" for e in error.errors()]
        return _error(500, "A setting has a bad value (" + "; ".join(parts) + ").")
    from gulyabani.contract_pipeline import scan_contract_source

    try:
        card = await run_in_threadpool(
            scan_contract_source, parsed.source, parsed.name, settings, no_ai=parsed.no_ai, skip_reason=API_NO_AI_REASON,
        )
    except (GulyabaniError, sqlite3.Error) as error:
        mapped = map_exception(error)
        return _error(status_for(mapped), str(mapped), settings)
    except Exception as error:  # a bug: the type only, no stack trace and no value
        return _error(500, f"The scan failed unexpectedly ({type(error).__name__}).", settings)
    return Response(scrub(card.to_output_json(), settings), media_type="application/json")


@app.get("/contracts")
def contracts(limit: int = Query(50, ge=1, le=200)) -> Response:
    """The stored contract scans, newest first (id, name, verdict, number of findings, time). Read-only."""
    try:
        settings = load_settings()
    except ValidationError:
        return _error(500, "A setting has a bad value. Check your environment or .env file.")
    from gulyabani.contract_pipeline import list_history

    try:
        rows = list_history(settings, limit)
    except (GulyabaniError, sqlite3.Error) as error:
        mapped = map_exception(error)
        return _error(status_for(mapped), str(mapped), settings)
    return JSONResponse({"contracts": rows})


@app.post("/scan")
def scan(payload: ScanRequest) -> Response:
    """Scan one extension version and return its X-Ray Card as JSON."""
    try:
        settings = load_settings()
    except ValidationError as error:
        parts = [f"{'.'.join(str(p) for p in e['loc']).upper()}: {e['msg']}" for e in error.errors()]
        return _error(500, "A setting has a bad value (" + "; ".join(parts) + ").")
    try:
        card = run_scan(payload.extension_id, payload.version, payload.no_ai, settings)
    except PipelineError as error:
        return _error(status_for(error), str(error), settings)
    except GulyabaniError as error:
        mapped = map_exception(error)
        return _error(status_for(mapped), str(mapped), settings)
    except Exception as error:  # a bug: the type only, no stack trace and no value
        return _error(500, f"The scan failed unexpectedly ({type(error).__name__}).", settings)
    # The output form: a stored "unscanned" verdict is written as "could_not_be_checked".
    return Response(scrub(card.to_output_json(), settings), media_type="application/json")
