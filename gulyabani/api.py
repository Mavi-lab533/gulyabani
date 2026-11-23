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

from fastapi import FastAPI, Request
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
