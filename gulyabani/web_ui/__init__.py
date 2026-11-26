"""The read-only web UI (spec web-ui, task 5): pages and static files served by the API app.

Every route is GET only. Nothing here starts a scan, writes to the database or calls another server.
Every response under /ui (pages, static files, 404 and 405 answers) carries the security headers below.

Known limits (also listed in docs/what-it-does-not-cover.md and docs/web-ui.md):
- Like the API, there is no login and no rate limit. Run it only on a machine you control.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi import APIRouter, FastAPI
from fastapi.responses import HTMLResponse, Response
from pydantic import ValidationError
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from gulyabani.models import GulyabaniError
from gulyabani.web_ui import render

STATIC_DIR = Path(__file__).parent / "static"
STATIC_FILES = {"ui.css": "text/css; charset=utf-8", "ui.js": "text/javascript; charset=utf-8"}
MAX_ID_DIGITS = 18

CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
UI_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

router = APIRouter()


def is_ui_path(path: str) -> bool:
    return path == "/ui" or path.startswith("/ui/")


class UIHeaders:
    """Pure ASGI middleware: adds the security headers to every response under /ui, errors included."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not is_ui_path(scope.get("path", "")):
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in UI_HEADERS.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


def _html(markup: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(str(markup), status_code=status)


def _open() -> sqlite3.Connection:
    """The database, opened the same way as the API data routes (so tests can swap the settings)."""
    from gulyabani import api

    return api._open_store(api.load_settings())


@router.get("/ui", response_class=HTMLResponse)
def scans_page() -> HTMLResponse:
    """Extension and contract scans in one list, newest first."""
    from gulyabani import store

    try:
        conn = _open()
    except (ValidationError, GulyabaniError, sqlite3.Error):
        return _html(render.render_list_failed(), 500)
    try:
        scans = store.list_scan_rows(conn, render.LIST_LIMIT)
        contracts = store.list_contract_cards(conn, render.LIST_LIMIT)
    except sqlite3.Error:
        return _html(render.render_list_failed(), 500)
    finally:
        conn.close()
    rows = render.list_rows(scans, contracts)
    markup = render.render_list(
        rows, cut_extensions=len(scans) >= render.LIST_LIMIT, cut_contracts=len(contracts) >= render.LIST_LIMIT
    )
    return _html(markup)


def _detail(row_id: str, gate: str) -> HTMLResponse:
    from gulyabani import store

    if not row_id.isascii() or not row_id.isdigit() or len(row_id) > MAX_ID_DIGITS:
        return _html(render.render_not_found(), 404)
    loader = store.load_contract_card_by_id if gate == "contract" else store.load_card_by_id
    try:
        conn = _open()
    except (ValidationError, GulyabaniError, sqlite3.Error):
        return _html(render.render_unreadable(), 500)
    try:
        exists, card = loader(conn, int(row_id))
    except sqlite3.Error:
        return _html(render.render_unreadable(), 500)
    finally:
        conn.close()
    if not exists:
        return _html(render.render_not_found(), 404)
    if card is None or card.gate != gate:
        return _html(render.render_unreadable(), 500)
    return _html(render.render_card(card))


@router.get("/ui/extension/{row_id}", response_class=HTMLResponse)
def extension_page(row_id: str) -> HTMLResponse:
    return _detail(row_id, "extension")


@router.get("/ui/contract/{row_id}", response_class=HTMLResponse)
def contract_page(row_id: str) -> HTMLResponse:
    return _detail(row_id, "contract")


@router.get("/ui/static/{name}")
def static_file(name: str) -> Response:
    """Only the two named files; no path is taken from the request."""
    media_type = STATIC_FILES.get(name)
    if media_type is None:
        return _html(render.render_not_found(), 404)
    return Response((STATIC_DIR / name).read_bytes(), media_type=media_type)


def install(app: FastAPI) -> None:
    """Mount the UI routes and the header middleware on the API app."""
    app.include_router(router)
    app.add_middleware(UIHeaders)
