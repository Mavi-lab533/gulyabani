"""The public demo app: the read-only web pages over a fixed set of RECORDED cards, and nothing else.

It exists so that the project can have a working address a judge can open (Devpost asks for one) without exposing
the real API. The real app (`gulyabani.api:app`) has `POST /scan` and `POST /scan/contract`: no login, no rate
limit, outgoing requests, AI credits. None of that is mounted here. This app has only:

- `GET /` a short page that says what the visitor is looking at (RECORDED cards, nothing is scanned here);
- `GET /health` for the host's health check;
- the `/ui` pages and their two static files (the same router and security headers as the local UI).

There is no route that scans, uploads, writes or calls another server, and no `/docs`, `/redoc` or `/openapi.json`.
The database is the demo database built by `scripts/build_demo_db.py` (path from `DATABASE_PATH`).

Known limits (also listed in docs/web-ui.md):
- The cards are recorded from synthetic demo fixtures, not from real extensions. They show what the cards look like.
- The pages open the database the same way as the local UI, which runs migrations; the file must be writable.
"""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from gulyabani.web_ui import UIHeaders
from gulyabani.web_ui import router as ui_router

LANDING_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gulyabani demo (RECORDED cards)</title>
<style>
body { font-family: system-ui, sans-serif; max-width: 42rem; margin: 2.5rem auto; padding: 0 1rem; line-height: 1.5; }
.tag { display: inline-block; border: 2px solid #1a1a1a; padding: 0 .5rem; font-weight: 700; }
</style>
</head>
<body>
<h1>Gulyabani</h1>
<p><span class="tag">RECORDED</span> Every card here was made earlier by scanning a small synthetic demo file.
Nothing is scanned, uploaded or fetched on this page.</p>
<p>The cards show what Gulyabani tells a person who is about to install an editor extension or deploy a smart contract:
a verdict in plain words, the reason, what to do next, and the exact file, line and quote that backs each finding.</p>
<p><a href="/ui">Open the recorded cards</a></p>
<p>The demo fixtures are made up and harmless text. They are not real extensions or real contracts, and no real
publisher is named. Source code and measurements: <a href="https://github.com/Mavi-lab533/gulyabani" rel="noopener">the project's GitHub repository</a>.</p>
</body>
</html>
"""

# The landing page and the health check carry the same restrictive policy as the /ui pages (no script, no style from
# elsewhere); the landing page uses one inline <style>, so its policy allows inline style and nothing else.
LANDING_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; "
                               "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class _Site:
    """Pure ASGI middleware: adds the landing headers to every response outside /ui."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        if scope["type"] != "http" or path == "/ui" or path.startswith("/ui/"):
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in LANDING_HEADERS.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


app = FastAPI(title="Gulyabani demo", docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/", response_class=HTMLResponse)
def landing() -> HTMLResponse:
    return HTMLResponse(LANDING_HTML)


@app.get("/health")
def health() -> JSONResponse:
    return JSONResponse({"status": "ok", "mode": "recorded-demo"})


app.include_router(ui_router)
app.add_middleware(UIHeaders)
app.add_middleware(_Site)
