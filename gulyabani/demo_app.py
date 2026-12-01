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
:root { --bg: #0B0D10; --surface: #12151A; --border: #1E232B; --text: #E6E8EB; --muted: #8B93A0; --accent: #8B7CF6;
  --ok: #3FB68B; --warn: #E3A93B; --sans: Inter, system-ui, sans-serif; --mono: "JetBrains Mono", ui-monospace, monospace; }
* { box-sizing: border-box; }
html { background: var(--bg); color: var(--text); }
body { margin: 0 auto; max-width: 960px; padding: 16px 20px 48px; font: 400 16px/1.6 var(--sans); }
a { color: var(--accent); }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
header { display: flex; justify-content: space-between; align-items: center; gap: 16px; padding: 12px 0;
  border-bottom: 1px solid var(--border); }
.brand { font-weight: 600; font-size: 18px; }
nav { display: flex; gap: 20px; }
.hero { padding: 56px 0 32px; }
.eyebrow { color: var(--muted); font-size: 13px; letter-spacing: .08em; text-transform: uppercase; margin: 0 0 12px; }
h1 { font-size: 48px; line-height: 1.1; font-weight: 700; margin: 0 0 20px; letter-spacing: -.02em; }
h1 span { color: var(--accent); }
.lead { font-size: 20px; color: var(--text); max-width: 44rem; margin: 0 0 28px; }
.recorded { display: flex; gap: 12px; align-items: flex-start; background: var(--surface); border: 1px solid var(--border);
  border-radius: 8px; padding: 14px 16px; margin: 0 0 28px; font-size: 15px; color: var(--muted); }
.tag { flex: none; border: 2px solid var(--warn); color: var(--warn); border-radius: 6px; padding: 0 8px; font-weight: 700;
  font-size: 13px; letter-spacing: .04em; line-height: 24px; }
.actions { display: flex; flex-wrap: wrap; gap: 12px; }
.btn { display: inline-block; border: 1px solid var(--border); border-radius: 8px; padding: 12px 20px; font-weight: 600;
  text-decoration: none; color: var(--text); background: var(--surface); }
.btn.primary { background: var(--accent); border-color: var(--accent); color: #0B0D10; }
h2 { font-size: 28px; line-height: 1.2; margin: 56px 0 8px; letter-spacing: -.01em; }
.sub { color: var(--muted); margin: 0 0 24px; max-width: 44rem; }
.steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 16px; list-style: none; padding: 0; margin: 0; }
.steps li, .card { background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 20px; }
.steps li.court { border-color: var(--accent); }
.num { color: var(--accent); font-family: var(--mono); font-size: 13px; letter-spacing: .06em; }
.steps h3 { font-size: 20px; margin: 6px 0 8px; }
.steps p { margin: 0; color: var(--muted); font-size: 15px; }
.flow { display: flex; flex-wrap: wrap; align-items: stretch; gap: 10px; margin: 24px 0 0; padding: 0; list-style: none; }
.flow li { flex: 1 1 170px; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; font-size: 14px; color: var(--muted); }
.flow li strong { display: block; color: var(--text); font-size: 15px; margin-bottom: 2px; }
.flow li.court { border-color: var(--accent); }
.flow li.judge { border-color: var(--text); }
.rule { margin: 24px 0 0; padding: 16px 20px; border-left: 3px solid var(--accent); background: var(--surface); border-radius: 0 8px 8px 0;
  font-size: 18px; font-weight: 600; }
.cols { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 16px; }
.card h3 { margin: 0 0 8px; font-size: 18px; }
.card ul { margin: 0; padding-left: 20px; color: var(--muted); font-size: 15px; }
.card li { margin: 4px 0; }
footer { margin-top: 64px; padding-top: 20px; border-top: 1px solid var(--border); color: var(--muted); font-size: 14px; }
@media (max-width: 560px) { h1 { font-size: 34px; } .lead { font-size: 18px; } .hero { padding-top: 32px; } nav { gap: 14px; } }
</style>
</head>
<body>
<header>
<span class="brand">Gulyabani</span>
<nav>
<a href="/ui">Recorded cards</a>
<a href="https://github.com/Mavi-lab533/gulyabani" rel="noopener">GitHub</a>
</nav>
</header>
<main>
<section class="hero">
<p class="eyebrow">A guard for AI code editors</p>
<h1>Read it <span>before</span> you install it.</h1>
<p class="lead">Gulyabani reads an editor extension or a smart contract as plain text and never runs it. It tells you in one
plain sentence what it found, what to do next, and shows the exact line that backs each finding.</p>
<p class="recorded"><span class="tag">RECORDED</span><span>Every card on this site was made earlier by scanning a small
synthetic demo file. Nothing is scanned, uploaded or fetched on this page.</span></p>
<div class="actions">
<a class="btn primary" href="/ui">Open the recorded cards</a>
<a class="btn" href="https://github.com/Mavi-lab533/gulyabani" rel="noopener">Source code and measurements</a>
</div>
</section>
<section>
<h2>How it decides</h2>
<p class="sub">Fixed rules look first. An AI court may look second, and plain code has the last word.</p>
<ol class="steps">
<li><span class="num">STAGE 1 &middot; NO AI</span><h3>Rules read the text</h3>
<p>Fixed rules check the extension archive or the Solidity source: hidden code, tunnels, risky patterns, known threats.
The same input gives the same answer every time.</p></li>
<li class="court"><span class="num">STAGE 2 &middot; OPTIONAL</span><h3>An AI court argues</h3>
<p>The Hunter accuses and the Devil's Advocate argues the other side. Both may only quote lines that really exist.</p></li>
<li><span class="num">VERDICT &middot; CODE DECIDES</span><h3>A plain-code judge scores</h3>
<p>The Judge is not an AI model. It checks every citation, then writes the card.</p></li>
</ol>
<ul class="flow" aria-label="The pipeline">
<li><strong>Stage 1: rules</strong>no AI, cheap, deterministic</li>
<li class="court"><strong>Stage 2: the court</strong>only unclear cases</li>
<li class="judge"><strong>The Judge</strong>plain code</li>
<li><strong>X-Ray Card</strong>verdict, reason, cited lines</li>
</ul>
<p class="rule">An AI answer can raise a verdict. It can never lower what the code found.</p>
</section>
<section>
<h2>What a card tells you</h2>
<p class="sub">Written for a person about to click Install, not for a security team.</p>
<div class="cols">
<div class="card"><h3>The answer</h3><ul>
<li>A verdict in plain words</li>
<li>The reason, in one sentence</li>
<li>What to do next</li></ul></div>
<div class="card"><h3>The proof</h3><ul>
<li>The exact file and line</li>
<li>The quoted text on that line</li>
<li>How strong the evidence is, and why</li></ul></div>
<div class="card"><h3>The honesty</h3><ul>
<li>What this check did not look at</li>
<li>Unread input is never called clean</li>
<li>Counts are leads, not accusations</li></ul></div>
</div>
</section>
</main>
<footer>
<p>The demo fixtures are made up and harmless text. They are not real extensions or real contracts, and no real
publisher is named. Source code and measurements: <a href="https://github.com/Mavi-lab533/gulyabani" rel="noopener">the project's GitHub repository</a>. MIT licence.</p>
</footer>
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
