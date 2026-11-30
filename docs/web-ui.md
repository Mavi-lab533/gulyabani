# Web UI (read-only)

A small set of web pages, served by the same FastAPI app as the HTTP API (`gulyabani.api:app`), that list
past scans and show one X-Ray Card with its evidence. Spec: `.kiro/specs/web-ui/`.

## Starting it

Start it on your own computer:

```
uv run gulyabani serve
```

Then open `http://127.0.0.1:8000/ui` in a browser. Stop it with Ctrl+C.

The UI has no login and listens only on this computer.

`gulyabani serve` takes two options:

- `--host` (default `127.0.0.1`). Only `127.0.0.1`, `::1` and `localhost` are accepted. Any other value,
  such as `0.0.0.0` or a network address, is refused with exit code 2 and a message that the UI is for
  local use only. There is no option to turn this check off.
- `--port` (default `8000`).

The command starts the same app (`gulyabani.api:app`) with Uvicorn, so the HTTP API routes are on the
same address.

The pages read the same database as the CLI (`DATABASE_PATH`). Scans you ran with `gulyabani scan` or
`gulyabani scan-contract` appear in the list.

The pages are checked with FastAPI's in-process test client (`tests/web_ui/`). `scripts/smoke_ui.py`
starts a real server on `127.0.0.1` with a temporary database and checks the status codes, the security
headers and that no page links outside `127.0.0.1`. Keyboard use and narrow screens are not checked
automatically.

## Pages

| Route | What it shows |
| --- | --- |
| `/ui` | All stored scans in one table, newest first: gate (Extension or Contract), name, verdict label, scan time. Each name links to its card. With no scans it says so; if the history cannot be loaded it says that instead. When a list reaches its limit of 200 rows, a sentence says older scans are not shown. |
| `/ui/extension/{id}` | One extension card: the verdict label and the plain summary first, the evidence strength, an "AI court skipped" note when the card has one, "What to do", then each finding with its plain words, severity, `file:line` and the verbatim quote in a monospace block. Then claims without a quote ("Unproven"), "Could not be checked" with every reason, the evidence coverage and malicious-list lines, files that were not read, notes, and (collapsed) the debate summary and chain references. |
| `/ui/contract/{id}` | One contract card: the same order, plus the sentence about the number of rules for "No findings by these rules", each finding's confidence, and the section "What this check did not look at" with every reason for "Could not be checked". |

Verdict labels are the card's own words, never reworded. Each verdict has a written label and a shape icon
(with a text title), so color is never the only cue. Contract "No findings by these rules" uses a dashed
circle, not a check mark.

Data routes used by the pages are also available as JSON: `GET /scans` (extension history, newest first,
at most 200 rows, no card bodies), `GET /scans/{id}` and `GET /contracts/{id}` (one stored card, or 404).

## Security

- All card text (quotes, file names, names, reasons) is shown as text. It is escaped in one place
  (`gulyabani/web_ui/render.py`, `text()`), and characters you cannot see are shown as `<U+XXXX>`.
- Every response under `/ui` carries these headers:

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cache-Control: no-store
```

- No inline script, no inline style, no event-handler attributes. One stylesheet and one small optional
  script, both from the same origin. No web fonts, CDN or analytics. The pages work with JavaScript off.

## Public demo site

The public address is <https://mavi-lab533.github.io/gulyabani/>. It is a static copy of the pages above over the RECORDED demo database (cards made
from synthetic, harmless fixtures), served by GitHub Pages from the `gh-pages` branch. No Python runs there: it has no
scan route, no upload and no API. Rebuild it with:

```
uv run python scripts/build_static_demo.py demo/gulyabani-demo.db site --base /gulyabani
```

then push the new folder as the `gh-pages` branch. The script works on a temporary copy of the database. The app's own
security headers cannot be sent by a static host, so the same Content-Security-Policy is written into each page as a
`<meta>` tag; the host adds its own headers. Hugging Face was considered first, but its Docker Spaces need a paid plan
for new accounts, so `deploy/hf-space/` is kept only as a record of that plan and is not used.

## What it deliberately does not do

- **Read-only.** Only `GET` is accepted; other methods answer 405. No route writes to the database.
- **No upload and no scan trigger.** There is no button or form to start a scan, upload a file, delete a row
  or edit a card. Scans are started with the CLI (or `POST /scan`, which is part of the API, not the UI).
- **No login and no rate limit**, as for the API. Run it only on a machine you control.
- **No re-check of quotes.** The page shows each quote as the stored card holds it; the card checked it when
  the scan ran.
