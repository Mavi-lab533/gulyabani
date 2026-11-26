# Web UI: Design

## Overview

The UI is a set of server-rendered HTML pages plus one small static script and one stylesheet, all served
by the existing FastAPI app in `gulyabani/api.py`. Pages are rendered on the server from stored cards, with
every untrusted value escaped. JavaScript is optional: the list and detail pages work without it.

Nothing is installed. Rendering uses Python's standard library (`html.escape`) and string templates kept
in one module. No framework, no CDN, no external request.

## Routes

UI routes (all `GET`, all HTML or static files, all read-only):

| Route | Page |
| --- | --- |
| `/ui` | Scans list, extension and contract rows together, newest first |
| `/ui/extension/{id}` | Detail page for one stored extension card |
| `/ui/contract/{id}` | Detail page for one stored contract card |
| `/ui/static/ui.css` | The stylesheet |
| `/ui/static/ui.js` | The optional script (keyboard help, collapse toggles, list filter) |

Data routes (JSON):

| Route | Status | Purpose |
| --- | --- | --- |
| `GET /contracts` | exists | Contract scan history, at most 200 rows, newest first, no card bodies |
| `GET /scans` | **new** | Extension scan history, same shape and limit as `/contracts` |
| `GET /scans/{id}` | **new** | One stored extension card as JSON |
| `GET /contracts/{id}` | **new** | One stored contract card as JSON |

### `GET /scans` (new)

Reads the `xray_cards` table, which holds one row per extension version. It returns at most 200 rows,
newest first, without card bodies.

```json
{
  "limit": 200,
  "scans": [
    {
      "id": 12,
      "extension_id": "namespace.name",
      "version": "1.2.3",
      "verdict": "unscanned",
      "scanned_at": "2025-01-01T12:00:00+00:00"
    }
  ]
}
```

Rules:

- Read-only: a single `SELECT`, with a bound limit, through the existing store module. No new migration is
  needed if the table already has an id and a time column. If a column is missing, a new numbered migration
  adds it (an old migration is never edited).
- `verdict` is the stored verdict word. The UI list shows the label the card writes, taken from the card
  text helpers, not a label the UI makes up.
- An empty history gives `{"limit": 200, "scans": []}` with status 200. A database error gives status 500
  with a plain message, so the UI can tell "no scans" from "could not load".
- `GET /scans/{id}` and `GET /contracts/{id}` return the stored card JSON or 404. They never rescan.

The exact shape of `GET /contracts` stays as it is today. The merged list on `/ui` is built on the server
from both stores, sorted by time.

## Modules

| Module | Role |
| --- | --- |
| `gulyabani/web_ui/__init__.py` | Router with the UI routes and the security headers |
| `gulyabani/web_ui/render.py` | Pure functions: card in, HTML string out. Escapes every untrusted value |
| `gulyabani/web_ui/static/ui.css` | Styles following the design system steering file |
| `gulyabani/web_ui/static/ui.js` | Optional script, no card data in `innerHTML` |
| `tests/web_ui/` | Tests listed in the requirements |

`render.py` takes an `XRayCard` and returns HTML. It does not read the database and does not fetch
anything, so it can be tested with a card built in memory.

## Page content

### List page

- Heading, then a table with the columns Gate, Name, Verdict, Scanned. Each row has a link to its detail page.
- The verdict cell holds the shape icon, the label, and nothing that depends on color.
- Empty history: one sentence. Failed load: one sentence that says the history could not be loaded.
- When the API cut the list at its limit, one sentence says so.

### Detail page, in this order

1. Verdict label (the card's own words) and the plain summary.
2. The "AI court skipped: reason" note, when the card has one.
3. "What to do".
4. Findings: for each, title, plain-words sentence (when present), severity, evidence strength in words,
   `file:line` or `file:start-end`, and the verbatim quote in a monospace block.
5. "What this check did not look at" (contract cards), with every reason for "Could not be checked".
6. Files that were not read, coverage notes, other notes.

A finding without a quote is shown under "Unproven" and is not counted as a finding with evidence.

## Security design

All card text is untrusted. The rules are structural, not a matter of care:

1. **One escape point.** `render.py` has one function, `text(value)`, that calls `html.escape(value,
   quote=True)` and turns control characters into `<U+XXXX>` form. Templates take only values that went
   through it. A test scans `render.py` for any other way of building HTML from card data.
2. **Text nodes only.** Untrusted values appear only as element text, never inside an attribute, a URL, a
   class name, an id, a script or a style. Links to detail pages are built from integer ids only.
3. **Whitespace is kept by CSS** (`white-space: pre-wrap`), not by building markup from the quote.
4. **No client-side HTML building.** `ui.js` never uses `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
   `document.write` or `eval`. If it needs to add text, it uses `textContent`.
5. **Headers on every UI response:**

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self';
  connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cache-Control: no-store
```

   No `unsafe-inline`, no `unsafe-eval`, no inline `<script>`, no `style=` attributes, no `on...=` handlers.
6. **Same origin only.** No `<link>` or `<script>` to another host. No web fonts: the font stacks in the
   design system fall back to system fonts.
7. **Read-only methods.** The UI router registers only `GET`. Other methods answer 405.

## Accessibility design

- One `<h1>` per page, then `<h2>` per section. The list is a real `<table>` with `<th scope>`.
- Verdict icons are inline SVG shapes written by the server, each with a `<title>` and the label next to it.
  The shapes follow the design system (circle with check, triangle, octagon, dashed circle). Contract
  verdicts map to shapes by meaning: findings use the triangle, no findings uses the dashed circle (not the
  check, so it never reads as "good"), could not be checked uses the dashed circle with a question mark.
- Collapsed evidence uses `<details>` and `<summary>`, which work with the keyboard and announce state.
- Focus ring: 2 px, using the accent token. Skip link to the main content.
- Colors come from the design system tokens. Body text on `--bg` and `--surface` meets 4.5:1.
- Layout is one column, max width 880 px, usable at 360 px.
- Motion: only the 150 ms expand/fade, turned off under `prefers-reduced-motion`.

## Wording

The UI writes little text itself: headings, the empty and failed states, and the section titles. All of it
is plain English and avoids "safe", "clean", "secure" and "guaranteed". Everything else is the card's text.
The UI does not shorten, reword or color-grade a verdict label.

## Error handling

| Case | Behavior |
| --- | --- |
| No scans | List page says there are no scans yet |
| History load fails | List page says the history could not be loaded; status 500 from the data route |
| Unknown id | 404 page with a plain sentence |
| Stored card cannot be parsed | Detail page says the stored card could not be read; no partial card is shown as if complete |
| Very long quote line | Shown whole in a block that scrolls sideways; the card already clips quotes with "…" |

## Testing strategy

Tests live in `tests/web_ui/` and use FastAPI's test client with an in-memory or temporary database.

- **Injection tests.** A card whose quote, file name, display name and reason hold `<script>alert(1)</script>`,
  `<img src=x onerror=alert(1)>`, `"><svg onload=1>` and `javascript:alert(1)` is rendered. The page must
  contain the escaped text, must contain no element or attribute made from it, and must parse (with the
  standard library `html.parser`) to text nodes only for those values.
- **Header tests.** Every UI route returns the headers above.
- **Static tests.** Served pages and `ui.js` contain no inline script, no handler attribute, no `innerHTML`
  and no address that is not same-origin.
- **Wording tests.** No forbidden word outside quoted source text, with and without the court, for each
  contract verdict.
- **Label tests.** The label on the page equals the label the card writes.
- **Note tests.** "AI court skipped" and "What this check did not look at" appear when the card has them.
- **Read-only tests.** `POST`, `PUT` and `DELETE` on UI routes answer 405.
- **API tests.** `GET /scans` order, limit, empty history, and an error case; `GET /scans/{id}` and
  `GET /contracts/{id}` with a known and an unknown id.
- Property tests (Hypothesis) for the escape function: for any text, the output holds no raw `<`, `>`,
  `&` or quote character that is not part of an entity.

## Storage findings (task 1)

- `xray_cards` (migration 001) had `version_id TEXT PRIMARY KEY`, `card_json` and `rendered_at`. It had a
  time column but no integer id, and the stored verdict lives only inside `card_json`.
- `contract_cards` (migration 005) has `id INTEGER PRIMARY KEY AUTOINCREMENT`, `contract_verdict` and
  `scanned_at`. No change needed.
- Decision: a new migration `006_xray_cards_id.py` rebuilds `xray_cards` with `id INTEGER PRIMARY KEY
  AUTOINCREMENT` and keeps `version_id` unique. Saving a card again (`INSERT OR REPLACE`) replaces the row
  and gives it a new, higher id, so "newest first" is `ORDER BY id DESC`. The verdict word in `GET /scans`
  is read from `card_json`; a row whose JSON cannot be read lists as `unreadable`.

## Decisions made while building (group 26a)

- The list page has a name filter, added by `ui.js` only. Without JavaScript there is no filter box.
- Finding evidence sits in `<details open>`: shown by default, and it can be closed with the keyboard. The
  debate summary and chain references are collapsed by default.
- Unknown ids, non-numeric ids and unknown static file names give the HTML 404 page.
- A stored card of the wrong gate (an extension id that points to a contract row) cannot happen: each gate
  has its own table and route.

## Open decisions

- How to start the app: decided in group 26b. `uv run gulyabani serve` runs `gulyabani.api:app` with
  Uvicorn and accepts only a loopback host (`127.0.0.1`, `::1`, `localhost`). See `docs/web-ui.md`.
