# Web UI: Implementation tasks

Built in group 26a. Group 26b added a server program and `gulyabani serve` (task 11). The manual browser
checks (8.3 and 10.2) were done on 2026-11-26. Every code task needs tests first or together, and the
full suite must stay at 0 failed, 0 xfailed.

- [x] 1. Read the existing storage and API code
  - [x] 1.1 Read `gulyabani/store.py`, `gulyabani/api.py` and the migrations. Note the columns of `xray_cards` and `contract_cards` (id, time, verdict).
  - [x] 1.2 Record in `design.md` whether a new migration is needed for `GET /scans`.

- [x] 2. Data routes (Requirement 8)
  - [x] 2.1 Add `GET /scans`: newest first, limit 200, no card bodies, empty list is 200, database error is 500.
  - [x] 2.2 Add `GET /scans/{id}` and `GET /contracts/{id}`: stored card JSON or 404 with a plain message.
  - [x] 2.3 If a column is missing, add a new numbered migration (never edit an old one).
  - [x] 2.4 Tests: order, limit, empty history, error case, known id, unknown id, no write on any of these routes.

- [x] 3. Escaping core (Requirement 6)
  - [x] 3.1 Create `gulyabani/web_ui/render.py` with the single escape function `text(value)` (HTML-escape and `<U+XXXX>` for control and invisible characters).
  - [x] 3.2 Property test for `text()` with Hypothesis (comment `# Feature: web-ui, Property 1`, `max_examples=100`).
  - [x] 3.3 Test that `render.py` builds HTML from card data only through `text()`.

- [x] 4. Pages (Requirements 1 to 4)
  - [x] 4.1 List page renderer: merged extension and contract rows, newest first, empty and failed states, cut-at-limit sentence.
  - [x] 4.2 Detail page renderer: verdict label and summary first, "AI court skipped" note, what to do, findings with plain words, `file:line`, quote and evidence strength in words.
  - [x] 4.3 "What this check did not look at" section and every reason for "Could not be checked".
  - [x] 4.4 Unproven findings (no quote) shown separately.
  - [x] 4.5 Files not read, coverage notes and other notes.
  - [x] 4.6 Tests: label equals the card's label, notes appear when the card has them, no forbidden word outside quotes, for each contract verdict with and without the court.

- [x] 5. Router and headers (Requirements 5 and 6)
  - [x] 5.1 Add the UI router with `GET` only and mount it in `gulyabani/api.py`.
  - [x] 5.2 Add the Content-Security-Policy, `X-Content-Type-Options`, `Referrer-Policy` and `Cache-Control` headers to every UI response.
  - [x] 5.3 Tests: headers on every route, 405 for other methods, 404 page for an unknown id.

- [x] 6. Static files (Requirements 5, 6 and 7)
  - [x] 6.1 Write `ui.css` from the design system tokens, with focus ring, contrast, 360 px layout and `prefers-reduced-motion`.
  - [x] 6.2 Write the verdict shape icons as inline SVG with a title and a text label.
  - [x] 6.3 Write the optional `ui.js` (collapse help, filter) using `textContent` only.
  - [x] 6.4 Tests: no inline script or handler, no `innerHTML` family or `eval`, no external address in any served file.

- [x] 7. Injection tests (Requirement 9.1)
  - [x] 7.1 Feed markup and script text through a card as quote, file name, display name and reason. Check it is shown as text and makes no element.
  - [x] 7.2 Include invisible and direction-control characters and check they show as `<U+XXXX>`.

- [x] 8. Accessibility checks (Requirement 7)
  - [x] 8.1 Test headings, table headers, skip link, `<details>` for collapsed evidence and a text equivalent for every icon.
  - [x] 8.2 Check text and background token pairs against 4.5:1 with a small script in `scripts/`.
  - [x] 8.3 Manual keyboard pass and 360 px pass, recorded in the report. Done on 2026-11-26 (see the note below).
    - Note, 2026-11-26: Keyboard: Tab order on the contract card page is skip link, "All scans", "Close all evidence", "Evidence" summary; each shows a visible 2 px focus outline. Known small gap: after the last focusable element, focus falls back to the page body with no visible ring (polish item, not a blocker). Width: checked in Chrome DevTools device mode at 360 x 360. No horizontal page scrollbar, long text and file paths wrap, code blocks scroll inside their own box. Not covered by these checks: real phone hardware, other browsers, screen readers.

- [x] 9. Documentation
  - [x] 9.1 Add `docs/web-ui.md` (routes, headers, what the UI does not do).
  - [x] 9.2 Add the limits to `docs/what-it-does-not-cover.md` (read-only, local, no login, no rate limit, as for the API).
  - [x] 9.3 Link the page from `docs/two-gates-one-court.md` and the README.

- [x] 10. Final check
  - [x] 10.1 Run the full suite and confirm 0 failed, 0 xfailed.
  - [x] 10.2 Confirm no network request is made by any UI page (static test plus a manual look at the browser's network panel). The static test is done (`tests/web_ui/test_static_and_injection.py`); the manual network check was done on 2026-11-26 (see the note below).
    - Note, 2026-11-26: The page made only same-origin requests (page, ui.css, ui.js); Console showed "No issues". Not covered by these checks: real phone hardware, other browsers, screen readers.

- [x] 11. Make the UI openable in a browser (group 26b)
  - [x] 11.1 Add `uvicorn` as a dependency (no extras). The lock file gained `uvicorn` and `click`, both BSD-3-Clause.
  - [x] 11.2 Add `gulyabani serve --host --port`. Only `127.0.0.1`, `::1` and `localhost` are accepted; any other host exits with code 2. Tests: `tests/test_cli_serve.py` (never starts a server).
  - [x] 11.3 Replace the "cannot be started" wording in `docs/web-ui.md`, `docs/what-it-does-not-cover.md`, `docs/two-gates-one-court.md`, the README and `design.md` with `uv run gulyabani serve` and `http://127.0.0.1:8000/ui`.
  - [x] 11.4 Add `scripts/smoke_ui.py` (real server on 127.0.0.1, temporary database, `urllib` only) and run it once. Helper tests: `tests/test_smoke_ui_script.py` (no server).
  - [x] 11.5 Run the full suite and confirm 0 failed, 0 xfailed.
