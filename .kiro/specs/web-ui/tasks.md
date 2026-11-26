# Web UI: Implementation tasks

All tasks are open. Nothing in this spec is built yet. Every code task needs tests first or together,
and the full suite must stay at 0 failed, 0 xfailed.

- [ ] 1. Read the existing storage and API code
  - [ ] 1.1 Read `gulyabani/store.py`, `gulyabani/api.py` and the migrations. Note the columns of `xray_cards` and `contract_cards` (id, time, verdict).
  - [ ] 1.2 Record in `design.md` whether a new migration is needed for `GET /scans`.

- [ ] 2. Data routes (Requirement 8)
  - [ ] 2.1 Add `GET /scans`: newest first, limit 200, no card bodies, empty list is 200, database error is 500.
  - [ ] 2.2 Add `GET /scans/{id}` and `GET /contracts/{id}`: stored card JSON or 404 with a plain message.
  - [ ] 2.3 If a column is missing, add a new numbered migration (never edit an old one).
  - [ ] 2.4 Tests: order, limit, empty history, error case, known id, unknown id, no write on any of these routes.

- [ ] 3. Escaping core (Requirement 6)
  - [ ] 3.1 Create `gulyabani/web_ui/render.py` with the single escape function `text(value)` (HTML-escape and `<U+XXXX>` for control and invisible characters).
  - [ ] 3.2 Property test for `text()` with Hypothesis (comment `# Feature: web-ui, Property 1`, `max_examples=100`).
  - [ ] 3.3 Test that `render.py` builds HTML from card data only through `text()`.

- [ ] 4. Pages (Requirements 1 to 4)
  - [ ] 4.1 List page renderer: merged extension and contract rows, newest first, empty and failed states, cut-at-limit sentence.
  - [ ] 4.2 Detail page renderer: verdict label and summary first, "AI court skipped" note, what to do, findings with plain words, `file:line`, quote and evidence strength in words.
  - [ ] 4.3 "What this check did not look at" section and every reason for "Could not be checked".
  - [ ] 4.4 Unproven findings (no quote) shown separately.
  - [ ] 4.5 Files not read, coverage notes and other notes.
  - [ ] 4.6 Tests: label equals the card's label, notes appear when the card has them, no forbidden word outside quotes, for each contract verdict with and without the court.

- [ ] 5. Router and headers (Requirements 5 and 6)
  - [ ] 5.1 Add the UI router with `GET` only and mount it in `gulyabani/api.py`.
  - [ ] 5.2 Add the Content-Security-Policy, `X-Content-Type-Options`, `Referrer-Policy` and `Cache-Control` headers to every UI response.
  - [ ] 5.3 Tests: headers on every route, 405 for other methods, 404 page for an unknown id.

- [ ] 6. Static files (Requirements 5, 6 and 7)
  - [ ] 6.1 Write `ui.css` from the design system tokens, with focus ring, contrast, 360 px layout and `prefers-reduced-motion`.
  - [ ] 6.2 Write the verdict shape icons as inline SVG with a title and a text label.
  - [ ] 6.3 Write the optional `ui.js` (collapse help, filter) using `textContent` only.
  - [ ] 6.4 Tests: no inline script or handler, no `innerHTML` family or `eval`, no external address in any served file.

- [ ] 7. Injection tests (Requirement 9.1)
  - [ ] 7.1 Feed markup and script text through a card as quote, file name, display name and reason. Check it is shown as text and makes no element.
  - [ ] 7.2 Include invisible and direction-control characters and check they show as `<U+XXXX>`.

- [ ] 8. Accessibility checks (Requirement 7)
  - [ ] 8.1 Test headings, table headers, skip link, `<details>` for collapsed evidence and a text equivalent for every icon.
  - [ ] 8.2 Check text and background token pairs against 4.5:1 with a small script in `scripts/`.
  - [ ] 8.3 Manual keyboard pass and 360 px pass, recorded in the report.

- [ ] 9. Documentation
  - [ ] 9.1 Add `docs/web-ui.md` (routes, headers, what the UI does not do).
  - [ ] 9.2 Add the limits to `docs/what-it-does-not-cover.md` (read-only, local, no login, no rate limit, as for the API).
  - [ ] 9.3 Link the page from `docs/two-gates-one-court.md` and the README.

- [ ] 10. Final check
  - [ ] 10.1 Run the full suite and confirm 0 failed, 0 xfailed.
  - [ ] 10.2 Confirm no network request is made by any UI page (static test plus a manual look at the browser's network panel).
