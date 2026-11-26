# Web UI: Requirements

## Introduction

A read-only web page, served by the existing FastAPI app, that lists past scans and shows one X-Ray Card
with its evidence. It never starts a scan, never changes data and never calls another server. It is built
with plain HTML, CSS and a small amount of JavaScript. No framework, no CDN, no external request.

This spec describes work that is not built yet. Visual rules (colors, type, shapes) come from the design
system steering file; this spec does not repeat them.

## Glossary

- **UI**: the pages and the small script served by the API app.
- **Card**: an X-Ray Card, either an extension card or a contract card (field `gate`).
- **Verdict label**: the exact words the card writes for its verdict, for example "Findings by these
  rules", "No findings by these rules", "Could not be checked", or the extension verdict words.
- **Untrusted text**: every quote, file name, display name and reason that comes from a scanned archive or
  source file.

## Requirements

### Requirement 1: Scans list

**User story:** As a developer, I want to see my recent scans in one place, so that I can open the one I care about.

1. WHEN the user opens the list page, THE UI SHALL show extension scans and contract scans in one list, newest first.
2. THE UI SHALL show, for each row, the gate (extension or contract), the name, the verdict label, and the scan time.
3. WHEN the history has no rows, THE UI SHALL say that there are no scans yet and SHALL NOT show an empty table.
4. WHEN the history request fails, THE UI SHALL say that the history could not be loaded and SHALL NOT show an empty list as if there were no scans.
5. THE UI SHALL show at most the number of rows the API returns and SHALL say when the list is cut at that limit.
6. WHEN the user selects a row, THE UI SHALL open the detail page of that card.

### Requirement 2: Card detail page

**User story:** As a user who is not a security expert, I want one page that says what was found and why, so that I understand it within seconds.

1. THE UI SHALL show the verdict label and the plain summary first on the detail page.
2. THE UI SHALL show the verdict label exactly as the card writes it, without rewording.
3. THE UI SHALL NOT add the words "safe", "clean", "secure" or "guaranteed" in any text it writes itself.
4. WHEN the card has findings, THE UI SHALL list each finding with its title, its severity, its confidence or evidence strength, and its plain-words sentence if the card has one.
5. THE UI SHALL show the "What to do" text of the card.
6. WHEN the card is a contract card, THE UI SHALL show the contract verdict (`findings`, `no_findings_by_these_rules` or `could_not_be_checked`) through its label.
7. WHEN the card is an extension card, THE UI SHALL show the verdict, the version, and the evidence coverage the card carries.

### Requirement 3: Evidence view

**User story:** As a reviewer, I want to see the exact lines behind each finding, so that I can check them myself.

1. THE UI SHALL show, for each finding, the file path, the line or line range, and the verbatim quote.
2. THE UI SHALL show the evidence strength in words (for example "high", "medium", "low"), never only as a number or a color.
3. THE UI SHALL show a quote exactly as the card holds it. IF a quote was shortened, THEN THE UI SHALL show the "…" marker the card put there.
4. THE UI SHALL show quotes and line numbers in a monospace font and SHALL keep the original whitespace of each quote line.
5. WHEN a finding has no quote, THE UI SHALL show it as unproven and SHALL NOT present it as a finding with evidence.

### Requirement 4: Honest notes

**User story:** As a user, I want to see what was skipped or not covered, so that I do not read a missing check as a good result.

1. WHEN the card has an "AI court skipped" note, THE UI SHALL show it with its reason on the detail page, above the findings.
2. THE UI SHALL show the section "What this check did not look at" on every contract card detail page, with the items the card carries.
3. THE UI SHALL list every reason the card gives for "Could not be checked" and SHALL NOT hide it behind a toggle.
4. WHEN the verdict label is "No findings by these rules", THE UI SHALL show the sentence the card writes about the number of rules and that this is not a statement that the contract has no problems.
5. THE UI SHALL show the files that were not read when the card lists them.
6. THE UI SHALL NOT show a score, a rate or a count that the card or the API did not provide.

### Requirement 5: Read-only, local, no external requests

1. THE UI SHALL use only GET requests.
2. THE UI SHALL load every script, style and image from the same origin as the page.
3. THE UI SHALL NOT use a CDN, web font service, analytics script or any other external address.
4. THE UI SHALL work with the browser's JavaScript turned off for the list page and the detail page, using the data rendered into the HTML. Small scripts MAY add keyboard shortcuts or filtering.
5. THE UI SHALL NOT offer a button that starts a scan, deletes a row or edits a card.

### Requirement 6: Untrusted text is shown as text

**User story:** As a user, I want to be sure that a hostile file cannot run code in my browser through the UI.

1. THE UI SHALL render every untrusted text as plain text and SHALL NOT interpret it as HTML.
2. THE UI SHALL NOT use `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` or `eval` with card data.
3. THE UI SHALL send a Content-Security-Policy header on every UI response that allows only same-origin scripts and styles, forbids inline scripts, inline event handlers and `javascript:` URLs, forbids framing, and forbids all connections except to the same origin.
4. THE UI SHALL send `X-Content-Type-Options: nosniff` and a `Referrer-Policy` of `no-referrer`.
5. THE UI SHALL NOT turn untrusted text into a link, an element id, a class name or a URL.
6. THE UI SHALL show characters a person cannot see (for example zero-width or direction-control characters) in the form the card uses (`<U+XXXX>`), never as the raw character.
7. IF a card contains markup or script text in a quote, a file name, a display name or a reason, THEN THE UI SHALL show that text literally.

### Requirement 7: Accessibility

1. THE UI SHALL be usable with the keyboard alone: every link, button and toggle can be reached with Tab and used with Enter or Space, in a sensible order.
2. THE UI SHALL show a visible focus indicator on every focusable element.
3. THE UI SHALL reach text contrast of at least 4.5:1 for body text on its background.
4. THE UI SHALL NOT convey the verdict by color alone: each verdict has a text label and a distinct shape icon with a text equivalent.
5. THE UI SHALL use headings, lists and table headers so that a screen reader can find the verdict, the findings and the notes.
6. THE UI SHALL work down to a 360 px wide screen and SHALL respect `prefers-reduced-motion`.
7. WHEN evidence is collapsed by default, THE UI SHALL use a control that is reachable by keyboard and announces whether it is open.

### Requirement 8: API needed by the UI

1. THE API SHALL offer `GET /scans`, a read-only list of extension scan history, next to the existing `GET /contracts`.
2. THE API SHALL offer a read-only way to fetch one stored card of each gate by id, for the detail page.
3. WHEN a requested id does not exist, THE API SHALL answer 404 with a plain message and no stack trace.
4. THE API SHALL NOT change any stored data through the UI routes.

### Requirement 9: Tests

1. A test SHALL feed markup and script text (for example a `<script>` tag, an `<img onerror=...>` tag and a `javascript:` string) through a card as a quote, a file name, a display name and a reason, and check that the rendered page contains the text escaped and no live element made from it.
2. A test SHALL check that every UI response carries the Content-Security-Policy header with the rules in 6.3.
3. A test SHALL check that no served page contains an inline script, an inline event handler, or an address that is not same-origin.
4. A test SHALL check that the pages never contain the words "safe", "clean", "secure" or "guaranteed" outside quoted source text.
5. A test SHALL check that each verdict label on the page equals the label the card writes.
6. A test SHALL check that "AI court skipped" and "What this check did not look at" appear when the card has them.
7. Tests SHALL use synthetic, harmless data only, no network and no live AI model.
