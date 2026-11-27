# Implementation Plan: Core Detection Pipeline

## How to read this plan

- Tasks are small. Each has one deliverable and touches only a few files.
- Every task lists the requirement numbers it satisfies (`_Requirements: ..._`). Requirement numbers refer to `requirements.md`. Property numbers refer to the Correctness Properties in `design.md`.
- Tests are required. Unit tests are in the same task as the module, or in the task right after it. Each of the 22 correctness properties has its own Hypothesis task.
- Every group ends with a checkpoint task that runs the whole test suite.
- Nothing in this plan runs real malware or executes extension code. Extension code is only read as text.

## Conventions that apply to every task

- **Synthetic fixtures only.** Test archives are built in memory by a helper (`make_vsix`, added in task 1.1). Any URL in a fixture uses `localhost`, `127.0.0.1`, `example.invalid`, or another harmless placeholder. The only recorded fixtures are `tests/fixtures/openvsx_extension.json` (already in the repo) and the Marketplace response recorded in task 4.5.
- **No live AI calls in tests.** All AI behavior in tests comes from the `ReplayAdapter` test double and canned JSON responses (task 13.1), or from a mocked provider SDK client. Only `ai_adapter.py` imports LLM client libraries.
- **No live network calls in tests.** HTTP is served by `httpx.MockTransport`. DNS lookups are patched in SSRF tests. Task 4.5 is a one-time manual recording script and is never run by the test suite.
- **Property tests** live in `tests/test_*_properties.py`. Each uses `@settings(max_examples=100)` and carries the comment `# Feature: core-detection-pipeline, Property N: <property text>`.
- **Test commands** run with `uv run pytest`. Integration tests are marked `@pytest.mark.integration`.
- **Dependencies** are pinned to exact versions in `pyproject.toml` and `uv.lock`.

---

## Tasks

- [x] 1. Project skeleton, models, settings, and SQLite schema

  - [x] 1.1 Create the project skeleton and test harness
    - Create `pyproject.toml` (Python 3.12, `uv`, pinned deps: `httpx`, `typer`, `fastapi`, `pydantic-settings`, `rapidfuzz`, `jsonschema`, `pytest`, `hypothesis`, plus the pinned LLM SDKs used by `ai_adapter.py`), `uv.lock`, a `gulyabani/` package with the module layout from the design (empty modules and `filter/`, `court/`, `db/migrations/` packages), and a console script `gulyabani`.
    - Create `tests/conftest.py` with the `make_vsix(files: dict[str, str | bytes]) -> bytes` helper that builds a synthetic `.vsix` ZIP in memory, and register the `integration` pytest marker.
    - Add `.gitignore` entries for caches and virtualenvs only. `.kiro/` must not be ignored.
    - Add a smoke test that imports the package and builds a `make_vsix` archive.
    - _Requirements: 15.1_

  - [x] 1.2 Define shared dataclasses and the base error type in `models.py`
    - Implement `ArchiveEntry`, `ArchiveContents`, `Signal`, `Fingerprint`, `Excerpt`, `GulyabaniGrimoire` (with `get`, `to_json`, `from_json`), `AgentResponse`, `Verdict`, `XRayCard` (fields only; serialization is added in task 15.5), and `GulyabaniError` as the base for later error types.
    - Unit tests in `tests/test_models.py`: construction, `GulyabaniGrimoire.get` hit and miss, and `to_json`/`from_json` on a hand-built bundle.
    - _Requirements: 2.4, 3.1, 7.2, 7.7, 10.1, 12.1_

  - [x] 1.3 Property test: GulyabaniGrimoire JSON round-trip
    - Add `st_gulyabani_grimoire()` to `tests/strategies.py` (sequential numbers, text of at most 800 characters, total of at most 8,000).
    - In `tests/test_models_properties.py`, implement Property 3: `from_json(to_json(bundle))` keeps count, number, file_path, start_line, end_line, text, reachability, stage1_severity, and is_decoded for every excerpt.
    - _Requirements: 7.7_
    - _Property 3_

  - [x] 1.4 Implement `config.py` Settings with documented defaults and range limits
    - Pydantic Settings v2 with every field from the design Configuration section. Enforce ranges: `llm_max_tokens` 1–32768, `llm_max_retries` 1–10, `llm_timeout_s` 1–300, `ai_response_max_chars` 1–10000.
    - `llm_provider`, `llm_api_key` (`SecretStr`), and `llm_model` default to empty and are not validated at startup.
    - Unit tests in `tests/test_config.py`: defaults load with zero environment variables, env overrides work, out-of-range values are rejected.
    - _Requirements: 1.3, 1.6, 7.3, 7.8, 8.1, 11.2, 11.3, 11.4, 11.6, 15.1_

  - [x] 1.5 Ship `.env.example` and secret redaction
    - Create `.env.example` with every Settings variable: placeholder value, default, and a one-line description. No real secrets.
    - Add `redact_secrets(text, settings)` in `config.py`. It masks the API key value and any environment variable value whose name contains KEY, TOKEN, SECRET, or PASSWORD (case-insensitive). Add a logging filter that uses it.
    - Tests: every Settings field name appears in `.env.example`; redaction removes a fake key from text and from captured log output.
    - _Requirements: 15.4, 15.6_

  - [x] 1.6 Implement the SQLite connection helper in `db/__init__.py`
    - `open_db(path)` creates the parent directory, opens the file, and tries `PRAGMA journal_mode=WAL`. If SQLite answers `delete`, it continues with the default mode and no error.
    - If the file cannot be opened or created, raise `DatabaseError` with a plain description and no stack trace.
    - Tests with a temp directory: success, WAL fallback (patched pragma result), unwritable path gives a readable error.
    - _Requirements: 14.7_

  - [x] 1.7 Implement the migration runner
    - In `db/__init__.py`, add `run_migrations(conn)`. It reads `schema_version`, discovers `NNN_description.py` modules in `db/migrations/`, and applies those above the stored version in order, each in its own transaction.
    - If a migration raises, roll back, and raise `MigrationError` naming the failed migration. Pipeline output stays untouched.
    - Tests use temporary fake migration modules: applies in order, skips already applied, rolls back and names the failing migration.
    - _Requirements: 14.5, 14.6_

  - [x] 1.8 Add migration `001_initial.py` and `db/schema.py`
    - DDL for all tables in the design: `extensions`, `extension_versions`, `fingerprints`, `signals` (+ index), `evidence_bundles`, `verdicts`, `xray_cards`, `campaign_memory` (+ index), `malicious_list_cache`, `popular_extensions_cache`, `schema_version`. Include `upgrade` and `downgrade`.
    - Tests: fresh database reaches the latest version; every table exists; `campaign_memory.value` is UNIQUE; `malicious_list_cache` rejects `id != 1`; downgrade removes the tables.
    - _Requirements: 3.2, 6.1, 14.1, 14.4, 17.1_

  - [x] 1.10 Add `max_text_file_bytes` to Settings
    - Add the field to `config.py` with default 5,242,880 (5 MB) and a minimum of 1, and list it in `.env.example` with its default and a one-line description.
    - Unit tests in `tests/test_config.py`: default value, environment override, value 0 rejected, the `.env.example` completeness test from task 1.5 still passes.
    - _Requirements: 21.4, 15.1, 15.4_

  - [x] 1.11 Validate `evidence_bundle_max_chars` against the reserved header size
    - Add a Settings constraint: `evidence_bundle_max_chars` must be at least 1,200 (the reserved header size), so the budget rule `max(0, evidence_bundle_max_chars − 1,200)` can never make the rendered bundle exceed the limit. Reject lower values with a plain message that names the variable.
    - Unit tests: 1,199 rejected, 1,200 accepted, default 8,000 accepted.
    - _Requirements: 21.1, 15.1_

  - [x] 1.12 Add `constants.py` and the empty `patterns.py`
    - Create `gulyabani/constants.py` with the stated numbers: `DENSE_FIRST_LINES=50`, `DENSE_LONG_LINE=1000`, `DENSE_AVG_LINE=300`, `DENSE_WINDOW_LINES=5`, `DENSE_LINE_CLIP=240`, `MAX_DIFF_EXCERPTS=3`, `MAX_LOCATIONS_PER_CLASS=3`, `MAX_LOCATIONS_TOTAL=15`, `HEADER_MAX_CHARS=1200`, `NAME_CLIP=60`, `LARGEST_FILES_LISTED=25`, `COVERAGE_CAP_CONFIDENCE=0.5`, `NONCE_BYTES=16`. Create `gulyabani/patterns.py` as an empty module for the pattern tables added in tasks 12.16 and 12.22.
    - Unit tests in `tests/test_constants.py`: every constant equals its stated value, and `NONCE_BYTES * 8 >= 96`.
    - _Requirements: 19.2, 19.7, 20.4, 20.5, 21.1, 21.4, 21.5, 22.1_

  - [x] 1.13 Extend `models.py` for Requirements 19–22
    - Add to `Excerpt`: `kind` (`code`, `metadata`, `manifest`, `diff`, `decoded`, `sensitive`), `is_diff`, `dense`, `physical_line`, `col_start`, `col_end`. Add `UnreadFile`, `DroppedSignal`, `Coverage` (with `stage1_only`), `GulyabaniGrimoire.header` and `.coverage`, `Verdict.coverage`, and `ArchiveContents.views` (not part of equality or serialization). `GulyabaniGrimoire.total_chars` now means `len(render_grimoire(bundle))`.
    - JSON conversion includes the new fields. JSON that lacks them (older rows) still loads with the defaults.
    - Unit tests in `tests/test_models.py`: construction with defaults, round-trip of a hand-built bundle with every new field, loading old JSON without the new fields, `Coverage` and `Verdict` round-trip, invariants `is_diff == (kind == "diff")` and `is_decoded == (kind == "decoded")`.
    - _Requirements: 7.2, 7.7, 19.5, 20.4, 21.4, 21.5_

  - [x] 1.14 Extend the Property 3 strategy to the new fields
    - Update `st_gulyabani_grimoire()` in `tests/strategies.py` to generate `kind`, `is_diff`, `dense`, `physical_line`, `col_start`, `col_end`, `header`, and `coverage` (including `stage1_only`), and re-run the Property 3 test in `tests/test_models_properties.py` so it compares them too.
    - _Requirements: 7.7, 21.4_
    - _Property 3_

  - [x] 1.15 Add migration `002_coverage.py`
    - `upgrade` runs `ALTER TABLE verdicts ADD COLUMN coverage_json TEXT` (nullable); `downgrade` drops the column. `001_initial.py` is not edited.
    - Unit tests: a fresh database reaches version 2; a version-1 database upgrades without losing rows and the old rows have `NULL` coverage; downgrade removes the column; a failing migration is rolled back and named (runner from task 1.7).
    - _Requirements: 14.5, 14.6, 21.5_

  - [x] 1.9 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass. Fix anything that fails before moving on.

- [x] 2. Open VSX client with a recorded fixture

  - [x] 2.1 Implement the SSRF address check
    - In `ingester.py`, add `is_blocked_address(ip)` for loopback (127.0.0.0/8, ::1), link-local (169.254.0.0/16, fe80::/10), and RFC 1918 ranges. Add `check_url_is_public(url, resolver)` that resolves the host and rejects blocked results. The resolver is injectable for tests.
    - Unit tests for each blocked range, a public address, and a hostname that resolves to a private address.
    - _Requirements: 1.7_

  - [x] 2.2 Implement the HTTP helper with timeouts, retries, and manual redirects
    - Shared helper in `ingester.py` over `httpx.Client(follow_redirects=False)`: timeout from settings, retry on 429/500/502/503/504 with exponential backoff (start 1 s, cap 30 s, up to 5 tries), manual redirect following up to 10 hops with the SSRF check on the first URL and on every hop.
    - Raise `IngestError` with the HTTP status or network error text after retries, and when the hop limit is exceeded. Backoff sleep is injectable so tests run fast.
    - Unit tests with `httpx.MockTransport`: retry then success, retries exhausted, 404, timeout, redirect to loopback rejected, 11 hops rejected.
    - _Requirements: 1.4, 1.6, 1.7_

  - [x] 2.3 Property test: SSRF redirect rejection
    - Add `st_redirect_chain()` to `tests/strategies.py`.
    - In `tests/test_ingester_properties.py`, implement Property 20: any chain containing a loopback, link-local, or RFC 1918 target makes the helper raise before the request completes.
    - _Requirements: 1.7_
    - _Property 20_

  - [x] 2.4 Implement `fetch_extension_meta` against the recorded fixture
    - `fetch_extension_meta(namespace, name)` calls `GET {openvsx_api_url}/{namespace}/{name}` and returns the typed metadata the pipeline needs, using the exact field names from `tests/fixtures/openvsx_extension.json` (`verified`, `publishedBy`, `publishedWithTrustedPublishing`, `allVersions`, `files.download`, `files.sha256`, `timestamp`, `repository`, `displayName`, `description`, `version`).
    - A 404 raises `ExtensionNotFoundError`. Other failures raise `IngestError`.
    - Unit tests use the fixture through `MockTransport`: fields parsed, 404 handling, malformed JSON.
    - _Requirements: 1.1, 1.4, 1.5, 1.8_

  - [x] 2.5 Implement semver version selection and the version list
    - Build the version list from `allVersions`. Add `select_versions(versions, requested=None)` returning `(target, prior)` by semver precedence, or the requested target and the version just below it. Raise `VersionNotFoundError` for an unknown requested version and `InvalidVersionError` for a bad semver string.
    - Fetch per-version metadata (publication timestamp, `publishedBy`, `publishedWithTrustedPublishing`) only for the target and the prior version.
    - Unit tests: single version (prior is `None`), pre-release ordering, requested version, unknown version, invalid string.
    - _Requirements: 1.2, 13.5, 13.7_

  - [x] 2.6 Property test: semver version selection
    - Add `st_semver_list()` to `tests/strategies.py`.
    - Implement Property 19 in `tests/test_ingester_properties.py`: the selected target is the highest version and the prior is the second highest.
    - _Requirements: 1.2_
    - _Property 19_

  - [x] 2.7 Implement `fetch_sha256`, `download_archive`, and `verify_archive`
    - `fetch_sha256(url)` fetches the small `.sha256` file and returns the hex digest. `download_archive(url, max_bytes)` streams into memory and stops as soon as the size exceeds `max_bytes`, raising `ArchiveTooLargeError`. `verify_archive(raw, expected)` raises `IngestError` on mismatch.
    - Unit tests with `MockTransport`: digest parsing, matching hash, mismatching hash, oversized stream aborted early.
    - _Requirements: 1.3, 1.10_

  - [x] 2.8 Implement `ingest()` returning a typed result
    - `ingest(namespace, name, requested_version, settings)` returns `IngestResult`: metadata, target and prior version records, target and prior raw bytes (or `None`), `expected_sha256`, and `unscanned_too_large` flags. It downloads only the target and the prior archive. An oversized archive sets the flag and is never treated as clean.
    - Unit tests with `MockTransport` serving the fixture and `make_vsix` archives: exactly two archive downloads happen, oversized target sets the flag, hash mismatch halts with `IngestError`.
    - _Requirements: 1.2, 1.3, 1.8, 1.9, 1.10_

  - [x] 2.9 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 3. Archive handling

  - [x] 3.1 Implement `read_archive` for valid archives
    - Open with `zipfile.ZipFile(io.BytesIO(raw))` only. Decode entries with the listed text extensions as UTF-8 `str`; keep everything else as `bytes`. A text-extension entry that fails UTF-8 decoding is kept as `bytes` so the static scan can report it as a scan-error later.
    - Provide a typed accessor: `archive.get(path)` returns a text entry, a binary entry, or an explicit `NotFound` value.
    - Unit tests: text and binary split for each listed extension, accessor results for the three cases, undecodable text file kept as bytes.
    - _Requirements: 2.1, 2.2, 2.4_

  - [x] 3.2 Add structured errors for malformed archives and missing manifests
    - Raise `ArchiveReadError(kind, description)` with kinds `not_a_zip`, `manifest_missing`, and `manifest_unparseable`. Check the manifest (`extension/package.json`) before returning any content.
    - Unit tests: random bytes, ZIP without manifest, ZIP with invalid JSON manifest. Assert no entry is processed on error.
    - _Requirements: 2.3_

  - [x] 3.3 Test that reading never touches disk and is repeatable
    - Unit tests: patch `open`, `tempfile`, and `ZipFile.extract*` to fail the test if used, then read an archive; read the same bytes twice and compare entry count, paths, and content bytes.
    - _Requirements: 2.1, 2.5_

  - [x] 3.4 Property test: archive reading idempotence
    - Add `st_vsix_bytes()` to `tests/strategies.py` (valid manifest, mixed text and binary entries).
    - Implement Property 5 in `tests/test_archive_reader_properties.py`.
    - _Requirements: 2.5_
    - _Property 5_

  - [x] 3.5 Implement the "unscanned" reason classifier
    - `unscanned_reason(too_large, read_error, archive)` returns a plain-language reason or `None`: "Archive too large to scan (N MB)", "Archive could not be read", or "No readable source files found" for archives with only unreadable binary entries.
    - Unit tests for each reason and for a normal archive returning `None`.
    - _Requirements: 1.9, 2.6_

  - [x] 3.7 Keep oversized and undecodable text entries as bytes and classify unread files
    - Change `read_archive(raw_bytes, *, max_text_file_bytes=5_242_880)`: a text-extension entry larger than the limit is not decoded and stays `bytes`; one that fails UTF-8 decoding stays `bytes` (task 3.1). Add `unread_reason(path, entry, max_text_file_bytes)` returning `"too_large"`, `"undecodable"`, `"binary"` (any other `bytes` entry), or `None`. Image and font files (as in Req 3.1) are never reported.
    - Unit tests: an entry of exactly the limit is decoded, limit + 1 bytes stays bytes with `too_large`, invalid UTF-8 `.js` gives `undecodable`, a `.node` file gives `binary`, `.png`, `.woff2` and text files give `None`.
    - _Requirements: 21.4, 2.2, 5.10_

  - [x] 3.8 Text view: physical lines and the dense decision
    - Create `gulyabani/text_view.py` with `physical_lines(text)` (split at `\n`; `\r\n` is one break; lone `\r`, U+2028 and U+2029 are ordinary characters; each line keeps its own break) and `is_dense(contents)` using code-point lengths and integer arithmetic (`max(first 50 non-empty) > 1000` or `sum > 300 * count`).
    - Unit tests: 1,000 characters not dense and 1,001 dense; a long line at position 50 counts and at position 51 does not; average exactly 300 not dense and 301 dense; empty lines ignored; no non-empty lines not dense; 600 CJK characters (1,800 bytes) not dense because characters, not bytes, are counted; `\r\n`, lone `\r` and U+2028 behavior; final line without a break.
    - _Requirements: 19.2_

  - [x] 3.9 Tokenizer: strings, comments, and split points
    - In `text_view.py`, add `tokenize_line(content) -> list[int]` for the "code" state: strings with backslash escapes, `//` and `/* */` comments on one physical line, and split points after `;`, `{`, `}` (parentheses are not tracked). When it cannot decide it stops splitting for the rest of the physical line and keeps the remainder as one virtual line. State resets on every physical line.
    - Unit tests: split after each of `;{}`; no split inside `'...'` or `"..."`; escaped quote; nested braces `{{{}}}`; `for(a;b;c)` splits at each `;`; split character at the end of the line gives no empty virtual line; unterminated string stops splitting and the remainder stays whole; `/* ... */` closed on the line keeps its content whole; unclosed block comment stops splitting; text after `//` is not split.
    - _Requirements: 19.4_

  - [x] 3.10 Tokenizer: template literals
    - Handle template literals: no split inside a closed template without `${`; `${` anywhere inside means "cannot decide" (nested template expression); an unclosed template means "cannot decide"; an escaped backtick does not close the template.
    - Unit tests: closed template with `;` and `{` inside is not split; template with `${x}` stops splitting at that point and the rest of the line is one virtual line; unclosed template; escaped backtick; the next physical line starts in the "code" state even after an unclosed template.
    - _Requirements: 19.4_

  - [x] 3.11 Tokenizer: regex literal versus division
    - Implement `regex_or_division(prev)` exactly as the table in the design: regex after `( , = : [ ! & | ? ; + - * % < > ~ ^ {` and after the words `return typeof instanceof in of new delete void throw case do else yield await`; division after `]`, string/template/regex end, digits and other words; "cannot decide" after `)` or `}`, at the start of a line, or after any other character. Regex scanning ends at the next unescaped `/` outside `[...]` and consumes flag letters.
    - Unit tests: each regex-preceding operator and keyword; division after an identifier, a number, `]` and a string; ambiguous cases (`)`, `}`, line start, `.`) stop splitting; a regex containing `;`, `{` or `/` inside a character class is not split; regex with flags; unterminated regex stops splitting; division expression `a / b; c / d` splits after the first `;`.
    - _Requirements: 19.4_

  - [x] 3.12 Text view: virtual lines, restore, and position mapping
    - Add `build_view(path, text)`, `restore(view)`, `to_virtual`, and `to_physical`. Virtual lines are built only for dense entries with a lower-cased extension in `.js .mjs .cjs .ts .jsx .tsx`; other dense entries and non-dense entries use physical lines with the identity mapping. Each virtual line stores number, text, physical line, start column and end column.
    - Unit tests: `restore(view) == text` for LF, CRLF and no final break; a dense `.json` file is dense but not split; a non-dense `.js` file is not split; empty physical lines give one empty virtual line; mapping both ways at the first and last character of a virtual line and across a split point; positions of line breaks have no mapping; one physical line of 200,000 characters without split characters gives one virtual line and finishes quickly (linear time).
    - _Requirements: 19.3, 19.5, 19.8_

  - [x] 3.13 Lazy views on `ArchiveContents` and the immutability test
    - Fill `ArchiveContents.views` lazily on first access per text entry, from the decoded text only. Hashes, sizes and the offset-0 test keep using the original bytes.
    - Unit tests: SHA-256 of `raw_bytes` and of every entry's content before and after building all views is identical; a second access returns the same view object; two reads of the same archive give equal views; bytes entries have no view.
    - _Requirements: 19.1, 19.8_

  - [x] 3.14 Property test: dense-file virtual lines are deterministic and lossless
    - Add `st_dense_text()` to `tests/strategies.py` (JS-like text with long lines, strings, templates, regex literals, nested braces, CRLF and lone CR, unterminated constructs).
    - Implement Property 23 in `tests/test_text_view_properties.py`: two builds are equal; per physical line the virtual lines concatenate to the line; `restore(view) == text`; character counts add up with no loss or duplication; physical-to-virtual and virtual-to-physical mappings round-trip.
    - _Requirements: 19.4, 19.5, 19.8_
    - _Property 23_

  - [x] 3.15 Failure-case tests for dense-file reading
    - In `tests/test_text_view_failures.py`, build synthetic archives with `make_vsix` and assert through `read_archive` and the view: (a) a `.js` file with invalid UTF-8 stays bytes, has no view, and is reported `undecodable`; (b) one very long line (about 100,000 characters) stays lossless; (c) template literals (closed, with `${`, unclosed) never lose a character; (d) deeply nested braces (depth 200) split into the expected number of virtual lines; (e) regex literals that contain `/`, `;` and `{` are never split inside; (f) every case restores to the exact original text.
    - _Requirements: 19.4, 19.5, 21.4_

  - [x] 3.6 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 4. Stage 1 module: identity check and evil twin

  - [x] 4.1 Implement `publisher_change` and `trusted_publishing_dropped`
    - In `filter/identity.py`: for a non-verified namespace, compare target and prior `publishedBy` (case-insensitive, trimmed) and record `publisher_change` at medium citing both names. For any namespace, record `trusted_publishing_dropped` at medium when the prior version had trusted publishing and the target does not, with the evidence text "Prior version used trusted publishing; this version did not." Both are metadata signals (no file path).
    - Unit tests: differing and same accounts, verified namespace skips `publisher_change`, trusted publishing dropped for verified and unverified namespaces, no prior version.
    - _Requirements: 4.1, 4.2, 16.1_

  - [x] 4.2 Implement `github_owner_mismatch` with the required fixture test
    - Extract the GitHub org or user from the repository URL (API `repository` field or `package.json` `repository.url`) and compare it to the namespace. A mismatch is a low-severity signal.
    - In `tests/test_identity.py`, add the required test using `tests/fixtures/openvsx_extension.json` (namespace `redhat`, repository `redhat-developer/vscode-yaml`, `publishedBy.loginName` `rhdevelopers-ci`): assert one low `github_owner_mismatch` signal and no medium or high signals from this check alone.
    - Also test a matching owner and a non-GitHub repository URL.
    - _Requirements: 4.4, 16.1_

  - [x] 4.3 Implement the low-version-number signal
    - Record a low signal when the target version matches `0.0.x` (x from 0 to 999) and the extension has no prior version history.
    - Unit tests: `0.0.1` alone, `0.0.1000`, `0.0.1` with history, `0.1.0`.
    - _Requirements: 4.5, 16.1_

  - [x] 4.4 Implement the popular-extensions cache with lazy refresh
    - Populate `popular_extensions_cache` from the Open VSX search API sorted by downloads, limited to `popular_extensions_max`. Refresh only when the identity check needs it and the cache is empty or older than 86,400 s. Never fetch at startup.
    - Unit tests with `MockTransport`: first use triggers a fetch, fresh cache does not, stale cache refreshes, size limit respected.
    - _Requirements: 4.6_

  - [x] 4.5 Record the Marketplace response fixture (one-time script)
    - Add `scripts/record_marketplace_fixture.py`. A person runs it once to save one real Marketplace response for a well-known benign extension to `tests/fixtures/marketplace_response.json`. The test suite never runs it.
    - Commit the fixture and add a short note in the script docstring listing which fields the identity check reads, so field names are verified before implementation.
    - Test: the fixture loads as JSON and contains the fields the Marketplace client reads.
    - _Requirements: 4.3_

  - [x] 4.6 Implement the Marketplace client and the `evil_twin` signal
    - Query the Marketplace for the same `namespace.name` with a fixed 10 s timeout through the SSRF-safe helper. Compare repository URL and display name with the extension's own `package.json`. If neither matches, record `evil_twin` at medium. Do not compare raw publisher strings.
    - If the Marketplace errors or times out, record a "check skipped" note and no `evil_twin` signal. The check only runs for non-verified namespaces.
    - Unit tests using the fixture and `MockTransport`: match, mismatch, timeout, HTTP 500, verified namespace skipped.
    - _Requirements: 4.3, 4.7, 16.1_

  - [x] 4.7 Implement the `name_collision` signal
    - Using `rapidfuzz.fuzz.token_set_ratio / 100`, compare display name, namespace, and description against the popular-extensions cache. When the score is at least `name_similarity_threshold` (0.85) and the publisher differs, record `name_collision` at medium, citing both publisher identifiers.
    - Unit tests: near-identical name from another publisher, same publisher, below-threshold name, empty cache.
    - _Requirements: 4.6, 16.1_

  - [x] 4.8 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 5. Stage 1 module: behavior fingerprint

  - [x] 5.1 Extract fingerprint fields from source
    - In `filter/fingerprint.py`, compute `network_refs` (hostnames and IPs), `file_path_refs`, `child_process_calls`, `activation_events` (from `package.json`), and `published_with_trusted_publishing` (from metadata). Add the shared endpoint extractor here; campaign memory reuses it in task 9.4.
    - Unit tests on synthetic source: each field populated, empty archive, identical archive twice gives an identical result.
    - _Requirements: 3.1, 3.5_

  - [x] 5.2 Compute obfuscation and native-binary flags
    - `has_obfuscation` is true for a contiguous base64 or hex string of at least 64 characters meeting the decoded-size threshold, or an eval chain of 2 or more levels. `has_native_binary` is true for `.node`, `.exe`, `.dll`, `.so`, `.dylib`, `.wasm`. Images and fonts do not count.
    - Unit tests: blob above and below thresholds, nested `eval(eval(...))`, single `eval`, each binary extension, PNG and font files ignored.
    - _Requirements: 3.1_

  - [x] 5.3 Store and reuse fingerprints in SQLite
    - Add `compute_fingerprint(...)`, `store_fingerprint(conn, version_id, fp)`, and `load_fingerprint(conn, version_id)`, keyed by `namespace.name@semver`. Ensure the `extensions` and `extension_versions` rows exist (minimal upsert). If computation fails, record an error for that version, store nothing, and mark the version as excluded from Possession scoring.
    - A stored fingerprint is reused instead of being recomputed.
    - Unit tests with a temp database: store and load, reuse without recompute (spy on the compute function), failure leaves no row.
    - _Requirements: 3.2, 3.6, 14.2_

  - [x] 5.4 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 6. Stage 1 module: static rules

  - [x] 6.1 Create the static-rule scaffold and evidence format
    - In `filter/static_rules.py`, add `scan_archive(archive, settings) -> list[Signal]` with a per-file, line-by-line rule runner. Each signal carries file path, line number, pattern type, and matched text capped at 200 characters. Files kept as bytes because of a decoding failure produce a `scan_error` signal (low) with the path and a description, and scanning continues.
    - Unit tests: evidence truncated to 200 characters, undecodable file yields `scan_error` while other files are still scanned, identical input gives identical signals.
    - _Requirements: 5.8, 5.9, 5.10, 16.1_

  - [x] 6.2 Rule: invisible Unicode
    - Flag codepoints that are neither printable nor tab, LF, CR, or space, including U+200B, U+202E, and U+FEFF when not at offset 0 of the file. Severity medium.
    - Unit tests: each codepoint, BOM at offset 0 allowed, BOM later in file flagged, plain text clean.
    - _Requirements: 5.1, 16.1_

  - [x] 6.3 Rule: encoded blobs
    - Flag contiguous base64 or hex strings of at least 64 characters whose decoded length exceeds `min_blob_decoded_bytes` (default 512). Severity low.
    - Unit tests: large blob flagged, 64-character string decoding to under 512 bytes not flagged, hex blob flagged.
    - _Requirements: 5.2, 16.1_

  - [x] 6.4 Rule: external URLs in executable code
    - Scan `.js .mjs .cjs .ts .jsx .tsx .py .sh .ps1` only. Ignore URLs in comments, README files, and `package.json` metadata fields. Skip hostnames that exactly match the allowlist (own repository and homepage from the manifest, `github.com`, `raw.githubusercontent.com`, `microsoft.com`, `visualstudio.com`, `open-vsx.org`, `npmjs.com`). Severity low.
    - Unit tests: URL in code flagged, same URL in a comment ignored, URL in README ignored, allowlisted host ignored, manifest repository host ignored.
    - _Requirements: 5.3, 16.1_

  - [x] 6.5 Rule: raw IP addresses in executable code
    - Flag IPv4 and IPv6 literals in the same executable file types. Severity medium. Skip addresses in comments.
    - Unit tests: IPv4, IPv6, IP inside a comment, version-number-like strings not flagged.
    - _Requirements: 5.3, 16.1_

  - [x] 6.6 Rule: tunnel-service hosts
    - Flag any URL or domain whose hostname contains `ngrok`, `pipedream`, `requestcatcher`, `webhook.site`, `localtunnel`, or `serveo` (configurable list). Applies to all text files. Severity medium.
    - Unit tests: each default pattern, custom list, unrelated host.
    - _Requirements: 5.4, 16.1_

  - [x] 6.7 Rule: theme-with-code
    - When `categories` lists only Themes, Keymaps, Language Packs, or Snippets and the archive has JS/TS code that exports `activate` or calls VS Code activation APIs, record `theme_with_code` citing the manifest `categories` line or the `activate` line. Severity high if the extension also has outbound network calls (external URL or raw IP in executable code); otherwise low.
    - Unit tests: pure theme without code (no signal), theme with `activate` only (low), theme with `activate` and a URL (high), mixed categories (no signal).
    - _Requirements: 5.5, 16.1_

  - [x] 6.8 Rule: `child_process` usage
    - Flag `spawn`, `exec`, `execFile`, and `fork` calls from `child_process` (require and import forms). Severity medium.
    - Unit tests: each call form, similarly named function not from `child_process`, comment mention ignored.
    - _Requirements: 5.6, 16.1_

  - [x] 6.9 Rule: credential-path strings
    - Flag string literals matching `.ssh/id_rsa`, `.ssh/id_ed25519`, `.aws/credentials`, `~/.config`, `Login Data`, `Cookies`, `keychain` (configurable list). Severity low.
    - Unit tests: each default pattern, pattern outside a string literal, custom list.
    - _Requirements: 5.7, 16.1_

  - [x] 6.11 Run the static rules over text views
    - Change `static_rules.py` to iterate `view.lines` instead of splitting text. For dense JS/TS entries the signal `line_number` is the virtual line number; for other dense entries it is the physical line number. Dense signals record `{"dense": True, "physical_line", "col_start", "col_end"}` in `extra` (physical, 1-based, inclusive, computed with `to_physical`). The 200-character evidence starts at the hit column. The U+FEFF offset-0 test uses the original decoded text. Non-dense entries behave as before.
    - Unit tests: a hit in the middle of a long minified `.js` line reports a virtual line and the correct physical columns; the same hit in a dense `.json` file reports a physical line and columns; invisible Unicode, URL and `child_process` rules all work on virtual lines; all earlier static-rule tests (tasks 6.1–6.9) still pass unchanged; a BOM at offset 0 of a dense file is still allowed.
    - _Requirements: 19.6, 5.1, 5.8_

  - [x] 6.10 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 7. Stage 1 module: possession

  - [x] 7.1 Derive capability classes from a fingerprint pair
    - In `filter/fingerprint.py`, add `capability_classes(fp, allowlist)` and `gained_classes(prior, target)` for the five classes: `new_network_host` (host outside the allowlist that is absent from prior), `new_child_process`, `new_obfuscation`, `new_wildcard_activation` (`"*"` or `"onStartupFinished"`), `new_native_binary`.
    - Unit tests with hand-built fingerprint pairs: each class alone, none, all five, allowlisted host not counted.
    - _Requirements: 3.3_

  - [x] 7.2 Emit the Possession signal
    - Add `detect_possession(prior_fp, target_fp, ...)`: skip if either fingerprint is missing or the target's computation failed; exactly 1 gained class gives a medium `possession` signal; 2 or more give a high signal citing all gained classes; 0 gives none. Compute a `divergence_metric` (fraction of classes gained) for display only; it never decides severity.
    - Signals are metadata signals (no file path) and become synthetic excerpts later.
    - Unit tests for 0, 1, 2, and 5 gained classes, missing prior, failed target.
    - _Requirements: 3.3, 3.4, 3.6, 16.1_

  - [x] 7.3 Property test: capability-class Possession severity
    - Add `st_fingerprint_pair()` to `tests/strategies.py`.
    - Implement Property 22 in `tests/test_fingerprint_properties.py`: exactly one gained class gives medium; two or more give high.
    - _Requirements: 3.4_
    - _Property 22_

  - [x] 7.5 Implement line keys and added lines
    - Create `gulyabani/version_diff.py` with `line_key(text)` (remove only U+0020, U+0009 and U+000D) and `compute_added_lines(target, prior)`. Count keys over all text entries of each archive (view lines; empty keys ignored). For a key with target count T above prior count P, the first T − P occurrences in file path order then line order are added. With no prior archive, the result is empty. A new file contributes only its added lines.
    - Unit tests: identical archives give nothing; a line moved inside a file; a line moved to another file; a renamed file; reordered lines; whitespace-only change; duplicate lines (T=3, P=1 gives the first two occurrences in path/line order); a new file whose lines already exist in the prior archive; empty-key lines never added; a minified target compared with a formatted prior that has the same statements adds only the genuinely new statements.
    - _Requirements: 20.1, 20.2_

  - [x] 7.6 Property test: unchanged and moved lines are not added
    - Add `st_archive_pair()` to `tests/strategies.py` (non-dense archives and variants with permuted lines, renamed files, changed spaces, tabs and carriage returns).
    - Implement Property 26 in `tests/test_version_diff_properties.py`.
    - _Requirements: 20.1, 20.2_
    - _Property 26_

  - [x] 7.7 Find the added lines that introduce each capability class
    - Add `locate_class_lines(cls, added, target, prior_fp, settings)` to `version_diff.py`, in file path then line order, for the five classes: new host outside the allowlist and absent from the prior fingerprint; the `child_process` rule; the blob rule or an eval chain of 2 or more levels; a `package.json` line inside the `activationEvents` array containing `"*"` or `"onStartupFinished"` (array span found by a bracket scan that skips JSON strings); `new_native_binary` never returns lines.
    - Unit tests per class with an added line and with the same line moved (not located); a wildcard string outside `activationEvents` is not located; a minified `package.json` is handled by the same bracket scan; a native binary class returns nothing.
    - _Requirements: 20.5_

  - [x] 7.8 Possession signals carry locations
    - Extend `detect_possession(...)` to fill `extra["locations"]` as `{class: [[path, line], ...]}`: at most 3 per class, at most 15 in total, ordered by file path then line. A class with no introducing line gets an empty list. Severity (medium for 1 class, high for 2 or more) and the skip rules from task 7.2 are unchanged.
    - Unit tests: several capabilities at once (for example network, child_process and wildcard activation each with 5 candidate lines gives 3 locations each and the severity high); a class with no introducing line has an empty list; an added line versus a moved line (only the added one is located); no prior archive gives no signal; the 15-location total cap; ordering by path then line.
    - _Requirements: 20.5, 3.4_

  - [x] 7.4 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 8. Stage 1 module: AI-injection signals

  - [x] 8.1 Implement AI-injection and AI-safe-claim scanning
    - In `filter/ai_patterns.py`, do case-insensitive substring scans over all text entries. Injection list: `ignore previous instructions`, `ignore all previous`, `as an AI` followed by a directive (a small regex for directive words), `AI reviewer`, `do not flag`. Safe-claim list: `this extension is safe`, `this code is safe`, `trust this extension`, `this extension is legitimate`. Both lists are configurable.
    - Severity: injection in `.js .mjs .cjs .ts .jsx .tsx` is high; injection in other files is medium; safe-claim is always medium. Each signal records file path, line number, and up to 200 characters of text.
    - Unit tests: each default pattern, case variations, executable versus non-executable file severity, safe-claim in code stays medium, clean text yields nothing.
    - _Requirements: 18.1, 18.2, 16.1_

  - [x] 8.2 Property test: static rule and AI-pattern evidence format
    - In `tests/test_static_rules_properties.py`, implement Property 13: for generated archives, every signal from `static_rules.py` and `ai_patterns.py` has `len(evidence_text) <= 200` and non-`None` `file_path` and `line_number`.
    - _Requirements: 5.8_
    - _Property 13_

  - [x] 8.4 Run AI-pattern scanning over text views
    - Change `ai_patterns.py` to scan `view.lines`. Signal line numbers follow the same rule as task 6.11 (virtual lines for dense JS/TS, physical lines otherwise, with `extra` columns for dense entries). Severity rules are unchanged.
    - Unit tests: an injection phrase in a minified `.js` line is found and reports a virtual line (severity high); the same phrase in a dense `.md` file reports a physical line and columns (severity medium); earlier tests from task 8.1 still pass; a phrase that the tokenizer would split across two virtual lines is documented in a test as not found.
    - _Requirements: 19.6, 18.1, 18.2_

  - [x] 8.5 Extend Property 13 to dense archives
    - Extend the archive strategy in `tests/test_static_rules_properties.py` with dense JS/TS and dense non-JS entries and re-run Property 13: every signal still has `len(evidence_text) <= 200` and non-`None` `file_path` and `line_number`; for dense entries `extra` also holds `physical_line`, `col_start` and `col_end`.
    - _Requirements: 5.8, 19.6_
    - _Property 13_

  - [x] 8.3 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 9. Stage 1 module: campaign memory

  - [x] 9.1 Implement `campaign_memory.add` with shared-host rejection
    - In `filter/campaign_memory.py`, `add(conn, entry_type, value, campaign_name)` rejects endpoints whose hostname is on the shared-host exclusion list (`github.com`, `githubusercontent.com`, `microsoft.com`, `visualstudio.com`, `open-vsx.org`, `npmjs.com`, `ngrok.io`, `webhook.site`, `pipedream.net`, `requestcatcher.com`) at insertion time. Accept raw IPs, unique-token URLs, and other hosts. A duplicate leaves the existing row unchanged and returns success.
    - Unit tests: each excluded host (and subdomains) rejected, IP accepted, hash accepted, duplicate keeps the original campaign name.
    - _Requirements: 6.1, 6.6_

  - [x] 9.2 Property test: campaign memory rejects shared hosts
    - Add `st_endpoint()` to `tests/strategies.py`.
    - Implement Property 7 in `tests/test_campaign_memory_properties.py`.
    - _Requirements: 6.1_
    - _Property 7_

  - [x] 9.3 Property test: campaign memory idempotence
    - Implement Property 9: adding the same endpoint twice leaves one entry with the original campaign name.
    - _Requirements: 6.6_
    - _Property 9_

  - [x] 9.4 Implement the campaign lookup and `campaign_link` signal
    - Extract endpoints from every archive file with the shared extractor from task 5.1, compute SHA-256 for every file, and do exact-match lookups in `campaign_memory`. A match records a high `campaign_link` signal that names the matched value and the campaign name. Lookups are deterministic.
    - Unit tests: endpoint match, hash match, no match, near-miss endpoint not matched, same archive and state give the same result.
    - _Requirements: 6.2, 6.3, 6.4, 6.7, 16.1_

  - [x] 9.5 Property test: campaign memory round-trip
    - Implement Property 8: any value added successfully is found by an exact-match lookup with the correct campaign name.
    - _Requirements: 6.2, 6.3_
    - _Property 8_

  - [x] 9.6 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 10. Stage 1 module: Open VSX malicious list

  - [x] 10.1 Fetch and cache the malicious list
    - In `malicious_list.py`, fetch `https://raw.githubusercontent.com/open-vsx/publish-extensions/master/extension-control/extensions.json` through the SSRF-safe helper. Keep only the `"malicious"` array and write it to the `malicious_list_cache` singleton row with a timestamp.
    - Add a synthetic fixture `tests/fixtures/malicious_list.json` with made-up extension IDs and extra keys (`deprecated`, `migrateToPreRelease`) that must be ignored.
    - Unit tests with `MockTransport`: parse, ignore other keys, row written with timestamp.
    - _Requirements: 17.1_

  - [x] 10.2 Implement `refresh_if_stale` with fallback rules
    - Refresh when the cache is older than `malicious_list_max_age_s` (default 3600). If the fetch fails and no cache exists, log a warning and report the check as skipped. If it fails and a stale cache exists, use it and log a warning.
    - Unit tests: fresh cache skips the fetch, stale cache refreshes, failure with no cache, failure with stale cache.
    - _Requirements: 17.2, 17.4, 17.5_

  - [x] 10.3 Implement `is_malicious` and the `malicious_list_match` signal
    - `is_malicious(extension_id, conn)` reads the cached copy only, with no live call. A match applies to every version of the listed extension and yields a high `malicious_list_match` signal that names the list entry. A skipped check is recorded for that version. Lookups are deterministic for a given cache state.
    - Unit tests: listed ID matches for any version, unlisted ID, no network access during lookup (transport that fails the test), skipped-check note when there is no cache.
    - _Requirements: 17.3, 17.4, 17.6, 16.1_

  - [x] 10.4 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 11. Stage 1 coordinator and Stage 2 trigger

  - [x] 11.1 Implement `FilterRunner`
    - In `filter/__init__.py`, `FilterRunner.__call__(archive, prior_archive, extension_meta)` runs identity, fingerprint and possession, static rules, AI patterns, and campaign memory in order, then returns one flat `list[Signal]`. The malicious-list check is run by the pipeline through `malicious_list.py` and merged into the same list. A sub-check that raises is caught and recorded as a low `scan_error` signal; the remaining checks still run.
    - Unit tests: all checks contribute, an injected failing check yields `scan_error` and the others still run, empty archive.
    - _Requirements: 3.3, 4.1, 5.10, 6.2, 16.1_

  - [x] 11.2 Property test: Stage 1 filter determinism
    - Implement Property 6 in `tests/test_filter_properties.py`: two runs on the same `ArchiveContents`, prior, and config return signals with identical types, severities, file paths, and evidence texts.
    - _Requirements: 3.5, 5.9_
    - _Property 6_

  - [x] 11.3 Severity classification conformance test
    - In `tests/test_severity_table.py`, build one signal of each type through the real modules and assert it matches the Requirement 16.1 table (high, medium, low) for every signal type, including theme-with-code with and without network calls and AI-injection in code versus non-code files.
    - _Requirements: 16.1_

  - [x] 11.4 Implement `should_trigger_stage2`
    - In `pipeline.py`, add `should_trigger_stage2(signals, no_ai)`. It is true only when at least one medium or high signal exists, no hard proof (campaign-link or malicious-list match) exists, and `no_ai` is false. Low-only signals and hard proof skip Stage 2.
    - Unit tests: every combination of low, medium, high, hard proof, and `no_ai`.
    - _Requirements: 16.2, 16.3, 16.4, 13.8, 15.3_

  - [x] 11.5 Property test: Stage 2 trigger determinism
    - Add `st_signal_list()` to `tests/strategies.py`.
    - Implement Property 18 in `tests/test_pipeline_properties.py`.
    - _Requirements: 16.5_
    - _Property 18_

  - [x] 11.7 `FilterRunner` computes added lines once and passes them on
    - In `filter/__init__.py`, call `compute_added_lines(archive, prior_archive)` once and pass the result to `detect_possession`. If the diff computation raises, record a low `scan_error` signal; Possession is still emitted, with empty location lists, so its classes stay metadata signals.
    - Unit tests: Possession signal carries locations when a prior archive exists; no prior archive gives no added lines and no Possession; a patched failing diff gives `scan_error` and a Possession signal without locations; the other checks still run.
    - _Requirements: 20.2, 20.5, 5.10_

  - [x] 11.6 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 12. GulyabaniGrimoire builder and its tools

  - [x] 12.1 Create synthetic metadata excerpts
    - In `court/gulyabani_grimoire.py`, turn every signal without a file path and line number (`evil_twin`, `publisher_change`, `trusted_publishing_dropped`, `possession`, `low_version_number`, `name_collision`, `malicious_list_match`, `campaign_link`) into an excerpt with `file_path="<metadata>"`, lines 0 to 0, text equal to the signal's evidence text, `stage1_severity` copied, and `reachability=None`.
    - Unit tests: one excerpt per metadata signal, fields as specified, campaign and malicious-list excerpts name the matched value and campaign or list entry.
    - _Requirements: 7.2, 6.4, 10.3, 10.4_

  - [x] 12.2 Build code excerpts around signal locations
    - For each signal with a location, take ±10 lines of context from the archive entry. Merge windows of signals in the same file that are within 20 lines of each other. Set `stage1_severity` to the highest severity at that location.
    - Unit tests: single signal, two close signals merge, two distant signals stay separate, signal near file start or end.
    - _Requirements: 7.2_

  - [x] 12.3 Enforce the 800-character excerpt cap
    - Truncate any excerpt text over 800 characters to the first 800 and append the marker `[…truncated]`.
    - Unit tests: exactly 800 unchanged, 801 truncated with marker.
    - _Requirements: 7.8_

  - [x] 12.4 Set the `tagged_ai_pattern` flag precisely
    - Tag an excerpt only when its line range contains the exact line that matched an AI-injection or AI-safe-claim pattern. Other excerpts from the same file stay `False`.
    - Unit tests: matching line inside the range, matching line outside the range in the same file, no AI signals.
    - _Requirements: 7.2, 9.7, 18.1_

  - [x] 12.5 Decoder_Tool pass (a): large encoded blobs
    - Decode base64 or hex strings of at least 64 characters whose decoded length exceeds `min_blob_decoded_bytes`. Append a decoded excerpt labeled `[DECODED BLOB]` with `is_decoded=True`, inheriting file path and line range from the origin. Decoding is text conversion only and never runs anything.
    - Unit tests: base64 blob, hex blob, blob under the threshold skipped, invalid base64 skipped without error.
    - _Requirements: 7.4_

  - [x] 12.6 Decoder_Tool pass (b): short encoded strings with a payload
    - Decode base64 or hex strings of 16 or more characters whose decoded bytes are all printable ASCII and contain a URL, IP, hostname, or shell keyword (`bash`, `sh`, `cmd`, `powershell`, `exec`, `eval`, `wget`, `curl`). Label `[DECODED STRING]`.
    - Unit tests: encoded URL, encoded `curl` command, harmless encoded text skipped, binary decode skipped.
    - _Requirements: 7.4_

  - [x] 12.7 Decoder_Tool pass (c): escape sequences and char-code arrays
    - Reconstruct `\xNN` and `\uNNNN` escapes, numeric char-code arrays, and `String.fromCharCode(...)` calls. Append only when the reconstructed text contains a URL, IP, hostname, or shell keyword. Label `[DECODED ESCAPE]` or `[DECODED CHARCODE]`.
    - Unit tests: escaped URL, char-code array for a `curl` command, harmless reconstruction skipped.
    - _Requirements: 7.4_

  - [x] 12.8 Implement the Reachability_Tracer
    - Find the entry point from `main` or `browser` in `package.json`. Walk the static `import`/`require` graph to depth 10 with a visited set. Annotate excerpts: `reachable` if the file is in the set, `indeterminate` if the graph cannot be resolved (dynamic require with a variable, minified bundle), `not-reachable` otherwise. Metadata excerpts stay `None`.
    - Unit tests: direct entry file, two-hop import, cycle, dynamic require, unreferenced file, missing entry point.
    - _Requirements: 7.6_

  - [x] 12.9 Enforce the 8,000-character bundle cap and number excerpts
    - If total text exceeds 8,000 characters, keep metadata excerpts first, sort the rest by `stage1_severity` desc, `reachability` desc, Stage 1 match count desc, file path asc, start line asc, then drop from the end until the total is at most 8,000. Number the final list sequentially from 1 and set `total_chars`.
    - Unit tests: under the cap unchanged, over the cap drops the lowest priority first, metadata always survives, tie-breaking order, numbering starts at 1 with no gaps.
    - _Requirements: 7.3, 7.5_

  - [x] 12.10 Assemble `build_grimoire` with the empty-evidence rule
    - `build_grimoire(archive, signals, settings)` runs tasks 12.1 to 12.9 in order. If the archive has no source files and no manifest-level signals (`main`, `browser`, `activationEvents`, `contributes`, `extensionDependencies`, `extensionPack`, `scripts`), return an empty bundle and flag an empty-evidence condition so AI agents are skipped.
    - Unit tests: normal build, empty-evidence archive, manifest-only archive with `activationEvents`.
    - _Requirements: 7.1, 7.9_

  - [x] 12.11 Property test: excerpt size invariants
    - Implement Property 4 in `tests/test_gulyabani_grimoire_properties.py`, using `st_vsix_bytes()` and `st_signal_list()`: total text is at most 8,000 characters and every excerpt is at most 800.
    - _Requirements: 7.3, 7.8_
    - _Property 4_

  - [x] 12.13 Return a `ReachabilityResult` from the Reachability_Tracer
    - Change the tracer (task 12.8) to return `ReachabilityResult(reachable: set[str], unresolved: bool)`. `reachable` holds the files named by `main` and `browser` and the files reached by static imports (depth 10), including binary files that a `require` resolves to (leaves; only text files are parsed). A named entry that does not resolve to an archive entry is ignored. Per-excerpt annotation (reachable, indeterminate, not-reachable) is unchanged.
    - Unit tests: entry plus imports, a `require` of a `.node` file is in the set, a missing `main` target is ignored, a dynamic require sets `unresolved`, cycles, earlier tests from task 12.8 still pass.
    - _Requirements: 7.6, 21.3_

  - [x] 12.14 Build windows and clipping for dense entries
    - In `court/gulyabani_grimoire.py`, add `window(view, hit_lines)` and `clip(line, start_col)`. Dense entries use at most 5 lines before and after a hit (virtual lines for JS/TS, physical lines for other dense entries); windows that overlap or touch merge. Each line is clipped to 240 characters: a line with hits starts at its first hit column, other lines at column 1; a leading `…` when the start column is above 1 and a trailing `…` when more characters follow. The text starts with `[dense file] physical line P, columns A-B` (first hit). Set `dense`, `physical_line`, `col_start`, `col_end`. These characters count toward the 800-character cap.
    - Unit tests: a hit at column 5,000 of a 6,000-character line is visible and the line is clipped with both `…`; a hit in the first 240 characters has no leading `…`; context lines clip from column 1; the 5-line limit and the file start and end; two hits in one line use the first; adjacent windows merge; a dense `.json` file uses physical lines; an ordinary (non-dense) file still uses ±10 lines and the old merge rule.
    - _Requirements: 19.7, 7.8_

  - [x] 12.15 Fit context windows to the 800-character cap
    - Add the fitting step: when the window text is longer than 800 characters, remove context lines one at a time from the side that still has more context lines (the earlier side when equal) until the text fits or only the hit lines remain; the 800-character truncation of task 12.3 applies after that. Record the "shown range" (lines still fully inside the text).
    - Unit tests: hit stays visible after fitting; equal sides remove the earlier side first; unequal sides remove the larger side first; only hit lines remain and are then truncated; a window that already fits is unchanged; the shown range excludes a line cut by truncation.
    - _Requirements: 21.2, 7.8_

  - [x] 12.16 Rank added runs
    - In `patterns.py`, add `RISK_CATEGORIES` (network, child_process, file-system writes, `process.env`, eval/Function, decoding, new module loading, with the default patterns from Req 20.3). In `version_diff.py`, add `added_runs(added)` (maximal runs of consecutive added lines in one file) and `rank_runs(runs, archive)`: only runs in executable-code files (Req 5.3 types), ordered by number of distinct matched categories descending, then run length in code points ascending, then file path ascending, then start line ascending.
    - Unit tests: runs split at a gap; a category counted once however many lines match; ordering by score; equal score ordered by shorter length; equal score and length ordered by path, then by start line within one file; a run without keywords ranks last but stays eligible; a run in `README.md` or `package.json` is not eligible; the ranking is identical on repeated calls.
    - _Requirements: 20.3_

  - [x] 12.17 Build diff excerpts and the new-file list
    - Take the first 3 ranked runs and create excerpts with `kind="diff"`, `is_diff=True`, text beginning with the line `added in this version`, the run's lines (clipped as in task 12.14 for dense entries), `stage1_severity` equal to the highest severity of any signal on those lines (or `None`), and the 800-character cap. Add `new_files(target, prior)` returning (path, size) for text and binary entries absent from the prior archive, sorted by size descending then path ascending. With no prior archive: no diff excerpts and an empty new-file list.
    - Unit tests: at most 3 excerpts when 5 runs exist; fewer when fewer runs exist; the note line; severity taken from a signal on the run; an overlong run is truncated with the marker; a dense run is clipped; no prior archive; new files sorted with ties by path.
    - _Requirements: 20.3, 20.4_

  - [x] 12.18 Build the manifest excerpt
    - Create one excerpt (`kind="manifest"`, file path of the target `package.json`) from the manifest lines that hold `main`, `browser`, `activationEvents`, `contributes`, `extensionDependencies`, `extensionPack` or `scripts`. Omit it when none of those fields exists. `stage1_severity` is the highest severity of any signal on those lines, or `None`.
    - Unit tests: all fields present, one field present, no field (no excerpt), a minified single-line manifest, a signal on a manifest line sets the severity, the 800-character cap.
    - _Requirements: 20.4, 7.9_

  - [x] 12.19 Build excerpts for Possession locations
    - For every `[path, line]` in a Possession signal's `extra["locations"]`, create a code excerpt window with `stage1_severity` equal to the Possession signal's severity. The signal keeps its `<metadata>` excerpt. A class with an empty location list is represented only by that metadata excerpt.
    - Unit tests: several classes at once give one window per distinct location; two classes on the same line give one excerpt (windows merge); a location in a dense JS file uses a virtual line and the dense window rules; an empty location list adds nothing; severity follows the signal (medium for 1 class, high for 2 or more).
    - _Requirements: 20.5_

  - [x] 12.20 Render the bundle and compute excerpt cost
    - Create `court/render.py` with `render_grimoire(bundle)`: the header, then for each excerpt a label line `[#N] kind short_path location`, the text, and a blank line. `short_path` keeps the first 59 characters plus `…` when the path is longer than 60; the stored `file_path` is not changed. `location` is `metadata` for `<metadata>` and `lines S-E` otherwise. Add `excerpt_cost(excerpt, number)`.
    - Unit tests: exact output for a small bundle, a 60-character path unchanged and a 61-character path shortened to 60, unicode paths, cost equals the rendered length, `total_chars == len(render_grimoire(bundle))`.
    - _Requirements: 21.1_

  - [x] 12.21 Admit excerpts within the budget
    - Implement the admission loop: phases in the order metadata, manifest, diff, signal excerpts (Req 7.5 sort, each followed by its decoded excerpts), sensitive lines; budget `max(0, evidence_bundle_max_chars − 1,200)`; an excerpt is admitted whole or skipped and the loop goes on; an excerpt fully inside an already admitted excerpt's shown range (same file) is not admitted and its signals count as shown; numbers are assigned in admission order. Metadata signals are ordered hard-proof first, then severity, then `signal_type`, then `evidence_text`.
    - Unit tests: the limit exactly (cost equal to the remaining budget fits, one more character does not); a large excerpt is skipped and a later small one is admitted; duplicate lines (two signals on the same lines give one excerpt and both count as shown); a skipped excerpt is not cut; tiny budget gives an empty excerpt list; numbering has no gaps; phase order is respected; hard-proof metadata comes first.
    - _Requirements: 21.1, 21.2, 7.5_

  - [x] 12.22 Scan for sensitive lines
    - Create `gulyabani/sensitive_lines.py` and add `SENSITIVE_TIERS` and the file-system exemption markers (`__dirname`, `extensionPath`, `extensionUri`) to `patterns.py`. `scan(archive, signals, reachable)` returns unique `(path, line, tier, is_entry_file)` records for executable-code files (including new files), using view lines; a line takes the lowest matching tier; lines carrying a Stage 1 signal location are included as tier 4. Order: entry files first, then tier, then path, then line.
    - Unit tests: each tier's patterns; a line matching tiers 2 and 3 gets tier 2; the file-system exemption (a write on a line with `extensionPath` is not sensitive, a network call on that line still is); comment text is not excluded; a dense file uses virtual lines; a line with two signals is listed once; ordering with ties (same tier, different paths; same path, different lines); a code file that no static rule flagged is still scanned; a new file is scanned.
    - _Requirements: 21.3, 20.4_

  - [x] 12.23 Add sensitive-line excerpts
    - After the signal excerpts, walk the ordered sensitive lines: skip a line already inside an admitted excerpt's shown range; otherwise build its window (task 12.14 for dense entries, ±10 lines otherwise, fitted by task 12.15) and offer it to the admission loop. Stop when no budget remains; skipped lines are not retried.
    - Unit tests: entry-file lines are admitted before others; a line inside a signal excerpt is skipped; a window that covers the next sensitive lines makes them skipped; budget exhaustion; `kind == "sensitive"` and `stage1_severity` is `None` unless a signal is on the lines.
    - _Requirements: 21.3_

  - [x] 12.24 Compute the coverage object
    - Create `compute_coverage(archive, signals, settings, bundle=None)` in `sensitive_lines.py`. It returns `code_bytes_total` (original bytes of executable-code files), `sensitive_lines_total`, `sensitive_lines_shown` (pairs whose whole line is inside an admitted excerpt's shown range, counting each pair once), `signals_dropped` (not-shown signals, metadata signals by their `<metadata>` excerpt; sorted by severity, `signal_type`, path, line), `unread_files` (from task 3.7, sorted by path, `is_entry_file` from the tracer's `reachable` set) and `stage1_only`. Without a bundle it returns `stage1_only=True`, shown 0 and no dropped signals, and still fills the totals and unread files.
    - Unit tests: a line belonging to two signals counted once; a line cut by the 800-character truncation not counted as shown; a dropped medium signal listed; a metadata signal without an admitted excerpt listed; unread files with reasons and the entry-file flag; with and without a bundle; zero sensitive lines.
    - _Requirements: 21.4_

  - [x] 12.25 Build the bundle header
    - Add the header builder: one line per section in this order: coverage values, unread files, new files, the 25 largest files (size descending then path ascending); names shortened to 60 characters; each list shows the largest number of leading whole items such that the line plus `(+N more)` fits in the remaining part of 1,200 characters. The header always ends with a newline and is at most 1,200 characters.
    - Unit tests: all lists short; the largest-files list cut with `(+N more)`; unread list cut first-come; tie order of equal sizes; 26 files give 25 plus `(+1 more)`; very long unicode names; the header never exceeds 1,200 characters for a generated worst case; an empty list prints an explicit `none`.
    - _Requirements: 21.1, 21.4_

  - [x] 12.26 Assemble the new `build_grimoire`
    - Update `build_grimoire(archive, signals, settings, *, prior_archive=None)` to run the phases of tasks 12.14–12.25 in order, number the excerpts, build the header and coverage, and set `total_chars`. The empty-evidence rule (Req 7.9) is kept and the empty bundle still carries a coverage object. Earlier tests from tasks 12.1–12.10 must pass unchanged where they do not depend on the old "drop from the end" rule; tests that did are updated to the admission rule.
    - Unit tests: all five phases present in the right order; no prior archive means no diff excerpts; the empty-evidence archive; repeating the build gives an identical bundle and an identical rendering; decoded excerpts follow their origin and are dropped with it.
    - _Requirements: 7.1, 7.9, 21.1, 21.2, 21.4_

  - [x] 12.27 Property test: evidence provenance integrity
    - Add archive-with-signals strategies that include dense entries. Implement Property 24 in `tests/test_gulyabani_grimoire_properties.py`: SHA-256 of every entry and of `raw_bytes` is unchanged by view building and bundle building; every non-metadata excerpt names an existing entry; every unclipped excerpt line equals the view line; for dense excerpts the text at `physical_line`, `col_start`–`col_end` in the original decoded text equals the matched text shown.
    - _Requirements: 19.1, 19.5, 19.7, 7.2_
    - _Property 24_

  - [x] 12.28 Property test: evidence budget integrity
    - Implement Property 27 in `tests/test_gulyabani_grimoire_properties.py` with `st_settings()` limited to `evidence_bundle_max_chars >= 1200`: `len(render_grimoire(bundle)) <= evidence_bundle_max_chars`, `total_chars == len(render_grimoire(bundle))`, `len(header) <= 1200`, and every excerpt built with a small budget has the same text as the same excerpt (file, kind, line range) built with a very large budget.
    - _Requirements: 21.1, 21.2, 7.8_
    - _Property 27_

  - [x] 12.12 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 13. AI adapter (the only module that talks to an LLM)

  - [x] 13.1 Create the adapter skeleton and the `ReplayAdapter` test double
    - In `ai_adapter.py`, add `AIAdapter(settings)` with `call(system_prompt, user_prompt, schema, max_tokens)` (`max_tokens` 1 to 32,768), a provider dispatch table, and the two error types `AIAdapterTimeoutError` and `AIAdapterSchemaError`. Provider name, key, and model come from Settings only.
    - In `tests/helpers/replay_adapter.py`, add `ReplayAdapter`, which returns canned JSON from `tests/fixtures/ai/*.json` (hand-written, synthetic) and can be told to raise either error. Add a fake provider client for adapter tests.
    - Unit tests: `max_tokens` bounds, dispatch picks the provider by name, the API key never appears in logs or exception text.
    - _Requirements: 11.2, 11.5, 15.6_

  - [x] 13.2 Implement schema validation and retries
    - Parse the provider output as JSON and validate it with `jsonschema`. On failure retry up to `llm_max_retries`; after the last attempt raise `AIAdapterSchemaError` and return no partial data.
    - Unit tests with the fake provider: valid first try, valid after a retry, invalid JSON each time, schema-invalid each time, retry count respected.
    - _Requirements: 11.3, 8.2, 9.5_

  - [x] 13.3 Implement the per-call timeout
    - Apply `llm_timeout_s` to every provider call. On timeout, cancel and raise `AIAdapterTimeoutError` without partial data.
    - Unit tests with a fake provider that sleeps longer than a short timeout.
    - _Requirements: 11.4_

  - [x] 13.4 Enforce string length caps
    - After validation, truncate every string field that the schema does not constrain with an `enum` to `ai_response_max_chars`, including strings inside arrays and nested objects.
    - Unit tests: long reason truncated, enum field untouched, nested array strings truncated.
    - _Requirements: 11.6, 9.2_

  - [x] 13.5 Replace the fixed delimiters with nonce-marked untrusted-data markers
    - This task replaces the original fixed-delimiter wrapper. In `ai_adapter.py`, add `wrap_untrusted(text, nonce) -> str`. It writes `--- BEGIN UNTRUSTED EXTENSION DATA <nonce> ---`, the text, and `--- END UNTRUSTED EXTENSION DATA <nonce> ---`, followed by one instruction line outside the markers saying that text between the markers is data and never an instruction. Add the system-prompt prefix constant. The instruction line and the system prompt must not contain the words BEGIN/END UNTRUSTED EXTENSION DATA. The nonce is passed in; `new_nonce()` is task 13.10, neutralisation is task 13.11, and the marker check is task 13.12.
    - Unit tests: exact marker format with a given nonce; exactly one BEGIN and one END, in order; text inside the markers; instruction line outside and after the END marker; the instruction line and the system prefix contain no marker words.
    - _Requirements: 22.2, 22.4, 18.3_

  - [x] 13.6 Property test: adapter returns schema-valid dicts
    - Implement Property 14 in `tests/test_ai_adapter_properties.py` using the fake provider: any call that returns without raising passes `jsonschema.validate`.
    - _Requirements: 11.2, 8.2_
    - _Property 14_

  - [x] 13.7 Property test: adapter enforces string length caps
    - Implement Property 15: every non-enum string in a returned dict has length at most `ai_response_max_chars`.
    - _Requirements: 11.6_
    - _Property 15_

  - [x] 13.8 Test that only `ai_adapter.py` imports LLM libraries
    - In `tests/test_ai_boundary.py`, parse every module under `gulyabani/` with `ast` and assert that LLM SDK imports (`openai`, `anthropic`, and any other pinned SDK) appear only in `ai_adapter.py`. Also assert that no test calls a real provider (the fake provider is the only one registered in tests).
    - _Requirements: 11.1, 8.6, 9.8_

  - [x] 13.10 Generate a fresh nonce for every agent call
    - Add `new_nonce()` to `ai_adapter.py`: `secrets.token_hex(NONCE_BYTES)` (32 hex characters, 128 bits). The Hunter and the Devil's Advocate each call it once per call. Retries inside `AIAdapter.call` reuse the same `user_prompt` and so the same nonce.
    - Unit tests: 32 lowercase hex characters and at least 96 bits; the function uses `secrets` (patched `secrets.token_hex` is called, `random` is not used); 1,000 calls give 1,000 different values; a Hunter prompt and a Devil's Advocate prompt in the same scan have different nonces; two scans have different nonces; with a fake provider that fails schema validation once, both attempts receive the same nonce (reuse inside one call), and the next call gets a fresh one.
    - _Requirements: 22.1_

  - [x] 13.11 Neutralise marker look-alikes
    - Add `neutralise(text)` and the `LOOKALIKE` pattern: the words BEGIN or END, then UNTRUSTED, EXTENSION, DATA, ignoring case, separated by one or more Unicode whitespace or Unicode format (category Cf) characters. Replace each match with `[marker-like text removed]` and repeat until nothing changes. Apply it to the whole rendered bundle text (header, file names, labels, excerpts) and to the Hunter response before it is passed to the Devil's Advocate.
    - Unit tests: fake markers in lower, upper and mixed case; separated by several spaces, tabs, newlines, no-break spaces and zero-width characters; a fake marker that contains the real nonce; repeated and nested look-alikes (`BEGIN UNTRUSTED EXTENSION BEGIN UNTRUSTED EXTENSION DATA DATA`); a look-alike inside a file name and inside the header; idempotence; ordinary text and similar-but-different words (`UNTRUSTED DATA`) unchanged.
    - _Requirements: 22.3_

  - [x] 13.12 Build the wrapped prompt and verify the markers
    - Add `build_untrusted_prompt(nonce, parts, instruction)` and `count_markers(prompt)`. Each labelled part is neutralised and placed between one BEGIN and one END marker. After building, `count_markers` must return exactly `["BEGIN", "END"]` and the two matches must be the real markers; otherwise raise `BoundaryError` (subclass of `GulyabaniError`) before any provider call.
    - Unit tests: a bundle with fake markers in several cases and spacings still gives exactly one BEGIN and one END; the Devil's Advocate prompt with two parts (bundle and Hunter response) has one BEGIN and one END; a forced failure (patched neutraliser that does nothing) raises `BoundaryError` and the fake provider is never called; the instruction line is outside and after the END marker.
    - _Requirements: 22.3, 22.4_

  - [x] 13.13 Property test: boundary integrity
    - Add `st_marker_lookalike_text()` to `tests/strategies.py`.
    - Implement Property 29 in `tests/test_ai_boundary_properties.py`: for any bundle text and Hunter response text, `count_markers(build_untrusted_prompt(...)) == ["BEGIN", "END"]`, the matches are the real markers with the call's nonce in order, and `neutralise(neutralise(t)) == neutralise(t)`.
    - _Requirements: 22.2, 22.3, 22.4_
    - _Property 29_

  - [x] 13.9 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 14. Court: Hunter, Devil's Advocate, and deterministic Judge

  - [x] 14.1 Implement the Hunter
    - In `court/hunter.py`, build the system prompt from the design and the user prompt with `build_untrusted_prompt` (a fresh `new_nonce()` for this call, and `render_grimoire(bundle)` as the plain-text bundle, neutralised), call the adapter with the strict schema (`maxItems` from `hunter_max_reasons` and `hunter_max_citations`, defaults 5 and 10), and return an `AgentResponse`. All LLM access is through the adapter.
    - Unit tests with `ReplayAdapter`: malicious reply, clean reply, the prompt has exactly one BEGIN and one END marker that carry the call's nonce, the prompt text is the rendered bundle (not JSON), the "answer clean when ambiguous" instruction is present, adapter errors and `BoundaryError` propagate unchanged.
    - _Requirements: 8.1, 8.2, 8.6, 18.3, 22.1, 22.2, 22.4_

  - [x] 14.2 Implement the Devil's Advocate
    - In `court/devils_advocate.py`, pass the bundle and the full Hunter response through `build_untrusted_prompt` with its own fresh nonce (never the Hunter's): one wrapped block with two labelled parts, `BUNDLE` (neutralised `render_grimoire` text) and `HUNTER RESPONSE` (the Hunter's response as neutralised text), and the role instruction outside the markers. If the Hunter said malicious, the prompt asks for a refutation; if clean, it asks for malicious evidence. Add the "in-extension safety claims are red flags" note. Schema caps: at most 5 reasons of at most 300 characters and at most 10 citations.
    - Unit tests with `ReplayAdapter`: role flips on Hunter verdict; the prompt holds exactly one BEGIN and one END marker; a Hunter reason that contains fake markers in different case and spacing is neutralised; the nonce differs from the Hunter's nonce; the role instruction is outside the markers; caps enforced.
    - _Requirements: 9.1, 9.2, 9.3, 9.5, 9.8, 18.3, 22.1, 22.3, 22.4_

  - [x] 14.3 Judge: hard-proof path
    - In `court/judge.py`, when `hard_proof` is true return `malicious` with confidence 1.0, reasons from the campaign-link or malicious-list signals, and citations of the `<metadata>` excerpt numbers for those signals, whatever the agents said.
    - Unit tests: campaign link, malicious-list match, agents arguing clean are ignored, metadata excerpt numbers are cited.
    - _Requirements: 6.5, 10.3, 10.4_

  - [x] 14.4 Property test: hard-proof path yields malicious at 1.0
    - Add `st_agent_response()` and `st_settings()` to `tests/strategies.py`.
    - Implement Property 10 in `tests/test_judge_properties.py`.
    - _Requirements: 6.5, 10.3, 10.4_
    - _Property 10_

  - [x] 14.5 Judge: Stage 1 signal mapping
    - Implement `_stage1_mapping(signals)`: hard proof gives malicious at 1.0; any other high gives suspicious at 0.8; medium without high gives suspicious at 0.7; low only gives suspicious at 0.4; no signals gives clean at 1.0. Reasons and citations come from the signals.
    - Unit tests for each severity combination.
    - _Requirements: 10.6_

  - [x] 14.6 Judge: citation verification and accusation score
    - Add `compute_weighted_score(citations, bundle, rebutted)` as a pure helper. Verify each cited number exists in the bundle and discard the rest. Partition agents by argued verdict (accusers and defenders). Unique accused excerpts count once with `weight = severity_score × reachability_score` (3/2/1/0 and 1.0/0.5/0.2). A defender citation of an accused excerpt halves its weight, except excerpts that are `reachable` with high severity or `tagged_ai_pattern`. Defender citations of non-accused excerpts have no effect.
    - Unit tests: nonexistent citation discarded, duplicates counted once, rebuttal halves, high-reachable not rebuttable, AI-tagged not rebuttable, defender-only citation ignored.
    - _Requirements: 8.4, 9.6, 9.7, 10.2, 10.5_

  - [x] 14.7 Judge: reject manifest-only accusations
    - Implements steering rule 5. After the existing-citation check and before scoring, discard all citations of any accuser whose verified citations point only to manifest excerpts (file path `package.json` at any depth in the archive). An accuser with no verified citations left contributes nothing to the score.
    - Two exemptions: synthetic `<metadata>` excerpts and excerpts with `tagged_ai_pattern == True` are never counted as manifest excerpts, so an accuser citing at least one of them keeps its citations. The same holds for an accuser that cites at least one non-manifest excerpt.
    - Wire the filter into the scoring path from task 14.6. It applies to accusers only; defender citations are not affected.
    - Unit tests: accuser citing only a `package.json` excerpt is discarded and the score is 0; accuser citing a `package.json` excerpt and a source excerpt keeps both; accuser citing a `package.json` excerpt plus a `<metadata>` excerpt keeps both; accuser citing a `package.json` excerpt tagged `tagged_ai_pattern` keeps it with full weight; accuser citing only `<metadata>` excerpts keeps them; one accuser discarded while the other keeps its citations; a defender citing only a manifest excerpt still rebuts as before.
    - _Requirements: 10.2, 10.5_
    - _Steering: gulyabani-rules.md rule 5 (this check is not in requirements.md)_

  - [x] 14.8 Property test: accusation score deduplication
    - Implement Property 2 in `tests/test_judge_properties.py`: `compute_weighted_score(S + duplicates) == compute_weighted_score(S)`.
    - _Requirements: 10.5_
    - _Property 2_

  - [x] 14.9 Property test: AI-tagged citations are not rebuttable
    - Implement Property 12: when a defender cites excerpts with `tagged_ai_pattern == True`, those excerpts are not rebutted and carry full weight.
    - _Requirements: 9.7_
    - _Property 12_

  - [x] 14.10 Judge: thresholds and Stage 2 clean outcome
    - (Superseded by Group 27b, 2026-11-26: the Stage 2 `clean` below holds only when Stage 1 had no signals; with signals the Stage 1 floor gives `suspicious`, and the note now reads "AI reviewers judged these Stage 1 signals benign. They stay listed because AI cannot lower deterministic checks.")
    - Apply `malicious_threshold` (3.0) and `suspicious_threshold` (1.0) to the score. If no agent argued malicious, return `clean` from Stage 2 (no Stage 1 fallback) with `stage1_signals_note="Stage 1 signals reviewed and judged benign by AI agents."`, or `suspicious` if any excerpt is `reachable` with high severity. If both thresholds yield no accusation weight, fall back to the Stage 1 mapping.
    - Unit tests: score at and around each threshold, both agents clean, both agents clean with a reachable-high excerpt, zero-weight accusation falls back to Stage 1.
    - _Requirements: 10.5_

  - [x] 14.11 Judge: caps
    - Never output `clean` when any excerpt is `reachable` with high severity. When the Hunter said clean and only the Devil's Advocate accused, cap at `suspicious` unless an accused excerpt is `reachable` with high severity.
    - Unit tests: score below the suspicious threshold with a reachable-high excerpt gives suspicious, advocate-only accusation capped, advocate-only accusation with a reachable-high excerpt not capped.
    - _Requirements: 10.9_

  - [x] 14.12 Judge: confidence formula
    - Implement `_confidence(score, verdict, settings)`: malicious `clamp(score / (2·T_m), 0.5, 1.0)`; suspicious `clamp(0.5 + 0.5·(score − T_s)/(T_m − T_s), 0.5, 0.95)`; clean `clamp(1 − score / T_s, 0.5, 0.8)`. Handle the degenerate cases `T_m == T_s` and `T_s == 0`.
    - Unit tests: values at the thresholds, caps, degenerate cases.
    - _Requirements: 10.5_

  - [x] 14.13 Judge: injection and safe-claim handling
    - Include `ai_injection` signals in the reasons as corroborating red flags for suspicious or malicious verdicts. `ai_safe_claim` signals never raise a clean verdict's confidence and appear in reasons as red flags.
    - Unit tests: a clean Stage 2 verdict with and without a safe-claim signal has the same confidence, injection signal is listed in reasons.
    - _Requirements: 18.4, 18.5_

  - [x] 14.14 Property test: Judge determinism
    - Implement Property 1 in `tests/test_judge_properties.py` using all strategies: two calls with equal inputs return equal verdicts.
    - _Requirements: 10.7_
    - _Property 1_

  - [x] 14.15 Property test: confidence monotonicity
    - Implement Property 11: with `hard_proof=False` and at least one accuser, malicious and suspicious confidence is at least 0.5 and non-decreasing as the score increases; clean confidence is between 0.5 and 0.8.
    - _Requirements: 10.9_
    - _Property 11_

  - [x] 14.16 Property test: thresholds are monotone
    - Implement Property 21: raising `malicious_threshold` or `suspicious_threshold` never makes the verdict more severe.
    - _Requirements: 10.5_
    - _Property 21_

  - [x] 14.17 Implement Stage 2 orchestration
    - In `court/__init__.py`, add `run_court(bundle, signals, adapter, settings)`. Skip the AI for the empty-evidence condition and for hard proof; otherwise run the Hunter, pass its response to the Devil's Advocate, and call the Judge. If the adapter raises `AIAdapterTimeoutError` or `AIAdapterSchemaError`, return a Stage 1 verdict with `ai_unavailable=True` instead of failing.
    - Unit tests with `ReplayAdapter`: full debate, hard proof skips both agents, empty evidence skips both, Hunter failure falls back, Devil's Advocate failure falls back.
    - _Requirements: 6.5, 7.9, 8.3, 8.5, 9.4, 16.3_

  - [x] 14.19 Judge: coverage cap
    - In `court/judge.py`, rename the current logic `_judge_core` (unchanged) and make `judge(..., coverage=None)` a wrapper: `_apply_coverage_cap` turns a `"clean"` verdict into `"suspicious"` with confidence `COVERAGE_CAP_CONFIDENCE` (0.5), an empty citation list, the single reason `Some evidence was not shown to reviewers.` and an empty `stage1_signals_note`, when `hard_proof` is false and (a) `coverage.signals_dropped` has a medium or high signal, or (b) `coverage.unread_files` has an entry file. (Superseded by task 20.3 and Req 21.5b: condition (b) is gone from the cap; any unread file, entry file or not, now makes a would-be clean verdict "could not be checked".) It never changes suspicious, malicious or unscanned verdicts. The wrapper always attaches `coverage` to the returned verdict.
    - Unit tests: dropped medium signal; dropped high signal; dropped low signal only (stays clean); unreadable entry file; unreadable non-entry file (stays clean; since task 20.3 it is "could not be checked"); no coverage object (stays clean); Stage 1 mapping path and Stage 2 clean path both capped; hard proof with a dropped signal stays malicious at 1.0; a malicious verdict is not downgraded; a suspicious verdict is unchanged; the reason text, confidence and empty citations are exact; the coverage object is attached in every case.
    - _Requirements: 21.5, 10.9_

  - [x] 14.20 Property test: coverage invariant
    - Add `st_coverage()` to `tests/strategies.py`.
    - Implement Property 28 in `tests/test_judge_properties.py`: with `hard_proof=False`, a dropped medium or high signal or an unread entry file never gives `"clean"`; and for the same inputs the verdict with a coverage object is never less severe than without it (order clean < suspicious < malicious), so malicious and suspicious are never downgraded.
    - _Requirements: 21.5, 10.9_
    - _Property 28_

  - [x] 14.21 Handle `BoundaryError` and recompute coverage in the Stage 2 orchestration
    - In `court/__init__.py`, catch `BoundaryError` together with `AIAdapterTimeoutError` and `AIAdapterSchemaError`: fall back to the Stage 1 verdict with `ai_unavailable=True`, and call `compute_coverage` again without the bundle so the stored coverage has `stage1_only=True`. Pass the coverage object to the Judge in every path (hard proof, empty evidence, full debate, fallback).
    - Unit tests with `ReplayAdapter` and a patched neutraliser: `BoundaryError` falls back without a provider call; timeout and schema error also give `stage1_only=True`; a full debate keeps `stage1_only=False`; empty evidence and hard proof pass the coverage object to the Judge.
    - _Requirements: 8.3, 21.4, 22.4_

  - [x] 14.22 Property test: citations on dense files resolve to existing virtual lines
    - Use the dense archive strategies. Implement Property 25 in `tests/test_judge_properties.py`: every `Signal.line_number` and every excerpt `start_line` and `end_line` for a dense JS/TS entry lies within `[1, len(view.lines)]`, and every citation the Judge verifies resolves to an excerpt whose lines exist (or to a `<metadata>` excerpt).
    - _Requirements: 19.6, 10.2_
    - _Property 25_

  - [x] 14.18 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 15. X-Ray Card renderer

  - [x] 15.1 Render the card core: identity, label, summary, and reasons
    - In `xray_card.py`, `render_card(...)` fills display name, identifier, analyzed version, verdict label in plain English, a one-to-three sentence summary, and the reasons with cited line references. The summary describes flagged behavior in everyday words first (for example "sends data to an external server") and names the technical detail afterwards. Use a signal-type to plain-language phrase table.
    - Unit tests: each verdict label, summary length of 1 to 3 sentences, everyday phrase appears before the technical term, line references listed.
    - _Requirements: 12.1, 12.2_

  - [x] 15.2 Render "unscanned" cards
    - For `unscanned`, the summary states why: too large, could not be read, or no readable source files, and says to treat the extension as untrusted until a human reviews it. Never produce clean, suspicious, or malicious for these cases.
    - Unit tests for the three reasons.
    - _Requirements: 1.9, 2.6, 12.1_

  - [x] 15.3 Add the "What to do" section
    - Present for malicious and suspicious verdicts with a plain recommendation ("Do not install this extension" or "Proceed with caution and review the flagged lines"). It is `None` for clean and unscanned cards.
    - Unit tests per verdict.
    - _Requirements: 12.3_

  - [x] 15.4 Property test: What-To-Do present for non-clean verdicts
    - Implement Property 17 in `tests/test_xray_card_properties.py`: for malicious or suspicious verdicts, `what_to_do` is not `None` and not empty.
    - _Requirements: 12.3_
    - _Property 17_

  - [x] 15.5 Add the debate summary, AI-unavailable notice, and Stage 1 note
    - When Stage 2 ran, add a debate summary with the Hunter's main argument and the Devil's Advocate's main counter-argument, each attributed by role name. When `ai_unavailable` is true, add the notice "AI unavailable — Stage 1 only". When `stage1_signals_note` is set, include it. With `--no-ai` the debate summary is omitted.
    - Unit tests: debate present, debate absent for Stage 1, notice present, Stage 1 note present.
    - _Requirements: 12.4, 8.3, 10.5, 13.8_

  - [x] 15.6 Implement card JSON serialization
    - Add `XRayCard.to_json()` and `from_json()` covering the nested `Verdict`, and the structured JSON output for programmatic use.
    - Unit tests: round-trip on hand-built cards for each verdict.
    - _Requirements: 12.5, 12.6_

  - [x] 15.7 Property test: X-Ray Card JSON round-trip
    - Add a card strategy to `tests/strategies.py`.
    - Implement Property 16: `from_json(to_json(card))` equals the original.
    - _Requirements: 12.6_
    - _Property 16_

  - [x] 15.8 Implement plain-text rendering
    - `XRayCard.to_text()` prints each top-level field on its own labeled line (name, id, version, verdict, summary, reasons, what to do, debate summary where present).
    - Unit tests: every labeled line present, one field per line, debate section omitted when absent.
    - _Requirements: 12.5, 13.2_

  - [x] 15.10 Print the evidence-coverage and unread-files lines
    - In `xray_card.py`, read `verdict.coverage`. Print `Evidence coverage: X of Y sensitive lines shown` (X = `sensitive_lines_shown`, Y = `sensitive_lines_total`); when `coverage.stage1_only` is true (`--no-ai`, Stage 2 not executed, or AI unavailable fallback) print `Evidence coverage: not applicable (Stage 1 only)` and do not print Y in the text. Print `Files not read:` with every unread file sorted by path, names shortened to 60 characters, each with a plain reason (`binary file`, `too large to read`, `could not be decoded`) joined with `; `, or `none`. A card for an `unscanned` verdict has no coverage object and prints neither line.
    - Unit tests: zero coverage (`0 of 0`); partial coverage (`3 of 12`); full coverage; `0 of 5` with a bundle built; `stage1_only` prints the not-applicable text for a `--no-ai` card; unread files with each reason, sorted, with a long name shortened; no unread files prints `none`; `unscanned` card has neither line.
    - _Requirements: 21.6_

  - [x] 15.11 Keep the coverage object in the card JSON
    - Make sure `to_json`/`from_json` carry `verdict.coverage` in full, including `sensitive_lines_total` and `stage1_only`, so a `stage1_only` card still holds Y in its JSON. Extend the card strategy in `tests/strategies.py` with coverage objects and re-run Property 16.
    - Unit tests: a `--no-ai` card text omits Y while its JSON contains `sensitive_lines_total`; round-trip of a card with and without coverage.
    - _Requirements: 21.6, 12.6_
    - _Property 16_

  - [x] 15.12 Explain the coverage cap in plain words
    - When the verdict's reason is `Some evidence was not shown to reviewers.`, the summary says in everyday words that some parts of the extension could not be shown to the reviewers, so it cannot be called clean. The card has the "What to do" text as for any suspicious verdict.
    - Unit tests: the summary text and `what_to_do` for a capped verdict; the reason line is listed; a normal suspicious card is unchanged.
    - _Requirements: 21.5, 12.2, 12.3_

  - [x] 15.9 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 16. Pipeline orchestrator, persistence, and cache

  - [x] 16.1 Persist and load pipeline outputs
    - In `pipeline.py` (or a small `db` helper), add functions to save and load signals, GulyabaniGrimoire, verdict (with `ruleset_version` and thresholds), and X-Ray Card keyed by `namespace.name@semver`. Saving again overwrites the earlier row. Define `RULESET_VERSION`.
    - Unit tests with a temp database: save, load, overwrite.
    - _Requirements: 14.1_

  - [x] 16.2 Implement the cache decision
    - A cached verdict and card are reused only when the archive SHA-256, `ruleset_version`, and both thresholds are unchanged. The malicious-list and campaign-memory checks always run against current state. If either now produces a hard-proof signal that the cached verdict lacked, discard the cache and re-run the Judge with it.
    - Unit tests: all unchanged (reuse), changed SHA, changed ruleset, changed threshold, new hard proof overrides the cache.
    - _Requirements: 14.2, 14.3_

  - [x] 16.3 Orchestrate the Stage 1 flow (including `--no-ai`)
    - `run_scan(extension_id, version, no_ai, settings)`: open the database and migrate, refresh the malicious list, ingest, read archives, route unscanned cases straight to an `unscanned` verdict, run `FilterRunner`, add malicious-list signals, decide the Stage 2 trigger, call the Judge with the Stage 1 mapping, render the card, persist. With `no_ai` no adapter object is created and no LLM variables are read.
    - Unit tests with fakes for ingest: benign archive gives clean, medium signal gives suspicious, hard proof gives malicious, oversized and malformed archives give unscanned, `--no-ai` never touches the adapter.
    - _Requirements: 1.9, 2.6, 15.1, 15.3, 16.3, 16.4_

  - [x] 16.4 Integrate Stage 2 into the orchestrator
    - When the trigger is true: validate the LLM variables, build the bundle, call `run_court`, then render the card with the debate summary. On AI failure fall back to the Stage 1 verdict with `ai_unavailable=True` and do not exit non-zero.
    - Unit tests with `ReplayAdapter`: debate path, AI failure path, hard proof skips Stage 2.
    - _Requirements: 8.3, 8.5, 9.4, 16.2_

  - [x] 16.5 Validate required LLM variables at Stage 2 entry
    - Before any adapter is created for Stage 2, check `llm_provider`, `llm_api_key`, and `llm_model`. If one is missing, raise `ConfigError` naming the variable (never printing a secret value).
    - Unit tests: each variable missing, all present, `--no-ai` skips the check.
    - _Requirements: 15.2, 15.5, 15.6_

  - [x] 16.6 Map pipeline failures to plain-language errors
    - Define one `PipelineError` family so the CLI and API can print a readable message: network or HTTP error, extension not found, SHA-256 mismatch, database error, migration failure, missing environment variable, invalid or missing version. No stack traces in messages.
    - Unit tests: message text for each case, no traceback text.
    - _Requirements: 1.4, 1.5, 1.10, 14.6, 14.7, 15.5, 13.3_

  - [x] 16.8 Compute coverage on every path and pass the prior archive to the bundle builder
    - In `pipeline.py`, call `compute_coverage` after Stage 1 on every path (including `--no-ai` and the hard-proof path), pass the prior archive to `build_grimoire`, and pass the coverage object to `judge`. The Stage 2 path recomputes coverage with the bundle. The `unscanned` verdict carries no coverage.
    - Unit tests with fakes: `--no-ai` card has `stage1_only=True` and the Y value in its JSON; a Stage 2 run has `stage1_only=False` and `sensitive_lines_shown` from the bundle; hard proof still returns malicious at 1.0 with a coverage object attached; an unreadable entry file makes a would-be clean verdict suspicious on the Stage 1 path. (Superseded by task 20.3 and Req 21.5b: any unread file now gives "could not be checked".)
    - _Requirements: 21.4, 21.5, 20.4_

  - [x] 16.9 Persist coverage and raise the ruleset version
    - Save and load `Verdict.coverage` through `verdicts.coverage_json` (migration 002); `NULL` loads as `None`. Set `RULESET_VERSION = "2"` so cached cards from the old rules are not reused (Req 14.3). The stored bundle JSON and card JSON already hold the new fields.
    - Unit tests with a temp database: save and load a verdict with and without coverage; a cached row with ruleset version `"1"` is not reused; the cache tests from task 16.2 still pass.
    - _Requirements: 21.5, 14.1, 14.3_

  - [x] 16.7 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 17. Typer CLI

  - [x] 17.1 Validate the extension ID and print usage on bad input
    - In `cli.py`, add the `scan` command with the regex `^[A-Za-z0-9_-]{1,128}\.[A-Za-z0-9_-]{1,128}$`. A missing or malformed ID prints a usage message to stderr and exits 1.
    - Unit tests with `CliRunner`: valid ID, missing ID, no dot, too long segment, illegal characters.
    - _Requirements: 13.1, 13.6_

  - [x] 17.2 Wire `scan` to the pipeline with text output
    - Call `run_scan` and print `card.to_text()` to stdout; exit 0 on success.
    - Unit tests with a stub pipeline: stdout has the labeled lines, exit code 0.
    - _Requirements: 13.2_

  - [x] 17.3 Add `--output json`
    - With `--output json`, print the card as a JSON object. Reject values other than `text` and `json` with a usage error and exit 1.
    - Unit tests: JSON parses and equals the card, bad value rejected.
    - _Requirements: 13.4_

  - [x] 17.4 Add `--version`
    - Validate the semver string, pass it to the pipeline, and print a plain error to stderr with exit 1 for an invalid string or a version that does not exist.
    - Unit tests: valid version passed through, invalid string, unknown version.
    - _Requirements: 13.5, 13.7_

  - [x] 17.5 Add `--no-ai`
    - Pass `no_ai=True` to the pipeline; the card omits the debate summary and no LLM variables are required.
    - Unit tests: flag passed through, run succeeds with an empty environment.
    - _Requirements: 13.8, 15.3_

  - [x] 17.6 Handle errors with plain messages and exit 1
    - Catch `PipelineError` and print its message to stderr with exit code 1. Never show a stack trace and never print secret values.
    - Unit tests: each error kind produces a readable stderr line and exit 1; a fake API key in the environment never appears in any output.
    - _Requirements: 13.3, 14.6, 14.7, 15.5, 15.6_

  - [x] 17.7 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 18. FastAPI endpoint

  - [x] 18.1 Add a minimal scan endpoint
    - In `gulyabani/api.py`, add `POST /scan` with a body `{extension_id, version?, no_ai?}`. It applies the same ID and version validation as the CLI, calls `run_scan`, and returns the X-Ray Card JSON. Validation errors return HTTP 422, `PipelineError` returns a plain-language JSON error with a matching 4xx or 5xx status. This is a thin wrapper and adds no detection logic.
    - Note: the brief and tech steering name FastAPI, but the requirements and design do not describe an endpoint, so this task stays minimal and is traced to the programmatic-JSON requirement.
    - _Requirements: 12.5, 13.1_

  - [x] 18.2 Test the endpoint
    - Unit tests with FastAPI `TestClient` and a stub pipeline: success returns card JSON equal to `to_json`, invalid ID gives 422, unknown extension gives a readable error, `no_ai` passed through, no secrets in responses.
    - _Requirements: 12.5, 13.1, 15.6_

  - [x] 18.3 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [x] 19. End-to-end run on fixtures

  - [x] 19.1 Build the synthetic scenario fixtures
    - In `tests/scenarios.py`, add builders that return `(metadata, target_vsix, prior_vsix)` using `make_vsix` for: benign extension, evil twin, possessed update (prior clean, target gains network host and `child_process`), campaign-linked (endpoint present in a seeded campaign memory), theme-with-code, AI-injection text, oversized archive, malformed archive, and binary-only archive. All URLs are `localhost`, `127.0.0.1`, or `example.invalid`. No real malware and nothing is executed.
    - Unit tests: each builder returns bytes that `read_archive` can open (or fails as intended).
    - _Requirements: 2.6, 3.3, 4.3, 5.5, 6.2, 18.1_

  - [x] 19.2 Build the fake Open VSX transport
    - In `tests/helpers/fake_openvsx.py`, add an `httpx.MockTransport` that serves the recorded `openvsx_extension.json` (adjusted per scenario), `.sha256` files, `.vsix` bytes, the synthetic malicious list, and a recorded Marketplace response. Any unexpected URL fails the test.
    - Unit tests: expected URLs return the data, unexpected URLs fail.
    - _Requirements: 1.1, 1.10, 17.1_

  - [x] 19.3 End-to-end: Stage 1 (`--no-ai`) on every scenario
    - Mark `@pytest.mark.integration`. Run `run_scan` with `no_ai=True` on each scenario and assert the verdict: benign gives clean, evil twin and possessed give suspicious, campaign-linked gives malicious at 1.0, theme-with-code gives the severity from the table, oversized, malformed, and binary-only give unscanned and never clean.
    - _Requirements: 1.9, 2.6, 3.4, 4.3, 5.5, 6.5, 16.1_

  - [x] 19.4 End-to-end: Stage 2 with recorded AI responses
    - Mark `@pytest.mark.integration`. Run the possessed and AI-injection scenarios with `ReplayAdapter`: assert the final verdict, that every cited number exists in the stored bundle, that the debate summary names both roles, and that the campaign-linked scenario never calls either agent.
    - _Requirements: 7.1, 8.5, 9.4, 10.2, 12.4_

  - [x] 19.5 End-to-end: AI unavailable
    - Mark `@pytest.mark.integration`. Make `ReplayAdapter` raise a timeout and then a schema error. Assert the exit status is success, the verdict equals the Stage 1 mapping, and the card carries "AI unavailable — Stage 1 only".
    - _Requirements: 8.3_

  - [x] 19.6 End-to-end: persistence and cache behavior
    - Mark `@pytest.mark.integration`. Scan twice with the same SHA-256 (second run reuses the card), with a different SHA-256 (re-runs), with a changed `RULESET_VERSION` (re-runs), and with changed thresholds (re-runs). Then add a campaign-memory entry between scans and assert the cached result is overridden by the new hard proof. Also assert a stored fingerprint is reused and a campaign-memory entry survives across separate `run_scan` calls.
    - _Requirements: 14.1, 14.2, 14.3, 14.4_

  - [x] 19.7 End-to-end: malicious list cycle
    - Mark `@pytest.mark.integration`. Assert fetch then cache, fresh cache not refetched, stale cache refreshed, fetch failure with no cache continues with a recorded skipped check, fetch failure with a stale cache uses it.
    - _Requirements: 17.1, 17.2, 17.4, 17.5_

  - [x] 19.8 End-to-end: CLI and API on the fake transport
    - Mark `@pytest.mark.integration`. Run `gulyabani scan` through `CliRunner` for a benign, a suspicious, and a not-found extension (exit codes 0, 0, 1; text and `--output json`; `--no-ai` with an empty environment). Call `POST /scan` once through `TestClient` for the same benign case.
    - _Requirements: 13.2, 13.3, 13.4, 13.8, 15.1_

  - [x] 19.9 Safety checks on the whole run
    - Add a test that runs the scenarios with `subprocess`, `os.system`, `eval`, and `exec` patched to fail the test if called with archive content, and with file writes outside the temp database path patched to fail. Add a test that the full suite makes no real network or LLM calls (the real transport and real provider clients are never constructed).
    - _Requirements: 2.1, 8.6, 9.8, 11.1_

  - [x] 19.11 End-to-end: minified possessed update
    - Add a scenario builder: a prior archive with formatted code and a target archive whose code is one minified line that adds a localhost beacon and a `child_process` call (synthetic, harmless, nothing executed). Mark `@pytest.mark.integration`. Assert Possession has locations, diff excerpts show the added statements and not the moved ones, dense-file excerpts carry the `[dense file]` label and physical coordinates, and every citation resolves to an existing virtual line.
    - _Requirements: 19.6, 19.7, 20.2, 20.3, 20.5_

  - [x] 19.12 End-to-end: coverage and budget
    - Mark `@pytest.mark.integration`. Build a scenario with many sensitive lines, one oversized text file and one binary entry file. Assert the rendered bundle is within 8,000 characters, `signals_dropped` and `sensitive_lines_shown` match the stored coverage, a would-be clean verdict becomes suspicious with the note, the `--no-ai` card prints `Evidence coverage: not applicable (Stage 1 only)` while its JSON keeps the Y value, and a Stage 2 card prints `X of Y` and the unread files.
    - _Requirements: 21.1, 21.4, 21.5, 21.6_

  - [x] 19.13 End-to-end: hostile markers in extension text
    - Mark `@pytest.mark.integration`. Put fake BEGIN/END marker text (different case and spacing) in a file name and in source, run Stage 2 with `ReplayAdapter` and a provider spy, and assert the recorded prompts contain exactly one BEGIN and one END marker each, with different nonces for the Hunter and the Devil's Advocate.
    - _Requirements: 22.1, 22.3, 22.4_

  - [x] 19.10 Final checkpoint: run the whole test suite
    - Run `uv run pytest` including integration tests. All tests must pass, and all 29 properties must be present in `tests/test_*_properties.py` with their `# Feature: core-detection-pipeline, Property N` comments.

- [x] 20. Core-rule fixes (audit claims A1, A2, A3)
  - [x] 20.1 Update the spec and the limits page
    - Req 10.5: a verified medium or high accusation is never "clean"; weak (low) accusations may stay "clean" but are shown in the card notes with their quote. Req 21.5(b): any unread file (too_large, undecodable, binary; images and fonts are never unread), entry file or not, makes a would-be "clean" verdict "could not be checked", and the card lists each file with its reason. Update design.md and `docs/what-it-does-not-cover.md` to match.
    - _Requirements: 10.5, 21.5_

  - [x] 20.2 A1: no proven accusation is hidden
    - In `judge.py`, raise a would-be "clean" to "suspicious" when a verified accused excerpt has severity medium or high. In `xray_card.py`, add a note with file, line and quote for every citation of a "clean" verdict.
    - _Requirements: 10.5, 12_

  - [x] 20.3 A2: every unread file counts toward coverage
    - In `judge.py`, treat a non-empty `coverage.unread_files` as an uncertain run, so "clean" becomes "could not be checked" on every path; the coverage cap keeps only condition (a). The card summary names the first unread file.
    - _Requirements: 21.5, 21.6_

  - [x] 20.4 A3: every clipped quote ends with "…"
    - Card quotes (`xray_card.finding_from_excerpt`), `ai_adapter.cap_strings`, `static_rules._clip_evidence` and `identity._clip`.
    - _Requirements: 12 (evidence quotes)_

  - [x] 20.5 Tests
    - Remove the xfail marks from `tests/audit/test_audit_a3_clip_marker.py`. Add passing tests for A1 and A2 in `tests/audit/`. Run the whole suite: 0 failed, 16 xfailed.
    - _Requirements: 10.5, 21.5_

- [x] 21. Flaky test and audit claims A5, A6, A9, A10, A11
  - [x] 21.1 Deterministic test archives
    - `tests/conftest.make_vsix` (and the two inline zip builders in `tests/test_archive_reader.py`) write every entry with a fixed time, so the same files always give the same bytes. Run the oversized-archive test 20 times.
    - _Requirements: test infrastructure_

  - [x] 21.2 A5: explicit hard-proof flag
    - Migration `003_hard_proof.py` adds `verdicts.hard_proof`. `store.save_verdict` writes it, `load_verdict` reads it, and `decide_cache` uses it instead of "malicious with confidence 1.0".
    - _Requirements: 14.3_

  - [x] 21.3 A6: the injection cap cites the injection line
    - `_apply_injection_cap` cites the excerpts that show the `ai_injection` signals, not the old citations.
    - _Requirements: 18.4_

  - [x] 21.4 A9: naive timestamps in the popular cache
    - `cache_is_fresh` reads a time without a timezone as UTC and never raises.
    - _Requirements: 4.6_

  - [x] 21.5 A10: one masking rule
    - `config.redact_secrets` and `scrub.scrub` share `MIN_SECRET_CHARS = 8` and `REDACTED` from `config.py`.
    - _Requirements: 15.6_

  - [x] 21.6 A11: section headers carry the nonce
    - `ai_adapter.section_header` writes `<label> [section <nonce>]:`; the extension text is not changed. The notice line says how to tell real headers from forged ones.
    - _Requirements: 22.6_

  - [x] 21.7 Tests
    - Remove the xfail marks from the A5, A6, A9, A10 and A11 tests and add edge cases. Run the whole suite: 0 failed, 10 xfailed.
    - _Requirements: 14.3, 18.4, 4.6, 15.6, 22.6_

- [x] 22. Audit fixes A7, A8, A12, JSON verdict label, `--fail-on`, spec consistency
  - [x] 22.1 A7: decoded excerpts of an already-shown signal excerpt
    - `Admission.offer_candidate` also offers the decoded excerpts when the signal excerpt is not admitted only because an admitted excerpt (such as a diff excerpt) already shows its lines. When the signal excerpt did not fit the budget, its decoded excerpts are still skipped.
    - _Requirements: 21.2, 7.4_

  - [x] 22.2 A8: the manifest excerpt is tagged only for lines it shows
    - `Excerpt.shown_lines` records the selected manifest lines whose whole text is in the excerpt; `tag_ai_patterns` uses it for manifest excerpts. Older stored excerpts load with an empty list.
    - _Requirements: 7.2_

  - [x] 22.3 A12: fingerprint reuse and one blob rule
    - Migration `004_fingerprint_inputs.py` stores the archive SHA-256 and `min_blob_decoded_bytes` with each fingerprint; `fingerprint_for_version` reuses a stored fingerprint only when both, and the trusted-publishing flag, match. `has_encoded_blob` now uses "decoded size exceeds the threshold", like `static_rules.blob_hits` and the Decoder_Tool (Req 5.2, 7.4).
    - _Requirements: 3, 5.2, 7.4_

  - [x] 22.4 JSON verdict label
    - `XRayCard.to_output_json` writes a verdict stored as `unscanned` as `could_not_be_checked`; the CLI `--output json` and `POST /scan` use it; the store keeps `unscanned`; `from_json` maps the output value back. Tests for the CLI and the API.
    - _Requirements: 13.9, 25.3_

  - [x] 22.5 `--fail-on`
    - `gulyabani scan --fail-on malicious,suspicious,could_not_be_checked`: exit 1 when the verdict is listed, 0 otherwise; unknown or empty values exit 2 before any scan. Documented in the command help and the usage line.
    - _Requirements: 13.10_

  - [x] 22.6 Spec consistency
    - `github_owner_mismatch` is low in Req 16.1 too (as Req 4.4, the design, the code and the tests). Req 21.6 states that unread files block "clean". The design says the popular cache has no publisher column and compares namespaces. Mojibake in this file is repaired. Older task text that contradicts Req 21.5b is marked as superseded.
    - _Requirements: 4.4, 4.6, 16.1, 21.5, 21.6_

  - [x] 22.7 Requirements for behavior that had no requirement (spec catch-up; the code already existed)
    - Requirement 23 (manifest-only accusations are rejected) for the rule built in task 14.7. Requirement 24 (verbatim-quote verification) for the quote check in `court/judge.py` (`quotes_in`, `assess_claim`). Requirement 25 (`POST /scan`) for the endpoint built in task 18.1. Their behavior is covered by existing tests: manifest-only in `tests/test_judge.py` (from `test_manifest_helper` to `test_a_defender_citing_only_a_manifest_excerpt_still_rebuts`), quotes in `tests/test_judge_uncertainty.py` (from `test_quotes_are_found_in_backticks_and_double_quotes_and_short_ones_are_ignored` on), and the endpoint in `tests/test_api.py`.
    - _Requirements: 23, 24, 25_

- [x] 23. Spec catch-up for Groups 24, 25a and 25a-fix (the code already existed; this only brings the text up to date)
  - [x] 23.1 Missing model settings skip the AI court
    - A missing `LLM_PROVIDER`, `LLM_API_KEY` or `LLM_MODEL` skips the court with exit code 0 and the card note `AI court skipped: no AI model is configured (<names> not set), ...`; a would-be "clean" becomes "could not be checked". An unknown provider is still an error (exit 1). CI should use `--fail-on suspicious,could_not_be_checked`. This replaces the older wording of tasks and requirements that said a missing variable exits with code 1.
    - _Requirements: 15.2, 15.5_

  - [x] 23.2 Card quotes and evidence strength
    - Card quotes are re-verified against the file text; a clipped quote ends with "…"; the card shows an evidence strength word (high, medium, low) and no numeric confidence.
    - _Requirements: 24.6, 24.7, 24.8_

  - [x] 23.3 `RULESET_VERSION` is 4
    - Raised from 3 for the `wallet_secret_with_outbound` signal. The older text "Set `RULESET_VERSION = "2"`" (in the task that added migration 002) describes an earlier step, not the current value.
    - _Requirements: 14.3_

  - [x] 23.4 Two gates, one court
    - Shared `gate` field, `contract_cards` table (migration 005), contract court with a deterministic judge, chain references (informational only), `--contract-source`.
    - _Requirements: 26_

  - [x] 23.5 `--fail-on` reads the attached contract card
    - With `--contract-source`, contract `findings` counts as `suspicious` and contract `could_not_be_checked` counts as `could_not_be_checked`; no contract result counts as `malicious`. Tests: `tests/contract_gate/test_contract_entry_points.py` (`test_fail_on_also_reads_the_attached_contract_card`).
    - _Requirements: 13.10_
- [ ] 27b. A deterministic floor for the Extension Gate (open only for 27b.8) (AI may raise a verdict, never lower it below Stage 1)
  - [x] 27b.1 Shared `never_lower` in `gulyabani/never_lower.py`
    - Findings are matched by (file, start line, technical name), not by list position; a verdict-rank check; `restore_missing` adds back missing or lowered floor findings instead of raising. `court/contract_judge.py` imports it. Tests: `tests/test_never_lower.py`; the Contract Gate court tests pass unchanged.
  - [x] 27b.2 The Stage 1 floor in `court/judge.py`
    - `_apply_stage1_floor` runs after the caps: when `stage1_mapping(signals, uncertain=False)` is `suspicious` or `malicious` and ranks above the result, the floor wins; the court's reasons and citations are kept and the Stage 1 ones are added. The note is reworded and set when the court's own answer was `clean`. Caps, the advocate-only cap and the rebuttal multiplier are unchanged. Tests: `tests/test_judge_floor.py`.
  - [x] 27b.3 The card lists every real Stage 1 signal (`xray_card.build_findings`)
    - The "clean shows only red-flag signals" branch and the "unscanned shows none" early return are gone. Tests: `tests/test_judge_floor.py`, `tests/test_judge_floor_properties.py`.
  - [x] 27b.4 `RULESET_VERSION` raised to "5"
    - Verdicts stored under "4" are analysed again. Contract cards have no ruleset column and no cache, so they are not affected. Test: `tests/test_judge_floor.py::test_a_card_stored_under_the_older_ruleset_is_analysed_again`.
  - [x] 27b.5 Approved test changes, new tests, docs and spec notes
    - Docs: `docs/two-gates-one-court.md`, `docs/what-it-does-not-cover.md` (Group 27 entry and a deliberate deviation). Spec: dated notes under Requirement 10 criterion 5, the design pseudo-code and task 14.10.
  - [x] 27b.6 Eleven more existing tests updated for the floor and the version bump (approved by the human)
    - The skipped-check and tiny-budget tests now also assert that the card still lists what could not be checked.
    - `tests/audit/test_audit_a6_injection_cap_citations.py::test_the_capped_verdict_cites_only_the_injection_excerpt`, `tests/test_card_quote_range.py::test_an_excerpt_without_a_signal_is_quoted_from_inside_its_own_range`, `tests/test_constants.py::test_ruleset_version_is_4`, `tests/test_judge.py::test_score_against_the_default_thresholds[low-indeterminate-clean]`, `tests/test_judge.py::test_safe_claim_never_changes_a_clean_confidence_and_is_listed_as_a_red_flag`, `tests/test_judge_uncertainty.py::test_a_skipped_check_also_stops_a_stage_two_clean` (second assertion), `tests/test_run_court.py::test_a_tiny_budget_bundle_is_not_mistaken_for_empty_evidence`, `tests/test_run_scan.py::test_everything_is_saved_under_the_version_key`, `tests/test_store.py::test_the_ruleset_version_is_four`, `tests/test_store.py::test_verdict_save_load_and_overwrite_with_the_rules_it_was_made_under`, `tests/test_xray_card.py::test_findings_from_cited_excerpts_use_their_code_line_as_the_quote`.
  - [x] 27b.7 Full suite green (last run: 2500 passed, 0 failed, 0 xfailed)
  - [ ] 27b.8 `scripts/smoke_ui.py` (not run; needs human approval)
- [x] 28a. Optional base URL for OpenAI-compatible providers
  - [x] 28a.1 Settings `llm_base_url` (`LLM_BASE_URL`, default empty) and `llm_json_mode` (`LLM_JSON_MODE`, default true), with commented lines in `.env.example`.
  - [x] 28a.2 The `openai` provider always passes an explicit `base_url`: `LLM_BASE_URL` when set, otherwise `https://api.openai.com/v1` (so `OPENAI_BASE_URL` is never read). `response_format` is sent only when `LLM_JSON_MODE` is on.
  - [x] 28a.3 `config.check_llm_base_url`, run when the settings are loaded (no DNS lookup, no network): https only; no user name or password; no `localhost`, `.local` or `.internal`; no private, loopback, link-local or unspecified IP literal. `LLM_BASE_URL` is allowed only with `LLM_PROVIDER=openai`. A bad value exits with code 2; the message never repeats the URL or the key.
  - [x] 28a.4 Tests: `tests/test_llm_base_url.py` (a fake `openai` module; no real client, no network).
  - [x] 28a.5 Docs: `docs/what-it-does-not-cover.md` (a third-party server is not tested live; what the provider receives).
  - [x] 28a.6 Full suite green (last run: 2554 passed, 0 failed, 0 xfailed)
- [x] 28b. XML/SVG namespace identifiers are not an external-URL signal (2026-11-26)
  - [x] 28b.1 `static_rules.url_hits` skips a URL match only when its whole matched text is exactly one of the five strings in `NAMESPACE_IDENTIFIERS` (`http://www.w3.org/2000/svg`, `http://www.w3.org/1999/xhtml`, `http://www.w3.org/1999/xlink`, `http://www.w3.org/2000/xmlns/`, `http://www.w3.org/XML/1998/namespace`). Full string, case-sensitive, no prefix match. `https` variants, extra path, query or fragment, other `w3.org` URLs and other hosts are still reported; a real URL on the same line is still reported. The "AI may not lower" floor and the Contract Gate are unchanged.
  - [x] 28b.2 Source: one exploratory scan, where an `xmlns` attribute in an inline SVG template string gave a lone low-severity `external_url` finding. This is not part of any measurement, and no false-alarm rate is claimed.
  - [x] 28b.3 `RULESET_VERSION` raised to "6". Version-string tests updated: `tests/test_constants.py::test_ruleset_version_is_6` (was `_is_5`), `tests/test_store.py::test_the_ruleset_version_is_six` (was `_is_five`), `tests/test_judge_floor.py::test_the_ruleset_version_was_raised_for_the_floor`, `tests/test_run_scan.py::test_everything_is_saved_under_the_version_key`, `tests/test_store.py::test_verdict_save_load_and_overwrite_with_the_rules_it_was_made_under` (stored version only; thresholds unchanged).
  - [x] 28b.4 Tests: `tests/test_namespace_identifiers.py` (synthetic strings only). Docs: design.md, URL allowlist section.
  - [x] 28b.5 Full suite green (last run: 2593 passed, 0 failed, 0 xfailed)
- [x] 27c. Two wordings for the floor note
  - [x] 27c.1 `STAGE1_BENIGN_NOTE` only when no agent accused and both defenders were proven; `STAGE1_FLOOR_NOTE` when the court itself returned "clean" or "suspicious" and the floor raised it; no note for unsure answers or an "unscanned" court result. Tests: `tests/test_judge_floor.py`, `tests/test_judge_uncertainty.py`.
  - [x] 27c.2 Full suite green (last run: 2503 passed, 0 failed, 0 xfailed)
  - _Requirements: 10.5, 10.6, 12, 14.3_
- [x] 29. Offline measurement harness (no real samples run; nothing measured yet)
  - [x] 29.1 `scripts/measure.py` runs the existing scan code over a pre-declared local manifest and writes one JSON Lines file per run. `scripts/measure_summary.py` prints raw counts with denominators and no percentages. It reads local files only (no download, no extension code run). Docs: `docs/measurement-protocol.md`.
  - [x] 29.2 Tests: `tests/test_measure.py` (synthetic data, fake AI provider, no network).
  - [x] 29.3 No real samples were run. Nothing is measured yet, so no number is claimed.
- [x] 29b. Reproducible harness records and exact wording (no real samples run; nothing measured yet)
  - [x] 29b.1 Every extension result line records `malicious_list_used` (true/false) and `malicious_list_saved_at` (ISO UTC, or null when no saved copy exists). No copy means the check was skipped, never "not on the list". Contract lines get null for both. Only fields, wording and tests were added; no scan rule, verdict or existing behaviour changed.
  - [x] 29b.2 "Flagged" is taken from `FLAGGED_VERDICTS` (`malicious`, `suspicious` for extensions; `findings` for contracts), written in `docs/measurement-protocol.md` and printed as the first line of the summary. `could_not_be_checked` and `error` are reported separately and are neither clean nor a hit. The protocol also states that offline extension scans cannot be `clean` and defines a false alarm for extensions.
  - [x] 29b.3 Tests added in `tests/test_measure.py`: copy present, copy missing, contract null, summary header without percentages.
  - [x] 29b.4 No real samples were run. Nothing is measured yet.
- [x] 30. Gulyabani Power package (built in the repo; not yet installed into Kiro; nothing measured)
  - [x] 30.1 `power/gulyabani/` in the Agent Plugins format: `plugin.json` (name `gulyabani`, version 1.0.0, license from the repo `LICENSE`; no repository field because the repo states none), `mcp.json` (stdio server with the same command and args as `.kiro/settings/mcp.json`; no secrets), and two skills, `skills/read-x-ray-card/SKILL.md` and `skills/scan-before-install/SKILL.md`.
  - [x] 30.2 Tests: `tests/test_power_package.py` (plugin fields, kebab-case name, skill folder and frontmatter names, mcp schema and no literal secret, no `100%`, no "proves", no "guaranteed safe" in any file of the package).
  - [x] 30.3 The Power was not installed or imported into Kiro, nothing outside the project was touched, and no network was used. No number is measured or claimed.
- [x] 31. Contract Gate through the MCP server (nothing measured)
  - [x] 31.1 New MCP tool `scan_contract(path)` in `gulyabani/mcp_server.py` (the server now has four tools). It reads one local `.sol` file as text, makes no network request, compiles and runs nothing, and uses the deterministic Contract Gate only (no AI court). The card is built by `contract_pipeline.build_contract_card`, the same code path as `scan-contract` and `POST /scan/contract`; nothing is stored. A missing path, a non-file, a non-`.sol` file, a file over the archive size limit or an unreadable file gives `could_not_be_checked` with the reason, never a clean-looking result. No detection rule, verdict logic or `RULESET_VERSION` changed.
  - [x] 31.2 Tests: `tests/test_mcp_scan_contract.py` (new); `tests/test_mcp_server.py::test_tools_list_names_the_four_tools_with_schemas` (was `..._three_tools...`, now lists four tools).
  - [x] 31.3 Docs: `docs/mcp-server.md`; the Solidity section of `power/gulyabani/skills/scan-before-install/SKILL.md` now calls `scan_contract`.
  - [x] 31.4 Nothing is measured. No number is claimed.
- [x] 32. Portable Power: start the MCP server with uvx (nothing measured; public-repo path unverified)
  - [x] 32.1 `pyproject.toml` gets the console script `gulyabani-mcp = "gulyabani.mcp_server:main"` (the existing `main()`, stdio server). Server behaviour, tools, verdict logic, rules and `RULESET_VERSION` are unchanged.
  - [x] 32.2 `power/gulyabani/mcp.json` now runs `uvx --from git+https://github.com/Mavi-lab533/gulyabani gulyabani-mcp`, because Kiro copies a Power into its own folder and has no workspace-folder variable. Server name and schema line are unchanged. `.kiro/settings/mcp.json` (the project's own settings) is unchanged.
  - [x] 32.3 `tests/test_power_package.py`: the test that compared the Power `mcp.json` with the project Kiro settings is replaced by `test_mcp_json_starts_the_server_with_uvx_from_this_repository` and `test_the_console_script_exists_and_points_to_a_real_function`. No other check was changed.
  - [x] 32.4 Docs: new section in `docs/mcp-server.md` (needs uv and network access to GitHub when the server starts; it downloads and runs this project's own code; private repository until submission, so use a local checkout meanwhile).
  - [x] 32.5 Nothing is measured. No number is claimed. The uvx path has NOT been verified against the public repository: `uvx` was not run and no network was used.
  - [ ] 32.6 TODO before a release: pin the git URL in `power/gulyabani/mcp.json` to a tag or commit (no tag exists yet; none was invented).
