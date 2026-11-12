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

- [ ] 1. Project skeleton, models, settings, and SQLite schema

  - [ ] 1.1 Create the project skeleton and test harness
    - Create `pyproject.toml` (Python 3.12, `uv`, pinned deps: `httpx`, `typer`, `fastapi`, `pydantic-settings`, `rapidfuzz`, `jsonschema`, `pytest`, `hypothesis`, plus the pinned LLM SDKs used by `ai_adapter.py`), `uv.lock`, a `gulyabani/` package with the module layout from the design (empty modules and `filter/`, `court/`, `db/migrations/` packages), and a console script `gulyabani`.
    - Create `tests/conftest.py` with the `make_vsix(files: dict[str, str | bytes]) -> bytes` helper that builds a synthetic `.vsix` ZIP in memory, and register the `integration` pytest marker.
    - Add `.gitignore` entries for caches and virtualenvs only. `.kiro/` must not be ignored.
    - Add a smoke test that imports the package and builds a `make_vsix` archive.
    - _Requirements: 15.1_

  - [ ] 1.2 Define shared dataclasses and the base error type in `models.py`
    - Implement `ArchiveEntry`, `ArchiveContents`, `Signal`, `Fingerprint`, `Excerpt`, `EvidenceBundle` (with `get`, `to_json`, `from_json`), `AgentResponse`, `Verdict`, `XRayCard` (fields only; serialization is added in task 15.5), and `GulyabaniError` as the base for later error types.
    - Unit tests in `tests/test_models.py`: construction, `EvidenceBundle.get` hit and miss, and `to_json`/`from_json` on a hand-built bundle.
    - _Requirements: 2.4, 3.1, 7.2, 7.7, 10.1, 12.1_

  - [ ] 1.3 Property test: Evidence Bundle JSON round-trip
    - Add `st_evidence_bundle()` to `tests/strategies.py` (sequential numbers, text of at most 800 characters, total of at most 8,000).
    - In `tests/test_models_properties.py`, implement Property 3: `from_json(to_json(bundle))` keeps count, number, file_path, start_line, end_line, text, reachability, stage1_severity, and is_decoded for every excerpt.
    - _Requirements: 7.7_
    - _Property 3_

  - [ ] 1.4 Implement `config.py` Settings with documented defaults and range limits
    - Pydantic Settings v2 with every field from the design Configuration section. Enforce ranges: `llm_max_tokens` 1–32768, `llm_max_retries` 1–10, `llm_timeout_s` 1–300, `ai_response_max_chars` 1–10000.
    - `llm_provider`, `llm_api_key` (`SecretStr`), and `llm_model` default to empty and are not validated at startup.
    - Unit tests in `tests/test_config.py`: defaults load with zero environment variables, env overrides work, out-of-range values are rejected.
    - _Requirements: 1.3, 1.6, 7.3, 7.8, 8.1, 11.2, 11.3, 11.4, 11.6, 15.1_

  - [ ] 1.5 Ship `.env.example` and secret redaction
    - Create `.env.example` with every Settings variable: placeholder value, default, and a one-line description. No real secrets.
    - Add `redact_secrets(text, settings)` in `config.py`. It masks the API key value and any environment variable value whose name contains KEY, TOKEN, SECRET, or PASSWORD (case-insensitive). Add a logging filter that uses it.
    - Tests: every Settings field name appears in `.env.example`; redaction removes a fake key from text and from captured log output.
    - _Requirements: 15.4, 15.6_

  - [ ] 1.6 Implement the SQLite connection helper in `db/__init__.py`
    - `open_db(path)` creates the parent directory, opens the file, and tries `PRAGMA journal_mode=WAL`. If SQLite answers `delete`, it continues with the default mode and no error.
    - If the file cannot be opened or created, raise `DatabaseError` with a plain description and no stack trace.
    - Tests with a temp directory: success, WAL fallback (patched pragma result), unwritable path gives a readable error.
    - _Requirements: 14.7_

  - [ ] 1.7 Implement the migration runner
    - In `db/__init__.py`, add `run_migrations(conn)`. It reads `schema_version`, discovers `NNN_description.py` modules in `db/migrations/`, and applies those above the stored version in order, each in its own transaction.
    - If a migration raises, roll back, and raise `MigrationError` naming the failed migration. Pipeline output stays untouched.
    - Tests use temporary fake migration modules: applies in order, skips already applied, rolls back and names the failing migration.
    - _Requirements: 14.5, 14.6_

  - [ ] 1.8 Add migration `001_initial.py` and `db/schema.py`
    - DDL for all tables in the design: `extensions`, `extension_versions`, `fingerprints`, `signals` (+ index), `evidence_bundles`, `verdicts`, `xray_cards`, `campaign_memory` (+ index), `malicious_list_cache`, `popular_extensions_cache`, `schema_version`. Include `upgrade` and `downgrade`.
    - Tests: fresh database reaches the latest version; every table exists; `campaign_memory.value` is UNIQUE; `malicious_list_cache` rejects `id != 1`; downgrade removes the tables.
    - _Requirements: 3.2, 6.1, 14.1, 14.4, 17.1_

  - [ ] 1.9 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass. Fix anything that fails before moving on.

- [ ] 2. Open VSX client with a recorded fixture

  - [ ] 2.1 Implement the SSRF address check
    - In `ingester.py`, add `is_blocked_address(ip)` for loopback (127.0.0.0/8, ::1), link-local (169.254.0.0/16, fe80::/10), and RFC 1918 ranges. Add `check_url_is_public(url, resolver)` that resolves the host and rejects blocked results. The resolver is injectable for tests.
    - Unit tests for each blocked range, a public address, and a hostname that resolves to a private address.
    - _Requirements: 1.7_

  - [ ] 2.2 Implement the HTTP helper with timeouts, retries, and manual redirects
    - Shared helper in `ingester.py` over `httpx.Client(follow_redirects=False)`: timeout from settings, retry on 429/500/502/503/504 with exponential backoff (start 1 s, cap 30 s, up to 5 tries), manual redirect following up to 10 hops with the SSRF check on the first URL and on every hop.
    - Raise `IngestError` with the HTTP status or network error text after retries, and when the hop limit is exceeded. Backoff sleep is injectable so tests run fast.
    - Unit tests with `httpx.MockTransport`: retry then success, retries exhausted, 404, timeout, redirect to loopback rejected, 11 hops rejected.
    - _Requirements: 1.4, 1.6, 1.7_

  - [ ] 2.3 Property test: SSRF redirect rejection
    - Add `st_redirect_chain()` to `tests/strategies.py`.
    - In `tests/test_ingester_properties.py`, implement Property 20: any chain containing a loopback, link-local, or RFC 1918 target makes the helper raise before the request completes.
    - _Requirements: 1.7_
    - _Property 20_

  - [ ] 2.4 Implement `fetch_extension_meta` against the recorded fixture
    - `fetch_extension_meta(namespace, name)` calls `GET {openvsx_api_url}/{namespace}/{name}` and returns the typed metadata the pipeline needs, using the exact field names from `tests/fixtures/openvsx_extension.json` (`verified`, `publishedBy`, `publishedWithTrustedPublishing`, `allVersions`, `files.download`, `files.sha256`, `timestamp`, `repository`, `displayName`, `description`, `version`).
    - A 404 raises `ExtensionNotFoundError`. Other failures raise `IngestError`.
    - Unit tests use the fixture through `MockTransport`: fields parsed, 404 handling, malformed JSON.
    - _Requirements: 1.1, 1.4, 1.5, 1.8_

  - [ ] 2.5 Implement semver version selection and the version list
    - Build the version list from `allVersions`. Add `select_versions(versions, requested=None)` returning `(target, prior)` by semver precedence, or the requested target and the version just below it. Raise `VersionNotFoundError` for an unknown requested version and `InvalidVersionError` for a bad semver string.
    - Fetch per-version metadata (publication timestamp, `publishedBy`, `publishedWithTrustedPublishing`) only for the target and the prior version.
    - Unit tests: single version (prior is `None`), pre-release ordering, requested version, unknown version, invalid string.
    - _Requirements: 1.2, 13.5, 13.7_

  - [ ] 2.6 Property test: semver version selection
    - Add `st_semver_list()` to `tests/strategies.py`.
    - Implement Property 19 in `tests/test_ingester_properties.py`: the selected target is the highest version and the prior is the second highest.
    - _Requirements: 1.2_
    - _Property 19_

  - [ ] 2.7 Implement `fetch_sha256`, `download_archive`, and `verify_archive`
    - `fetch_sha256(url)` fetches the small `.sha256` file and returns the hex digest. `download_archive(url, max_bytes)` streams into memory and stops as soon as the size exceeds `max_bytes`, raising `ArchiveTooLargeError`. `verify_archive(raw, expected)` raises `IngestError` on mismatch.
    - Unit tests with `MockTransport`: digest parsing, matching hash, mismatching hash, oversized stream aborted early.
    - _Requirements: 1.3, 1.10_

  - [ ] 2.8 Implement `ingest()` returning a typed result
    - `ingest(namespace, name, requested_version, settings)` returns `IngestResult`: metadata, target and prior version records, target and prior raw bytes (or `None`), `expected_sha256`, and `unscanned_too_large` flags. It downloads only the target and the prior archive. An oversized archive sets the flag and is never treated as clean.
    - Unit tests with `MockTransport` serving the fixture and `make_vsix` archives: exactly two archive downloads happen, oversized target sets the flag, hash mismatch halts with `IngestError`.
    - _Requirements: 1.2, 1.3, 1.8, 1.9, 1.10_

  - [ ] 2.9 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 3. Archive handling

  - [ ] 3.1 Implement `read_archive` for valid archives
    - Open with `zipfile.ZipFile(io.BytesIO(raw))` only. Decode entries with the listed text extensions as UTF-8 `str`; keep everything else as `bytes`. A text-extension entry that fails UTF-8 decoding is kept as `bytes` so the static scan can report it as a scan-error later.
    - Provide a typed accessor: `archive.get(path)` returns a text entry, a binary entry, or an explicit `NotFound` value.
    - Unit tests: text and binary split for each listed extension, accessor results for the three cases, undecodable text file kept as bytes.
    - _Requirements: 2.1, 2.2, 2.4_

  - [ ] 3.2 Add structured errors for malformed archives and missing manifests
    - Raise `ArchiveReadError(kind, description)` with kinds `not_a_zip`, `manifest_missing`, and `manifest_unparseable`. Check the manifest (`extension/package.json`) before returning any content.
    - Unit tests: random bytes, ZIP without manifest, ZIP with invalid JSON manifest. Assert no entry is processed on error.
    - _Requirements: 2.3_

  - [ ] 3.3 Test that reading never touches disk and is repeatable
    - Unit tests: patch `open`, `tempfile`, and `ZipFile.extract*` to fail the test if used, then read an archive; read the same bytes twice and compare entry count, paths, and content bytes.
    - _Requirements: 2.1, 2.5_

  - [ ] 3.4 Property test: archive reading idempotence
    - Add `st_vsix_bytes()` to `tests/strategies.py` (valid manifest, mixed text and binary entries).
    - Implement Property 5 in `tests/test_archive_reader_properties.py`.
    - _Requirements: 2.5_
    - _Property 5_

  - [ ] 3.5 Implement the "unscanned" reason classifier
    - `unscanned_reason(too_large, read_error, archive)` returns a plain-language reason or `None`: "Archive too large to scan (N MB)", "Archive could not be read", or "No readable source files found" for archives with only unreadable binary entries.
    - Unit tests for each reason and for a normal archive returning `None`.
    - _Requirements: 1.9, 2.6_

  - [ ] 3.6 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 4. Stage 1 module: identity check and evil twin

  - [ ] 4.1 Implement `publisher_change` and `trusted_publishing_dropped`
    - In `filter/identity.py`: for a non-verified namespace, compare target and prior `publishedBy` (case-insensitive, trimmed) and record `publisher_change` at medium citing both names. For any namespace, record `trusted_publishing_dropped` at medium when the prior version had trusted publishing and the target does not, with the evidence text "Prior version used trusted publishing; this version did not." Both are metadata signals (no file path).
    - Unit tests: differing and same accounts, verified namespace skips `publisher_change`, trusted publishing dropped for verified and unverified namespaces, no prior version.
    - _Requirements: 4.1, 4.2, 16.1_

  - [ ] 4.2 Implement `github_owner_mismatch` with the required fixture test
    - Extract the GitHub org or user from the repository URL (API `repository` field or `package.json` `repository.url`) and compare it to the namespace. A mismatch is a low-severity signal.
    - In `tests/test_identity.py`, add the required test using `tests/fixtures/openvsx_extension.json` (namespace `redhat`, repository `redhat-developer/vscode-yaml`, `publishedBy.loginName` `rhdevelopers-ci`): assert one low `github_owner_mismatch` signal and no medium or high signals from this check alone.
    - Also test a matching owner and a non-GitHub repository URL.
    - _Requirements: 4.4, 16.1_

  - [ ] 4.3 Implement the low-version-number signal
    - Record a low signal when the target version matches `0.0.x` (x from 0 to 999) and the extension has no prior version history.
    - Unit tests: `0.0.1` alone, `0.0.1000`, `0.0.1` with history, `0.1.0`.
    - _Requirements: 4.5, 16.1_

  - [ ] 4.4 Implement the popular-extensions cache with lazy refresh
    - Populate `popular_extensions_cache` from the Open VSX search API sorted by downloads, limited to `popular_extensions_max`. Refresh only when the identity check needs it and the cache is empty or older than 86,400 s. Never fetch at startup.
    - Unit tests with `MockTransport`: first use triggers a fetch, fresh cache does not, stale cache refreshes, size limit respected.
    - _Requirements: 4.6_

  - [ ] 4.5 Record the Marketplace response fixture (one-time script)
    - Add `scripts/record_marketplace_fixture.py`. A person runs it once to save one real Marketplace response for a well-known benign extension to `tests/fixtures/marketplace_response.json`. The test suite never runs it.
    - Commit the fixture and add a short note in the script docstring listing which fields the identity check reads, so field names are verified before implementation.
    - Test: the fixture loads as JSON and contains the fields the Marketplace client reads.
    - _Requirements: 4.3_

  - [ ] 4.6 Implement the Marketplace client and the `evil_twin` signal
    - Query the Marketplace for the same `namespace.name` with a fixed 10 s timeout through the SSRF-safe helper. Compare repository URL and display name with the extension's own `package.json`. If neither matches, record `evil_twin` at medium. Do not compare raw publisher strings.
    - If the Marketplace errors or times out, record a "check skipped" note and no `evil_twin` signal. The check only runs for non-verified namespaces.
    - Unit tests using the fixture and `MockTransport`: match, mismatch, timeout, HTTP 500, verified namespace skipped.
    - _Requirements: 4.3, 4.7, 16.1_

  - [ ] 4.7 Implement the `name_collision` signal
    - Using `rapidfuzz.fuzz.token_set_ratio / 100`, compare display name, namespace, and description against the popular-extensions cache. When the score is at least `name_similarity_threshold` (0.85) and the publisher differs, record `name_collision` at medium, citing both publisher identifiers.
    - Unit tests: near-identical name from another publisher, same publisher, below-threshold name, empty cache.
    - _Requirements: 4.6, 16.1_

  - [ ] 4.8 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 5. Stage 1 module: behavior fingerprint

  - [ ] 5.1 Extract fingerprint fields from source
    - In `filter/fingerprint.py`, compute `network_refs` (hostnames and IPs), `file_path_refs`, `child_process_calls`, `activation_events` (from `package.json`), and `published_with_trusted_publishing` (from metadata). Add the shared endpoint extractor here; campaign memory reuses it in task 9.4.
    - Unit tests on synthetic source: each field populated, empty archive, identical archive twice gives an identical result.
    - _Requirements: 3.1, 3.5_

  - [ ] 5.2 Compute obfuscation and native-binary flags
    - `has_obfuscation` is true for a contiguous base64 or hex string of at least 64 characters meeting the decoded-size threshold, or an eval chain of 2 or more levels. `has_native_binary` is true for `.node`, `.exe`, `.dll`, `.so`, `.dylib`, `.wasm`. Images and fonts do not count.
    - Unit tests: blob above and below thresholds, nested `eval(eval(...))`, single `eval`, each binary extension, PNG and font files ignored.
    - _Requirements: 3.1_

  - [ ] 5.3 Store and reuse fingerprints in SQLite
    - Add `compute_fingerprint(...)`, `store_fingerprint(conn, version_id, fp)`, and `load_fingerprint(conn, version_id)`, keyed by `namespace.name@semver`. Ensure the `extensions` and `extension_versions` rows exist (minimal upsert). If computation fails, record an error for that version, store nothing, and mark the version as excluded from Possession scoring.
    - A stored fingerprint is reused instead of being recomputed.
    - Unit tests with a temp database: store and load, reuse without recompute (spy on the compute function), failure leaves no row.
    - _Requirements: 3.2, 3.6, 14.2_

  - [ ] 5.4 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 6. Stage 1 module: static rules

  - [ ] 6.1 Create the static-rule scaffold and evidence format
    - In `filter/static_rules.py`, add `scan_archive(archive, settings) -> list[Signal]` with a per-file, line-by-line rule runner. Each signal carries file path, line number, pattern type, and matched text capped at 200 characters. Files kept as bytes because of a decoding failure produce a `scan_error` signal (low) with the path and a description, and scanning continues.
    - Unit tests: evidence truncated to 200 characters, undecodable file yields `scan_error` while other files are still scanned, identical input gives identical signals.
    - _Requirements: 5.8, 5.9, 5.10, 16.1_

  - [ ] 6.2 Rule: invisible Unicode
    - Flag codepoints that are neither printable nor tab, LF, CR, or space, including U+200B, U+202E, and U+FEFF when not at offset 0 of the file. Severity medium.
    - Unit tests: each codepoint, BOM at offset 0 allowed, BOM later in file flagged, plain text clean.
    - _Requirements: 5.1, 16.1_

  - [ ] 6.3 Rule: encoded blobs
    - Flag contiguous base64 or hex strings of at least 64 characters whose decoded length exceeds `min_blob_decoded_bytes` (default 512). Severity low.
    - Unit tests: large blob flagged, 64-character string decoding to under 512 bytes not flagged, hex blob flagged.
    - _Requirements: 5.2, 16.1_

  - [ ] 6.4 Rule: external URLs in executable code
    - Scan `.js .mjs .cjs .ts .jsx .tsx .py .sh .ps1` only. Ignore URLs in comments, README files, and `package.json` metadata fields. Skip hostnames that exactly match the allowlist (own repository and homepage from the manifest, `github.com`, `raw.githubusercontent.com`, `microsoft.com`, `visualstudio.com`, `open-vsx.org`, `npmjs.com`). Severity low.
    - Unit tests: URL in code flagged, same URL in a comment ignored, URL in README ignored, allowlisted host ignored, manifest repository host ignored.
    - _Requirements: 5.3, 16.1_

  - [ ] 6.5 Rule: raw IP addresses in executable code
    - Flag IPv4 and IPv6 literals in the same executable file types. Severity medium. Skip addresses in comments.
    - Unit tests: IPv4, IPv6, IP inside a comment, version-number-like strings not flagged.
    - _Requirements: 5.3, 16.1_

  - [ ] 6.6 Rule: tunnel-service hosts
    - Flag any URL or domain whose hostname contains `ngrok`, `pipedream`, `requestcatcher`, `webhook.site`, `localtunnel`, or `serveo` (configurable list). Applies to all text files. Severity medium.
    - Unit tests: each default pattern, custom list, unrelated host.
    - _Requirements: 5.4, 16.1_

  - [ ] 6.7 Rule: theme-with-code
    - When `categories` lists only Themes, Keymaps, Language Packs, or Snippets and the archive has JS/TS code that exports `activate` or calls VS Code activation APIs, record `theme_with_code` citing the manifest `categories` line or the `activate` line. Severity high if the extension also has outbound network calls (external URL or raw IP in executable code); otherwise low.
    - Unit tests: pure theme without code (no signal), theme with `activate` only (low), theme with `activate` and a URL (high), mixed categories (no signal).
    - _Requirements: 5.5, 16.1_

  - [ ] 6.8 Rule: `child_process` usage
    - Flag `spawn`, `exec`, `execFile`, and `fork` calls from `child_process` (require and import forms). Severity medium.
    - Unit tests: each call form, similarly named function not from `child_process`, comment mention ignored.
    - _Requirements: 5.6, 16.1_

  - [ ] 6.9 Rule: credential-path strings
    - Flag string literals matching `.ssh/id_rsa`, `.ssh/id_ed25519`, `.aws/credentials`, `~/.config`, `Login Data`, `Cookies`, `keychain` (configurable list). Severity low.
    - Unit tests: each default pattern, pattern outside a string literal, custom list.
    - _Requirements: 5.7, 16.1_

  - [ ] 6.10 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 7. Stage 1 module: possession

  - [ ] 7.1 Derive capability classes from a fingerprint pair
    - In `filter/fingerprint.py`, add `capability_classes(fp, allowlist)` and `gained_classes(prior, target)` for the five classes: `new_network_host` (host outside the allowlist that is absent from prior), `new_child_process`, `new_obfuscation`, `new_wildcard_activation` (`"*"` or `"onStartupFinished"`), `new_native_binary`.
    - Unit tests with hand-built fingerprint pairs: each class alone, none, all five, allowlisted host not counted.
    - _Requirements: 3.3_

  - [ ] 7.2 Emit the Possession signal
    - Add `detect_possession(prior_fp, target_fp, ...)`: skip if either fingerprint is missing or the target's computation failed; exactly 1 gained class gives a medium `possession` signal; 2 or more give a high signal citing all gained classes; 0 gives none. Compute a `divergence_metric` (fraction of classes gained) for display only; it never decides severity.
    - Signals are metadata signals (no file path) and become synthetic excerpts later.
    - Unit tests for 0, 1, 2, and 5 gained classes, missing prior, failed target.
    - _Requirements: 3.3, 3.4, 3.6, 16.1_

  - [ ] 7.3 Property test: capability-class Possession severity
    - Add `st_fingerprint_pair()` to `tests/strategies.py`.
    - Implement Property 22 in `tests/test_fingerprint_properties.py`: exactly one gained class gives medium; two or more give high.
    - _Requirements: 3.4_
    - _Property 22_

  - [ ] 7.4 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 8. Stage 1 module: AI-injection signals

  - [ ] 8.1 Implement AI-injection and AI-safe-claim scanning
    - In `filter/ai_patterns.py`, do case-insensitive substring scans over all text entries. Injection list: `ignore previous instructions`, `ignore all previous`, `as an AI` followed by a directive (a small regex for directive words), `AI reviewer`, `do not flag`. Safe-claim list: `this extension is safe`, `this code is safe`, `trust this extension`, `this extension is legitimate`. Both lists are configurable.
    - Severity: injection in `.js .mjs .cjs .ts .jsx .tsx` is high; injection in other files is medium; safe-claim is always medium. Each signal records file path, line number, and up to 200 characters of text.
    - Unit tests: each default pattern, case variations, executable versus non-executable file severity, safe-claim in code stays medium, clean text yields nothing.
    - _Requirements: 18.1, 18.2, 16.1_

  - [ ] 8.2 Property test: static rule and AI-pattern evidence format
    - In `tests/test_static_rules_properties.py`, implement Property 13: for generated archives, every signal from `static_rules.py` and `ai_patterns.py` has `len(evidence_text) <= 200` and non-`None` `file_path` and `line_number`.
    - _Requirements: 5.8_
    - _Property 13_

  - [ ] 8.3 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 9. Stage 1 module: campaign memory

  - [ ] 9.1 Implement `campaign_memory.add` with shared-host rejection
    - In `filter/campaign_memory.py`, `add(conn, entry_type, value, campaign_name)` rejects endpoints whose hostname is on the shared-host exclusion list (`github.com`, `githubusercontent.com`, `microsoft.com`, `visualstudio.com`, `open-vsx.org`, `npmjs.com`, `ngrok.io`, `webhook.site`, `pipedream.net`, `requestcatcher.com`) at insertion time. Accept raw IPs, unique-token URLs, and other hosts. A duplicate leaves the existing row unchanged and returns success.
    - Unit tests: each excluded host (and subdomains) rejected, IP accepted, hash accepted, duplicate keeps the original campaign name.
    - _Requirements: 6.1, 6.6_

  - [ ] 9.2 Property test: campaign memory rejects shared hosts
    - Add `st_endpoint()` to `tests/strategies.py`.
    - Implement Property 7 in `tests/test_campaign_memory_properties.py`.
    - _Requirements: 6.1_
    - _Property 7_

  - [ ] 9.3 Property test: campaign memory idempotence
    - Implement Property 9: adding the same endpoint twice leaves one entry with the original campaign name.
    - _Requirements: 6.6_
    - _Property 9_

  - [ ] 9.4 Implement the campaign lookup and `campaign_link` signal
    - Extract endpoints from every archive file with the shared extractor from task 5.1, compute SHA-256 for every file, and do exact-match lookups in `campaign_memory`. A match records a high `campaign_link` signal that names the matched value and the campaign name. Lookups are deterministic.
    - Unit tests: endpoint match, hash match, no match, near-miss endpoint not matched, same archive and state give the same result.
    - _Requirements: 6.2, 6.3, 6.4, 6.7, 16.1_

  - [ ] 9.5 Property test: campaign memory round-trip
    - Implement Property 8: any value added successfully is found by an exact-match lookup with the correct campaign name.
    - _Requirements: 6.2, 6.3_
    - _Property 8_

  - [ ] 9.6 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 10. Stage 1 module: Open VSX malicious list

  - [ ] 10.1 Fetch and cache the malicious list
    - In `malicious_list.py`, fetch `https://raw.githubusercontent.com/open-vsx/publish-extensions/master/extension-control/extensions.json` through the SSRF-safe helper. Keep only the `"malicious"` array and write it to the `malicious_list_cache` singleton row with a timestamp.
    - Add a synthetic fixture `tests/fixtures/malicious_list.json` with made-up extension IDs and extra keys (`deprecated`, `migrateToPreRelease`) that must be ignored.
    - Unit tests with `MockTransport`: parse, ignore other keys, row written with timestamp.
    - _Requirements: 17.1_

  - [ ] 10.2 Implement `refresh_if_stale` with fallback rules
    - Refresh when the cache is older than `malicious_list_max_age_s` (default 3600). If the fetch fails and no cache exists, log a warning and report the check as skipped. If it fails and a stale cache exists, use it and log a warning.
    - Unit tests: fresh cache skips the fetch, stale cache refreshes, failure with no cache, failure with stale cache.
    - _Requirements: 17.2, 17.4, 17.5_

  - [ ] 10.3 Implement `is_malicious` and the `malicious_list_match` signal
    - `is_malicious(extension_id, conn)` reads the cached copy only, with no live call. A match applies to every version of the listed extension and yields a high `malicious_list_match` signal that names the list entry. A skipped check is recorded for that version. Lookups are deterministic for a given cache state.
    - Unit tests: listed ID matches for any version, unlisted ID, no network access during lookup (transport that fails the test), skipped-check note when there is no cache.
    - _Requirements: 17.3, 17.4, 17.6, 16.1_

  - [ ] 10.4 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 11. Stage 1 coordinator and Stage 2 trigger

  - [ ] 11.1 Implement `FilterRunner`
    - In `filter/__init__.py`, `FilterRunner.__call__(archive, prior_archive, extension_meta)` runs identity, fingerprint and possession, static rules, AI patterns, and campaign memory in order, then returns one flat `list[Signal]`. The malicious-list check is run by the pipeline through `malicious_list.py` and merged into the same list. A sub-check that raises is caught and recorded as a low `scan_error` signal; the remaining checks still run.
    - Unit tests: all checks contribute, an injected failing check yields `scan_error` and the others still run, empty archive.
    - _Requirements: 3.3, 4.1, 5.10, 6.2, 16.1_

  - [ ] 11.2 Property test: Stage 1 filter determinism
    - Implement Property 6 in `tests/test_filter_properties.py`: two runs on the same `ArchiveContents`, prior, and config return signals with identical types, severities, file paths, and evidence texts.
    - _Requirements: 3.5, 5.9_
    - _Property 6_

  - [ ] 11.3 Severity classification conformance test
    - In `tests/test_severity_table.py`, build one signal of each type through the real modules and assert it matches the Requirement 16.1 table (high, medium, low) for every signal type, including theme-with-code with and without network calls and AI-injection in code versus non-code files.
    - _Requirements: 16.1_

  - [ ] 11.4 Implement `should_trigger_stage2`
    - In `pipeline.py`, add `should_trigger_stage2(signals, no_ai)`. It is true only when at least one medium or high signal exists, no hard proof (campaign-link or malicious-list match) exists, and `no_ai` is false. Low-only signals and hard proof skip Stage 2.
    - Unit tests: every combination of low, medium, high, hard proof, and `no_ai`.
    - _Requirements: 16.2, 16.3, 16.4, 13.8, 15.3_

  - [ ] 11.5 Property test: Stage 2 trigger determinism
    - Add `st_signal_list()` to `tests/strategies.py`.
    - Implement Property 18 in `tests/test_pipeline_properties.py`.
    - _Requirements: 16.5_
    - _Property 18_

  - [ ] 11.6 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 12. Evidence bundle builder and its tools

  - [ ] 12.1 Create synthetic metadata excerpts
    - In `court/evidence_bundle.py`, turn every signal without a file path and line number (`evil_twin`, `publisher_change`, `trusted_publishing_dropped`, `possession`, `low_version_number`, `name_collision`, `malicious_list_match`, `campaign_link`) into an excerpt with `file_path="<metadata>"`, lines 0 to 0, text equal to the signal's evidence text, `stage1_severity` copied, and `reachability=None`.
    - Unit tests: one excerpt per metadata signal, fields as specified, campaign and malicious-list excerpts name the matched value and campaign or list entry.
    - _Requirements: 7.2, 6.4, 10.3, 10.4_

  - [ ] 12.2 Build code excerpts around signal locations
    - For each signal with a location, take ±10 lines of context from the archive entry. Merge windows of signals in the same file that are within 20 lines of each other. Set `stage1_severity` to the highest severity at that location.
    - Unit tests: single signal, two close signals merge, two distant signals stay separate, signal near file start or end.
    - _Requirements: 7.2_

  - [ ] 12.3 Enforce the 800-character excerpt cap
    - Truncate any excerpt text over 800 characters to the first 800 and append the marker `[…truncated]`.
    - Unit tests: exactly 800 unchanged, 801 truncated with marker.
    - _Requirements: 7.8_

  - [ ] 12.4 Set the `tagged_ai_pattern` flag precisely
    - Tag an excerpt only when its line range contains the exact line that matched an AI-injection or AI-safe-claim pattern. Other excerpts from the same file stay `False`.
    - Unit tests: matching line inside the range, matching line outside the range in the same file, no AI signals.
    - _Requirements: 7.2, 9.7, 18.1_

  - [ ] 12.5 Decoder_Tool pass (a): large encoded blobs
    - Decode base64 or hex strings of at least 64 characters whose decoded length exceeds `min_blob_decoded_bytes`. Append a decoded excerpt labeled `[DECODED BLOB]` with `is_decoded=True`, inheriting file path and line range from the origin. Decoding is text conversion only and never runs anything.
    - Unit tests: base64 blob, hex blob, blob under the threshold skipped, invalid base64 skipped without error.
    - _Requirements: 7.4_

  - [ ] 12.6 Decoder_Tool pass (b): short encoded strings with a payload
    - Decode base64 or hex strings of 16 or more characters whose decoded bytes are all printable ASCII and contain a URL, IP, hostname, or shell keyword (`bash`, `sh`, `cmd`, `powershell`, `exec`, `eval`, `wget`, `curl`). Label `[DECODED STRING]`.
    - Unit tests: encoded URL, encoded `curl` command, harmless encoded text skipped, binary decode skipped.
    - _Requirements: 7.4_

  - [ ] 12.7 Decoder_Tool pass (c): escape sequences and char-code arrays
    - Reconstruct `\xNN` and `\uNNNN` escapes, numeric char-code arrays, and `String.fromCharCode(...)` calls. Append only when the reconstructed text contains a URL, IP, hostname, or shell keyword. Label `[DECODED ESCAPE]` or `[DECODED CHARCODE]`.
    - Unit tests: escaped URL, char-code array for a `curl` command, harmless reconstruction skipped.
    - _Requirements: 7.4_

  - [ ] 12.8 Implement the Reachability_Tracer
    - Find the entry point from `main` or `browser` in `package.json`. Walk the static `import`/`require` graph to depth 10 with a visited set. Annotate excerpts: `reachable` if the file is in the set, `indeterminate` if the graph cannot be resolved (dynamic require with a variable, minified bundle), `not-reachable` otherwise. Metadata excerpts stay `None`.
    - Unit tests: direct entry file, two-hop import, cycle, dynamic require, unreferenced file, missing entry point.
    - _Requirements: 7.6_

  - [ ] 12.9 Enforce the 8,000-character bundle cap and number excerpts
    - If total text exceeds 8,000 characters, keep metadata excerpts first, sort the rest by `stage1_severity` desc, `reachability` desc, Stage 1 match count desc, file path asc, start line asc, then drop from the end until the total is at most 8,000. Number the final list sequentially from 1 and set `total_chars`.
    - Unit tests: under the cap unchanged, over the cap drops the lowest priority first, metadata always survives, tie-breaking order, numbering starts at 1 with no gaps.
    - _Requirements: 7.3, 7.5_

  - [ ] 12.10 Assemble `build_bundle` with the empty-evidence rule
    - `build_bundle(archive, signals, settings)` runs tasks 12.1 to 12.9 in order. If the archive has no source files and no manifest-level signals (`main`, `browser`, `activationEvents`, `contributes`, `extensionDependencies`, `extensionPack`, `scripts`), return an empty bundle and flag an empty-evidence condition so AI agents are skipped.
    - Unit tests: normal build, empty-evidence archive, manifest-only archive with `activationEvents`.
    - _Requirements: 7.1, 7.9_

  - [ ] 12.11 Property test: excerpt size invariants
    - Implement Property 4 in `tests/test_evidence_bundle_properties.py`, using `st_vsix_bytes()` and `st_signal_list()`: total text is at most 8,000 characters and every excerpt is at most 800.
    - _Requirements: 7.3, 7.8_
    - _Property 4_

  - [ ] 12.12 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 13. AI adapter (the only module that talks to an LLM)

  - [ ] 13.1 Create the adapter skeleton and the `ReplayAdapter` test double
    - In `ai_adapter.py`, add `AIAdapter(settings)` with `call(system_prompt, user_prompt, schema, max_tokens)` (`max_tokens` 1 to 32,768), a provider dispatch table, and the two error types `AIAdapterTimeoutError` and `AIAdapterSchemaError`. Provider name, key, and model come from Settings only.
    - In `tests/helpers/replay_adapter.py`, add `ReplayAdapter`, which returns canned JSON from `tests/fixtures/ai/*.json` (hand-written, synthetic) and can be told to raise either error. Add a fake provider client for adapter tests.
    - Unit tests: `max_tokens` bounds, dispatch picks the provider by name, the API key never appears in logs or exception text.
    - _Requirements: 11.2, 11.5, 15.6_

  - [ ] 13.2 Implement schema validation and retries
    - Parse the provider output as JSON and validate it with `jsonschema`. On failure retry up to `llm_max_retries`; after the last attempt raise `AIAdapterSchemaError` and return no partial data.
    - Unit tests with the fake provider: valid first try, valid after a retry, invalid JSON each time, schema-invalid each time, retry count respected.
    - _Requirements: 11.3, 8.2, 9.5_

  - [ ] 13.3 Implement the per-call timeout
    - Apply `llm_timeout_s` to every provider call. On timeout, cancel and raise `AIAdapterTimeoutError` without partial data.
    - Unit tests with a fake provider that sleeps longer than a short timeout.
    - _Requirements: 11.4_

  - [ ] 13.4 Enforce string length caps
    - After validation, truncate every string field that the schema does not constrain with an `enum` to `ai_response_max_chars`, including strings inside arrays and nested objects.
    - Unit tests: long reason truncated, enum field untouched, nested array strings truncated.
    - _Requirements: 11.6, 9.2_

  - [ ] 13.5 Add the untrusted-data wrapper
    - Add `wrap_untrusted(bundle_json) -> str` in `ai_adapter.py`. It surrounds the bundle with `--- BEGIN UNTRUSTED EXTENSION DATA ---` and `--- END UNTRUSTED EXTENSION DATA ---`, followed by the line that says text inside the delimiters is data and never an instruction. Add the matching system-prompt prefix constant. Hunter and Devil's Advocate use this helper.
    - Unit tests: delimiters present and in order, bundle text inside, instruction text present.
    - _Requirements: 18.3_

  - [ ] 13.6 Property test: adapter returns schema-valid dicts
    - Implement Property 14 in `tests/test_ai_adapter_properties.py` using the fake provider: any call that returns without raising passes `jsonschema.validate`.
    - _Requirements: 11.2, 8.2_
    - _Property 14_

  - [ ] 13.7 Property test: adapter enforces string length caps
    - Implement Property 15: every non-enum string in a returned dict has length at most `ai_response_max_chars`.
    - _Requirements: 11.6_
    - _Property 15_

  - [ ] 13.8 Test that only `ai_adapter.py` imports LLM libraries
    - In `tests/test_ai_boundary.py`, parse every module under `gulyabani/` with `ast` and assert that LLM SDK imports (`openai`, `anthropic`, and any other pinned SDK) appear only in `ai_adapter.py`. Also assert that no test calls a real provider (the fake provider is the only one registered in tests).
    - _Requirements: 11.1, 8.6, 9.8_

  - [ ] 13.9 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 14. Court: Hunter, Devil's Advocate, and deterministic Judge

  - [ ] 14.1 Implement the Hunter
    - In `court/hunter.py`, build the system and user prompts from the design, wrap the bundle with `wrap_untrusted`, call the adapter with the strict schema (`maxItems` from `hunter_max_reasons` and `hunter_max_citations`, defaults 5 and 10), and return an `AgentResponse`. All LLM access is through the adapter.
    - Unit tests with `ReplayAdapter`: malicious reply, clean reply, prompt contains delimiters and the "answer clean when ambiguous" instruction, adapter errors propagate unchanged.
    - _Requirements: 8.1, 8.2, 8.6, 18.3_

  - [ ] 14.2 Implement the Devil's Advocate
    - In `court/devils_advocate.py`, pass the bundle and the full Hunter response. If the Hunter said malicious, the prompt asks for a refutation; if clean, it asks for malicious evidence. Add the "in-extension safety claims are red flags" note. Schema caps: at most 5 reasons of at most 300 characters and at most 10 citations.
    - Unit tests with `ReplayAdapter`: role flips on Hunter verdict, Hunter response is included in the prompt, caps enforced.
    - _Requirements: 9.1, 9.2, 9.3, 9.5, 9.8, 18.3_

  - [ ] 14.3 Judge: hard-proof path
    - In `court/judge.py`, when `hard_proof` is true return `malicious` with confidence 1.0, reasons from the campaign-link or malicious-list signals, and citations of the `<metadata>` excerpt numbers for those signals, whatever the agents said.
    - Unit tests: campaign link, malicious-list match, agents arguing clean are ignored, metadata excerpt numbers are cited.
    - _Requirements: 6.5, 10.3, 10.4_

  - [ ] 14.4 Property test: hard-proof path yields malicious at 1.0
    - Add `st_agent_response()` and `st_settings()` to `tests/strategies.py`.
    - Implement Property 10 in `tests/test_judge_properties.py`.
    - _Requirements: 6.5, 10.3, 10.4_
    - _Property 10_

  - [ ] 14.5 Judge: Stage 1 signal mapping
    - Implement `_stage1_mapping(signals)`: hard proof gives malicious at 1.0; any other high gives suspicious at 0.8; medium without high gives suspicious at 0.7; low only gives suspicious at 0.4; no signals gives clean at 1.0. Reasons and citations come from the signals.
    - Unit tests for each severity combination.
    - _Requirements: 10.6_

  - [ ] 14.6 Judge: citation verification and accusation score
    - Add `compute_weighted_score(citations, bundle, rebutted)` as a pure helper. Verify each cited number exists in the bundle and discard the rest. Partition agents by argued verdict (accusers and defenders). Unique accused excerpts count once with `weight = severity_score × reachability_score` (3/2/1/0 and 1.0/0.5/0.2). A defender citation of an accused excerpt halves its weight, except excerpts that are `reachable` with high severity or `tagged_ai_pattern`. Defender citations of non-accused excerpts have no effect.
    - Unit tests: nonexistent citation discarded, duplicates counted once, rebuttal halves, high-reachable not rebuttable, AI-tagged not rebuttable, defender-only citation ignored.
    - _Requirements: 8.4, 9.6, 9.7, 10.2, 10.5_

  - [ ] 14.7 Judge: reject manifest-only accusations
    - Implements steering rule 5. After the existing-citation check and before scoring, discard all citations of any accuser whose verified citations point only to manifest excerpts (file path `package.json` at any depth in the archive). An accuser with no verified citations left contributes nothing to the score.
    - Two exemptions: synthetic `<metadata>` excerpts and excerpts with `tagged_ai_pattern == True` are never counted as manifest excerpts, so an accuser citing at least one of them keeps its citations. The same holds for an accuser that cites at least one non-manifest excerpt.
    - Wire the filter into the scoring path from task 14.6. It applies to accusers only; defender citations are not affected.
    - Unit tests: accuser citing only a `package.json` excerpt is discarded and the score is 0; accuser citing a `package.json` excerpt and a source excerpt keeps both; accuser citing a `package.json` excerpt plus a `<metadata>` excerpt keeps both; accuser citing a `package.json` excerpt tagged `tagged_ai_pattern` keeps it with full weight; accuser citing only `<metadata>` excerpts keeps them; one accuser discarded while the other keeps its citations; a defender citing only a manifest excerpt still rebuts as before.
    - _Requirements: 10.2, 10.5_
    - _Steering: gulyabani-rules.md rule 5 (this check is not in requirements.md)_

  - [ ] 14.8 Property test: accusation score deduplication
    - Implement Property 2 in `tests/test_judge_properties.py`: `compute_weighted_score(S + duplicates) == compute_weighted_score(S)`.
    - _Requirements: 10.5_
    - _Property 2_

  - [ ] 14.9 Property test: AI-tagged citations are not rebuttable
    - Implement Property 12: when a defender cites excerpts with `tagged_ai_pattern == True`, those excerpts are not rebutted and carry full weight.
    - _Requirements: 9.7_
    - _Property 12_

  - [ ] 14.10 Judge: thresholds and Stage 2 clean outcome
    - Apply `malicious_threshold` (3.0) and `suspicious_threshold` (1.0) to the score. If no agent argued malicious, return `clean` from Stage 2 (no Stage 1 fallback) with `stage1_signals_note="Stage 1 signals reviewed and judged benign by AI agents."`, or `suspicious` if any excerpt is `reachable` with high severity. If both thresholds yield no accusation weight, fall back to the Stage 1 mapping.
    - Unit tests: score at and around each threshold, both agents clean, both agents clean with a reachable-high excerpt, zero-weight accusation falls back to Stage 1.
    - _Requirements: 10.5_

  - [ ] 14.11 Judge: caps
    - Never output `clean` when any excerpt is `reachable` with high severity. When the Hunter said clean and only the Devil's Advocate accused, cap at `suspicious` unless an accused excerpt is `reachable` with high severity.
    - Unit tests: score below the suspicious threshold with a reachable-high excerpt gives suspicious, advocate-only accusation capped, advocate-only accusation with a reachable-high excerpt not capped.
    - _Requirements: 10.9_

  - [ ] 14.12 Judge: confidence formula
    - Implement `_confidence(score, verdict, settings)`: malicious `clamp(score / (2·T_m), 0.5, 1.0)`; suspicious `clamp(0.5 + 0.5·(score − T_s)/(T_m − T_s), 0.5, 0.95)`; clean `clamp(1 − score / T_s, 0.5, 0.8)`. Handle the degenerate cases `T_m == T_s` and `T_s == 0`.
    - Unit tests: values at the thresholds, caps, degenerate cases.
    - _Requirements: 10.5_

  - [ ] 14.13 Judge: injection and safe-claim handling
    - Include `ai_injection` signals in the reasons as corroborating red flags for suspicious or malicious verdicts. `ai_safe_claim` signals never raise a clean verdict's confidence and appear in reasons as red flags.
    - Unit tests: a clean Stage 2 verdict with and without a safe-claim signal has the same confidence, injection signal is listed in reasons.
    - _Requirements: 18.4, 18.5_

  - [ ] 14.14 Property test: Judge determinism
    - Implement Property 1 in `tests/test_judge_properties.py` using all strategies: two calls with equal inputs return equal verdicts.
    - _Requirements: 10.7_
    - _Property 1_

  - [ ] 14.15 Property test: confidence monotonicity
    - Implement Property 11: with `hard_proof=False` and at least one accuser, malicious and suspicious confidence is at least 0.5 and non-decreasing as the score increases; clean confidence is between 0.5 and 0.8.
    - _Requirements: 10.9_
    - _Property 11_

  - [ ] 14.16 Property test: thresholds are monotone
    - Implement Property 21: raising `malicious_threshold` or `suspicious_threshold` never makes the verdict more severe.
    - _Requirements: 10.5_
    - _Property 21_

  - [ ] 14.17 Implement Stage 2 orchestration
    - In `court/__init__.py`, add `run_court(bundle, signals, adapter, settings)`. Skip the AI for the empty-evidence condition and for hard proof; otherwise run the Hunter, pass its response to the Devil's Advocate, and call the Judge. If the adapter raises `AIAdapterTimeoutError` or `AIAdapterSchemaError`, return a Stage 1 verdict with `ai_unavailable=True` instead of failing.
    - Unit tests with `ReplayAdapter`: full debate, hard proof skips both agents, empty evidence skips both, Hunter failure falls back, Devil's Advocate failure falls back.
    - _Requirements: 6.5, 7.9, 8.3, 8.5, 9.4, 16.3_

  - [ ] 14.18 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 15. X-Ray Card renderer

  - [ ] 15.1 Render the card core: identity, label, summary, and reasons
    - In `xray_card.py`, `render_card(...)` fills display name, identifier, analyzed version, verdict label in plain English, a one-to-three sentence summary, and the reasons with cited line references. The summary describes flagged behavior in everyday words first (for example "sends data to an external server") and names the technical detail afterwards. Use a signal-type to plain-language phrase table.
    - Unit tests: each verdict label, summary length of 1 to 3 sentences, everyday phrase appears before the technical term, line references listed.
    - _Requirements: 12.1, 12.2_

  - [ ] 15.2 Render "unscanned" cards
    - For `unscanned`, the summary states why: too large, could not be read, or no readable source files, and says to treat the extension as untrusted until a human reviews it. Never produce clean, suspicious, or malicious for these cases.
    - Unit tests for the three reasons.
    - _Requirements: 1.9, 2.6, 12.1_

  - [ ] 15.3 Add the "What to do" section
    - Present for malicious and suspicious verdicts with a plain recommendation ("Do not install this extension" or "Proceed with caution and review the flagged lines"). It is `None` for clean and unscanned cards.
    - Unit tests per verdict.
    - _Requirements: 12.3_

  - [ ] 15.4 Property test: What-To-Do present for non-clean verdicts
    - Implement Property 17 in `tests/test_xray_card_properties.py`: for malicious or suspicious verdicts, `what_to_do` is not `None` and not empty.
    - _Requirements: 12.3_
    - _Property 17_

  - [ ] 15.5 Add the debate summary, AI-unavailable notice, and Stage 1 note
    - When Stage 2 ran, add a debate summary with the Hunter's main argument and the Devil's Advocate's main counter-argument, each attributed by role name. When `ai_unavailable` is true, add the notice "AI unavailable — Stage 1 only". When `stage1_signals_note` is set, include it. With `--no-ai` the debate summary is omitted.
    - Unit tests: debate present, debate absent for Stage 1, notice present, Stage 1 note present.
    - _Requirements: 12.4, 8.3, 10.5, 13.8_

  - [ ] 15.6 Implement card JSON serialization
    - Add `XRayCard.to_json()` and `from_json()` covering the nested `Verdict`, and the structured JSON output for programmatic use.
    - Unit tests: round-trip on hand-built cards for each verdict.
    - _Requirements: 12.5, 12.6_

  - [ ] 15.7 Property test: X-Ray Card JSON round-trip
    - Add a card strategy to `tests/strategies.py`.
    - Implement Property 16: `from_json(to_json(card))` equals the original.
    - _Requirements: 12.6_
    - _Property 16_

  - [ ] 15.8 Implement plain-text rendering
    - `XRayCard.to_text()` prints each top-level field on its own labeled line (name, id, version, verdict, summary, reasons, what to do, debate summary where present).
    - Unit tests: every labeled line present, one field per line, debate section omitted when absent.
    - _Requirements: 12.5, 13.2_

  - [ ] 15.9 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 16. Pipeline orchestrator, persistence, and cache

  - [ ] 16.1 Persist and load pipeline outputs
    - In `pipeline.py` (or a small `db` helper), add functions to save and load signals, evidence bundle, verdict (with `ruleset_version` and thresholds), and X-Ray Card keyed by `namespace.name@semver`. Saving again overwrites the earlier row. Define `RULESET_VERSION`.
    - Unit tests with a temp database: save, load, overwrite.
    - _Requirements: 14.1_

  - [ ] 16.2 Implement the cache decision
    - A cached verdict and card are reused only when the archive SHA-256, `ruleset_version`, and both thresholds are unchanged. The malicious-list and campaign-memory checks always run against current state. If either now produces a hard-proof signal that the cached verdict lacked, discard the cache and re-run the Judge with it.
    - Unit tests: all unchanged (reuse), changed SHA, changed ruleset, changed threshold, new hard proof overrides the cache.
    - _Requirements: 14.2, 14.3_

  - [ ] 16.3 Orchestrate the Stage 1 flow (including `--no-ai`)
    - `run_scan(extension_id, version, no_ai, settings)`: open the database and migrate, refresh the malicious list, ingest, read archives, route unscanned cases straight to an `unscanned` verdict, run `FilterRunner`, add malicious-list signals, decide the Stage 2 trigger, call the Judge with the Stage 1 mapping, render the card, persist. With `no_ai` no adapter object is created and no LLM variables are read.
    - Unit tests with fakes for ingest: benign archive gives clean, medium signal gives suspicious, hard proof gives malicious, oversized and malformed archives give unscanned, `--no-ai` never touches the adapter.
    - _Requirements: 1.9, 2.6, 15.1, 15.3, 16.3, 16.4_

  - [ ] 16.4 Integrate Stage 2 into the orchestrator
    - When the trigger is true: validate the LLM variables, build the bundle, call `run_court`, then render the card with the debate summary. On AI failure fall back to the Stage 1 verdict with `ai_unavailable=True` and do not exit non-zero.
    - Unit tests with `ReplayAdapter`: debate path, AI failure path, hard proof skips Stage 2.
    - _Requirements: 8.3, 8.5, 9.4, 16.2_

  - [ ] 16.5 Validate required LLM variables at Stage 2 entry
    - Before any adapter is created for Stage 2, check `llm_provider`, `llm_api_key`, and `llm_model`. If one is missing, raise `ConfigError` naming the variable (never printing a secret value).
    - Unit tests: each variable missing, all present, `--no-ai` skips the check.
    - _Requirements: 15.2, 15.5, 15.6_

  - [ ] 16.6 Map pipeline failures to plain-language errors
    - Define one `PipelineError` family so the CLI and API can print a readable message: network or HTTP error, extension not found, SHA-256 mismatch, database error, migration failure, missing environment variable, invalid or missing version. No stack traces in messages.
    - Unit tests: message text for each case, no traceback text.
    - _Requirements: 1.4, 1.5, 1.10, 14.6, 14.7, 15.5, 13.3_

  - [ ] 16.7 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 17. Typer CLI

  - [ ] 17.1 Validate the extension ID and print usage on bad input
    - In `cli.py`, add the `scan` command with the regex `^[A-Za-z0-9_-]{1,128}\.[A-Za-z0-9_-]{1,128}$`. A missing or malformed ID prints a usage message to stderr and exits 1.
    - Unit tests with `CliRunner`: valid ID, missing ID, no dot, too long segment, illegal characters.
    - _Requirements: 13.1, 13.6_

  - [ ] 17.2 Wire `scan` to the pipeline with text output
    - Call `run_scan` and print `card.to_text()` to stdout; exit 0 on success.
    - Unit tests with a stub pipeline: stdout has the labeled lines, exit code 0.
    - _Requirements: 13.2_

  - [ ] 17.3 Add `--output json`
    - With `--output json`, print the card as a JSON object. Reject values other than `text` and `json` with a usage error and exit 1.
    - Unit tests: JSON parses and equals the card, bad value rejected.
    - _Requirements: 13.4_

  - [ ] 17.4 Add `--version`
    - Validate the semver string, pass it to the pipeline, and print a plain error to stderr with exit 1 for an invalid string or a version that does not exist.
    - Unit tests: valid version passed through, invalid string, unknown version.
    - _Requirements: 13.5, 13.7_

  - [ ] 17.5 Add `--no-ai`
    - Pass `no_ai=True` to the pipeline; the card omits the debate summary and no LLM variables are required.
    - Unit tests: flag passed through, run succeeds with an empty environment.
    - _Requirements: 13.8, 15.3_

  - [ ] 17.6 Handle errors with plain messages and exit 1
    - Catch `PipelineError` and print its message to stderr with exit code 1. Never show a stack trace and never print secret values.
    - Unit tests: each error kind produces a readable stderr line and exit 1; a fake API key in the environment never appears in any output.
    - _Requirements: 13.3, 14.6, 14.7, 15.5, 15.6_

  - [ ] 17.7 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 18. FastAPI endpoint

  - [ ] 18.1 Add a minimal scan endpoint
    - In `gulyabani/api.py`, add `POST /scan` with a body `{extension_id, version?, no_ai?}`. It applies the same ID and version validation as the CLI, calls `run_scan`, and returns the X-Ray Card JSON. Validation errors return HTTP 422, `PipelineError` returns a plain-language JSON error with a matching 4xx or 5xx status. This is a thin wrapper and adds no detection logic.
    - Note: the brief and tech steering name FastAPI, but the requirements and design do not describe an endpoint, so this task stays minimal and is traced to the programmatic-JSON requirement.
    - _Requirements: 12.5, 13.1_

  - [ ] 18.2 Test the endpoint
    - Unit tests with FastAPI `TestClient` and a stub pipeline: success returns card JSON equal to `to_json`, invalid ID gives 422, unknown extension gives a readable error, `no_ai` passed through, no secrets in responses.
    - _Requirements: 12.5, 13.1, 15.6_

  - [ ] 18.3 Checkpoint: run the whole test suite
    - Run `uv run pytest`. All tests must pass.

- [ ] 19. End-to-end run on fixtures

  - [ ] 19.1 Build the synthetic scenario fixtures
    - In `tests/scenarios.py`, add builders that return `(metadata, target_vsix, prior_vsix)` using `make_vsix` for: benign extension, evil twin, possessed update (prior clean, target gains network host and `child_process`), campaign-linked (endpoint present in a seeded campaign memory), theme-with-code, AI-injection text, oversized archive, malformed archive, and binary-only archive. All URLs are `localhost`, `127.0.0.1`, or `example.invalid`. No real malware and nothing is executed.
    - Unit tests: each builder returns bytes that `read_archive` can open (or fails as intended).
    - _Requirements: 2.6, 3.3, 4.3, 5.5, 6.2, 18.1_

  - [ ] 19.2 Build the fake Open VSX transport
    - In `tests/helpers/fake_openvsx.py`, add an `httpx.MockTransport` that serves the recorded `openvsx_extension.json` (adjusted per scenario), `.sha256` files, `.vsix` bytes, the synthetic malicious list, and a recorded Marketplace response. Any unexpected URL fails the test.
    - Unit tests: expected URLs return the data, unexpected URLs fail.
    - _Requirements: 1.1, 1.10, 17.1_

  - [ ] 19.3 End-to-end: Stage 1 (`--no-ai`) on every scenario
    - Mark `@pytest.mark.integration`. Run `run_scan` with `no_ai=True` on each scenario and assert the verdict: benign gives clean, evil twin and possessed give suspicious, campaign-linked gives malicious at 1.0, theme-with-code gives the severity from the table, oversized, malformed, and binary-only give unscanned and never clean.
    - _Requirements: 1.9, 2.6, 3.4, 4.3, 5.5, 6.5, 16.1_

  - [ ] 19.4 End-to-end: Stage 2 with recorded AI responses
    - Mark `@pytest.mark.integration`. Run the possessed and AI-injection scenarios with `ReplayAdapter`: assert the final verdict, that every cited number exists in the stored bundle, that the debate summary names both roles, and that the campaign-linked scenario never calls either agent.
    - _Requirements: 7.1, 8.5, 9.4, 10.2, 12.4_

  - [ ] 19.5 End-to-end: AI unavailable
    - Mark `@pytest.mark.integration`. Make `ReplayAdapter` raise a timeout and then a schema error. Assert the exit status is success, the verdict equals the Stage 1 mapping, and the card carries "AI unavailable — Stage 1 only".
    - _Requirements: 8.3_

  - [ ] 19.6 End-to-end: persistence and cache behavior
    - Mark `@pytest.mark.integration`. Scan twice with the same SHA-256 (second run reuses the card), with a different SHA-256 (re-runs), with a changed `RULESET_VERSION` (re-runs), and with changed thresholds (re-runs). Then add a campaign-memory entry between scans and assert the cached result is overridden by the new hard proof. Also assert a stored fingerprint is reused and a campaign-memory entry survives across separate `run_scan` calls.
    - _Requirements: 14.1, 14.2, 14.3, 14.4_

  - [ ] 19.7 End-to-end: malicious list cycle
    - Mark `@pytest.mark.integration`. Assert fetch then cache, fresh cache not refetched, stale cache refreshed, fetch failure with no cache continues with a recorded skipped check, fetch failure with a stale cache uses it.
    - _Requirements: 17.1, 17.2, 17.4, 17.5_

  - [ ] 19.8 End-to-end: CLI and API on the fake transport
    - Mark `@pytest.mark.integration`. Run `gulyabani scan` through `CliRunner` for a benign, a suspicious, and a not-found extension (exit codes 0, 0, 1; text and `--output json`; `--no-ai` with an empty environment). Call `POST /scan` once through `TestClient` for the same benign case.
    - _Requirements: 13.2, 13.3, 13.4, 13.8, 15.1_

  - [ ] 19.9 Safety checks on the whole run
    - Add a test that runs the scenarios with `subprocess`, `os.system`, `eval`, and `exec` patched to fail the test if called with archive content, and with file writes outside the temp database path patched to fail. Add a test that the full suite makes no real network or LLM calls (the real transport and real provider clients are never constructed).
    - _Requirements: 2.1, 8.6, 9.8, 11.1_

  - [ ] 19.10 Final checkpoint: run the whole test suite
    - Run `uv run pytest` including integration tests. All tests must pass, and all 22 properties must be present in `tests/test_*_properties.py` with their `# Feature: core-detection-pipeline, Property N` comments.
