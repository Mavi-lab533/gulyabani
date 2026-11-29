# Implementation Plan

## Overview

Tests first (no code change), then the archive_reader fix, then the SECRET_WORDS fix, then docs, then a full-suite run.

## Task Dependency Graph

```json
{
  "waves": [
    { "wave": 1, "tasks": ["1"] },
    { "wave": 2, "tasks": ["2"] },
    { "wave": 3, "tasks": ["3"] },
    { "wave": 4, "tasks": ["4"] },
    { "wave": 5, "tasks": ["5"] },
    { "wave": 6, "tasks": ["6"] },
    { "wave": 7, "tasks": ["7"] }
  ]
}
```

## Tasks

Rules for every task below:
- Tests use synthetic, harmless data only. No real network, no live AI, no new packages.
- Run one file with `uv run pytest -q tests/<file>.py`. Run the whole suite with `uv run pytest -q --no-header -p no:cacheprovider`.
- No existing assertion is loosened. If an existing assertion has to change on purpose, the task names the test and the reason.
- The only allowed `xfail` is `@pytest.mark.xfail(strict=True, reason="<id>: claim not yet fixed")` on a reproduced bug. Each such mark is removed in the same task that fixes the bug.
- `measurements/manifest.json` is never edited. No stored migration is edited.
- Property tests carry `# Feature: core-detection-pipeline, Property N` and `@settings(max_examples=100, ...)`.

- [x] 1. Write bug condition exploration tests (no code change)
  - **Property 1: Bug Condition** - Unknown-name files are read or labelled accurately
  - **CRITICAL**: These tests MUST FAIL on unfixed code. Failure confirms the bugs exist.
  - **DO NOT fix the code or weaken the tests when they fail.**
  - **GOAL**: Surface counterexamples for both defects before touching `gulyabani/archive_reader.py` or `gulyabani/filter/chain_refs.py`.
  - Create `tests/test_text_file_reading.py` (defect 1). Build small in-memory zip archives with `extension/package.json` plus one extra entry and read them with the archive reader.
    - `extension/DCO` with `b"Developer Certificate of Origin\n"` is read as text and `unread_reason` returns `None` (id `TFR-1`; unfixed: `binary`).
    - `extension/.prettierignore` with `b"dist\n"` is read as text (id `TFR-2`).
    - `extension/LICENSE` with `b"caf\xe9"` gives `undecodable` and a `scan_error` signal marked `could_not_be_checked` (id `TFR-3`; unfixed: `binary`, no signal).
    - `extension/notes.dat` over a small test cap gives `too_large` and a `scan_error` signal (id `TFR-4`).
    - Full scan: a harmless script plus `extension/DCO` gives a clean verdict with empty "Files not read" (id `TFR-5`; unfixed: "Could not be checked").
    - **Scoped PBT**: Hypothesis test (Property 1) over file names without a known text, image or native extension and NUL-free UTF-8 text under the cap: always read as text (id `TFR-6`).
  - Create `tests/test_wallet_word_match.py` (defect 2).
    - `SECRET_WORDS` does not match `kind: SyntaxKind.TSPrivateKeyword,` (id `WWM-1`).
    - A file with `TSPrivateKeyword` and a localhost `raw_ip` signal has no `wallet_secret_with_outbound` signal and no wallet keyword in chain references (id `WWM-2`).
    - **Scoped PBT** (Property 2): lines `prefix + marker + suffix` where the suffix starts with a lowercase letter or digit are never matched (id `WWM-3`).
    - Table of lines that must not match: `TSPrivateKeyword`, `PrivateKeyword`, `mnemonics`, `keystores` (id `WWM-4`).
  - Mark each test that fails on unfixed code with `@pytest.mark.xfail(strict=True, reason="<id>: claim not yet fixed")`, using the id above.
  - Run `uv run pytest -q tests/test_text_file_reading.py tests/test_wallet_word_match.py`.
  - **EXPECTED OUTCOME**: Every marked test is an expected failure (xfail), none unexpectedly passes (strict).
  - Document the counterexamples found (for example `unread_reason("extension/DCO", ...)` returns `binary`; `SECRET_WORDS.search("TSPrivateKeyword")` returns a match) in the test docstrings.
  - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 2.1, 2.3, 2.5, 2.6_

- [x] 2. Write preservation property tests (BEFORE implementing the fix)
  - **Property 2: Preservation** - Binary, known-extension, wallet and other entries are unchanged
  - **IMPORTANT**: Follow observation-first methodology. Run each case on the UNFIXED code first, record the real result, then pin it.
  - Create `tests/test_text_file_reading_preservation.py`.
    - **Binary stays unread (explicit request)**: for each of `.exe`, `.dll`, `.node`, `.wasm` (and also `.so`, `.dylib`), an entry such as `extension/lib/x.<ext>` with plain ASCII bytes stays bytes, `unread_reason` is `binary`, the card says "binary file", and it is listed under "Files not read".
    - **NUL stays unread**: `extension/data.bin` with `b"\x00\x01"` stays bytes with reason `binary`. A NUL file with no extension (`extension/blob`) does the same.
    - **Verdict is never clean**: a full scan of a harmless script plus one of these binary or NUL files gives "Could not be checked" (`unscanned`, `could_not_be_checked` in JSON), never clean, and the file is listed under "Files not read" as "binary file". An archive with only such files still says "No readable source files found" (3.4).
    - **Known text extensions**: `extension/a.js` with a NUL byte still decodes as text (3.1). A known text file over the cap or invalid UTF-8 still gives `too_large` or `undecodable` with the same labels and the same `scan_error` signal (3.5).
    - **Images, fonts, packaging files**: still `None` and still out of the unread list; disguised-file checks unchanged (3.2, 3.3).
    - **PBT** (Property 3): arbitrary bytes containing a NUL with a non-text, non-image extension always give `binary`.
  - Add to `tests/test_wallet_word_match.py` (new tests, no xfail, they pass today):
    - Lines that must match and be quoted verbatim: `private key`, `private_key`, `private-key`, `privateKey`, `PRIVATE_KEY`, `walletPrivateKey`, `MY_PRIVATE_KEY`, `seed phrase`, `seed_phrase`, `mnemonic`, `keystore`, `const walletPrivateKey = load();`, `MY_PRIVATE_KEY=abc`.
    - A whole-word marker plus `raw_ip` or `tunnel_service` still raises exactly one high `wallet_secret_with_outbound`. A bare marker, a bare address, or `approve(` alone raises nothing (3.7).
    - EVM address, `eth_sendTransaction`, `setApprovalForAll`, `approve(` are still listed in chain references (3.8).
    - **PBT** (Property 4): lines with a non-letter separator around the marker are always matched.
  - Run both new files on UNFIXED code.
  - **EXPECTED OUTCOME**: All preservation tests PASS (they confirm the baseline to keep).
  - Confirm `uv run pytest -q --no-header -p no:cacheprovider` shows no new failures from existing tests before the fix.
  - _Requirements: 2.2, 2.4, 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 3.9_

- [ ] 3. Fix defect 1 in `gulyabani/archive_reader.py`

  - [x] 3.1 Implement the archive_reader fix
    - Add `NATIVE_BINARY_EXTENSIONS = frozenset({".exe", ".dll", ".node", ".wasm", ".so", ".dylib"})` with a comment that it is the Requirement 2.2 list. Do not edit the sets in `filter/fingerprint.py` or `filter/archive_shape.py`.
    - `_decode`: keep `TEXT_EXTENSIONS` behavior unchanged. For other entries, return the bytes when the extension is in `IMAGE_FONT_EXTENSIONS` or `NATIVE_BINARY_EXTENSIONS`, when `len(data) > max_text_file_bytes`, or when `b"\x00" in data`. Otherwise decode as UTF-8 and fall back to the bytes on `UnicodeDecodeError`.
    - `unread_reason`, first match wins: `entry.is_text` gives `None`; known text extension gives `too_large` or `undecodable` (unchanged); image or font gives `None`; native extension gives `binary`; NUL byte gives `binary`; over the cap gives `too_large`; otherwise `undecodable`.
    - An oversized entry that also contains a NUL byte is labelled `binary` (NUL is checked before size). This is the design's open decision. Keep it unless the maintainer says otherwise, and state it in the docs task.
    - Do not change `static_rules.py`, `sensitive_lines.py` or `_has_unread_entry`. They already use `unread_reason`.
    - Remove the `xfail` marks with ids `TFR-1` to `TFR-6` from `tests/test_text_file_reading.py` in this same step.
    - _Bug_Condition: isBugCondition1(path, data, cap) from design_
    - _Expected_Behavior: expectedBehavior1(result) from design_
    - _Preservation: native extensions and NUL files stay `binary`; known text, image, font and packaging entries unchanged_
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 3.1, 3.2, 3.3, 3.4, 3.5, 3.6_

  - [~] 3.2 Verify the defect 1 exploration tests now pass
    - **Property 1: Expected Behavior** - Unknown-name files are read or labelled accurately
    - **IMPORTANT**: Re-run the SAME tests from task 1 (`tests/test_text_file_reading.py`). Do NOT write new ones.
    - **EXPECTED OUTCOME**: Tests PASS with no xfail marks left (confirms defect 1 is fixed).
    - _Requirements: 2.1, 2.3, 2.4, 2.5_

  - [~] 3.3 Verify archive_reader preservation tests still pass
    - **Property 2: Preservation** - Binary, known-extension and other entries are unchanged
    - **IMPORTANT**: Re-run the SAME tests from task 2 (`tests/test_text_file_reading_preservation.py`). Do NOT write new ones.
    - Also run `tests/test_archive_reader.py`, `tests/test_archive_reader_properties.py`, `tests/test_odd_files.py`, `tests/test_static_rules.py` and `tests/test_sensitive_lines.py`.
    - **EXPECTED OUTCOME**: All PASS. The `.exe`, `.dll`, `.node`, `.wasm` and NUL tests still show `binary` and a non-clean verdict.

- [ ] 4. Fix defect 2 in `gulyabani/filter/chain_refs.py`

  - [x] 4.1 Implement the SECRET_WORDS fix
    - Keep the same marker words and `re.IGNORECASE`. Add a left guard `(?<![A-Za-z0-9])` that also allows a camelCase word start (an uppercase marker start after a lowercase letter or digit). Add a case-sensitive right guard `(?-i:(?![a-z0-9]))` so `walletPrivateKey` and `PrivateKey_value` match while `PrivateKeyword`, `TSPrivateKeyword`, `mnemonics` and `keystores` do not.
    - If one regex cannot satisfy every line in the task 1 and task 2 tables, add a small typed helper `find_secret_words(text)` in `chain_refs.py` and change the two callers (design: lines 62 and 93) by one name each.
    - Do not edit `EVM_ADDRESS`, `OTHER_WALLET_WORDS`, signal thresholds or the quoting code.
    - Remove the `xfail` marks with ids `WWM-1` to `WWM-4` from `tests/test_wallet_word_match.py` in this same step.
    - _Bug_Condition: isBugCondition2(line) from design_
    - _Expected_Behavior: expectedBehavior2(line) from design_
    - _Preservation: whole-word markers, EVM addresses and other chain references unchanged_
    - _Requirements: 2.6, 2.7, 3.7, 3.8, 3.9_

  - [~] 4.2 Verify the defect 2 exploration tests now pass
    - **Property 1: Expected Behavior** - Wallet marker inside a longer word is not matched
    - **IMPORTANT**: Re-run the SAME tests from task 1 (`tests/test_wallet_word_match.py`). Do NOT write new ones.
    - **EXPECTED OUTCOME**: Tests PASS with no xfail marks left.
    - _Requirements: 2.6, 2.7_

  - [~] 4.3 Verify wallet preservation tests still pass
    - **Property 2: Preservation** - Other chain references and wallet signals are unchanged
    - **IMPORTANT**: Re-run the SAME preservation tests from task 2. Do NOT write new ones.
    - Also run `tests/test_chain_refs.py`, `tests/test_static_rules.py`, `tests/test_static_rules_dense.py` and `tests/test_static_rules_properties.py`.
    - **EXPECTED OUTCOME**: All PASS with no loosened assertion.

- [x] 5. Add an integration test for the full scan
  - Create `tests/test_text_file_reading_integration.py` with in-memory archives:
    - A harmless script plus `extension/DCO` and `extension/.prettierignore`: clean (meaning only "nothing found in the parts read"), "Files not read" empty.
    - The same archive plus `extension/blob.dll`: "Could not be checked", `blob.dll` listed as "binary file".
    - The same archive plus an invalid UTF-8 file with an unknown name: "Could not be checked", listed as "could not be decoded", `scan_error` present.
    - A file with `TSPrivateKeyword` and a localhost `raw_ip` signal has no `wallet_secret_with_outbound`. The same file with `walletPrivateKey` raises it.
  - **EXPECTED OUTCOME**: All PASS after tasks 3 and 4.
  - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 3.7_

- [x] 6. Update the docs with exactly what changed
  - Edit `docs/what-it-does-not-cover.md` only. Add a short dated section "Text file reading and wallet word match" (English) that lists exactly these changes and nothing more:
    - Files with no extension, a dotfile name or an unlisted extension are now read as text when they have no NUL byte, are valid UTF-8 and are under the size cap.
    - The native extensions `.exe`, `.dll`, `.node`, `.wasm`, `.so`, `.dylib`, and files with a NUL byte and no known text extension, are still not read and still labelled "binary file". They still block a clean verdict.
    - Oversized unread files are now labelled "too large to read" and files that are not valid UTF-8 are now labelled "could not be decoded", whatever their name. Both now raise the `scan_error` signal.
    - The wallet-secret words now match only as whole words. `TSPrivateKeyword`, `PrivateKeyword`, `mnemonics` and `keystores` no longer match. `walletPrivateKey` and `MY_PRIVATE_KEY` still do.
    - The oversized-file-with-NUL decision (labelled `binary`).
    - Limits that remain: a text file that is not valid UTF-8 (for example another encoding) is still not scanned; a wallet word inside a longer lowercase word is not matched; "clean" still means only that nothing was found in the parts that were read.
  - Fix the two existing lines that now read wrongly ("Binary files, images, fonts, files that are not valid UTF-8 ..." at about line 70, and "Binary files and files that could not be read are not searched" at about line 312) only if their wording is now false, and name each edited line in the final report.
  - Do not edit `measurements/manifest.json`, any README number, or any stored migration. Add no number that is not measured.
  - _Requirements: 3.9_

- [-] 7. Final checkpoint - Run the full suite
  - Run `uv run pytest -q --no-header -p no:cacheprovider`.
  - **EXPECTED OUTCOME**: Whole suite passes. No `xfail` left from this spec. No existing assertion was loosened. Every existing malicious-detection test passes unchanged.
  - Run `git diff --stat -- measurements/manifest.json` and confirm it is empty.
  - Report the pass count printed by pytest as measured. If any test fails, report it with its cause and ask the user.
  - _Requirements: 3.6, 3.9_

## Notes

- Order is fixed by the maintainer. Tasks run one after another.
- No code change happens before task 3.
