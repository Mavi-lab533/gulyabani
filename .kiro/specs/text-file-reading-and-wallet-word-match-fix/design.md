# Text File Reading and Wallet Word Match Fix Bugfix Design

## Overview

A real scan of `redhat.vscode-yaml 2.1.2026112008` (a development sample, not part of the measurement manifest) showed two defects.

1. `gulyabani/archive_reader.py` decodes an entry as text only when its extension is in `TEXT_EXTENSIONS`. Plain text files such as `extension/DCO` and `extension/.prettierignore` stay as bytes, are never scanned, and are listed as "binary file". Because any unread file blocks a clean verdict, a harmless extension ends as "Could not be checked".
2. `SECRET_WORDS` in `gulyabani/filter/chain_refs.py` matches `private[\s_-]?key` inside identifiers such as `TSPrivateKeyword`. The match is quoted as a wallet keyword and can raise a high `wallet_secret_with_outbound` signal.

Fix approach:
- Defect 1: decide "text or not" from the content (NUL byte, UTF-8, size cap) for entries without a known text extension. Native binary extensions stay `binary`. `unread_reason()` gets the matching accurate labels.
- Defect 2: replace the substring pattern with a whole-word pattern. Only `SECRET_WORDS` changes.
- Tests come first and must fail on the current code. No other rule, the Judge, `measurements/manifest.json` or any migration changes. No packages are added.

## Glossary

- **Bug_Condition (C)**: The input that triggers a defect. C1 is an unread-entry classification that is wrong. C2 is a line where a wallet-secret marker is only part of a longer word.
- **Property (P)**: The desired behavior for inputs where C holds.
- **Preservation**: Behavior for inputs where C does not hold. It must stay identical.
- **`_decode(path, data, max_text_file_bytes)`**: In `gulyabani/archive_reader.py`. Returns `str` (read as text) or the original `bytes` (not read).
- **`unread_reason(path, entry, max_text_file_bytes)`**: In `gulyabani/archive_reader.py`. Returns `binary`, `too_large`, `undecodable` or `None` for an entry.
- **`TEXT_EXTENSIONS`**: Extensions always decoded as text (NUL bytes allowed, requirement 3.1).
- **`IMAGE_FONT_EXTENSIONS`**: Images and fonts. Kept as bytes and never listed as unread (requirement 3.2).
- **Native binary extension**: One of `.exe`, `.dll`, `.node`, `.wasm`, `.so`, `.dylib`. These six are listed in a new constant `NATIVE_BINARY_EXTENSIONS` in `archive_reader.py`. The similar sets in `filter/fingerprint.py` and `filter/archive_shape.py` stay as they are.
- **`SECRET_WORDS`**: The compiled pattern in `gulyabani/filter/chain_refs.py` used by the chain references list and by the `wallet_secret_with_outbound` signal.
- **Whole-word match**: The marker is not directly preceded or followed by a letter or digit that continues the same word. Words inside camelCase and snake_case identifiers count as words (`walletPrivateKey`, `MY_PRIVATE_KEY`).

## Bug Details

### Bug Condition

Defect 1 occurs when an entry has no known text extension, is not an image or font, and is not a native binary. Then `_decode` keeps it as bytes without looking at the content, and `unread_reason` returns `binary`. Defect 2 occurs when a wallet-secret marker is followed (or preceded) by more letters of the same word, and `SECRET_WORDS` matches it anyway.

**Formal Specification:**
```
FUNCTION isBugCondition1(path, data, cap)
  INPUT: path of type string, data of type bytes, cap of type integer
  OUTPUT: boolean

  ext := extension_of(path)
  RETURN ext NOT IN TEXT_EXTENSIONS
         AND ext NOT IN IMAGE_FONT_EXTENSIONS
         AND ext NOT IN NATIVE_BINARY_EXTENSIONS
         AND ( (NUL NOT IN data AND len(data) <= cap AND isValidUtf8(data))   // readable text kept as bytes
               OR (NUL NOT IN data AND (len(data) > cap OR NOT isValidUtf8(data))) ) // labelled "binary", should not be
END FUNCTION

FUNCTION isBugCondition2(line)
  INPUT: line of type string
  OUTPUT: boolean

  RETURN SECRET_WORDS_current matches line
         AND NOT (a marker occurs in line as a whole word)
END FUNCTION
```

### Examples

- `extension/DCO` with UTF-8 text: today `bytes`, label `binary`, never scanned. Expected: read as text, not listed as unread.
- `extension/.prettierignore` with UTF-8 text: same as above. `extension_of` returns `""` for a dotfile name.
- `extension/LICENSE` with bytes `b"caf\xe9"` (invalid UTF-8, no NUL): today `binary`. Expected: `undecodable`, plus a `scan_error` signal.
- `extension/notes.dat` with 6 000 000 bytes of ASCII and cap 5 242 880: today `binary`. Expected: `too_large`, plus a `scan_error` signal.
- `extension/data.bin` containing `b"\x00\x01"`: `binary` today and after the fix (preserved).
- `extension/lib/x.node` containing plain ASCII: stays `binary` (native extension, preserved).
- Line `kind: SyntaxKind.TSPrivateKeyword,`: today matched as a wallet keyword. Expected: no match.
- Line `const walletPrivateKey = load();`: matched today and after the fix (preserved).
- Line `MY_PRIVATE_KEY=abc`: matched today and after the fix (preserved).
- Line `PrivateKeyword`: not matched after the fix.
- Edge: `private key` (space), `seed phrase`, `mnemonic`, `keystore` as words: matched, quoted verbatim.

## Expected Behavior

### Preservation Requirements

**Unchanged Behaviors:**
- Entries with a `TEXT_EXTENSIONS` extension decode as before, including with NUL bytes. Over the cap they are `too_large`, invalid UTF-8 are `undecodable`, with the same labels and the same `scan_error` signal (3.1, 3.5).
- Images and fonts stay as bytes, are never listed as unread, and keep their disguised-file checks (3.2).
- `extension.vsixmanifest` and `[Content_Types].xml` stay out of the unread list and the readable-source check (3.3).
- An extension with only unread binary files still reports "No readable source files found" and "Could not be checked" (3.4).
- Every existing malicious-detection test passes without a loosened assertion (3.6).
- Whole-word wallet markers still raise one high `wallet_secret_with_outbound` signal together with `raw_ip` or `tunnel_service`. A bare marker, a bare address or `approve(` alone raises nothing (3.7).
- `EVM_ADDRESS` and `OTHER_WALLET_WORDS` patterns are not edited (3.8).
- The Judge, card wording of other lines, `measurements/manifest.json` and stored migrations are not touched (3.9).

**Scope:**
All inputs outside C1 and C2 are unaffected. This includes entries with known text, image, font or native extensions, entries with NUL bytes and no known text extension, and lines without a wallet-secret marker or with a whole-word marker.

## Hypothesized Root Cause

1. **Extension-only text decision (Defect 1)**: `_decode` returns bytes whenever `is_text_path(path)` is false, so the content is never inspected.
2. **Fallback label (Defect 1)**: `unread_reason` ends with `return "binary"` for every non-text, non-image entry. It has no branch for size or encoding on entries without a text extension.
3. **Substring pattern (Defect 2)**: `SECRET_WORDS` has no word boundaries, so `private[\s_-]?key` matches the middle of `TSPrivateKeyword`.
4. **Case-folding makes camelCase hard (Defect 2)**: The pattern uses `re.IGNORECASE`, so a plain `\b` cannot tell `walletPrivateKey` (should match) from `PrivateKeyword` (should not). The right edge needs to look at the next character's case and kind, not only at word characters.

## Correctness Properties

Property 1: Bug Condition - Unknown-name files are read or labelled accurately

_For any_ archive entry where isBugCondition1 holds, the fixed `_decode` and `unread_reason` SHALL read the entry as text when it has no NUL byte, is valid UTF-8 and is within the size cap (so `unread_reason` returns `None` and the content is scanned), SHALL return `too_large` when it is over the cap, and SHALL return `undecodable` when it is not valid UTF-8, and SHALL NOT return `binary` for any of these. Over-cap and undecodable entries SHALL produce the `scan_error` signal. A read file SHALL NOT block a clean verdict, and an unread file SHALL still block it.

**Validates: Requirements 2.1, 2.3, 2.4, 2.5**

Property 2: Bug Condition - Wallet marker inside a longer word is not matched

_For any_ line where isBugCondition2 holds, the fixed `SECRET_WORDS` SHALL NOT match, so the line is not quoted in chain references and does not raise `wallet_secret_with_outbound`. _For any_ line with a marker as a whole word or whole camelCase/snake_case word, `SECRET_WORDS` SHALL match it and the line SHALL be quoted verbatim.

**Validates: Requirements 2.6, 2.7**

Property 3: Preservation - Binary, known-extension and other entries are unchanged

_For any_ entry where isBugCondition1 does NOT hold, the fixed `_decode` and `unread_reason` SHALL return the same result as the original: native-extension entries and entries with a NUL byte and no known text extension stay bytes and `binary`, known text extensions behave as before, images and fonts return `None`, and packaging files are still left out of the unread list.

**Validates: Requirements 2.2, 3.1, 3.2, 3.3, 3.4, 3.5, 3.6**

Property 4: Preservation - Other chain references and wallet signals are unchanged

_For any_ line where isBugCondition2 does NOT hold, the fixed code SHALL produce the same chain references and the same `wallet_secret_with_outbound` result as the original, including EVM addresses, `eth_sendTransaction`, `setApprovalForAll` and `approve(`.

**Validates: Requirements 3.7, 3.8, 3.9**

## Fix Implementation

### Changes Required

**File**: `gulyabani/archive_reader.py`

**Functions**: `_decode`, `unread_reason`, new constant `NATIVE_BINARY_EXTENSIONS`

**Specific Changes**:
1. **Add the constant**: `NATIVE_BINARY_EXTENSIONS = frozenset({".exe", ".dll", ".node", ".wasm", ".so", ".dylib"})`, with a comment that it is the Req 2.2 list.
2. **`_decode`**: keep `TEXT_EXTENSIONS` behavior unchanged. For an entry that is not a known text extension, return the bytes when its extension is in `IMAGE_FONT_EXTENSIONS` or `NATIVE_BINARY_EXTENSIONS`, when `len(data) > max_text_file_bytes`, or when `b"\x00" in data`. Otherwise try `data.decode("utf-8")` and fall back to the bytes on `UnicodeDecodeError`.
3. **`unread_reason`**, in this order (first match wins):
   - `entry.is_text` → `None`
   - known text extension → `too_large` if over the cap, else `undecodable` (unchanged)
   - image or font extension → `None` (unchanged)
   - native binary extension → `binary`
   - NUL byte in the content → `binary`
   - over the cap → `too_large`
   - otherwise (not valid UTF-8, no NUL) → `undecodable`
4. **Decision for the maintainer**: an oversized entry that also contains a NUL byte is labelled `binary` (NUL is checked before size), because it is binary. If the maintainer prefers `too_large` there, swap steps NUL and size. Requirement 2.2 and 2.3 do not say which wins.
5. **No change to callers**: `static_rules.py` (line 539 to 542) already adds `scan_error` for `undecodable` and `too_large`, so it covers the new cases once `unread_reason` returns them. `sensitive_lines.py` and `_has_unread_entry` already use `unread_reason`.

**File**: `gulyabani/filter/chain_refs.py`

**Symbol**: `SECRET_WORDS`

**Specific Changes**:
1. **Whole-word pattern**: keep the same marker words and `re.IGNORECASE`. Add a left guard `(?<![A-Za-z0-9])` and a right guard that rejects a following lowercase letter or digit that continues the word, while allowing an uppercase letter, `_`, `-`, space or end (the start of a new camelCase or snake_case word). Because `IGNORECASE` would make `[a-z]` match uppercase, the right guard is written as a case-sensitive inline group, `(?-i:(?![a-z0-9]))`, so `walletPrivateKey` (end) and `PrivateKey_value` match, and `PrivateKeyword` and `TSPrivateKeyword` do not.
2. **Left side of camelCase**: `walletPrivateKey` has a lowercase letter before `Private`. The left guard must therefore allow a lowercase-to-uppercase word start. Left guard: `(?<![A-Za-z0-9])` OR the marker starts with an uppercase letter that follows a lowercase letter or digit. `TSPrivateKeyword` is still rejected by the right guard. Example `TSPrivateKey` (marker at the end, uppercase run before it) is a whole-word match.
3. **Unit tests decide the exact regex**: the tests in the next section list the lines that must and must not match. If a single regex cannot satisfy all of them, a small helper function `find_secret_words(text)` (typed, a few lines) wraps the regex and the case check. The two callers (lines 62 and 93) then use it. The function returns match objects, so the call sites change by one name.
4. **Do not edit** `EVM_ADDRESS`, `OTHER_WALLET_WORDS`, the signal thresholds or the quoting code.

## Testing Strategy

### Validation Approach

Tests are written before any code change and are run on the unfixed code to show they fail. They use synthetic, harmless data only, no network, no live AI model, no packages beyond what is installed. Run with `uv run pytest -q --no-header -p no:cacheprovider`. No `xfail` mark is added to hide a bug. The only allowed mark is `@pytest.mark.xfail(strict=True, reason="<id>: claim not yet fixed")` and it is removed in the change that fixes the bug. No existing assertion is loosened. If one has to change on purpose, the task names the test and the reason.

### Exploratory Bug Condition Checking

**Goal**: Show the defects on the unfixed code and confirm the root causes.

**Test Plan**: Build small in-memory zip archives with `extension/package.json` plus one extra entry, read them with the archive reader, and check `unread_reason` and the card result. Call the chain reference code on single lines.

**Test Cases**:
1. **Plain text, no extension**: `extension/DCO` with `b"Developer Certificate of Origin\n"` is read as text and not unread (fails on unfixed code: `binary`).
2. **Dotfile**: `extension/.prettierignore` with `b"dist\n"` is read as text (fails on unfixed code).
3. **Undecodable, unknown name**: `extension/LICENSE` with `b"caf\xe9"` gives `undecodable` and a `scan_error` signal (fails: `binary`, no signal).
4. **Oversized, unknown name**: `extension/notes.dat` over a small test cap gives `too_large` and a `scan_error` signal (fails: `binary`).
5. **Clean verdict**: an extension with a harmless script plus `extension/DCO` reaches "clean" with no "Files not read" (fails: "Could not be checked").
6. **Identifier**: `kind: SyntaxKind.TSPrivateKeyword,` yields no wallet keyword reference and no `wallet_secret_with_outbound` even with a `raw_ip` signal in the file (fails: matched).
7. **Whole-word guard**: `const walletPrivateKey = load();` still matches (passes now, must keep passing).

**Expected Counterexamples**:
- `unread_reason("extension/DCO", ...)` returns `binary`.
- `SECRET_WORDS.search("TSPrivateKeyword")` returns a match.
- Possible causes: extension-only decision, fallback label, missing word boundaries.

### Fix Checking

**Goal**: For all inputs where the bug condition holds, the fixed code behaves as expected.

**Pseudocode:**
```
FUNCTION expectedBehavior1(path, data, cap, result)
  RETURN (result.reason = None AND result.isText)           IF NUL NOT IN data AND len(data) <= cap AND isValidUtf8(data)
      OR (result.reason = "too_large" AND scanErrorSignal)  IF NUL NOT IN data AND len(data) > cap
      OR (result.reason = "undecodable" AND scanErrorSignal) IF NUL NOT IN data AND len(data) <= cap AND NOT isValidUtf8(data)
END FUNCTION

FUNCTION expectedBehavior2(line)
  RETURN no wallet_keyword match in line
END FUNCTION

FOR ALL input WHERE isBugCondition1(input) DO
  ASSERT expectedBehavior1(input, readEntry_fixed(input))
END FOR
FOR ALL line WHERE isBugCondition2(line) DO
  ASSERT expectedBehavior2(line)
END FOR
```

### Preservation Checking

**Goal**: For all inputs where the bug condition does not hold, the fixed code matches the original.

**Pseudocode:**
```
FOR ALL input WHERE NOT isBugCondition1(input) DO
  ASSERT unread_reason_original(input) = unread_reason_fixed(input)
  ASSERT _decode_original(input) = _decode_fixed(input)
END FOR
FOR ALL line WHERE NOT isBugCondition2(line) DO
  ASSERT chain_refs_original(line) = chain_refs_fixed(line)
END FOR
```

**Testing Approach**: Property-based tests with Hypothesis, because the input space (names, bytes, lines) is large and edge cases are easy to miss. The original functions are not kept in the code base, so the preservation tests assert the exact known values from the requirements (for example `binary` for the six native extensions and for NUL files). Tests that use the original behavior as an oracle are written against a copy of the old logic inside the test file.

**Test Plan**: Observe the unfixed results first for non-buggy inputs, then write tests that pin them.

**Test Cases**:
1. **Native extensions**: each of `.exe`, `.dll`, `.node`, `.wasm`, `.so`, `.dylib` with text-looking bytes stays `binary`.
2. **NUL without text extension**: `extension/data.bin` with `b"\x00\x01"` stays `binary`. `extension/a.js` with a NUL byte still decodes as text (3.1).
3. **Images, fonts, packaging files**: still `None` and still out of the unread list.
4. **Known text over cap or invalid UTF-8**: same labels and same `scan_error` signal as before.
5. **Wallet signal**: a whole-word marker plus `raw_ip` still raises exactly one high `wallet_secret_with_outbound`. A bare marker, bare address and `approve(` alone raise none.
6. **Other chain references**: EVM address, `eth_sendTransaction`, `setApprovalForAll`, `approve(` listed as before.

### Unit Tests

- `unread_reason` for each branch: text extension, image or font, native, NUL, oversized, invalid UTF-8, readable text. Include the order case (oversized with NUL).
- `_decode` returns `str` for readable unknown-name files and bytes otherwise.
- `SECRET_WORDS` table of lines that must match (`private key`, `private_key`, `private-key`, `privateKey`, `PRIVATE_KEY`, `walletPrivateKey`, `MY_PRIVATE_KEY`, `seed phrase`, `seed_phrase`, `mnemonic`, `keystore`) and lines that must not (`TSPrivateKeyword`, `PrivateKeyword`, `mnemonics`, `keystores`).
- Test names and files in `tests/` follow the existing layout. Audit-style files, if used, go in `tests/audit/` with the claim in the docstring.

### Property-Based Tests

- Generate arbitrary file names without known text, image or native extensions and arbitrary NUL-free UTF-8 text under the cap: always read as text.
- Generate arbitrary bytes with a NUL byte and a non-text extension: always `binary`.
- Generate NUL-free invalid UTF-8 and oversized data: always `undecodable` and `too_large`, never `binary`.
- Generate lines with `prefix + marker + suffix` where the suffix starts with a lowercase letter or digit: never matched. Lines with a non-letter separator around the marker: always matched.
- Each property test carries `# Feature: core-detection-pipeline, Property N` and `@settings(max_examples=100, ...)`.

### Integration Tests

- Full scan of an in-memory archive containing a harmless script and `extension/DCO` and `extension/.prettierignore`: verdict is clean (meaning only "nothing found in the parts read") and "Files not read" is empty.
- Same archive plus one `extension/blob.dll` file: verdict "Could not be checked", with `blob.dll` listed as "binary file".
- Same archive plus an invalid UTF-8 file with an unknown name: "Could not be checked", listed as "could not be decoded", `scan_error` present.
- A file with `TSPrivateKeyword` and a localhost `raw_ip` signal: no `wallet_secret_with_outbound`. The same file with `walletPrivateKey` raises it.
- Run the whole suite and confirm all existing malicious-detection tests still pass. Confirm `measurements/manifest.json` is unchanged (`git diff --stat`).
