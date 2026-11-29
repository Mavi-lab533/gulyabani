# yaml-scan-false-alarms Bugfix Design

## Overview

A scan of `redhat.vscode-yaml` 2.1.2026112008 produced three Stage 1 false alarms: `raw_ip` on the unspecified address `0.0.0.0` (which also fed `wallet_secret_with_outbound`), `invisible_unicode` on the no-break space U+00A0, and `name_collision` for an extension that is itself on the saved popular list.

The fix is three narrow exemptions, one per defect, plus a ruleset version bump. Nothing else in the detection rules changes. Each exemption is decided by an exact value, never by a similarity or a guess:

- `raw_ip`: skip an IPv4 match only when the matched text is exactly `0.0.0.0`.
- `invisible_unicode`: do not count U+00A0 as an invisible character. Every other character that `str.isprintable()` rejects stays flagged.
- `name_collision`: return no signal when the casefolded `namespace.name` of the scanned extension equals the casefolded `id` of any entry in the saved popular list.
- `RULESET_VERSION` goes from `"6"` to `"7"`, so cached verdicts made with the old rules are not reused.

Tests are written first and are confirmed to fail on the unfixed code before any production code changes. No Python is run while writing this design.

## Glossary

- **Bug_Condition (C)**: The input shapes that cause a false alarm: a line with the IPv4 literal `0.0.0.0`, a line whose only invisible character is U+00A0, or a scanned extension whose id is on the popular list.
- **Property (P)**: For those inputs, the false signal is not raised, and the real signals around it are unchanged.
- **Preservation**: All other Stage 1 behavior. Real IPv4 and IPv6 addresses, all other invisible characters, Evil Twins that are not on the popular list, and the skip notes stay as they are.
- **Popular list**: The saved popular-extensions cache (`popular_extensions_cache`, loaded by `load_popular` in `gulyabani/filter/popular.py`). Each `PopularExtension` has an `id` of the form `namespace.name`.
- **Exempt id match**: The exact `name_collision` exemption condition, `casefold(namespace + "." + name) == casefold(entry.id)` for at least one popular entry. Only the id is compared. Display name, description and similarity score never decide it.
- **ip_hits**: Function in `gulyabani/filter/static_rules.py` that returns IPv4 and IPv6 literal hits for one line.
- **invisible_hits / render_invisible**: Functions in `gulyabani/filter/static_rules.py` that find invisible characters on a line and render the evidence text for them.
- **wallet_secret_signals**: Function in `gulyabani/filter/chain_refs.py` that raises `wallet_secret_with_outbound` when a file names wallet secrets and has a `raw_ip` or `tunnel_service` signal.
- **name_collision**: Function in `gulyabani/filter/identity.py` that compares a scanned extension with popular extensions of other namespaces.
- **RULESET_VERSION**: Constant in `gulyabani/constants.py`, stored with each verdict. A cached verdict is reused only while it is unchanged.

## Bug Details

### Bug Condition

The bug manifests in three places. `ip_hits` reports every `BARE_IPV4_PATTERN` match, including `0.0.0.0`. `invisible_hits` and `render_invisible` use `str.isprintable()`, which is false for U+00A0. `name_collision` skips only the single popular entry whose id equals the scanned id (and entries of the same namespace); it does not stop when the scanned extension is on the list, so its display name, namespace or description can still score at or above the threshold against a different popular entry.

**Formal Specification:**
```
FUNCTION isBugCondition(X)
  INPUT: X of type ScanInput (line text, file text, or scanned extension identity)
  OUTPUT: boolean

  RETURN ( ip_literals(X.line) CONTAINS "0.0.0.0" )                          // defect 1 (also feeds defect 2)
      OR ( invisible_chars(X.line) = { U+00A0 } )                            // defect 3
      OR ( casefold(X.namespace + "." + X.name) IN casefold(popular_ids) )   // defect 4
END FUNCTION
```

Mixed inputs: a line with `0.0.0.0` and a real address, or a line with U+00A0 and another invisible character, is partly buggy. Only the exempt part is removed. The real address and the other invisible character are still reported.

### Examples

- `s.ip="0.0.0.0"` in an executable file. Actual: medium `raw_ip`. Expected: no `raw_ip`.
- A file that says `privateKey` and contains only `0.0.0.0`. Actual: high `wallet_secret_with_outbound`. Expected: no signal, because no outbound address remains.
- `var a\u00a0b = 1;`. Actual: medium `invisible_unicode`. Expected: no signal.
- `var a\u00a0\u200bb = 1;`. Actual: hit list names U+00A0 and U+200B. Expected: the signal is raised, the hit list and `codepoints` name only U+200B, and the evidence text shows U+00A0 as the visible space it is.
- `0.0.0.0 and 203.0.113.9` on one line. Expected: `raw_ip` for `203.0.113.9` only.
- Scanned `redhat.vscode-yaml`, with `redhat.vscode-yaml` on the popular list. Actual: possible `name_collision` against another popular entry. Expected: none.
- Scanned `RedHat.VSCode-YAML` (different case), same popular entry. Expected: none, because the comparison is casefolded.
- Scanned `evil.yaml-tools` that copies the display name of a popular extension and is not on the list. Expected: `name_collision` still raised.
- Edge: `127.0.0.1`, `192.168.1.1`, `255.255.255.255` and `1.0.0.0` are still reported as `raw_ip`.

## Expected Behavior

### Preservation Requirements

**Unchanged Behaviors:**
- Every IPv4 address other than the exact text `0.0.0.0` still raises `raw_ip`, including loopback, private ranges and `255.255.255.255`.
- IPv6 literals are reported exactly as before. The bare `::` skip is untouched.
- `wallet_secret_with_outbound` still fires for any `raw_ip` (other than `0.0.0.0`) or `tunnel_service` signal in a file that names wallet secrets.
- Zero-width characters, bidirectional controls, variation selectors, tag characters, control characters and every other character that `str.isprintable()` rejects, except U+00A0, still raise `invisible_unicode`.
- A U+FEFF at the very start of a file is still ignored. A U+FEFF anywhere else is still flagged.
- An extension that is not on the popular list and is similar to a popular extension of another namespace still raises `name_collision`, including one that copies a popular display name, description or namespace-like name.
- With an empty or unloadable popular list the check is still skipped with the existing note. An extension from the same namespace as a popular entry is still not compared with that entry.
- No assertion in an existing test is loosened.

**Scope:**
All inputs that do NOT involve the exact text `0.0.0.0`, U+00A0 as the only invisible character, or an extension id on the popular list are unaffected. This includes:
- All other IP literals and all URL, tunnel, blob and credential checks.
- All other Stage 1 rules, the Hunter, Gulyabani, the Judge, and the card layout.
- The Contract Gate.

### Exact exemption conditions

1. **Evil Twin (`name_collision`) exemption.** Return `None` when `f"{namespace}.{name}".casefold()` equals `entry.id.casefold()` for any `entry` in the popular list. The id is the only input to this decision. The display name, description, publisher and the similarity score are never used to grant it. The `evil_twin` check against the VS Code Marketplace (`gulyabani/filter/marketplace.py`) is a different check and is not changed.
2. **`raw_ip` exemption.** An IPv4 match is dropped only when `match.group() == "0.0.0.0"` (exact string). `0.0.0.1`, `0.0.0.0.0` style strings that the pattern does not match as `0.0.0.0`, `00.0.0.0`, and all IPv6 forms are not exempt. The IPv6 branch of `ip_hits` is not touched. Because `wallet_secret_signals` reads `raw_ip` signals, no change is needed there: a line with only `0.0.0.0` no longer produces a `raw_ip` signal, so nothing is counted as outbound.
3. **`invisible_unicode` exemption.** The character `"\u00a0"` (U+00A0) is treated as visible in `invisible_hits` and in `render_invisible`. It is not added to the hit list, not added to `codepoints`, and is shown as the literal space in the evidence text instead of `<U+00A0>`. No other code point is exempted. The line-level quick check (`isprintable()` on the whole line) stays correct, because a line whose only non-printable character is U+00A0 simply produces an empty hit list.

## Hypothesized Root Cause

1. **IPv4 pattern has no value filter**: `BARE_IPV4_PATTERN` matches any four-part address, and `ip_hits` turns every match into a hit. `0.0.0.0` is a "bind to all interfaces" or "unknown" value in normal code, not a destination.
2. **`isprintable()` is broader than "invisible"**: U+00A0 is in category Zs and Python reports it as not printable. The module docstring in `static_rules.py` already admits this ("That also flags no-break spaces").
3. **Self-comparison only skips one entry**: `name_collision` skips `entry.id == own_id` and same-namespace entries, but it does not return early. A popular extension from a different namespace with a similar description can still match the scanned popular extension.
4. **Wallet signal depends on `raw_ip`**: `wallet_secret_signals` inherits defect 1 without any bug of its own. Confirm this by test (a test that fails on unfixed code and passes after only `ip_hits` changes).

## Correctness Properties

Property 1: Bug Condition - The three false alarms are not raised

_For any_ input where the bug condition holds (isBugCondition returns true), the fixed scan SHALL raise no `raw_ip` for the literal `0.0.0.0`, no `wallet_secret_with_outbound` caused only by `0.0.0.0`, no `invisible_unicode` when U+00A0 is the only invisible character on the line, and no `name_collision` when the casefolded `namespace.name` equals the casefolded id of a popular-list entry. When a line mixes an exempt value with a real one, the real one SHALL still be reported and the exempt one SHALL NOT appear in the hits, the `codepoints` or the `address` fields.

**Validates: Requirements 2.1, 2.2, 2.3, 2.4, 2.5, 2.6**

Property 2: Preservation - Every other Stage 1 result is unchanged

_For any_ input where the bug condition does NOT hold (isBugCondition returns false), the fixed scan SHALL produce the same signals as the original scan, preserving `raw_ip` on all other IPv4 and all IPv6 literals, `wallet_secret_with_outbound` for other outbound signals, `invisible_unicode` for every other non-printable character, the U+FEFF start-of-file rule, `name_collision` for extensions not on the popular list, and the skip notes for an empty popular list.

**Validates: Requirements 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8**

## Fix Implementation

### Changes Required

Assuming the root cause analysis is correct:

**File**: `gulyabani/filter/static_rules.py`

**Functions**: `ip_hits`, `invisible_hits`, `render_invisible`, module docstring

**Specific Changes**:
1. **Skip `0.0.0.0` in `ip_hits`**: in the IPv4 list comprehension, add the condition `m.group() != "0.0.0.0"`. Add a named constant for the string and a one-line comment saying why. Leave the IPv6 loop alone.
2. **Treat U+00A0 as visible**: add a small helper `_is_invisible(char)` that returns `char != "\u00a0" and not char.isprintable()`. Use it in `invisible_hits` and in `render_invisible` instead of the two direct `isprintable()` calls. Keep the early `isprintable()` shortcut at the top of `invisible_hits` (it only returns early for lines with no hits, so it stays correct).
3. **Update the module docstring**: replace "That also flags no-break spaces and zero-width joiners in emoji, which are harmless" with a note that U+00A0 is not flagged and that zero-width joiners in emoji still are. Replace "IP addresses in loopback or private ranges are reported like any other" with a note that `0.0.0.0` is the only exempt address and that loopback and private ranges are still reported.

**File**: `gulyabani/filter/identity.py`

**Function**: `name_collision`

**Specific Changes**:
4. **Early return for popular ids**: before the loop, `if any(entry.id.casefold() == own_id for entry in popular): return None`. Remove the now-redundant `entry.id.casefold() == own_id` part of the in-loop test; keep the `entry.namespace.casefold() == namespace.casefold()` skip. Update the docstring to state the exact id-only condition.

**File**: `gulyabani/filter/chain_refs.py`

5. **No code change.** It already reads `raw_ip` signals. Only add a test. Update the module docstring only if it mentions `0.0.0.0` (it does not today).

**File**: `gulyabani/constants.py`

6. **Bump the version**: `RULESET_VERSION = "7"`, with a comment that says it was raised from "6" for the yaml-scan false-alarm fix (`0.0.0.0`, U+00A0, popular-list Evil Twin exemption). Keep the older comment lines as history.

**Docs to update** (all in English):
- `docs/documented-incidents.md`, the row that says "harmless characters such as no-break spaces are flagged too": say that U+00A0 is no longer flagged and that other harmless characters (for example the zero-width joiner in emoji) still are.
- `docs/what-it-does-not-cover.md`, the line "**"Invisible character" is broad.**": remove no-break spaces from the list and keep the zero-width joiner example.
- `docs/what-it-does-not-cover.md`, the line "**Local addresses are reported like any other.**": say that `0.0.0.0` is not reported and that `127.0.0.1` and `192.168.x.x` still are.
- `docs/what-it-does-not-cover.md`: add a line that the ruleset version was raised to "7", verdicts stored under "6" are never reused, and Contract cards are not affected. Add a line that an extension on the popular list is never compared with other popular extensions, so a popular extension that has been taken over (Possession) is found by the other checks, not by `name_collision`.
- `docs/measurement-protocol.md`: no text change needed. It only describes the `ruleset_version` field. Check that no number in it depends on the old rules.
- Module docstring in `gulyabani/filter/static_rules.py` (see change 3).
- README: check for any count or claim that depends on these rules. Do not change a number unless a script in `scripts/` produced it.

**Tests that pin the old version or the old behavior** (assertion changes only, never loosened, and the summary names each one):
- `tests/test_constants.py::test_ruleset_version_is_6` becomes `"7"` (rename to `..._is_7`).
- `tests/test_judge_floor.py::test_the_ruleset_version_was_raised_for_the_floor`, `tests/test_run_scan.py` (the `RULESET_VERSION == "6"` assertion near line 293) and `tests/test_store.py::test_the_ruleset_version_is_six` change to `"7"`.
- `tests/test_static_rules.py::test_invisible_characters_are_flagged`: remove `"\u00a0"` from the parametrized list. This is a deliberate behavior change (Requirement 2.3), and a new test asserts the new exact value (no signal). Say so in the summary.
- Check `tests/scenarios.py` (`HOSTILE_MAIN` contains `\u00a0` next to `\u200b`) and any test that counts `invisible_unicode` hits or codepoints on lines with U+00A0, and update only the exact expected value if the count changes on purpose.

## Testing Strategy

### Validation Approach

Tests come first. The order is: write the exploratory and preservation tests, run the suite, confirm that the new bug-condition tests fail on the unfixed code and the preservation tests pass, then make the fix, then run the whole suite. The commands are `uv run pytest -q --no-header -p no:cacheprovider` and, for one file, `uv run pytest -q tests/<file>.py`. These commands are for the implementation phase; nothing is run in the design phase. Tests use only synthetic data, no real network and no live AI model. Per the testing rules, no `xfail` is used to hide a bug. If a reproduced bug test must be kept failing while it is reported, the only allowed form is `@pytest.mark.xfail(strict=True, reason="<id>: claim not yet fixed")`, and it is removed in the change that fixes it. Property tests carry the comment `# Feature: core-detection-pipeline, Property N` and `@settings(max_examples=100, ...)`.

### Exploratory Bug Condition Checking

**Goal**: Surface counterexamples on the UNFIXED code and confirm or refute the root causes above.

**Test Plan**: Add the tests below to `tests/test_static_rules.py`, `tests/test_identity.py` and the file that already tests `wallet_secret_signals`. Run them against the unfixed code and record the failures.

**Test Cases**:
1. **Zero address**: an executable file with `s.ip="0.0.0.0"` has no `raw_ip` (will fail on unfixed code).
2. **Wallet with zero address**: a file with `privateKey` and only `0.0.0.0` has no `wallet_secret_with_outbound` (will fail on unfixed code).
3. **No-break space**: `var a\u00a0b = 1;` has no `invisible_unicode` (will fail on unfixed code).
4. **Popular self**: `name_collision` for an id that is on the popular list, where another popular entry has a similar description, returns `None` (will fail on unfixed code).
5. **Case difference**: same as 4 with different letter case in the scanned id (may fail on unfixed code).

**Expected Counterexamples**:
- `raw_ip` hit with `address == "0.0.0.0"`, `invisible_unicode` with `codepoints == ["U+00A0"]`, and a `name_collision` whose `similar_to` is a different popular id.
- Possible causes: no value filter in `ip_hits`, `isprintable()` used as the invisible test, no early return in `name_collision`.

### Fix Checking

**Goal**: Verify that for all inputs where the bug condition holds, the fixed code gives the expected behavior.

**Pseudocode:**
```
FOR ALL input WHERE isBugCondition(input) DO
  result := scan_fixed(input)
  ASSERT no raw_ip for "0.0.0.0"
     AND no wallet_secret_with_outbound caused only by "0.0.0.0"
     AND no invisible_unicode when U+00A0 is the only invisible character
     AND no name_collision when casefold(id) IN casefold(popular_ids)
END FOR
```

### Preservation Checking

**Goal**: Verify that for all inputs where the bug condition does NOT hold, the fixed code gives the same result as the original code.

**Pseudocode:**
```
FOR ALL input WHERE NOT isBugCondition(input) DO
  ASSERT scan_original(input) = scan_fixed(input)
END FOR
```

**Testing Approach**: Property-based testing is recommended for preservation checking because it generates many inputs across the domain and catches edge cases that hand-written examples miss.

**Test Plan**: Observe the behavior on the UNFIXED code first for real addresses, other invisible characters and non-popular extensions, then write tests that pin it.

**Test Cases**:
1. **Real addresses**: `203.0.113.9` (a routable address), `127.0.0.1`, `192.168.1.1`, `255.255.255.255` and one IPv6 literal still raise `raw_ip`.
2. **Mixed line**: `0.0.0.0 and 203.0.113.9` gives one `raw_ip` hit whose `address` is `203.0.113.9`.
3. **Other invisible characters**: one test per category (zero-width space U+200B, zero-width joiner U+200D, bidi control U+202E, word joiner U+2060, variation selector U+FE0F, tag character U+E0041, control characters U+0000 and U+001B) still raises `invisible_unicode`.
4. **Mixed invisible line**: U+00A0 plus U+200B raises the signal, the `codepoints` list is `["U+200B"]`, and the evidence text shows the space and `<U+200B>`.
5. **U+FEFF**: at the start of the file it is ignored. In the middle of a line it is flagged.
6. **Evil Twin not on the list**: an extension with a popular display name, a popular description or a similar namespace, and an id not on the list, still gets `name_collision`.
7. **Popular list handling**: an empty list still gives the existing skip note, and a same-namespace entry is still not compared.
8. **Wallet with real address**: a file with `privateKey` and `203.0.113.9` still gets `wallet_secret_with_outbound`. A file with `privateKey` and a `tunnel_service` host still gets it too.

### Unit Tests

- `ip_hits`: exact `0.0.0.0` is skipped, near misses (`0.0.0.1`, `10.0.0.0`, `1.0.0.0`, `0.0.0.0` inside a longer dotted string that the pattern does not isolate) are judged by what the pattern matches, and IPv6 is unchanged.
- `invisible_hits` and `render_invisible`: U+00A0 alone gives no hit; U+00A0 with another character gives only the other hit; the evidence text shows U+00A0 as a space and the other character as `<U+XXXX>`; the `…` marks for cut text still work.
- `name_collision`: id on the list returns `None` (exact case, different case, id with mixed case in the list); display name equal to a popular name but id not on the list still collides; the exemption is not granted by display name alone.
- `RULESET_VERSION == "7"`, and a verdict stored under `"6"` is not reused (`decide_cache` returns "the rules changed").

### Property-Based Tests

- Generate IPv4 literals with four octets 0-255, excluding exactly `0.0.0.0`; assert `ip_hits` reports each one (preservation).
- Generate lines of printable text with random inserted invisible characters from a list that excludes U+00A0, with and without U+00A0 added; assert the hit codepoints equal the non-U+00A0 set (fix and preservation together).
- Generate popular lists and a scanned id that is in or not in the list, with random letter case; assert `name_collision` is `None` exactly when the casefolded id is in the list and the id-not-in-list result equals the old result.

### Integration Tests

- Run the Stage 1 filter on a small synthetic archive that copies the three patterns of the yaml sample (`s.ip="0.0.0.0"`, a no-break space in source, the extension id on a saved popular list) and assert that none of the three signals appears and the card does not say "clean" unless every other rule also allows it.
- Run the same archive with one real address and one zero-width character added, and assert that both signals still appear with file path, line number and a verbatim quote.
- Scan, store, then change `RULESET_VERSION` handling as in `tests/test_end_to_end.py` and assert that a verdict stored under `"6"` is analysed again.
