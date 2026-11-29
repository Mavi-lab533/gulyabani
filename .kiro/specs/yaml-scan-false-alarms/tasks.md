# Implementation Plan

## Overview

Tests first (failing bug-condition tests and passing preservation tests), then the three fixes, the `RULESET_VERSION` bump to "7" with the four pinning tests updated, the docs, a read-through review, and a final task that gives the user the command to run outside the sandbox.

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

### Rules for every task in this plan

- **Do NOT run Python, `uv`, or `pytest` in the sandbox.** Write and change files only. All test runs happen in the last task, outside the sandbox, by the user.
- **Use the edit tools** (`str_replace`, `fs_append`, `fs_write`) for every change. Do not use shell redirection or scripts to write files.
- **Encoding and line endings:** write files as UTF-8 without BOM, and keep each file's existing line endings (do not convert CRLF to LF or the other way round).
- **Scope:** do NOT touch `measurements/manifest.json` or any detection rule other than the three named in `bugfix.md`. Do not add or install packages.
- **Tests:** synthetic, harmless data only. No real network, no live AI. Never loosen an existing assertion. Do not add `xfail` marks to hide a bug. Property tests carry the comment `# Feature: core-detection-pipeline, Property N` and `@settings(max_examples=100, ...)`.
- **Language:** everything written into the project is English.
- Because nothing is run in the sandbox, "expected to fail on unfixed code" and "expected to pass" in the tasks below are reasoned from reading the code. The user confirms them in task 7.

- [ ] 1. Write bug condition exploration tests
  - **Property 1: Bug Condition** - Three Stage 1 false alarms (`0.0.0.0`, U+00A0, popular-list id)
  - **IMPORTANT**: Write these tests BEFORE changing any production code. Do not run them in the sandbox.
  - **GOAL**: Encode the expected behavior so they fail on the unfixed code and pass after the fix.
  - **Scoped PBT Approach**: The bugs are deterministic, so scope each property to the concrete failing inputs below. Add a Hypothesis property only where it is cheap (random letter case of the scanned id).
  - Put the tests in `tests/test_static_rules.py`, `tests/test_identity.py` and the file that already tests `wallet_secret_signals` (find it with a search for `wallet_secret_signals` under `tests/`). Follow the existing helper and fixture style of each file.
  - Test cases (isBugCondition from design):
    - Zero address: an executable file with `s.ip="0.0.0.0"` has no `raw_ip` signal (expected to fail on unfixed code).
    - Wallet with zero address: a file with `privateKey` and only `0.0.0.0` has no `wallet_secret_with_outbound` (expected to fail on unfixed code, confirms root cause 4).
    - No-break space: `var a\u00a0b = 1;` has no `invisible_unicode` (expected to fail on unfixed code).
    - Mixed invisible line: `var a\u00a0\u200bb = 1;` raises `invisible_unicode`, the `codepoints` list is exactly `["U+200B"]`, and the evidence text shows U+00A0 as a plain space and U+200B as `<U+200B>` (expected to fail on unfixed code because U+00A0 is listed).
    - Mixed address line: `0.0.0.0 and 203.0.113.9` gives exactly one `raw_ip` hit whose `address` is `203.0.113.9` (expected to fail on unfixed code).
    - Popular self: `name_collision` returns `None` for an id that is on a synthetic popular list while another popular entry of a different namespace has a similar description (expected to fail on unfixed code).
    - Case difference: same as above with the scanned id in different letter case, for example `RedHat.VSCode-YAML` against `redhat.vscode-yaml` (may fail on unfixed code).
  - Expected counterexamples to note in the test docstrings: `raw_ip` with `address == "0.0.0.0"`, `invisible_unicode` with `codepoints == ["U+00A0"]`, `name_collision` whose `similar_to` is a different popular id.
  - **EXPECTED OUTCOME**: These tests FAIL on unfixed code. That is correct and proves the bug exists. Do not change the tests or the code to make them pass at this stage.
  - _Requirements: 1.1, 1.2, 1.3, 1.4, 2.1, 2.2, 2.3, 2.4, 2.5_

- [ ] 2. Write preservation property tests (BEFORE implementing the fix)
  - **Property 2: Preservation** - Every other Stage 1 result is unchanged
  - **IMPORTANT**: Follow the observation-first method by reading the current code and the existing tests to see what the unfixed code returns for non-buggy inputs. Do not run anything in the sandbox. Write expected values that match what the unfixed code already does.
  - Put the tests in the same files as task 1, in clearly named separate test functions.
  - Property-based tests (`# Feature: core-detection-pipeline, Property 2`, `@settings(max_examples=100, ...)`):
    - Generate IPv4 literals with four octets 0-255, excluding exactly `0.0.0.0`; assert `ip_hits` reports each one.
    - Generate printable lines with random invisible characters from a list that excludes U+00A0; assert the hit codepoints equal the inserted set.
    - Generate popular lists and a scanned id that is NOT in the list; assert `name_collision` gives the same result as the unfixed rule (compare against a small reference in the test that mirrors the old in-loop logic).
  - Example tests:
    - Real addresses `203.0.113.9`, `127.0.0.1`, `192.168.1.1`, `255.255.255.255`, `1.0.0.0` and one IPv6 literal still raise `raw_ip`. The bare `::` is still skipped.
    - Wallet with real address: `privateKey` plus `203.0.113.9` still gives `wallet_secret_with_outbound`. `privateKey` plus a `tunnel_service` host still gives it too.
    - One test per invisible category still raises `invisible_unicode`: zero-width space U+200B, zero-width joiner U+200D, bidi control U+202E, word joiner U+2060, variation selector U+FE0F, tag character U+E0041, control characters U+0000 and U+001B.
    - U+FEFF at the very start of a file is ignored. U+FEFF in the middle of a line is flagged.
    - Evil Twin not on the list: an extension with a popular display name, a popular description, or a similar namespace-like name, and an id not on the list, still gets `name_collision`.
    - Popular list handling: an empty list still gives the existing skip note. A same-namespace entry is still not compared.
  - **EXPECTED OUTCOME**: These tests PASS on unfixed code and still pass after the fix.
  - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8_

- [ ] 3. Fix the three false alarms

  - [ ] 3.1 Skip `0.0.0.0` in `ip_hits`
    - File: `gulyabani/filter/static_rules.py`.
    - Add a named constant for the string `"0.0.0.0"` with a one-line comment: it means "all interfaces" or "unknown", not a destination.
    - In the IPv4 list comprehension of `ip_hits`, add the condition `m.group() != <constant>` (exact string match only). Leave the IPv6 loop and the bare `::` skip unchanged.
    - Do not change `gulyabani/filter/chain_refs.py` code. `wallet_secret_signals` already reads `raw_ip` signals, so the wallet fix follows.
    - _Bug_Condition: isBugCondition(input) where ip_literals(input.line) contains "0.0.0.0"_
    - _Expected_Behavior: no raw_ip for "0.0.0.0"; no wallet_secret_with_outbound caused only by it; a real address on the same line is still reported_
    - _Preservation: all other IPv4 and all IPv6 literals still raise raw_ip_
    - _Requirements: 2.1, 2.2, 3.1, 3.2, 3.3_

  - [ ] 3.2 Treat U+00A0 as visible in `invisible_hits` and `render_invisible`
    - File: `gulyabani/filter/static_rules.py`.
    - Add a small typed helper `_is_invisible(char: str) -> bool` that returns `char != "\u00a0" and not char.isprintable()`.
    - Use it in `invisible_hits` and in `render_invisible` in place of the two direct `isprintable()` calls. Keep the early whole-line `isprintable()` shortcut in `invisible_hits`.
    - Keep the U+FEFF start-of-file rule and the `…` cut marks unchanged.
    - _Bug_Condition: isBugCondition(input) where invisible_chars(input.line) = { U+00A0 }_
    - _Expected_Behavior: no invisible_unicode for U+00A0 alone; with another invisible character the hit list and codepoints name only the other character; evidence shows U+00A0 as a space_
    - _Preservation: every other character that isprintable() rejects is still flagged_
    - _Requirements: 2.3, 2.4, 3.4, 3.5_

  - [ ] 3.3 Return early in `name_collision` for popular ids
    - File: `gulyabani/filter/identity.py`.
    - Before the loop: `if any(entry.id.casefold() == own_id for entry in popular): return None`, where `own_id` is `f"{namespace}.{name}".casefold()`. Reuse the existing variable if one already exists.
    - Remove the now-redundant `entry.id.casefold() == own_id` part of the in-loop test. Keep the same-namespace skip.
    - Update the docstring to state the exact id-only condition. Display name, description and similarity score never grant the exemption.
    - Do not change `gulyabani/filter/marketplace.py` (the `evil_twin` check is separate) or the empty-list skip note.
    - _Bug_Condition: isBugCondition(input) where casefold(namespace.name) is in casefold(popular_ids)_
    - _Expected_Behavior: name_collision returns None for an extension on the popular list_
    - _Preservation: Evil Twins not on the list still collide; empty list still skips with the existing note; same-namespace entries still not compared_
    - _Requirements: 2.5, 3.6, 3.7_

  - [ ] 3.4 Update the `static_rules.py` module docstring
    - File: `gulyabani/filter/static_rules.py`.
    - Replace the sentence that says no-break spaces and zero-width joiners in emoji are flagged and harmless with a note that U+00A0 is not flagged and that zero-width joiners in emoji still are.
    - Replace the sentence that says loopback or private-range addresses are reported like any other with a note that `0.0.0.0` is the only exempt address and loopback and private ranges are still reported.
    - _Requirements: 2.7_

- [ ] 4. Raise the ruleset version and update the four pinning tests
  - [ ] 4.1 Bump `RULESET_VERSION`
    - File: `gulyabani/constants.py`. Change `RULESET_VERSION = "6"` to `"7"`. Add a comment that it was raised from "6" for the yaml-scan false-alarm fix (`0.0.0.0`, U+00A0, popular-list Evil Twin exemption). Keep the older comment lines as history.
    - Do not touch `measurements/manifest.json`.
    - _Requirements: 2.6_

  - [ ] 4.2 Update the four tests that pin the old version
    - Change only the assertion value from `"6"` to `"7"`. Do not loosen anything.
    - `tests/test_constants.py::test_ruleset_version_is_6`: rename to `test_ruleset_version_is_7` and assert `"7"`.
    - `tests/test_judge_floor.py::test_the_ruleset_version_was_raised_for_the_floor`: assert `"7"`.
    - `tests/test_run_scan.py`: the `RULESET_VERSION == "6"` assertion near line 293 becomes `"7"`.
    - `tests/test_store.py::test_the_ruleset_version_is_six`: assert `"7"` (rename to `..._is_seven` if the name says six).
    - Search `tests/` for any other literal `"6"` tied to the ruleset version and report it; change it only if it pins `RULESET_VERSION`.
    - Add one test (for example in `tests/test_store.py` or `tests/test_end_to_end.py`, following existing style) that a verdict stored under `"6"` is not reused (`decide_cache` returns "the rules changed").
    - _Requirements: 2.6, 3.8_

  - [ ] 4.3 Update tests whose old expected value changes on purpose
    - `tests/test_static_rules.py::test_invisible_characters_are_flagged`: remove `"\u00a0"` from the parametrized list. This is a deliberate behavior change (Requirement 2.3); the new test from task 1 asserts the new exact value (no signal). Say so in the final summary.
    - Check `tests/scenarios.py` (`HOSTILE_MAIN` contains `\u00a0` next to `\u200b`) and any test that counts `invisible_unicode` hits or codepoints on lines with U+00A0. Change only the exact expected value if it changes on purpose, and name each such test in the summary. If `HOSTILE_MAIN` still raises through U+200B, leave it as is.
    - Search `tests/` for `0.0.0.0` and `\u00a0` to find every other test that could be affected.
    - _Requirements: 2.3, 2.4, 3.8_

- [ ] 5. Update the docs (English only)
  - `docs/documented-incidents.md`: in the row that says harmless characters such as no-break spaces are flagged too, state that U+00A0 is no longer flagged and that other harmless characters (for example the zero-width joiner in emoji) still are.
  - `docs/what-it-does-not-cover.md`:
    - In the line "**"Invisible character" is broad.**" remove no-break spaces from the list and keep the zero-width joiner example.
    - In the line "**Local addresses are reported like any other.**" say that `0.0.0.0` is not reported, and that `127.0.0.1` and `192.168.x.x` still are.
    - Add a line that the ruleset version was raised to "7", verdicts stored under "6" are never reused, and Contract cards are not affected.
    - Add a line that an extension on the popular list is never compared with other popular extensions, so a popular extension that was taken over (Possession) is found by the other checks, not by `name_collision`.
  - `docs/measurement-protocol.md`: read only. Change nothing unless a number there depends on the old rules; if so, report it instead of editing.
  - `README.md`: read only. Do not change a number unless a script in `scripts/` produced it. Report any claim that now looks stale.
  - _Requirements: 2.6, 2.7_

- [ ] 6. Review the changes by reading (no execution)
  - Re-read each changed file and check: only the three named rules and the version changed; no other rule, no `measurements/manifest.json`, no `.gitignore` change; files are UTF-8 without BOM; line endings match what each file had before.
  - Check that every new test names the requirement it covers in its docstring and uses only synthetic data.
  - **Property 1: Expected Behavior** - Read the task 1 tests against the fixed code and confirm by reasoning that each should now pass.
  - **Property 2: Preservation** - Read the task 2 tests against the fixed code and confirm by reasoning that each should still pass.
  - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8_

- [ ] 7. Checkpoint - Ask the user to run the suite outside the sandbox
  - Do not run anything. Tell the user to run this exact command in their own terminal, outside the sandbox, from the project root:
    ```
    uv run pytest -q --no-header -p no:cacheprovider
    ```
  - Tell the user what to expect: all tests pass, including the new task 1 and task 2 tests. To check the tests-first claim, they can run `git stash` on the production files only and run `uv run pytest -q tests/test_static_rules.py tests/test_identity.py` to see the task 1 tests fail, then restore the files.
  - Ask the user to send back any failure output, and say that the result of this run is not known until they do.
  - The final summary must list: every test whose assertion changed and why (the four version pins, the removed `\u00a0` parameter, anything found in `tests/scenarios.py`), every doc edited, and any README or measurement-protocol claim reported but not changed.
  - _Requirements: 3.8_

## Notes

- Nothing is run in the sandbox. The only test run is the command in task 7, run by the user outside the sandbox.
- `measurements/manifest.json` and every detection rule other than the three named in `bugfix.md` stay untouched.
