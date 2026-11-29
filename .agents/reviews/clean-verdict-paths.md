# Code paths that can produce the verdict "clean"

Scope: `gulyabani/`, excluding `gulyabani/contract_gate/`. Read-only investigation (file reading and search tools only; nothing was run).

Line numbers come from the search tool's matching lines. Context lines in the tool output were occasionally off by one, so a number may be off by one where I could not re-check it. Quotes are verbatim.

## 1. Summary answer

The string `"clean"` is built as a `Verdict` in only three places, all in `gulyabani/court/judge.py`. Each one is followed by two guards that turn a "clean" into `unscanned` when something was skipped. No other module builds a clean `Verdict`.

| # | Path | File:line | When it yields "clean" |
|---|------|-----------|------------------------|
| A | Stage 1 mapping | `gulyabani/court/judge.py:344` | No real signals, no failed-check signal, and `uncertain` is False |
| B | Court, no accuser | `gulyabani/court/judge.py:400` | Both agents (or one) answered, nobody accused, at least one defender claim is proven by a quote, and no high reachable excerpt exists |
| C | Court, accuser with low score | `gulyabani/court/judge.py:421` | An accuser was proven but the weighted score is below `suspicious_threshold`, and neither downgrade rule applies |

Answers to the three questions:

- (a) Check skipped: No, `judge()` cannot return "clean" when `skipped_checks` is non-empty (`judge.py:563`, `:570`). `render_card()` repeats that guard (`xray_card.py:389`). One exception: the "AI court not needed" note is deliberately not added to the skipped list (`pipeline.py:532`). That is a case where Stage 1 found no medium or high signal, so no check was skipped.
- (b) File could not be read (binary, too large, not decodable): No, an unread file sets `uncertain` (`judge.py:562-563`) and turns "clean" into `unscanned`. Archive-level failures never reach the Judge and produce `unscanned` directly (`pipeline.py:426`, `:486`).
- (c) AI step failed or no model configured: No, in both cases a note is appended to the skipped checks before the Judge runs, so "clean" is capped to `unscanned`. A missing provider or model name raises `AIAdapterConfigError` and aborts the scan with no card.

I found no path in this scope where a skipped check, an unreadable file or an AI failure ends in "clean". Two limits of this review are listed in section 5.

## 2. Evidence: where "clean" is created

### Path A: `stage1_mapping`, `gulyabani/court/judge.py`

```
342:    if failed or uncertain:
343:        return Verdict("unscanned", 0.0, [UNCHECKED_REASON, *extra_reasons], [], "stage1")
344:    return Verdict("clean", 1.0, list(extra_reasons), [], "stage1")
```

Reached after earlier returns for hard-proof signals (`malicious`) and for any signal severity of high, medium or low (`suspicious`). So "clean" here needs: no hard-proof signal, no signal of any severity among the real signals, no failed-check signal (`failed`), and `uncertain` False.

Callers of `stage1_mapping`:
- `_judge_core`, no agent answered (`judge.py:391`): `return stage1_mapping(signals, bundle, settings, uncertain=uncertain)`.
- `_judge_core`, accuser had score 0 (`judge.py:414`): `return stage1_mapping(signals, bundle, settings, uncertain=True, extra_reasons=notes)`. `uncertain=True`, so this call never returns "clean".
- `_apply_stage1_floor` (`judge.py:503`): `floor = stage1_mapping(signals, bundle, settings, uncertain=False)`. A "clean" floor is ignored (`judge.py:505-507`, `severity_rank(floor.verdict) < severity_rank("suspicious")` returns `v` unchanged), so it cannot replace "could not be checked".

### Path B: `_judge_core`, no accuser, `gulyabani/court/judge.py`

```
399:        if not any(c.proven for c in defenders):
400:            return Verdict("unscanned", 0.0, [UNSURE_REASON, *notes], [], "stage2")
400:        base = "suspicious" if _reachable_high(bundle.excerpts) else "clean"
```

(The line numbers in the tool output overlap here; the `unscanned` return is the line just before the `base =` line.) "Clean" needs at least one proven defender claim. A bare "clean" from the AI gives `unscanned`. The module docstring says so: `- "Clean" needs at least one defender claim that is backed by a quote. A bare "clean" from`.

### Path C: `_judge_core`, accuser with low score, `gulyabani/court/judge.py`

```
419:    elif score >= settings.suspicious_threshold:
420:        base = "suspicious"
421:    else:
421:        base = "clean"
423:    if base == "clean" and _serious_accusation(accused, bundle):
424:        base = "suspicious"  # Req 10.5: a verified medium or high accusation is never "clean"
424:    if base == "clean" and _reachable_high(bundle.excerpts):
425:        base = "suspicious"
```

"Clean" survives only when the proven accusations have no medium or high severity and no excerpt is reachable with high severity. The verdict is built at `judge.py:433-435` (`return Verdict(` with `base`).

## 3. Evidence: the guards between the Judge and the output

Every "clean" from A, B or C passes through `judge()` (`gulyabani/court/judge.py:544`):

```
562:    # Req 21.5(b): every unread file (entry file or not) is a check that could not be completed.
563:    unread = coverage is not None and bool(coverage.unread_files)
563:    uncertain = bool(skipped_checks) or any(_is_failure(s) for s in signals) or unread
...
570:    capped = _apply_uncertainty_cap(capped, uncertain)
```

`uncertain` is True when any of these holds: `skipped_checks` is non-empty, any signal records a failed check (`_is_failure`, `judge.py:304-305`, `signal.extra.get("could_not_be_checked")`), or `coverage.unread_files` is non-empty.

`_apply_uncertainty_cap` (`judge.py:474-475`):

```
474:    if v.verdict != "clean" or not uncertain:
475:    return Verdict("unscanned", 0.0, [UNCHECKED_REASON], [], v.stage)
```

Further caps only move "clean" up to "suspicious", never lower: `_apply_coverage_cap` (`judge.py:446-450`) when a medium or high signal was not shown to the AI, and `_apply_injection_cap` (`judge.py:466-469`) when an `ai_injection` signal exists.

Second guard, `gulyabani/xray_card.py` (`render_card`, called at `pipeline.py:545` and `:488`):

```
387:def _guard(verdict: Verdict, skipped: Sequence[str]) -> Verdict:
389:    if verdict.verdict != "clean" or not skipped:
391:    return replace(verdict, verdict="unscanned", confidence=0.0, reasons=[UNCHECKED_REASON, *verdict.reasons],
578:    verdict = _guard(verdict, explicit)
```

`explicit` is `skipped_checks` plus the malicious-list skip line (`xray_card.py:574-578`). `malicious_list_skip_line` (`xray_card.py:363`) returns a line when the list check was not run (`info is None`), when `info.status == "not_checked"`, or when the answer is `not_listed` from a stale copy (`STALE_LIST_LINE`).

## 4. Evidence: the three conditions asked about

### (a) A check was skipped

In `_analyze` (`gulyabani/pipeline.py`) the skipped list is filled from:
- `skipped = [*runner.notes, *ctx.extra_skipped]` (line 506), the filter runner's notes and checks the caller already knows could not run (the MCP server passes "version diff skipped: no earlier version available");
- the wallet-secret check failure (`skipped.append(f"wallet secret check could not run ({type(error).__name__})")`, line 511);
- the malicious-list line (`skipped.append(line)`, line 513), for a missing, failed or stale list copy;
- the AI note (see (c)).

`judge()` receives this list (`pipeline.py:544` and via `run_court` at `pipeline.py:537`), so Path A/B/C "clean" is capped to `unscanned`.

Reused results: `_try_cache` (`pipeline.py:~449`) returns None when `ctx.extra_skipped` is set: `if ctx.sha256 is None or ctx.extra_skipped:`. `decide_cache` (`pipeline.py:267`) refuses a stored result that was `unscanned`, had other skipped checks or had `ai_unavailable`: `if stored.verdict.verdict == "unscanned" or others or card.ai_unavailable:`. A reused stored "clean" is rendered through `render_card`, so the `_guard` applies to today's malicious-list state as well (`pipeline.py:~459`, `malicious_list=ctx.info`).

### (b) A file could not be read

- Whole archive: `read_target` (`pipeline.py:~323-334`) returns a reason for too large (`record.unscanned_too_large`), no bytes, an `ArchiveReadError`, or no readable source. `_scan` then calls `_unscanned_card` (`pipeline.py:426`), which builds `Verdict("unscanned", 0.0, [reason], [], "stage1")` (`pipeline.py:486`) unless hard proof exists from the malicious list. The Judge is not called for a clean result on this path.
- Single files: `unread_reason` (`gulyabani/archive_reader.py:220-230`) returns `too_large`, `undecodable` or `binary`; image and font files are not counted, and packaging files (`PACKAGING_FILES`) are skipped in `unread_files` (`sensitive_lines.py:150-159`). `compute_coverage` stores them in `coverage.unread_files`, and `judge()` makes the run uncertain (`judge.py:563`). The docstring of `judge.py` states this (`- A file that could not be read (too large, undecodable, binary) is a check that could not`).
- Coverage reaches the Judge on every non-hard-proof route: `build_grimoire` sets `coverage` on the bundle (`court/gulyabani_grimoire.py:539-540`, `_finish`), including the empty-evidence bundle (`:503-504`); the Stage 1-only path computes it directly (`pipeline.py:541`, `coverage = compute_coverage(archive, signals, ctx.settings, None)`); `run_court` passes `without_bundle(coverage)`, which keeps `unread_files` (`sensitive_lines.py:144-148`).
- The MCP server converts a local file read error into `Verdict("unscanned", ...)` (`mcp_server.py:106`).

### (c) The AI step failed or had no model configured

- No model settings: `missing = missing_llm_settings(ctx.settings) if needs_court and not no_ai else []` (`pipeline.py:520`) leads to `note, ai_unavailable = no_model_note(missing), True` (`pipeline.py:~529`), and `skipped.append(note)  # the flagged code was not reviewed: never "clean"` (`pipeline.py:532-533`). The court is not run, and `judge()` is called with the note in `skipped_checks`.
- `--no-ai` with a medium or high signal: `elif no_ai:` gives `note = no_ai_note(ai_skip_reason)`, appended to `skipped` by the same line.
- AI call fails (timeout, schema, provider, boundary): `run_court` (`court/__init__.py:90-95`) catches the error and calls `judge(..., skipped_checks=[*skipped_checks, f"AI review: {reason}."])`, so "clean" is capped. `ai_unavailable=True` is returned and `pipeline.py:538-540` sets `note = ai_failed_note(...)`.
- Unknown provider or missing provider/model names: `AIAdapterConfigError` is not caught in `run_court` (docstring `court/__init__.py:67-69`); the scan raises and no card is produced.
- AI answers that cannot be verified: a defender with no proven quote gives `unscanned` (Path B guard, `judge.py:399-400`). An accuser the Judge cannot weigh gives `stage1_mapping(..., uncertain=True)` (`judge.py:414`).
- Not-needed case: `elif not needs_court:` (`pipeline.py:523`) sets `note = not_needed_note(no_ai, ai_skip_reason)` and it is not added to `skipped` because `needs_court` is False. `should_trigger_stage2` (`pipeline.py:88-100`) is True when any signal is medium or high and no hard proof exists. `needs_court` is computed with `no_ai=False` (`pipeline.py:518`), so with `--no-ai` and only low or no signals the Judge can still return "clean" via Path A. That means the AI was not needed, not that a check was skipped. Low signals alone give "suspicious" through `stage1_mapping`, so this case in practice means no signals at all.

## 5. Other places that mention or use "clean" (no new clean path)

- `gulyabani/models.py:261`, the `Verdict` type: `verdict: Literal["clean", "suspicious", "malicious", "unscanned"]`.
- `gulyabani/court/agent_schema.py:23`, `"verdict": {"type": "string", "enum": ["malicious", "clean"]}`, and `models.py:253`, `verdict: Literal["malicious", "clean"]`: an AI agent's own answer, not the final verdict. The Judge treats it as a claim.
- `gulyabani/store.py:312-332`, `load_verdict`: reads the stored kind string into a `Verdict` (reuse of an earlier result, see (a)).
- `gulyabani/cli.py:125-127`, `output_verdict`: maps `unscanned` to `could_not_be_checked`; `api.py:325`, the same for JSON output. They do not create a "clean".
- `gulyabani/never_lower.py:19`, `gulyabani/court/judge.py:90`: rank tables `{"unscanned": -1, "clean": 0, ...}`.
- `gulyabani/mcp_server.py:73`: `EXPLANATIONS["clean"]` is explanation text for `explain_verdict`, not a verdict.
- Contract cards (`contract_card.py:149`): `verdict="suspicious" if kind == GateVerdict.FINDINGS else "unscanned"`. The contract card cannot be "clean" in the extension vocabulary. `contract_judge.py:79` only reads an agent's "clean".

## 6. Conclusions and limits of this review

- "Clean" is produced only by Judge paths A, B and C. Two layers (`judge.py:570` and `xray_card.py:389`) turn it into `unscanned` when any check was skipped, any file was unread, any failed-check signal exists, or the malicious-list copy is missing or stale. The AI-failure and missing-model cases both add a skipped-check note first.
- The JSON output form of `unscanned` is `could_not_be_checked` (`cli.py:125-127`, `api.py:325`).
- Not verified here: the contents of `FilterRunner.notes` and where each filter emits a `could_not_be_checked` signal (`gulyabani/filter/`). The "clean" guarantee depends on every failing filter being reported through one of those two channels. If a filter fails silently, the Judge cannot see it. I did not read the filters.
- Not verified here: no test was run, as the brief forbids shell commands. Existing tests that cover these claims were not read.
- Reuse path (`_try_cache`): a stored "clean" can be shown again on a later scan. It is rendered with the current malicious-list state, but any other check that would newly fail on the later run is not re-run, because the scan is skipped. This follows the cache rules in `decide_cache` (same SHA-256, same ruleset version, same thresholds). It is a design property, not a defect I confirmed.

## 7. Recommendations

No change is needed for the question asked. Optional follow-ups for the maintainer:

1. Read `gulyabani/filter/` to confirm that each filter reports a failure through `runner.notes` or a `could_not_be_checked` signal (the one dependency listed in section 6).
2. Confirm that the existing tests in `tests/` and `tests/audit/` cover the three conditions above, one test per condition.
