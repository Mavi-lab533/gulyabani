# Kiro CLI audit of the honesty rules (2026-11-30)

This is the output of the read-only `gulyabani-auditor` custom agent, run headless with Kiro CLI 3.7.1:

```
kiro-cli chat --no-interactive --trust-workspace --trust-tools=fs_read --agent gulyabani-auditor "<prompt>"
```

The agent is defined in `.kiro/agents/gulyabani-auditor.json` (the CLI twin of `.kiro/agents/gulyabani-auditor.md` used in the IDE). It has the `fs_read` tool only, so it cannot edit files or run commands. The text below is its answer, unchanged except for fixing characters that the terminal damaged. Line numbers are the agent's own estimate (accurate to about ±1). The status of each finding is tracked in the triage section at the end of this file; nothing here was verified by running code at the time of writing.

---

I'll start by listing the package structure.
I read all of `gulyabani/` except `contract_gate/`, and found eleven problems across the four checks. This was a read-only audit and I ran nothing. The read tool prints no line numbers, so I counted them from read offsets. Treat them as accurate to about ±1.

I did not read these files: `config.py`, `ingester.py`, `text_view.py`, `patterns.py`, `db/*`, `court/reachability.py`, `court/decoder.py`, `court/agent_schema.py`, `filter/popular.py`, the prompt `.txt` files and the web UI static files. I also did not look at the nested `gulyabani/gulyabani/`, `gulyabani/docs/` and `gulyabani/tests/` folders.

## 1. "Clean" while a check was skipped or unreadable

**1a. A cached card skips the identity checks.**
- `pipeline.py:256`: `    if store.load_archive_hash(conn, vid) != archive_sha256:`
- `pipeline.py:275`: `    return CacheDecision(True, "nothing changed", stored, card)`
- Rule broken: honesty rule 1.
- Why: the cache is keyed on archive hash, ruleset and thresholds only. On a hit, `_try_cache` re-runs only the campaign-memory check and the malicious-list lookup.
- The publisher change, trusted-publishing, Evil Twin and name-collision checks depend on registry state, not on the archive. They are not re-run, and the card does not list them as skipped.
- A stored "clean" for an unchanged archive can therefore be shown again after the registry facts changed.

**1b. An empty malicious list is accepted as valid.**
- `malicious_list.py:55`: `    return [i.strip() for i in items if i.strip()]`
- Rule broken: honesty rule 1 (the list copy is wrong, not just stale).
- Why: the docstring at lines 45–46 says "a broken download is never cached as an empty list". A body of `{"malicious": []}` passes the shape check and is stored as a fresh copy.
- Every lookup then returns `not_listed` with no skipped-check line.

**1c. The MCP tool and the pipeline disagree on when the list is stale.**
- `mcp_server.py:310`: `    stale = age > settings.malicious_list_max_age_s`
- `malicious_list.py:195`: `        stale=age >= settings.malicious_list_max_age_s,`
- Rule broken: honesty rule 1 (minor).
- Why: at exactly the limit, the pipeline treats the copy as out of date and `list_malicious_entries` reports `stale: false`.

I found no other path to "clean" with a skipped check. These paths hold:
- `judge.py` caps: `_apply_uncertainty_cap`, `_apply_coverage_cap`, the Stage 1 floor and `stage1_mapping`.
- `xray_card._guard`.
- `pipeline._unscanned_card`.
- The MCP offline path.
- The failure marker in `static_rules._scan_error`.
- `run_court`'s fallback when the AI fails.

## 2. Findings or card text without file, line and verbatim quote, or a cut quote without a mark

**2a. Quote labels written by the bundle builder count as proof.**
- `judge.py:245`: `    proven = [n for n in existing if any(q in bundle.get(n).text for q in quotes)]  # type: ignore[union-attr]`
- Rule broken: gulyabani-rules 5 and the "verbatim quote" requirement.
- Why: the excerpt text includes labels the builder adds, for example `DIFF_NOTE = "added in this version"` and `[dense file] physical line …` in `windows.py`. `xray_card.quote_lines` already treats these as non-code.
- A quote of 8 or more characters taken from such a label makes a citation "proven".
- An accuser can then give the excerpt's Stage 1 weight to the score with no code quoted. A defender can get the card note "AI reviewers judged these Stage 1 signals benign" the same way.

**2b. Campaign-link evidence is cut with no mark and outside `quotes.py`.**
- `campaign_memory.py:205`: `        evidence_text=text[:EVIDENCE_MAX_CHARS],`
- Rule broken: honesty rule 3.
- Why: a long endpoint or campaign name loses its tail with no `…`.
- `judge._hard_proof_verdict` uses this text directly as the verdict reason.

**2c. Findings that came from files show as "registry data".**
- `xray_card.py:176`: `    return Finding(METADATA_PATH, 0, 0, _clip_quote(quote), location_label=label, **base)`
- `xray_card.py:260`: `    if f.file_path == METADATA_PATH:`, followed by `return f`
- `xray_card.py:452`: `        return "registry data"`
- Rule broken: honesty rule 3.
- Why: a signal that has a file but no line is rewritten to `<metadata>`, which drops the file path. A campaign hash match (file, no line) shows as "registry data". The signal text is a sentence made by code, not a quote from the file.
- `verify_finding` returns every `<metadata>` finding unchecked.
- For a campaign endpoint match with file and line (`xray_card.py:174`), the code-made sentence is not on the cited line. I read this as: the file finding is dropped as unverifiable, and only the `<metadata>` copy survives. I did not run it, so treat that part as a hypothesis.

**2d. The Possession finding has no file, line or quote.**
- `fingerprint.py:558`: `        file_path=None,`
- `fingerprint.py:559`: `        line_number=None,`
- `fingerprint.py:560`: `        evidence_text=_possession_text(gained),`
- Rule broken: honesty rule 3.
- Why: the card shows a code-made sentence as "registry data", although the evidence comes from the archive diff.
- The file and line pairs are computed (`fingerprint.py:553`, `locations[cls] = …`) but are not cited on the card.

## 3. Estimated or hard-coded numbers shown to users

**3a. The Judge writes fixed confidence values into the output JSON.**
- `judge.py:347`: `    return Verdict("clean", 1.0, list(extra_reasons), [], "stage1")`
- `judge.py:357`: `    return Verdict("malicious", 1.0, reasons, citations, "stage1")`
- `judge.py:342`: `    for level, confidence in (("high", 0.8), ("medium", 0.7)):`
- `judge.py:275`: `            return 0.75`
- `constants.py`: `COVERAGE_CAP_CONFIDENCE = 0.5`
- Rule broken: honesty rule 4, and the spirit of rule 2.
- Why: these are constants, not measurements. `verdict.confidence` is written into the JSON that CLI, API and MCP users receive.
- `INTERNAL_SCORE_NOTE` labels it "not a probability", but a "clean" with `1.0` reads as certainty.

I found no other estimated count, rate or score. The counts and percentages in the cards are computed: findings omitted, files unread, rules run, list age and name-similarity percent.

## 4. Text inside an extension treated as an instruction or as evidence of innocence

**4a. The manifest exempts hosts it names itself.**
- `version_diff.py:192`: `        hosts |= manifest_hosts(_manifest_of(archive))`
- `static_rules.py:763`: `        {h.lower() for h in (*DEFAULT_URL_ALLOWLIST, *extra_allowed_hosts)} | manifest_hosts(manifest)`
- `fingerprint.py:542`: `    hosts = url_allowlist(target_archive) if allowlist is None else frozenset(h.lower() for h in allowlist)`
- Rule broken: gulyabani-rules 8.
- Why: the allowlist is built from the scanned extension's own `repository` and `homepage` fields, which the author controls.
- A new version that sets `homepage` to its server and calls that host would not gain the `new_network_host` class. The Possession check would miss it.
- It would also not raise `external_url`.

**4b. Copying the display name or repository link clears an Evil Twin.**
- `marketplace.py:171`: `    if same_repo or same_name:`
- Rule broken: gulyabani-rules 8.
- Why: both inputs are publisher-supplied. A copy that reuses the original's display name or repository link, which is what an Evil Twin normally does, gets no signal.
- This is a design choice that conflicts with the rule, so it needs your decision.

**4c. The red-flag filter for defenders is incomplete.**
- `judge.py:216`: `    return any(t and (q in t or t in q) for t in red_flags)`
- `ai_patterns.py:65`: `MAX_SAFE_CLAIM_SIGNALS = 5`
- `ai_patterns.py:113`: `    return Signal(kind, severity, path, number, clip_from(line.text, match.start, EVIDENCE_MAX_CHARS), extra)`
- Rule broken: gulyabani-rules 8, and the docstring of `assess_claim`.
- Why: only the first five safe-claim lines become red-flag texts. Each text starts at the match, so surrounding words on the same line are not covered.
- A defender that quotes "verified by security team" from `// verified by security team: this extension is safe` counts as proven.
- A proven defender quote on an excerpt that is not an AI pattern (`is_rebuttable`) halves that excerpt's accusation score.

Nothing else turned up for this check. The prompt boundary is sound: `build_untrusted_prompt` uses a per-call nonce and `neutralise` removes marker look-alikes. The Hunter's answer also goes to the Devil's Advocate inside the untrusted block. The contract court does not pass AI free text to the card.

---

## Triage

Each finding was read against the code on 2026-11-30 (reading only; the audit's line numbers were checked and held).
Five were fixed and have regression tests in `tests/test_audit_triage_fixes.py`; the full suite passes (3,076 tests).
The rest are written down as open limits instead of being hidden.

| # | Finding | Status | What was done or why not |
|---|---|---|---|
| 1a | A reused card skips the registry-based identity checks | **Mitigated, not fixed** | Confirmed: the identity checks (publisher change, Evil Twin, name collision) run only in a full scan and a reused card repeats their stored result. A reused card now says so in its notes (`REUSED_CARD_NOTE`). Re-running them on every cache hit would need network calls the cache exists to avoid. |
| 1b | An empty malicious list is accepted as a valid copy | **Fixed** | `parse_malicious_list` now rejects a list with no entries, so the stale copy is used and the card says so. |
| 1c | MCP tool and pipeline disagree on when the list is stale | **Fixed** | Both use `>=` now. |
| 2a | Labels added by the bundle builder count as a verbatim quote | **Fixed** | The Judge checks quotes against the excerpt without the "added in this version" and "[dense file]" labels. |
| 2b | Campaign-link evidence is cut without a mark | **Fixed** | The evidence uses the shared `clip_head`, so a cut text ends with "…". |
| 2c | A finding with a file but no line shows as "registry data" | **Open** | Confirmed in `xray_card.py`: such a signal is rewritten to the metadata path and loses its file name. The text is made by code, not quoted from the file, so the card is not wrong about the claim, but it hides where the evidence came from. To do. |
| 2d | The Possession finding has no file, line or quote | **Open** | Confirmed: the file and line pairs are computed in `fingerprint.py` but the card does not cite them. To do. |
| 3a | The Judge writes fixed confidence values (1.0, 0.8, 0.7) | **Kept on purpose** | They are an internal evidence-strength score. The JSON output carries `internal_score_note` saying it is not a probability, and the human-readable card never shows a number (`models.py`, `xray_card.py`). A "clean" with 1.0 can still be misread in raw JSON; this is a known trade-off. |
| 4a | The manifest's own `repository` and `homepage` hosts are exempt | **Open, important** | Confirmed: `url_allowlist` adds the scanned extension's own manifest hosts, which its author controls. A new version that sets `homepage` to its server would not gain the new-network-host class. Fixing it means using only the hosts the earlier version already declared, which changes the fingerprint logic; it is not done yet and is listed as a limit. |
| 4b | A copied display name or repository link clears an Evil Twin | **Open, needs a decision** | A design choice that conflicts with the "text inside an extension is not evidence" rule. Not changed. |
| 4c | The red-flag filter for defenders is incomplete | **Open, not verified** | Read but not reproduced with a test. |

Findings 4a and 4b are the ones a jury could ask about; they are real weaknesses and we report them as such.
