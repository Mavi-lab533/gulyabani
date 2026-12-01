# Measurement protocol

Every number in the README or in other published text must come from a recorded run of the measurement harness. A number from memory, from an exploratory scan, or from an estimate is not a measurement.

## Rules

1. **Define the sample set first.** Write the samples into `measurements/manifest.json` before the first run. Each sample has an `id`, a `kind` (`contract` or `extension`), a local `path`, a `label` (`known_bad`, `known_good` or `unlabelled`) and a one-line `reason` for the label. Do not add, remove or relabel samples after seeing results. Every result file stores the SHA-256 of the manifest, so any later change to the sample set is visible.
2. **Never tune rules on measured samples.** Rules are tuned on older data. The measured set is used once, on newer data (see the time-split rule in `gulyabani-rules.md`).
3. **Disclose every rule change made after seeing results.** If a rule changes after a measurement, say so next to the numbers: which rule, why, and that the earlier run came from the older ruleset. Each result file records the ruleset version. Measure again with the changed rules and keep both files.
4. **Exploratory scans are not measurements.** Scanning an extension to see what happens is fine, but its result is never quoted as a measurement. Only a run of the harness on the declared manifest counts.

## How to run

```
uv run python scripts/measure.py --manifest measurements/manifest.json
uv run python scripts/measure.py --manifest measurements/manifest.json --ai
uv run python scripts/measure_summary.py measurements/<run file>.jsonl
```

The AI court is off unless `--ai` is given. With `--ai`, set `LLM_PROVIDER`, `LLM_API_KEY` and `LLM_MODEL` in the environment. A run never overwrites an earlier result file.

The harness never downloads anything and never runs extension code. It reads local files only: `.vsix` archives for extensions (opened in memory) and `.sol` files for contracts. Sample files are not committed (`samples/` and `*.vsix` are in `.gitignore`); the manifest records where each one is expected and the result file records the SHA-256 of each file that was read.

## Live window (Group E)

The harness never downloads. A separate tool, `scripts/live_window.py`, downloads the newest Open VSX extension versions into `samples/live/` (never committed) before the harness runs:

```
uv run python scripts/live_window.py            # collect new archives, up to 150 per run
uv run python scripts/live_window.py --dry-run  # list what would be collected
uv run python scripts/live_window.py --freeze   # write measurements/live-window-manifest.json
```

- It saves archives as bytes and compares each with the SHA-256 that Open VSX publishes. It never opens, unpacks or runs an archive. Every extension that is found but not saved is recorded with a reason in `samples/live/live-window.jsonl` (too large, no archive, hash mismatch, unsafe name, download error). The log starts with the window start time.
- The set is frozen once, before the measurement run. `--freeze` writes the manifest (every sample `unlabelled`, with its publication time and SHA-256 in the reason), refuses to overwrite an existing manifest and refuses if a saved file changed. After the freeze nothing is added or removed (rule 1).
- The window is newer than the rule tuning (rule 2): the rules were last changed (ruleset version "8") before the first run, and the live set is measured once.
- At the freeze, at most 5 archives are kept per publisher namespace (`--max-per-namespace`), the earliest published; the rest are listed under `excluded` in the manifest with the reason. This rule was fixed before any sample was scanned, after the first collection showed one publisher with 59 of 150 archives. Without it, one publisher's near-identical extensions would decide the result.
- **The index (for a computer that is often off).** `live_window.py --index-only` lists new versions (name, version, publication time, addresses) in a small text file and downloads nothing. A scheduled GitHub job (`.github/workflows/live-window-index.yml`) ran it every hour until we disabled it on 2026-12-01 and kept the file on the `live-window-index` branch, so the list grew while the computer was off. `live_window.py --from-index <file>` later downloads every listed version the local log does not have, with the same SHA-256 and name checks. Old versions stay on Open VSX. GitHub can delay or skip a scheduled run; the next run lists everything newer than the last indexed version. Search shows only the latest version of each extension, so an extension that publishes twice between two runs is listed once, with its later version.
- Live samples are `unlabelled`. The result is a count of how many were flagged, and a person reads the flagged ones. It is not a false-alarm rate and says nothing about extensions outside the window.
- Only the latest version at the time of each run is saved. An extension that publishes twice between two runs is seen once. The window starts at the first run; the first run saves the newest versions published before it.

## Contract set (Group D)

The harness never downloads. A separate tool, `scripts/contract_samples.py`, downloads the contract files once into `samples/contracts/` (never committed), and `freeze` writes `measurements/contracts-manifest.json`:

```
uv run python scripts/contract_samples.py fetch
uv run python scripts/contract_samples.py freeze
uv run python scripts/measure.py --manifest measurements/contracts-manifest.json
```

- **known_bad:** all 143 `.sol` files in the `dataset/` folder of SmartBugs Curated (github.com/smartbugs/smartbugs-curated), commit `230e649123477eff332742a59a1c7cc6dc286cab`. It is a public research set of Solidity contracts that the dataset's authors annotated as vulnerable. The whole set is used; none were picked by hand.
- **known_good:** 18 fixed files from OpenZeppelin Contracts `v5.7.0` (the latest release when the set was fetched, MIT License). The list is in `OPENZEPPELIN_FILES` in the tool and was fixed before any file was scanned. Some of these files contain low-level calls on purpose (proxies, `Address`). They stay in the set.
- The sets are not tuned on: the rules were written from the project's own fixtures, not from these files, and the set was fetched and frozen before any of them was scanned.
- The tool only reads three GitHub hosts over https, refuses redirects, saves bytes without opening or running anything, refuses to fetch twice and refuses to freeze a changed file.
- **How to read the result.** The summary prints how many of the 143 known_bad files had findings and how many of the 18 known_good files had findings. A finding on a known_good file is read by a person; it is not automatically a false alarm. A finding on a known_bad file does not mean it matched the vulnerability the dataset annotated, because the dataset labels a file by its annotated category and the Contract Gate has its own rule set. The rules the Contract Gate has, and what each one cannot see, are in [contract-gate-limits.md](contract-gate-limits.md).
- **Known limits of this set.** The SmartBugs files are mostly small, old (Solidity 0.4.x) contracts and carry comments that mark the vulnerable lines. OpenZeppelin files are library files that import others, and the Contract Gate reads one file as text. Neither set says anything about contracts outside it.

## What a result file holds

One JSON Lines file per run, named `run-<UTC time>-<ai|noai>.jsonl`. The first line is the run header. Each following line is one sample:

- `verdict`: the same word the CLI prints (`malicious`, `suspicious`, `clean`, `could_not_be_checked`, or for contracts `findings`, `none`, `could_not_be_checked`), or `error` when the harness could not finish the scan (missing file, unreadable archive, an exception). An `error` is never read as clean.
- `findings`: rule id and severity of each finding.
- `ai_court_ran`, `ai_court_note`, `ai_retry_count`, `ai_provider_attempts`: what the AI court did. Retries are counted from the provider calls the adapter made. `token_usage` is null because the adapter does not expose token counts, and it is never estimated.
- `court_verdict_stage`, `court_confidence`, `court_reasons`, `court_debate_summary`: the court's own verdict stage, confidence and reasons (each cut to 300 characters and scrubbed), written only when the court ran; null otherwise. Run files written before 2026-12-01 do not have this text, because it was not stored then.
- `ruleset_version`, `provider`, `model`, `base_url_host`, `timestamp_utc`, `duration_ms`.
- `skipped_checks` and `malicious_list_status`: why a sample was `could_not_be_checked`.
- `malicious_list_used` and `malicious_list_saved_at`: whether the saved copy of the Open VSX malicious list was available to the scan (`true` or `false`), and when that copy was saved (ISO UTC, for example `2025-01-02T03:04:05Z`). When no copy exists, the values are `false` and `null`: the malicious-list check was skipped. That is never the same as "not on the list". Contract samples have `null` for both fields.

No API key and no environment value is written. Only the host part of the base URL is recorded.

## What the summary prints

`scripts/measure_summary.py` prints raw counts with their denominators, for example `known_bad: 12 samples, 9 flagged`. The first line of its output is the definition below, so every printed count is read with it.

**Flagged** means exactly these verdict values, taken from `FLAGGED_VERDICTS` in `scripts/measure_summary.py`:

- extension: `malicious` or `suspicious`
- contract: `findings`

The line the summary prints at the top: `Flagged = verdict malicious or suspicious (extension) or findings (contract). could_not_be_checked and error are counted separately, never as flagged and never as clean.`

`could_not_be_checked` and `error` are reported on their own line. They are counted neither as clean nor as a hit. Unlabelled samples are listed and never counted. The summary prints no percentages and no claims.

For extensions, a **false alarm** is a `known_good` sample whose verdict is flagged (`malicious` or `suspicious`). A `known_good` sample that ends as `could_not_be_checked` or `error` is not a false alarm and not a clean pass.

## Limits of the harness

- **Offline extension scans cannot be `clean`.** The version diff and the network checks (Evil Twin, malicious-list refresh) are skipped, so an offline extension scan ends as `could_not_be_checked` unless something is found. Apart from `error`, only `malicious`, `suspicious` or `could_not_be_checked` can come out of an extension run.
- Offline extension scans have no earlier version and no network. The version diff and the Evil Twin checks are skipped, and the card says so, so an extension is never `clean` in a harness run. The saved Open VSX malicious-list copy is read from the database at `DATABASE_PATH` when there is one; `malicious_list_status` records what it said. Without a saved copy, that check is also skipped.
- The Contract Gate has no ruleset version, so `ruleset_version` is null for contract samples.
- With the AI court off, `provider`, `model` and `base_url_host` are null because they were not used.
- `base_url_host` is recorded only for the `openai` provider. Other providers do not set a base URL.
- The numbers describe the declared sample set only. They say nothing about extensions outside it.
