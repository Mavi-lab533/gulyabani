# Ruleset 10: what the independent set found

This note records a second rule change made after a measurement. Ruleset 9 is described in `docs/ruleset-9-changes.md`.

## Why there was a second set

The first ten extensions became a development set when we used their evidence to fix ruleset 9. To get independent evidence, we fixed a second list of ten extensions on 2026-11-29, after the ruleset-9 change and before downloading any of them (`HELD_OUT_EXTENSIONS` in `scripts/known_good_extensions.py`; the fetch log records the list and the time). The list was chosen by one rule written down before looking: popular, long-lived extensions in areas the first ten do not cover. No rule was written while looking at these archives.

## What we measured (ruleset 9, AI court off)

- Frozen manifest: `measurements/known-good-heldout-manifest.json`. Run file: `measurements/run-20261129T170802Z-noai.jsonl`.
- One of the ten (`redhat.java`) could not be saved because it is too large for our download limit. It is listed as excluded and was not replaced.
- Of the nine scanned, **three were flagged as suspicious** and six were not flagged (offline runs report "could not be checked", never "clean").

So the independent set did what an independent set is for: it showed that ruleset 9 was not yet enough.

## What we found when we read the three

| Extension | Signal | What it really was | Decision |
| --- | --- | --- | --- |
| Todo Tree | 25 `raw_ip` (medium) | numbers in SVG path data such as `4.95.75.75 0 001.06` | rule fixed |
| Todo Tree | 1 `child_process` (medium) | a build script that runs `curl` to download a JSON mapping from GitHub | **kept**: a packaged script that downloads with `curl` is a shape we want people to look at; the card shows the line |
| HashiCorp Terraform | `tunnel_service` (medium) | `"ngrok.io"` as one entry in a list of public domain suffixes | rule fixed |
| Code Spell Checker | `disguised_file` (medium) | a dictionary file named `.trie` that begins with `#!/usr/bin/env cspell-trie` | rule fixed |

## What changed

- An address shape inside a run of numbers (two more number-like tokens on the same side) is not an address. `nc 203.0.113.9 4444` and `connect("203.0.113.9", 80)` are still addresses.
- A bare tunnel domain with no subdomain and no URL or `@` in front of it is not a tunnel use. `abc.ngrok.io` and `https://ngrok.io` are still found.
- A `#!` file is called disguised only under a name that claims text, an image or a font (`.png`, `.txt`, `.json` and so on). A data file with its own odd extension is not. Known limit: a script hidden under an unknown extension is no longer reported as disguised.

Tests: `tests/test_ruleset10.py`.

## What this does not prove

- These nine extensions are now a second **development set**. We read their evidence and changed rules, so they cannot count as independent proof either. The first honest number on them is the one above: 3 of 9 flagged with ruleset 9.
- The Todo Tree `curl` finding is not hidden or tuned away. After ruleset 10 the extension is still expected to be flagged for it. We say so instead of calling it a false alarm.
- A third fresh set is needed before we can claim anything about unseen extensions.
