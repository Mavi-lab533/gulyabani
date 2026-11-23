---
name: gulyabani-triage
description: How to read a Gulyabani X-Ray Card and act on it. Use when someone asks what a verdict means, what "Could not be checked" means, how to read the evidence lines, or how to run a scan with the gulyabani CLI and --fail-on.
---

# Reading an X-Ray Card

## Verdicts
- **Malicious**: the evidence shows harmful behavior, or the extension is on hard-proof lists (Open VSX malicious list, campaign memory). Do not install it; remove it if installed.
- **Suspicious**: proven findings that a person should review before installing. Read the flagged lines.
- **Clean**: nothing suspicious was found in the parts that were read. It is NOT a safety guarantee.
- **Could not be checked**: some part could not be checked (a file that could not be read, a skipped check, a missing or out-of-date malicious-list copy, an AI failure). Nothing is known; treat the extension as untrusted until a human reviews it. Stored as `unscanned`; written as `could_not_be_checked` in JSON. It is never "clean".

## Evidence
- Each finding names what the code does in everyday words, then the technical name, the file and line, and a verbatim quote of the line.
- A quote that ends with "…" was shortened; it is not the whole line.
- "Unproven claims" were dropped because they had no verbatim quote; they do not count.
- "Could not be checked" lists the checks that did not run and why. "Files not read" names files that were not read, with the reason.
- "Evidence coverage: X of Y sensitive lines shown" says how much of the sensitive code the reviewers saw.

## Running a scan
- Text card: `uv run gulyabani scan <namespace>.<name>`
- Specific version: `--version 1.2.3`. Stage 1 only, no AI: `--no-ai`. JSON: `--output json`.
- For CI: `--fail-on malicious,suspicious,could_not_be_checked` exits with code 1 when the verdict is one of the listed values, 0 otherwise. A wrong value exits with code 2. Without `--fail-on`, a finished scan always exits 0, so exit code 0 does not mean "safe".
- Exit code 1 without a card on stdout (an `Error:` line on stderr) means the scan itself failed.

## Limits
Read `docs/what-it-does-not-cover.md` before trusting any verdict.
