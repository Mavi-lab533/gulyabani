---
name: scan-before-install
description: Before the user installs an extension or approves a contract, run the Gulyabani checks, show the card and say what was not checked.
---

# Scan before install

Use this before the user installs an Open VSX extension (a `.vsix`) or approves a Solidity contract.

## Workflow

1. **Stop before installing or approving.** Do not install the extension or approve the contract until the steps below are done.
2. **Never run extension code.** Do not install, activate, import or execute the extension to look at it. Gulyabani reads the archive as data only.
3. **Get a local archive.** The Gulyabani MCP tools read a local `.vsix` or `.zip` file. If the user has no local file, **ask the user before any download**, and say where the file would come from. Do not download on your own.
4. **Call the Gulyabani MCP tools** (the `gulyabani` server of this Power):
   - `scan_archive` with the local `path`. Pass `previous_path` when an earlier version of the same extension is available, so the version comparison can run.
   - `list_malicious_entries` to see the saved copy of the Open VSX malicious list and how old it is.
   - `explain_verdict` to give the user a plain explanation of the verdict word.
5. **Show the card.** Present the X-Ray Card using the `read-x-ray-card` skill: verdict, verbatim evidence lines, and the coverage section.
6. **Say what was not checked.** Name every skipped check and unread file. If the version comparison was skipped, say so. Offline MCP scans use the deterministic checks only; say that the AI court did not run.
7. **Let the user decide.** For `malicious` or `suspicious`, advise against installing. For `could_not_be_checked`, say the result is unknown. For `clean`, say only that nothing was found in the parts that were read.

## Solidity contracts

For a contract, call the `scan_contract` MCP tool with the local `path` of the `.sol` file. It reads the file as text only, makes no network request, compiles and runs nothing, and uses the deterministic Contract Gate with no AI court. It is a source pattern scanner, not protocol security, and it never says "clean" or "safe". If the user has no local `.sol` file, **ask the user before any download**. Report the contract card with the `read-x-ray-card` rules, and never claim the contract is safe. A `could_not_be_checked` result means nothing is known.

## Do not

- Do not run, install or activate extension code to test it.
- Do not download anything without asking the user first.
- Do not state any percentage, rate or score that the tools did not return.
- Do not call a `could_not_be_checked` result safe.
