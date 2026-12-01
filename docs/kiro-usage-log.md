# How Kiro was used in this project

This page records, plainly, what Kiro did and what it did not do. It exists so a reader can
tell which parts of the work came from Kiro features and which parts were written by hand
or with another assistant. Entries are added as work happens; nothing here is reconstructed
to look better than it was.

## What is in `.kiro/`

| Area | Files | Purpose |
| --- | --- | --- |
| Steering | `product.md`, `tech.md`, `testing.md`, `language.md`, `gulyabani-rules.md`, `honesty-rules.md`, `design-system.md` | Standing rules Kiro reads on every request (honesty wording, English-only project text, testing habits). |
| Specs | `core-detection-pipeline`, `web-ui`, `text-file-reading-and-wallet-word-match-fix`, `yaml-scan-false-alarms` | Requirements, design and task lists. The last two are bugfix specs. |
| Hooks | `honesty-check-on-save.json`, `audit-no-new-xfail.json` | On saving a Python file under `gulyabani/`, Kiro checks that no code path can label skipped or unread input as clean, and may run only the related tests. On saving a file under `tests/audit/`, Kiro checks that no `xfail` mark was added to hide a bug. Both hooks are read-only. |
| Agent | `agents/gulyabani-auditor.md`, `agents/gulyabani-auditor.json` | A read-only auditor (read tool only; no write, shell or web). It checks the code against the honesty rules and reports file, line and a verbatim quote. It never edits anything. The `.json` file is the same auditor in the format Kiro CLI loads (the CLI did not load the `.md` one). |
| Skills | `skills/gulyabani-triage/SKILL.md`, `skills/scan-before-install/SKILL.md`, `skills/read-x-ray-card/SKILL.md` | The first explains how to read an X-Ray Card (verdicts, evidence lines, "Could not be checked") and how to run a scan with `--fail-on`. The other two are copies of the Power's skills (scan before installing, report a card honestly), so they work without installing the Power; `tests/test_skill_copies.py` keeps the copies identical. |
| Workflow | `workflows/gulyabani-audit.workflow.json`, and the agents `gulyabani-hunter`, `gulyabani-devils-advocate`, `gulyabani-card-auditor`, `gulyabani-report-writer` (`.md` and `.json`) | Three independent read-only reviewers on one saved card, then one merge step. See the Kiro Workflows section below for the one real run and its limits. |
| MCP | `settings/mcp.json` | Registers this project's own MCP server (`python -m gulyabani.mcp_server`) so Kiro can call it; only `explain_verdict` is auto-approved. |

## Who wrote what

- **Specs and plans:** produced with Kiro's spec workflow (requirements or bugfix analysis,
  then design, then tasks).
- **`yaml-scan-false-alarms` spec:** the analysis and plan came from Kiro. Kiro's session in
  that run had no file-edit tool, so it could not apply its own plan. The code and test
  changes for rounds 2 and 3 of that fix were written by the developer's other assistant
  and checked against the spec. Task checkboxes in that spec were not ticked by Kiro.
- **A wrong claim in Kiro's plan, corrected:** the plan said U+FE0F would be flagged as an
  unprintable character. It is a printable mark in Python, so the claim and the matching
  test case were removed.
- **Running tests:** Kiro's agent sandbox could not run Python (it hides `urllib.parse`),
  so the full suite was run in Kiro's integrated terminal instead.

## Permission practice

Kiro permissions are set at user level, not per project. Commands were approved one time at
a time ("Allow", never "Always allow") for tests and read-only commands. Reverting changes
and updating Kiro were never used during this work.

## Checks run on 2026-11-29

- **Blocked-command test:** in a fresh Kiro chat the agent was asked to run one network
  command (`Invoke-WebRequest` against a public test site). It did not run. Kiro reported
  that a deny rule in `permissions.yaml` matched `Invoke-WebRequest *`, exit code -1, and no
  request went out. This shows the permission rule working. It does not show the sandbox's
  own network limit (`sandbox.json` is set to `enabled: true` with
  `networkAccess: COMMON_DEPENDENCIES`); that limit was not tested separately.
- **First commit date:** the first commit is dated 2026-11-10 (the Kiro steering files were
  added the same day), which is inside the contest window.
- **MCP servers:** the Kiro panel lists two servers, the project's own `gulyabani` server
  (4 tools) and its power-installed copy, both shown as connected.

## Kiro CLI and Kiro Crew (added 2026-11-30)

Until 2026-11-29 only the IDE had been used. On 2026-11-30 the CLI and Crew were installed and used on this project. Both run under the same Kiro account as the IDE.

**Kiro CLI 3.7.1** (installed on Windows with the official PowerShell installer from `cli.kiro.dev`).

- The first run of `kiro-cli chat --agent gulyabani-auditor` failed with "Mode 'gulyabani-auditor' not found": the CLI does not load the IDE's `.md` agent. A JSON twin, `.kiro/agents/gulyabani-auditor.json`, was added with the same prompt and the `fs_read` tool only.
- The auditor then ran headless and read-only: `kiro-cli chat --no-interactive --trust-workspace --trust-tools=fs_read --agent gulyabani-auditor "<prompt>"`.
- Its answer, kept unchanged in [kiro-cli-audit.md](kiro-cli-audit.md), lists eleven findings across the four honesty checks, with file, line and a quote for each. The agent said which files it did not read and that its line numbers are accurate to about one line. How each finding was handled is recorded in the triage section of that file.

**Kiro Crew 0.16.0** (open source, `github.com/kirodotdev/KiroCrew`, source install on Windows with Python 3.12 from `uv`; the dashboard build was skipped at install time because Node.js was not found then, and the gateway runs without the dashboard).

- A Crew scheduled job, `gulyabani-watch-review`, ran every 6 hours and every hour from 2026-12-01; we stopped it on the evening of 2026-12-01 (its scheduled tasks are disabled, the reviews it wrote stay in the record). It reads the cards written by the local watch scan (`scripts/run_watch_local.ps1`, 19 popular extensions, scanned by a Windows scheduled task) and reports which extensions are flagged, which could not be checked, which are clean and which changed since the previous card. [crew-watch-review.md](crew-watch-review.md) has the exact job prompt and the commands.
- The first run was checked against the cards by hand. Crew counted 9 of 19 as "flagged"; the cards say 5 suspicious, 4 could not be checked and 10 clean. Crew had counted the "could not be checked" ones as flagged. The job prompt was rewritten to name the card field (`verdict.verdict`) and to report the three groups separately; the second run matched the cards exactly.
- The Crew job reads and reports. It does not scan anything itself, never runs extension code and writes only its own summary line to `samples/watch/crew-review.jsonl`.
- The job only fires while the Crew gateway is running. On Windows, Crew has no background-service backend, so the gateway is started by a scheduled task at logon.

## Kiro Workflows (added 2026-11-30)

Workflows was already switched on in the IDE (the setting "Use workflows" shows "Only when asked"). One workflow was run once on 2026-11-30 (see the result below).

- Kiro was asked to write a recipe, but said it had no schema and no `validate_workflow` tool in this session, and it did not invent a result. The recipe was then written from the public Kiro documentation (the `parallel` node with `joinPolicy: allSettled`, `inputs`, the 50-step limit).
- `.kiro/workflows/gulyabani-audit.workflow.json`: one saved X-Ray Card goes in; a `parallel` node runs three independent, read-only reviewers (`gulyabani-hunter`, `gulyabani-devils-advocate`, `gulyabani-card-auditor`) and joins with `allSettled`; a last step (`gulyabani-report-writer`) merges the three reports. The four agents are in `.kiro/agents/` (IDE `.md` and CLI `.json`), each read-only.
- **First run, 2026-11-30 (Kiro `run_workflow`, input: the saved X-Ray Card of one real extension, `samples/watch/cards/Gruntfuggly.todo-tree-20261130T140326Z.json`).**
  - Attempt 1 was rejected by the schema check before any step started: the `report` step used `{{previous.output}}` right after a `parallel` node and the validator found no sibling step before it. Nothing ran and no file was changed. The fix came from the Kiro "Author workflows" page: the page says to reference earlier steps by id (`{{step-id.output}}`), and not to use `previous.output` inside a parallel branch. The report step now reads `{{hunter.output}}`, `{{devils-advocate.output}}` and `{{card-auditor.output}}`.
  - Attempt 2 passed validation and ran to the end: three reviewers completed, then the report step. So the recipe is valid and the parallel-then-merge shape works.
  - **The review result itself was weak.** The agents are read-only and can read plain files only, but the extension exists as a `.vsix` zip, so the card auditor answered "file missing" for all 3 file-and-line findings (no quote verified), the devil's advocate answered "cannot tell" for all 4 findings, and the hunter found nothing extra because it could not read the files. This run therefore proves that the workflow runs, not that the card is correct. A real check would need the archive unpacked where the agents can read it, or a code tool that reads inside archives; that is not done.
  - The final report text was only seen as Kiro's summary of the three step results, not as a saved file.
- **Second run, 2026-12-01 (fix for the weak first result).** The first run failed to prove anything because the extension was a `.vsix` zip the read-only agents could not open. This time the input was a Contract Gate card (`scan-contract --no-ai --output json`) for the made-up demo contract `samples/video/demo-wallet.sol`, which is plain text. All four steps succeeded.
  - Card auditor: the quote `require(tx.origin == owner, "not owner");` sits on line 13 exactly as the card says; the summary and reasons rest on that one finding; no unproven claims. It checked only that the quote is on the cited line, not that the finding is right.
  - Devil's Advocate: could not explain the finding as harmless; the check is the only guard on `sendTo`, which controls the transfer.
  - Hunter: confirmed the finding and added two minor notes that are not on the card (the payout on line 14 depends only on the `tx.origin` check; the pragma on line 3 is floating, `^0.8.0`). Both were checked by hand against the file and are correct.
  - The merged report text itself was not saved as a file (Kiro could not find the run's stored copy); the results above are Kiro's own summary of the three reviewer reports, checked by hand against the file. The card, the demo file and the run are local (`samples/workflow/`, never committed).
- This is a second look inside Kiro, not a replacement of the Gulyabani court. The product itself does not run on Kiro Workflows, so we do not claim that.

## Power install check from the public repo (2026-11-30)

The Power's MCP config (`power/gulyabani/mcp.json`) starts the server with `uvx --from git+https://github.com/Mavi-lab533/gulyabani gulyabani-mcp`. After the repository was made public it was started that way from an empty temporary folder, with a real MCP handshake (`initialize`, then `tools/list`): the handshake succeeded, the server reported itself as `gulyabani` 0.1.0 and listed four tools (`scan_archive`, `scan_contract`, `list_malicious_entries`, `explain_verdict`). First install, with downloads, took about 30 seconds; a second start took about 3 seconds. Limits: this was run on the author's own machine (Windows) with `uv` already installed, not on a second machine, and the URL is not pinned, so it follows the `main` branch. It checks the install and the handshake, not the scan results through the Power inside the IDE.

## `gulyabani kiro-setup` (added 2026-11-30)

A command that writes Kiro project files for a person who uses Gulyabani: `.kiro/steering/gulyabani-read-the-card.md` (always included; how to read an X-Ray Card honestly) and the read-only agent `gulyabani-card-reader` in the IDE format (`.md`) and the CLI format (`.json`, read tool only). It never overwrites an existing file without `--force`, refuses a path that leaves the project folder (including a symbolic link), and prints, but does not write, the MCP config, permission rules and `.kiroignore` advice.

- **Who wrote it:** the command and its nine tests were written by Claude outside Kiro, from the public Kiro documentation, and reviewed by running the full suite (3091 passed). Kiro did not write this feature.
- **What was checked:** the nine tests read the written files back (steering text, both agent formats, read-only tool lists), the keep-unless-forced rule, the dry run, the outside-the-folder refusal and the one-line error. The command was also run once on an empty folder and wrote the three files.
- **What was not checked:** the written files were not loaded into a second Kiro installation, so it is not shown that Kiro picks up the agent under that name or applies the steering in every surface. The symbolic-link test is skipped on a system that does not allow symbolic links.

**Not used.** Kiro Web (needs a paid Kiro plan and a GitHub connection to a public repository) and the Kiro mobile app. They are not claimed anywhere in the submission unless that changes.
