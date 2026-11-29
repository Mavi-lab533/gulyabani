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
| Agent | `agents/gulyabani-auditor.md` | A read-only auditor (read tool only; no write, shell or web). It checks the code against the honesty rules and reports file, line and a verbatim quote. It never edits anything. |
| Skill | `skills/gulyabani-triage/SKILL.md` | Explains how to read an X-Ray Card (verdicts, evidence lines, "Could not be checked") and how to run a scan with `--fail-on`. |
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
