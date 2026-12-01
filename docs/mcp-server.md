# Local MCP server

`python -m gulyabani.mcp_server` (or `uv run python -m gulyabani.mcp_server`) starts a small
Model Context Protocol server on stdio, so an editor such as Kiro can ask Gulyabani questions.
It is written by hand (no MCP SDK): JSON-RPC 2.0, one message per line on stdin and stdout.
stdout carries only protocol messages; logs go to stderr (level from `GULYABANI_MCP_LOG`,
default `WARNING`).

## What it exposes

| Tool | Input | What it returns |
|---|---|---|
| `scan_archive` | `path` to a local `.vsix` or `.zip`; optional `previous_path` to an earlier version of the same extension | The X-Ray Card as JSON, made by the normal pipeline offline with Stage 1 only, plus `version_diff`: `{"status": "compared", ...}` or `{"status": "skipped", "note": "version diff skipped: no earlier version available ..."}`. A skipped diff is also listed in `skipped_checks`. |
| `scan_contract` | `path` to a local Solidity `.sol` file | The contract card as JSON (`contract_verdict` is `findings`, `no_findings_by_these_rules` or `could_not_be_checked`), built by the same code as `gulyabani scan-contract` and `POST /scan/contract`. It is a source pattern scanner, not protocol security, and it never says a contract is clean or safe. The file is read as text only; nothing is compiled or run, and the AI court never runs. A path that is missing, not a regular file, not `.sol`, over the archive size limit (`MAX_ARCHIVE_SIZE_MB`), too large for the Contract Gate or not UTF-8 text gives `could_not_be_checked` with the reason. Nothing is stored. |
| `list_malicious_entries` | none | The entries of the saved copy of the Open VSX malicious list, each with its source URL, the time the copy was saved, its age in seconds and `stale` (older than `MALICIOUS_LIST_MAX_AGE_S`). A database that cannot be read is reported as such, not as "no saved copy". |
| `explain_verdict` | `verdict`: `malicious`, `suspicious`, `clean` or `could_not_be_checked` | A short plain-English explanation. |

Protocol methods: `initialize` (answers with the client's `protocolVersion` if it is one of
2024-11-05, 2025-03-26, 2025-06-18, otherwise 2024-11-05), the `notifications/initialized`
notification (no reply), `ping`, `tools/list`, `tools/call`. Any other method gets a JSON-RPC
"method not found" error. A line that is not valid JSON gets a parse error; the server keeps running.

## What it does not do

- **No network.** Every check that needs the network (Evil Twin, popular-extensions list,
  malicious-list refresh) is skipped. Because a check was skipped, a scan with no findings is
  `could_not_be_checked`, never `clean`. Findings from the code still make it `suspicious`, and a
  match in the saved malicious-list copy still makes it `malicious`.
- **No AI.** The Hunter and the Devil's Advocate never run; the verdict is the Stage 1 verdict.
- **No writes to your data.** The scan uses a temporary database that is deleted afterwards. The
  saved malicious list is read from your database (`DATABASE_PATH`) in read-only mode and copied
  into the temporary one. Nothing is cached between calls.
- **No code is run.** The archive is read in memory, as in a normal scan.
- **It reads any local path you give it.** The path is not limited to the project folder. Do not
  auto-approve `scan_archive` or `scan_contract` in your editor.
- **A file that cannot be scanned** (missing, not `.vsix`/`.zip`, too large, not a zip, no valid
  `package.json` with publisher, name and version) gives `could_not_be_checked` with the reason.
- The version history is not known offline. Possession (a change between versions) is checked only
  when `previous_path` gives an earlier archive of the same extension; otherwise the result says
  "version diff skipped: no earlier version available" and never reads as "no changes".
- **No AI court.** Every card says "AI court skipped: the MCP server works offline and never calls an AI model".

## Registering it in Kiro

Workspace file `.kiro/settings/mcp.json`:

```json
{
  "mcpServers": {
    "gulyabani": {
      "command": "uv",
      "args": ["run", "python", "-m", "gulyabani.mcp_server"],
      "env": {},
      "disabled": false,
      "autoApprove": ["explain_verdict"]
    }
  }
}
```

## Starting it from the Power (uvx)

The console script `gulyabani-mcp` starts the same stdio server as `python -m gulyabani.mcp_server`.
Kiro copies a Power into its own folder and runs its command from there, and it has no
workspace-folder variable. So `power/gulyabani/mcp.json` does not use the project folder. It runs:

```json
{
  "command": "uvx",
  "args": ["--from", "git+https://github.com/Mavi-lab533/gulyabani@kiroween-2026", "gulyabani-mcp"]
}
```

- **Needs uv and network access.** `uv` must be installed, and GitHub must be reachable each time
  the server starts (uv may reuse its cache).
- **It downloads and runs this project's own code** from the repository, on your machine.
- **Private repository.** Until the repository is public (before submission), the command above
  cannot fetch it. Use a local checkout and edit the args to
  `["run", "--directory", "<path to the checkout>", "python", "-m", "gulyabani.mcp_server"]`
  with `"command": "uv"`.
- **Not pinned.** The URL follows the default branch. For a release, pin it to a tag or commit
  (open item 32.6 in `tasks.md`; no tag exists yet).
- **Not verified.** The uvx path has not been verified against the public repository yet.

Only `explain_verdict` is auto-approved, because it reads nothing. `scan_archive`, `scan_contract` and
`list_malicious_entries` read files and must be approved each time.
