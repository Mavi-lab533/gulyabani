# Local backup for the hourly GitHub job: lists new Open VSX versions into samples/live/local-index.jsonl.
# It downloads no extension and runs no extension code, and it needs no key. A version that was published
# while the computer was off is still listed by the next run, because the list is read newest-first until a
# version that is already in the file. Read the result later with: live_window.py --from-index <file>.
$ErrorActionPreference = "Continue"
Set-Location (Split-Path -Parent $PSScriptRoot)
New-Item -ItemType Directory -Force samples\live | Out-Null
$stamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$out = uv run python scripts/live_window.py --index-only --index-file samples/live/local-index.jsonl 2>&1 | Out-String
Add-Content -Path samples\live\local-index.log -Value "[$stamp] exit=$LASTEXITCODE $($out.Trim())"
