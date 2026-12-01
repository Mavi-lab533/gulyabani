# Runs the AI court live on the made-up demo contract (samples\video\demo-wallet.sol) and shows the card.
# Used for the demo video: one small harmless file, one court run, nothing is uploaded except that file's text.
# The key is asked for here, hidden, lives only in this window's memory, and is never written to a file.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$env:LLM_PROVIDER = "openai"
$env:LLM_BASE_URL = "https://api.meta.ai/v1"
$env:LLM_MODEL = "muse-spark-1.3"
$env:LLM_MAX_TOKENS = "8192"
$env:LLM_TIMEOUT_S = "180"
$env:LLM_REQUESTS_PER_MINUTE = "8"
$env:LLM_RATE_LIMIT_RETRIES = "8"
$secure = Read-Host "Paste the Meta Model API key (hidden), then press Enter" -AsSecureString
$env:LLM_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)).Trim()
Remove-Variable secure
$check = uv run python scripts/llm_check.py
if ($LASTEXITCODE -ne 0) { Write-Host "The key or the model was not accepted. The court was not started."; Remove-Item Env:LLM_API_KEY; exit 1 }
if (($check | Out-String) -match "json_mode: rejected") { $env:LLM_JSON_MODE = "false" }
Clear-Host
Write-Host "=== LIVE: Contract Gate + AI court - a made-up demo contract ==="
New-Item -ItemType Directory -Force samples\workflow | Out-Null
uv run gulyabani scan-contract samples\video\demo-wallet.sol | Tee-Object -FilePath samples\workflow\demo-wallet-court.txt
Remove-Item Env:LLM_API_KEY
Write-Host "Done."
