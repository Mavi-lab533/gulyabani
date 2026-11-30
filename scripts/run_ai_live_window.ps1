# Runs the AI court on the live-window archives that Stage 1 still flags after the rule changes of 2026-11-30.
# Usage: .\scripts\run_ai_live_window.ps1 -Manifest measurements\live-window-still-flagged-manifest.json
# The key is asked for here, hidden, lives only in this window's memory, and is never written to a file.
param([Parameter(Mandatory = $true)][string]$Manifest)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$env:LLM_PROVIDER = "openai"
$env:LLM_BASE_URL = "https://api.meta.ai/v1"
# The model is fixed here, before the run (same as the held-out known-good run).
$env:LLM_MODEL = "muse-spark-1.3"
$env:LLM_MAX_TOKENS = "8192"
$env:LLM_TIMEOUT_S = "180"
# The provider allows about 10 calls a minute. Stay under it so no call is refused.
$env:LLM_REQUESTS_PER_MINUTE = "8"
$env:LLM_RATE_LIMIT_RETRIES = "8"
$secure = Read-Host "Meta Model API anahtarini yapistir (gorunmez), Enter" -AsSecureString
$env:LLM_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)).Trim()
Remove-Variable secure
$check = uv run python scripts/llm_check.py
$check
if ($LASTEXITCODE -ne 0) { Write-Host "Anahtar veya model kabul edilmedi. Olcum baslatilmadi."; exit 1 }
if (($check | Out-String) -match "json_mode: rejected") { $env:LLM_JSON_MODE = "false"; Write-Host "JSON modu kapatildi (sunucu kabul etmedi)." }
Write-Host "Model: $env:LLM_MODEL"
uv run python scripts/measure.py --manifest $Manifest --ai
Write-Host "Bitti. Sonuc dosyalari measurements klasorunde."
