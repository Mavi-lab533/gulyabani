# Repeats the AI court run on the contract set with the CURRENT rules, then commits the result.
# The first AI run (20261129T175956Z) used the rules from before the false-alarm fixes, so it no longer matches the code.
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
$secure = Read-Host "Meta Model API anahtarini yapistir (gorunmez), Enter" -AsSecureString
$env:LLM_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)).Trim()
Remove-Variable secure
$check = uv run python scripts/llm_check.py
$check
if ($LASTEXITCODE -ne 0) { Write-Host "Anahtar veya model kabul edilmedi. Olcum baslatilmadi."; exit 1 }
if (($check | Out-String) -match "json_mode: rejected") { $env:LLM_JSON_MODE = "false"; Write-Host "JSON modu kapatildi (sunucu kabul etmedi)." }
Write-Host "Kontrat setinde AI mahkemesi calisiyor (yaklasik 25 dakika). Pencereyi kapatma, bilgisayari uyutma."
uv run python scripts/measure.py --manifest measurements/contracts-manifest.json --ai
git add measurements/
git commit -m "Repeat the AI court run on the contract set with the current rules"
git push
Write-Host "Bitti."
