# Runs the AI court measurement on the held-out known-good set (the development set never started the court) with the Meta Model API.
# The key is asked for here, hidden, lives only in this window's memory, and is never written to a file.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$env:LLM_PROVIDER = "openai"
$env:LLM_BASE_URL = "https://api.meta.ai/v1"
# The model is fixed here, before the run.
$env:LLM_MODEL = "muse-spark-1.3"
# muse-spark-1.3 is a reasoning model: it spends most of its token budget thinking before it answers.
# With the default 1024 the answer was empty (probe: finish=length, 1022 reasoning tokens). 8192 leaves room.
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
uv run python scripts/measure.py --manifest measurements/known-good-heldout-manifest.json --ai
Write-Host "Bitti. Sonuc dosyalari measurements klasorunde. Bana 'bitti' yaz."
