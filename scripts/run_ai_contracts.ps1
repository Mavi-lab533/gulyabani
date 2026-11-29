# One paste, then it runs alone: commits the AI work so far, runs the AI court on the contract set, commits that too.
# The key is asked for here, hidden, lives only in this window's memory, and is never written to a file.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$env:LLM_PROVIDER = "openai"
$env:LLM_BASE_URL = "https://api.meta.ai/v1"
# The model and the answer budget are fixed here, before the run (muse-spark-1.3 is a reasoning model; see run_ai_measure.ps1).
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

Write-Host "1/3 Simdiye kadarki AI isi kaydediliyor (commit)..."
git add scripts/llm_check.py scripts/llm_probe.py scripts/run_ai_measure.ps1 scripts/run_ai_probe.ps1 scripts/run_ai_contracts.ps1 measurements/run-20261129T173944Z-ai.jsonl measurements/run-20261129T174110Z-ai.jsonl measurements/run-20261129T175018Z-ai.jsonl
git commit -m "Add Meta Model API check and AI measurement scripts, with the first AI court runs"
git push

Write-Host "2/3 Kontrat setinde AI mahkemesi calisiyor. Uzun surebilir, pencereyi kapatma, bilgisayari uyutma."
uv run python scripts/measure.py --manifest measurements/contracts-manifest.json --ai

Write-Host "3/3 Kontrat AI olcumu kaydediliyor (commit)..."
git add measurements/
git commit -m "Add the AI court run on the contract set"
git push
Write-Host "Bitti. Bana 'bitti' yaz."
