# Asks the Meta Model API one small JSON question and shows how it answers. The key is asked for hidden and not saved.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$secure = Read-Host "Meta Model API anahtarini yapistir (gorunmez), Enter" -AsSecureString
$env:LLM_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)).Trim()
Remove-Variable secure
$env:LLM_MODEL = "muse-spark-1.3"
uv run python scripts/llm_probe.py *> samples/probe.txt
Get-Content samples/probe.txt
Write-Host "Bitti. Bana 'probe bitti' yaz."
