# Checks the Contract Gate fix: runs the whole test suite, re-measures the 161 contracts with the rules only
# (no AI, no key needed), shows the summary, and commits and pushes only when every test passed.
$ErrorActionPreference = "Continue"
Set-Location (Split-Path -Parent $PSScriptRoot)
Write-Host "1/3 Testler calisiyor..."
uv run pytest -q -p no:cacheprovider 2>&1 | Tee-Object -FilePath samples/test-run-contract-fix.txt | Select-Object -Last 15
$testsOk = ($LASTEXITCODE -eq 0)
Write-Host "2/3 Kontrat seti yeni kurallarla olculuyor (AI kapali)..."
uv run python scripts/measure.py --manifest measurements/contracts-manifest.json
$run = Get-ChildItem measurements/run-*-noai.jsonl | Sort-Object Name | Select-Object -Last 1
Write-Host "Ozet: $($run.Name)"
uv run python scripts/measure_summary.py $run.FullName
if (-not $testsOk) { Write-Host "TESTLER GECMEDI. Commit atilmadi. Bana 'bitti' yaz."; exit 1 }
Write-Host "3/3 Commit ve push..."
git add gulyabani/contract_gate/rules/rule_arithmetic.py gulyabani/contract_gate/rules/rule_access_control.py tests/contract_gate/fixtures/arithmetic_uncertain.sol tests/contract_gate/test_contract_gate_fixes_ruleset11.py docs/contract-gate-limits.md docs/contract-gate-changes-1.md $run.FullName
git commit -m "Fix Contract Gate false alarms on known-good code: unchecked blocks with bounds and caller-bound entry points"
git push
Write-Host "Bitti. Bana 'bitti' yaz."
