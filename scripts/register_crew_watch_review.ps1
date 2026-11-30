# Registers the Kiro Crew job that reviews the local watch scan, and a logon task that starts the Crew gateway.
# Needs Kiro Crew installed (see docs/crew-watch-review.md). Set KIROCREW_DIR if it is not in %USERPROFILE%\KiroCrew.
$crewDir = if ($env:KIROCREW_DIR) { $env:KIROCREW_DIR } else { Join-Path $env:USERPROFILE "KiroCrew" }
$repo = Split-Path -Parent $PSScriptRoot
$crew = Join-Path $crewDir ".venv\Scripts\kirocrew.exe"
$msg = "Review the newest Gulyabani watch scan. Work only inside $repo. Read samples\watch\watch-log.jsonl and, for each extension, its newest and its previous card under samples\watch\cards. The verdict of a card is the field verdict.verdict (one of clean, could_not_be_checked, suspicious, malicious). Count and list three groups separately: flagged (suspicious or malicious), could_not_be_checked, clean. For each flagged card, quote the first reason from verdict.reasons verbatim, and list every extension whose verdict or findings changed since its previous card. Never run extension code, never edit repository files, never use the network. Append one JSON line with keys utc, cards_read, flagged, unchecked, clean_count and changed to samples\watch\crew-review.jsonl."
& $crew cron add "gulyabani-watch-review" $msg --every 21600 --approval-mode auto
$action = New-ScheduledTaskAction -Execute $crew -Argument "gateway" -WorkingDirectory $crewDir
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName "GulyabaniCrewGateway" -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Get-ScheduledTask -TaskName "GulyabaniCrewGateway" | Select-Object TaskName, State
