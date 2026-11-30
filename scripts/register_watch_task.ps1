# Registers the Windows scheduled task "GulyabaniWatch": every 6 hours, only while the computer is plugged in.
# It runs scripts\run_watch_local.ps1, which scans a fixed list of popular extensions (rules only, offline of AI)
# and keeps every card under samples\watch. Nothing is sent anywhere. Remove it with:
#   Unregister-ScheduledTask -TaskName GulyabaniWatch -Confirm:$false
$repo = Split-Path -Parent $PSScriptRoot
$script = Join-Path $repo "scripts\run_watch_local.ps1"
$arg = "-NoProfile -ExecutionPolicy Bypass -File `"$script`""
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $arg -WorkingDirectory $repo
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 6)
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries:$false -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 2)
Register-ScheduledTask -TaskName "GulyabaniWatch" -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Get-ScheduledTask -TaskName "GulyabaniWatch" | Select-Object TaskName, State
