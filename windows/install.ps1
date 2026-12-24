<#
.SYNOPSIS
  Installs or removes the paqet client on Windows. Run it in an elevated PowerShell as the user who will use the client.

.EXAMPLE
  .\install.ps1 -Action Install -ProfilePath C:\Users\me\Downloads\profile.json
  .\install.ps1 -Action Uninstall -Purge

  Install copies paqet.exe to Program Files, imports the profile and registers a task that starts the client when this user
  logs on. The secrets are encrypted for this user (DPAPI), so another user or a system service cannot start the client.
  Uninstall signs the client off, stops it and removes the program and the task; -Purge also deletes the configuration and the secrets.

  Npcap is needed and is not installed by this script: its licence does not allow that. Get it from https://npcap.com.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidateSet('Install', 'Uninstall')][string]$Action,
  [string]$ProfilePath,
  [string]$ConfigDir = (Join-Path $env:LOCALAPPDATA 'paqet'),
  [switch]$Purge
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$TaskName = 'paqet client'
$ProgramDir = Join-Path $env:ProgramFiles 'paqet'
$Exe = Join-Path $ProgramDir 'paqet.exe'
$Config = Join-Path $ConfigDir 'client.yaml'

function Invoke-Paqet {
  & $Exe @args
  if ($LASTEXITCODE -ne 0) { throw "paqet $($args[0]) failed" }
}

function Stop-Client {
  if (-not (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) { return }
  if ((Test-Path $Exe) -and (Test-Path $Config)) {
    # Signs off at the server. Fails harmlessly if the client is not running.
    $ErrorActionPreference = 'Continue'
    & $Exe stop -c $Config 2>&1 | Out-Null
    $ErrorActionPreference = 'Stop'
  }
  Stop-ScheduledTask -TaskName $TaskName
  # The file of a running program cannot be replaced or deleted.
  Get-Process -Name paqet -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Exe } | ForEach-Object {
    if (-not $_.WaitForExit(5000)) { $_.Kill(); $_.WaitForExit() }
  }
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this script in an elevated PowerShell (Run as administrator).'
}

if ($Action -eq 'Uninstall') {
  Stop-Client
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false }
  if ($Purge -and (Test-Path $ConfigDir) -and (Test-Path $Exe)) {
    Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $ConfigDir 'client.log')
    Invoke-Paqet forget --dir $ConfigDir
  }
  if (Test-Path $ProgramDir) { Remove-Item -Recurse -Force $ProgramDir }
  Write-Output 'paqet was removed.'
  if (-not $Purge -and (Test-Path $Config)) { Write-Output "The configuration and the secrets are still in $ConfigDir." }
  return
}

$source = Join-Path $PSScriptRoot 'paqet_windows_amd64.exe'
if (-not (Test-Path $source)) { throw "$source is missing: extract the whole archive first." }
Stop-Client
New-Item -ItemType Directory -Force $ProgramDir | Out-Null
Copy-Item -Force $source $Exe

if ($ProfilePath) { Invoke-Paqet import $ProfilePath --dir $ConfigDir --force }
if (-not (Test-Path $Config)) { throw "No configuration in ${ConfigDir}: pass -ProfilePath." }

$log = Join-Path $ConfigDir 'client.log'
# conhost --headless keeps a console window from staying open on the desktop.
$run = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\conhost.exe') -WorkingDirectory $ConfigDir `
  -Argument "--headless `"$Exe`" run -c `"$Config`" --log-file `"$log`""
$logon = New-ScheduledTaskTrigger -AtLogOn -User $id.Name
$as = New-ScheduledTaskPrincipal -UserId $id.Name -LogonType Interactive -RunLevel Highest
$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
  -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
Register-ScheduledTask -Force -TaskName $TaskName -Action $run -Trigger $logon -Principal $as -Settings $set | Out-Null

if (Test-Path (Join-Path $env:SystemRoot 'System32\Npcap\wpcap.dll')) {
  Start-ScheduledTask -TaskName $TaskName
  Write-Output "Installed and started. Status: & '$Exe' status -c '$Config'"
} else {
  Write-Warning 'Npcap is not installed. Install it from https://npcap.com, then log on again or start the task "paqet client".'
}
