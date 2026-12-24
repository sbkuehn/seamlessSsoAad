<#
.SYNOPSIS
    Creates a weekly scheduled task that checks your key, then logs a warning when a rollover is due.

.DESCRIPTION
    Copies checkKeyAge.ps1 into Program Files, where only administrators can edit the file, then registers a task to
    run that copy as SYSTEM. No passwords are stored anywhere.

    The task only checks. A person still does the rollover, which keeps MFA on your admin account.

.PARAMETER domain
    One or more domains to check. The default is this computer's domain. SYSTEM signs in as this computer, so other
    forests need a trust.

.PARAMETER maxAgeDays
    Warn when the key is older than this. The default is 23, which leaves a week to act before day 30.

.PARAMETER day
    The day of the week to run. The default is Monday.

.PARAMETER at
    The time to run. The default is 8:00 AM.

.PARAMETER remove
    Deletes the task plus the copied script.

.EXAMPLE
    .\scheduleKeyCheck.ps1 -WhatIf

.EXAMPLE
    .\scheduleKeyCheck.ps1

.EXAMPLE
    .\scheduleKeyCheck.ps1 -domain contoso.com,fabrikam.com -day Friday -at '06:30'

.EXAMPLE
    .\scheduleKeyCheck.ps1 -remove

.NOTES
    Author: Shannon Eldridge-Kuehn
    Date:   2026-12-24
    Requirements:
        - Windows PowerShell 5.1, opened as an administrator
        - ActiveDirectory PowerShell module on the same computer
        - Any domain-joined server
#>

#Requires -Version 5.1
#Requires -PSEdition Desktop
#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory

[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName='Create')]
param(
    [Parameter(ParameterSetName='Create')]
    [ValidatePattern('^[A-Za-z0-9.-]+$')]
    [string[]]$domain,
    [Parameter(ParameterSetName='Create')]
    [ValidateRange(1,3650)]
    [int]$maxAgeDays = 23,
    [Parameter(ParameterSetName='Create')]
    [System.DayOfWeek]$day = 'Monday',
    [Parameter(ParameterSetName='Create')]
    [datetime]$at = '08:00',
    [Parameter(Mandatory=$true, ParameterSetName='Remove')]
    [switch]$remove
)

$ErrorActionPreference = 'Stop'
$taskName = 'Seamless SSO key check'
$folder = Join-Path $env:ProgramFiles 'SeamlessSsoKit'

if ($remove) {
    if (-not $PSCmdlet.ShouldProcess($taskName, 'Delete the scheduled task plus its copied script')) { return }
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force -Confirm:$false }
    return
}

if (-not $PSCmdlet.ShouldProcess($taskName, "Create a task that runs every $day at $($at.ToShortTimeString())")) { return }

New-Item -ItemType Directory -Path $folder -Force | Out-Null
$script = Join-Path $folder 'checkKeyAge.ps1'
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'checkKeyAge.ps1') -Destination $script -Force
Unblock-File -LiteralPath $script

$arguments = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$script`" -writeEvent -maxAgeDays $maxAgeDays"
if ($domain) { $arguments += " -domain `"$($domain -join ',')`"" }

$task = @{
    TaskName    = $taskName
    Description = 'Logs event 1001 (source SeamlessSsoKit) when the seamless SSO Kerberos key needs attention.'
    Action      = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments
    Trigger     = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $day -At $at
    Principal   = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount
    Settings    = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
}
Register-ScheduledTask @task -Force | Out-Null

[pscustomobject]@{ Task = $taskName; Runs = "$day at $($at.ToShortTimeString())"; WarnsAfterDays = $maxAgeDays; Script = $script }
