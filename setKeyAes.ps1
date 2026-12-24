<#
.SYNOPSIS
    Moves the AZUREADSSOACC account to AES-256, in the order Microsoft requires.

.DESCRIPTION
    Sets msDS-SupportedEncryptionTypes on the account to AES-256 only. The key has to be rolled over first, or
    seamless SSO can stop working. The script checks for a recent rollover before changing anything.

    The output includes the exact command to undo the change.

.PARAMETER domain
    The domain that holds the AZUREADSSOACC account. The default is this computer's domain.

.PARAMETER maxKeyAgeDays
    How recent the last rollover has to be. The default is 7 days.

.EXAMPLE
    .\setKeyAes.ps1 -WhatIf

.EXAMPLE
    .\setKeyAes.ps1 -domain contoso.com

.NOTES
    Author: Shannon Eldridge-Kuehn
    Date:   2026-12-24
    Requirements:
        - Windows PowerShell 5.1
        - ActiveDirectory PowerShell module
        - Domain administrator
        - A key rolled over with schedRolloverKerbKeys.ps1 in the last few days

.LINK
    https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-how-it-works
#>

#Requires -Version 5.1
#Requires -PSEdition Desktop
#Requires -Modules ActiveDirectory

[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
param(
    [string]$domain,
    [ValidateRange(1,30)]
    [int]$maxKeyAgeDays = 7
)

$ErrorActionPreference = 'Stop'
$attribute = 'msDS-SupportedEncryptionTypes'
$aes256 = 16

if (-not $domain) { $domain = (Get-ADDomain -Current LocalComputer).DNSRoot }
$server = (Get-ADDomain -Server $domain).PDCEmulator
$account = Get-ADComputer -Identity 'AZUREADSSOACC' -Server $server -Properties PasswordLastSet, $attribute
$current = $account.$attribute

if ($current -eq $aes256) { Write-Host "AZUREADSSOACC in $domain is already set to AES-256 only."; return }

if (-not $account.PasswordLastSet -or $account.PasswordLastSet -lt (Get-Date).AddDays(-$maxKeyAgeDays)) {
    throw "The key hasn't been rolled over in the last $maxKeyAgeDays days. Run schedRolloverKerbKeys.ps1 first."
}

if (-not $PSCmdlet.ShouldProcess("AZUREADSSOACC in $domain", 'Allow AES-256 only')) { return }
Set-ADComputer -Identity 'AZUREADSSOACC' -Server $server -Replace @{ $attribute = $aes256 } -Confirm:$false

$undo = if ($current) { "-Replace @{ '$attribute' = $current }" } else { "-Clear '$attribute'" }
[pscustomobject]@{
    Domain   = $domain
    Previous = if ($current) { $current } else { 'Not set' }
    Now      = "$aes256 (AES-256)"
    Undo     = "Set-ADComputer AZUREADSSOACC -Server $server $undo"
}
