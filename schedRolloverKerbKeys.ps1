<#
.SYNOPSIS
    Rolls over the Kerberos decryption key for Microsoft Entra seamless single sign-on.

.DESCRIPTION
    Updates the key on the AZUREADSSOACC computer account in one Active Directory forest, then shares the new key
    with Microsoft Entra ID. Microsoft recommends a rollover at least every 30 days.

    By default you sign in interactively, which works with MFA. Saved credentials are still supported for the
    scheduled task in the original blog post, but only if the cloud account can sign in without MFA.

    Rolling the key twice in a row breaks seamless SSO until everyone's Kerberos tickets expire. The script checks
    the age of the key first. It stops if the last rollover was too recent.

.PARAMETER OnpremUser
    A domain administrator in the forest you're updating, written as DOMAIN\USERNAME. The account can't be a member of
    the Protected Users group. Leave this out to be prompted.

.PARAMETER CloudUser
    The UPN of a Hybrid Identity Administrator. Only used with -useSavedCredentials.

.PARAMETER useSavedCredentials
    Reads the passwords saved by encryptedStandardStringPW.ps1 instead of prompting.

.PARAMETER credentialPath
    The folder that holds the saved passwords. The default is C:\Scripts.

.PARAMETER minimumAgeHours
    Stops if the key was rolled more recently than this. The default is 24. Keep the value above your Kerberos ticket
    lifetime, which is 10 hours unless someone changed the policy.

.PARAMETER preservePermissions
    Use this if you were delegated rights to the AZUREADSSOACC account instead of being a domain admin.

.EXAMPLE
    .\schedRolloverKerbKeys.ps1 -WhatIf

    Checks the key without changing anything. You're still prompted for the domain account.

.EXAMPLE
    .\schedRolloverKerbKeys.ps1 -OnpremUser 'CONTOSO\admin'

    Prompts for the domain password, then opens the Microsoft Entra sign-in window.

.EXAMPLE
    .\schedRolloverKerbKeys.ps1 -useSavedCredentials -CloudUser 'sync-admin@contoso.com' -OnpremUser 'CONTOSO\admin'

    Runs unattended with the passwords saved by encryptedStandardStringPW.ps1.

.NOTES
    Author: Shannon Eldridge-Kuehn
    Date:   2026-12-24
    Requirements:
        - Run on the active Microsoft Entra Connect server, not one in staging mode
        - Windows PowerShell 5.1, opened as an administrator
        - ActiveDirectory PowerShell module
        - Domain administrator, plus Hybrid Identity Administrator in Microsoft Entra ID

.LINK
    https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-faq
#>

#Requires -Version 5.1
#Requires -PSEdition Desktop
#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory

[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High', DefaultParameterSetName='Interactive')]
param(
    [Parameter(ParameterSetName='Interactive')]
    [Parameter(Mandatory=$true, ParameterSetName='Saved')]
    [ValidatePattern('^[^\\]+\\[^\\]+$')]
    [string]$OnpremUser,
    [Parameter(Mandatory=$true, ParameterSetName='Saved')]
    [string]$CloudUser,
    [Parameter(Mandatory=$true, ParameterSetName='Saved')]
    [switch]$useSavedCredentials,
    [Parameter(ParameterSetName='Saved')]
    [string]$credentialPath = 'C:\Scripts',
    [ValidateRange(1,720)]
    [int]$minimumAgeHours = 24,
    [switch]$preservePermissions
)

$ErrorActionPreference = 'Stop'

function Get-SavedCredential([string]$user, [string]$file) {
    $password = Get-Content -LiteralPath (Join-Path $credentialPath $file) | ConvertTo-SecureString
    New-Object System.Management.Automation.PSCredential($user, $password)
}

# The domain credential comes first, since its domain decides which forest gets updated.
if ($useSavedCredentials) {
    $OnpremCred = Get-SavedCredential $OnpremUser 'onPrem_Encrypted_Password.txt'
    # An unattended task has nobody there to answer a confirmation prompt.
    if (-not $PSBoundParameters.ContainsKey('Confirm')) { $ConfirmPreference = 'None' }
}
else {
    $prompt = @{ Message = 'Domain administrator for the forest to update (DOMAIN\USERNAME)' }
    if ($OnpremUser) { $prompt.UserName = $OnpremUser }
    $OnpremCred = Get-Credential @prompt
}
if ($OnpremCred.UserName -notmatch '^[^\\]+\\[^\\]+$') { throw 'Enter the domain account as DOMAIN\USERNAME.' }
$domain = $OnpremCred.UserName.Split('\')[0]

# Ask the PDC emulator, because it hears about password changes before the other domain controllers.
$pdc = (Get-ADDomain -Server $domain -Credential $OnpremCred).PDCEmulator
$lookup = @{ Identity = 'AZUREADSSOACC'; Server = $pdc; Credential = $OnpremCred; Properties = 'PasswordLastSet' }
$before = (Get-ADComputer @lookup).PasswordLastSet
if ($before) {
    $ageHours = ((Get-Date) - $before).TotalHours
    Write-Host ("Last rollover in {0}: {1} ({2:N0} days ago)" -f $domain, $before, ($ageHours / 24))
    if ($ageHours -lt $minimumAgeHours) {
        throw "The key was rolled less than $minimumAgeHours hours ago. A second rollover now would break seamless SSO until tickets expire."
    }
}

if (-not $PSCmdlet.ShouldProcess("AZUREADSSOACC in $domain", 'Roll over the Kerberos decryption key')) { return }

# ADSync has to load before AzureADSSO on current versions of Microsoft Entra Connect.
Import-Module "$env:ProgramFiles\Microsoft Azure AD Sync\Bin\ADSync\ADSync.psd1"
Import-Module "$env:ProgramFiles\Microsoft Azure Active Directory Connect\AzureADSSO.psd1"

if ($useSavedCredentials) {
    $CloudCred = Get-SavedCredential $CloudUser 'azureAd_Encrypted_Password.txt'
    New-AzureADSSOAuthenticationContext -CloudCredentials $CloudCred
}
else {
    New-AzureADSSOAuthenticationContext
}

$status = Get-AzureADSSOStatus | ConvertFrom-Json
if (-not $status.Enable) { throw 'Seamless SSO is not enabled for this tenant, or the sign-in did not work. Nothing was changed.' }
Write-Host "Seamless SSO is set up in: $($status.Domains -join ', ')"

$update = @{ OnPremCredentials = $OnpremCred }
if ($preservePermissions) { $update.PreserveCustomPermissionsOnDesktopSsoAccount = $true }
Update-AzureADSSOForest @update

$after = (Get-ADComputer @lookup).PasswordLastSet
$rolled = $after -gt $before
if (-not $rolled) {
    Write-Warning "The new key isn't showing on $pdc yet. Wait for replication, then run checkKeyAge.ps1. Don't run this script again until you know."
}

[pscustomobject]@{ Domain = $domain; PreviousRollover = $before; LastRollover = $after; Confirmed = $rolled }
