<#
.SYNOPSIS
    Shows how old your seamless SSO key is, plus anything risky about the account that holds the key.

.DESCRIPTION
    Reads the AZUREADSSOACC computer account in each domain you name. Reports the last rollover, the Kerberos
    encryption types, any delegation settings, plus where the account lives. Nothing is changed.

    No admin rights or cloud sign-in needed, so this one is safe to run on a schedule. See scheduleKeyCheck.ps1.

.PARAMETER domain
    One or more domains that hold an AZUREADSSOACC account. The default is this computer's domain.

.PARAMETER maxAgeDays
    A key older than this is overdue. The default is 30, which matches Microsoft's guidance.

.PARAMETER writeEvent
    Also writes the result to the Application event log under the source SeamlessSsoKit. Needs an administrator the
    first time. Event 1000 is healthy, 1001 needs attention, 1002 means the check failed.

.EXAMPLE
    .\checkKeyAge.ps1

.EXAMPLE
    .\checkKeyAge.ps1 -domain contoso.com,fabrikam.com | Format-List

.EXAMPLE
    .\checkKeyAge.ps1 -maxAgeDays 25 -writeEvent

.NOTES
    Author: Shannon Eldridge-Kuehn
    Date:   2026-12-24
    Requirements:
        - Windows PowerShell 5.1
        - ActiveDirectory PowerShell module
        - Any account that can read Active Directory

.LINK
    https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-how-it-works
#>

#Requires -Version 5.1
#Requires -PSEdition Desktop
#Requires -Modules ActiveDirectory

[CmdletBinding()]
param(
    [string[]]$domain,
    [ValidateRange(1,3650)]
    [int]$maxAgeDays = 30,
    [switch]$writeEvent
)

$ErrorActionPreference = 'Stop'
$source = 'SeamlessSsoKit'

function Write-KitEvent([int]$id, [string]$type, [string]$message) {
    if (-not $writeEvent) { return }
    if (-not [System.Diagnostics.EventLog]::SourceExists($source)) { New-EventLog -LogName Application -Source $source }
    Write-EventLog -LogName Application -Source $source -EventId $id -EntryType $type -Message $message
}

function Get-EncryptionName($value) {
    if (-not $value) { return 'Not set (uses the domain default)' }
    $bits = [ordered]@{ 1 = 'DES-CRC'; 2 = 'DES-MD5'; 4 = 'RC4'; 8 = 'AES128'; 16 = 'AES256' }
    ($bits.GetEnumerator() | Where-Object { $value -band $_.Key } | ForEach-Object { $_.Value }) -join ', '
}

try {
    # A scheduled task passes "a.com,b.com" as one string, so split the list here.
    $domains = @($domain -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($domains.Count -eq 0) { $domains = @((Get-ADDomain -Current LocalComputer).DNSRoot) }
}
catch {
    Write-KitEvent 1002 'Error' "Couldn't find this computer's domain. $($_.Exception.Message)"
    throw
}

$properties = 'PasswordLastSet', 'msDS-SupportedEncryptionTypes', 'TrustedForDelegation', 'TrustedToAuthForDelegation',
              'msDS-AllowedToDelegateTo', 'PrincipalsAllowedToDelegateToAccount'

foreach ($name in $domains) {
    try {
        $account = Get-ADComputer -Identity 'AZUREADSSOACC' -Server $name -Properties $properties
    }
    catch {
        Write-KitEvent 1002 'Error' "Couldn't read AZUREADSSOACC in $name. $($_.Exception.Message)"
        Write-Error "Couldn't read AZUREADSSOACC in $name. $($_.Exception.Message)" -ErrorAction Continue
        continue
    }

    $findings = @()
    $ageDays = $null
    if ($account.PasswordLastSet) { $ageDays = [int][Math]::Floor(((Get-Date) - $account.PasswordLastSet).TotalDays) }
    if ($null -eq $ageDays) { $findings += 'No rollover date found' }
    elseif ($ageDays -gt $maxAgeDays) { $findings += "Rollover overdue ($ageDays days)" }

    # 7 covers both DES types plus RC4.
    $encryption = $account.'msDS-SupportedEncryptionTypes'
    if (-not $encryption) { $findings += 'Encryption type not set to AES' }
    elseif ($encryption -band 7) { $findings += 'RC4 or DES still allowed' }

    $delegation = $account.TrustedForDelegation -or $account.TrustedToAuthForDelegation -or
                  @($account.'msDS-AllowedToDelegateTo' | Where-Object { $_ }).Count -gt 0 -or
                  @($account.PrincipalsAllowedToDelegateToAccount | Where-Object { $_ }).Count -gt 0
    if ($delegation) { $findings += 'Kerberos delegation is configured' }

    $result = [pscustomobject]@{
        Domain       = $name
        LastRollover = $account.PasswordLastSet
        AgeDays      = $ageDays
        Encryption   = Get-EncryptionName $encryption
        Delegation   = $delegation
        Findings     = if ($findings) { $findings -join '; ' } else { 'None' }
        Location     = $account.DistinguishedName
    }
    if ($findings) { Write-KitEvent 1001 'Warning' "${name}: $($result.Findings)" }
    else { Write-KitEvent 1000 'Information' "${name}: key is $ageDays days old with no findings." }
    $result
}
