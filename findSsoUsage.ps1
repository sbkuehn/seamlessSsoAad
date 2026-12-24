<#
.SYNOPSIS
    Finds out who still uses seamless SSO, so you know whether you can turn the feature off.

.DESCRIPTION
    Reads event 4769 from your domain controllers. That event is logged each time someone asks for a Kerberos ticket to
    AZUREADSSOACC. Results are grouped by user, computer address, plus encryption type. Nothing is changed.

    An empty result only means something if auditing was on the whole time. The script warns you when a security log
    doesn't reach back far enough.

.PARAMETER domainController
    One or more domain controllers to read. The default is every domain controller in this computer's domain.

.PARAMETER hours
    How far back to look. The default is 24.

.EXAMPLE
    .\findSsoUsage.ps1

.EXAMPLE
    .\findSsoUsage.ps1 -hours 168 | Export-Csv .\seamless-sso-usage.csv -NoTypeInformation

.EXAMPLE
    .\findSsoUsage.ps1 | Where-Object Encryption -eq 'RC4'

    Shows who is still getting RC4 tickets. Handy after setKeyAes.ps1.

.NOTES
    Author: Shannon Eldridge-Kuehn
    Date:   2026-12-24
    Requirements:
        - Windows PowerShell 5.1
        - ActiveDirectory PowerShell module
        - Rights to read the Security log on each domain controller
        - Success auditing for Kerberos Service Ticket Operations on each domain controller

.LINK
    https://learn.microsoft.com/entra/identity/hybrid/connect/tshoot-connect-sso
#>

#Requires -Version 5.1
#Requires -PSEdition Desktop
#Requires -Modules ActiveDirectory

[CmdletBinding()]
param(
    [string[]]$domainController,
    [ValidateRange(1,8760)]
    [int]$hours = 24
)

$ErrorActionPreference = 'Stop'
if (-not $domainController) {
    $local = (Get-ADDomain -Current LocalComputer).DNSRoot
    $domainController = (Get-ADDomainController -Filter * -Server $local).HostName
}

$since = (Get-Date).AddHours(-$hours)
$milliseconds = [long]$hours * 3600000
$query = "*[System[(EventID=4769) and TimeCreated[timediff(@SystemTime) <= $milliseconds]] and " +
         "EventData[Data[@Name='ServiceName']='AZUREADSSOACC`$']]"
$encryptionNames = @{ '0x11' = 'AES128'; '0x12' = 'AES256'; '0x17' = 'RC4'; '0x18' = 'RC4' }

$tickets = foreach ($server in $domainController) {
    try {
        $oldest = Get-WinEvent -ComputerName $server -LogName Security -MaxEvents 1 -Oldest
        if ($oldest.TimeCreated -gt $since) { Write-Warning "The security log on $server only goes back to $($oldest.TimeCreated)." }
        $events = Get-WinEvent -ComputerName $server -LogName Security -FilterXPath $query
    }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Write-Warning "Couldn't read ${server}: $($_.Exception.Message)" }
        continue
    }
    foreach ($entry in $events) {
        $data = @{}
        foreach ($item in ([xml]$entry.ToXml()).Event.EventData.Data) { $data[$item.Name] = $item.'#text' }
        # Skips requests that failed, since no ticket was issued.
        if ($data.Status -ne '0x0') { continue }
        $type = $encryptionNames[$data.TicketEncryptionType]
        [pscustomobject]@{
            User       = $data.TargetUserName
            Address    = $data.IpAddress -replace '^::ffff:'
            Encryption = if ($type) { $type } else { $data.TicketEncryptionType }
            Time       = $entry.TimeCreated
        }
    }
}

if (-not $tickets) {
    Write-Host "No seamless SSO tickets found in the last $hours hours. Confirm auditing is on before you call the feature unused."
    return
}

$tickets | Group-Object User, Address, Encryption | ForEach-Object {
    [pscustomobject]@{
        User       = $_.Group[0].User
        Address    = $_.Group[0].Address
        Encryption = $_.Group[0].Encryption
        Tickets    = $_.Count
        LastSeen   = ($_.Group | Measure-Object Time -Maximum).Maximum
    }
} | Sort-Object LastSeen -Descending
