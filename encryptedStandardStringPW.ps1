<#
.SYNOPSIS
    Saves two passwords as encrypted text files for the unattended key rollover.

.DESCRIPTION
    Prompts for the domain account plus the Microsoft Entra account, then saves each password with
    ConvertFrom-SecureString. Windows encrypts the text for the user who runs this script on this computer. Nobody
    else can decrypt the files, including another admin. Sign in as the account that will run the scheduled task.

    You only need this script for schedRolloverKerbKeys.ps1 -useSavedCredentials. The interactive rollover doesn't
    store anything, which makes that option the safer choice.

.PARAMETER credentialPath
    The folder to save to. The default is C:\Scripts. The folder is created if needed.

.EXAMPLE
    .\encryptedStandardStringPW.ps1 -WhatIf

.EXAMPLE
    .\encryptedStandardStringPW.ps1

.EXAMPLE
    .\encryptedStandardStringPW.ps1 -credentialPath 'D:\Secure'

.NOTES
    Author: Shannon Eldridge-Kuehn
    Date:   2026-12-24
    Requirements:
        - Windows PowerShell 5.1, running as the account that will use the saved passwords
        - Run again whenever either password changes

.LINK
    https://learn.microsoft.com/powershell/module/microsoft.powershell.security/convertfrom-securestring
#>

#Requires -Version 5.1
#Requires -PSEdition Desktop

[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$credentialPath = 'C:\Scripts'
)

$ErrorActionPreference = 'Stop'
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

$files = [ordered]@{
    'onPrem_Encrypted_Password.txt'  = 'Domain administrator (DOMAIN\USERNAME)'
    'azureAd_Encrypted_Password.txt' = 'Hybrid Identity Administrator (username@companyname.com)'
}

foreach ($name in $files.Keys) {
    $file = Join-Path $credentialPath $name
    if (-not $PSCmdlet.ShouldProcess($file, "Save a password only $me can decrypt")) { continue }

    if (-not (Test-Path -LiteralPath $credentialPath)) { New-Item -ItemType Directory -Path $credentialPath | Out-Null }
    $credential = Get-Credential -Message $files[$name]
    $credential.Password | ConvertFrom-SecureString | Set-Content -LiteralPath $file

    # Limits the file to you, SYSTEM, plus the local Administrators group.
    icacls $file /inheritance:r /grant:r "${me}:F" '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "Couldn't lock down the permissions on $file. Check them by hand." }

    [pscustomobject]@{ File = $file; SavedFor = $credential.UserName; DecryptableBy = $me }
}
