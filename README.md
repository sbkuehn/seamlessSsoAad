# Seamless SSO Key Kit

**Shannon Eldridge-Kuehn · December 24, 2026**

PowerShell scripts to roll over the Kerberos decryption key for Microsoft Entra seamless single sign-on, move that key to AES, then figure out if you still need the feature.

Seamless SSO signs people in to Microsoft 365 from a domain-joined computer without a password prompt. Behind the scenes is a computer account called `AZUREADSSOACC`, whose key is shared with Microsoft Entra ID. Anyone who steals that key can pretend to be your users. Microsoft recommends a new key at least every 30 days, but nothing rolls the key for you.

This repo started as the code for two blog posts:

- [Automatically Roll Over Kerberos Decryption Key with AAD Seamless Single Sign-On](https://wrongroadsworthtaking.com/post/automatically-roll-over-kerberos-decryption-key-with-aad-seamless-sign-on/)
- [ConvertFrom-SecureString Explained!](https://wrongroadsworthtaking.com/post/convertfrom-securestring-explained/)

> [!WARNING]
> **Coming from the 2021 post?** The monthly rollover still matters, but parts of the original setup are out of date. Read [what changed](#what-changed-since-2021) before you copy those steps.

## Do you still need seamless SSO?

Maybe not. Microsoft recommends the [primary refresh token](https://learn.microsoft.com/entra/identity/devices/concept-primary-refresh-token) for Windows 10, Windows Server 2016, or anything newer. Devices that are Entra joined or hybrid joined already sign in that way.

```mermaid
flowchart TD
    A[Is seamless SSO turned on?] -->|No| B[Nothing to do]
    A -->|Yes| C[Run findSsoUsage.ps1]
    C -->|Still in use| D[Roll the key every 30 days]
    D --> E[Move to AES]
    C -->|Nobody uses the feature| F[Turn the feature off]
```

## Quick start

Sign in to your active Microsoft Entra Connect server, then open Windows PowerShell 5.1 as an administrator. PowerShell 7 won't work, since these scripts need Windows PowerShell modules.

```powershell
git clone https://github.com/sbkuehn/seamlessSsoAad.git
cd seamlessSsoAad

# 1. See how old the key is
.\checkKeyAge.ps1

# 2. Preview the rollover, then do the real one
.\schedRolloverKerbKeys.ps1 -WhatIf
.\schedRolloverKerbKeys.ps1

# 3. Get a warning in the event log before the next one is due
.\scheduleKeyCheck.ps1
```

No git on the server? Download the zip, then run `Unblock-File *.ps1` in the extracted folder.

## Pick a script

| I want to... | Script | Changes anything? |
| --- | --- | --- |
| **Check** | | |
| See the key's age, encryption, or risky settings | [`checkKeyAge.ps1`](checkKeyAge.ps1) | No |
| Run that check every week | [`scheduleKeyCheck.ps1`](scheduleKeyCheck.ps1) | Adds a scheduled task |
| Find out who still uses seamless SSO | [`findSsoUsage.ps1`](findSsoUsage.ps1) | No |
| **Fix** | | |
| Roll over the key | [`schedRolloverKerbKeys.ps1`](schedRolloverKerbKeys.ps1) | Yes |
| Move the account from RC4 to AES-256 | [`setKeyAes.ps1`](setKeyAes.ps1) | Yes |
| **Unattended rollover only** | | |
| Save encrypted passwords for a scheduled task | [`encryptedStandardStringPW.ps1`](encryptedStandardStringPW.ps1) | Saves two files |

Every script that changes something accepts `-WhatIf`. Each one explains itself, too:

```powershell
Get-Help .\schedRolloverKerbKeys.ps1 -Full
```

## How to

### Roll over the key

```powershell
.\schedRolloverKerbKeys.ps1 -OnpremUser 'CONTOSO\admin'
```

You'll enter the domain password, confirm the change, then sign in to Microsoft Entra ID with MFA. The domain in front of the username decides which forest gets updated. More than one forest? Run the script once for each.

> [!IMPORTANT]
> Never roll the same forest twice in a row. Entra ID stops accepting the Kerberos tickets people already have, which breaks seamless SSO until those tickets expire. The script refuses to run if the key changed in the last 24 hours.

### Move from RC4 to AES

Order matters here. Roll the key first, or sign-ins can fail.

```powershell
.\schedRolloverKerbKeys.ps1
.\setKeyAes.ps1 -WhatIf
.\setKeyAes.ps1
```

Save the `Undo` command from the output. The next day, confirm nobody is getting RC4 tickets:

```powershell
.\findSsoUsage.ps1 | Where-Object Encryption -eq 'RC4'
```

### Get reminded instead of storing passwords

`scheduleKeyCheck.ps1` creates a weekly task that runs as SYSTEM with no saved passwords. The task only reads Active Directory. Point your monitoring tool at the Application log, source `SeamlessSsoKit`:

| Event | Meaning |
| --- | --- |
| 1000 | Key is healthy |
| 1001 | Something needs attention, such as an old key or RC4 |
| 1002 | The check failed |

### Run the rollover unattended

This is the approach from the original post. I'd use the reminder above instead, because this one keeps a domain admin password on the server. The cloud account also has to skip MFA, a setup many tenants block.

Still need the unattended version? Sign in as the account that will run the task, since nobody else can decrypt the saved files:

```powershell
.\encryptedStandardStringPW.ps1
.\schedRolloverKerbKeys.ps1 -useSavedCredentials -CloudUser 'sync-admin@contoso.com' -OnpremUser 'CONTOSO\admin' -WhatIf
```

Follow the post's Task Scheduler steps, but use this in **Add arguments**:

```text
-NoProfile -File "C:\Scripts\schedRolloverKerbKeys.ps1" -useSavedCredentials -CloudUser "sync-admin@contoso.com" -OnpremUser "CONTOSO\admin"
```

### Turn seamless SSO off

Look at a full week or more before you decide:

```powershell
.\findSsoUsage.ps1 -hours 168
```

If nobody needs the feature, run this on the Entra Connect server:

```powershell
Import-Module "$env:ProgramFiles\Microsoft Azure AD Sync\Bin\ADSync\ADSync.psd1"
Import-Module "$env:ProgramFiles\Microsoft Azure Active Directory Connect\AzureADSSO.psd1"
New-AzureADSSOAuthenticationContext
Enable-AzureADSSO -Enable $false

# Removes the AZUREADSSOACC account. Repeat for each forest.
Disable-AzureADSSOForest -OnPremCredentials (Get-Credential)
```

Don't leave the computer account behind. An old account with an old key is exactly what an attacker hopes to find.

## What changed since 2021

| The 2021 version | Today |
| --- | --- |
| Loads the `AzureADSSO` module by itself | `ADSync` has to load first on current versions of Entra Connect |
| Global Administrator for the cloud account | Hybrid Identity Administrator is enough |
| Turn off MFA or use an app password | Keep MFA on. App passwords can't be used for admin actions in PowerShell |
| No check for a recent rollover | Stops if the key was rolled in the last 24 hours |
| Doesn't mention encryption | Microsoft recommends AES-256, since the July 2026 Windows Server update changed the default from RC4 |
| Azure Active Directory | Microsoft Entra ID. The module names, folder names, plus `AZUREADSSOACC` stayed the same |

One more date to know: Microsoft says Entra Connect Sync needs [version 2.6.84.0 or later with application-based authentication](https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-version-history) by **April 7, 2027**, or syncing stops.

## Permissions

| Script | You need |
| --- | --- |
| `checkKeyAge.ps1` | Any domain account |
| `scheduleKeyCheck.ps1` | Local administrator |
| `findSsoUsage.ps1` | Rights to read the Security log on your domain controllers |
| `schedRolloverKerbKeys.ps1` | Domain administrator, Hybrid Identity Administrator, plus local administrator |
| `setKeyAes.ps1` | Domain administrator |

All of them use the ActiveDirectory module. Install that on a server with `Install-WindowsFeature RSAT-AD-PowerShell`.

## When something breaks

| What you see | What to try |
| --- | --- |
| People get password prompts right after a rollover | The key was probably rolled twice. Wait for tickets to expire (10 hours by default), or run `klist purge` on the affected computer. |
| The rollover fails with a domain admin account | Check whether the account is in the Protected Users group. Members can't do this. |
| The unattended task fails at the cloud sign-in | MFA is most likely required. Roll the key interactively instead. |
| "Key not valid for use in specified state" | The password files were saved by a different user or on a different computer. Run `encryptedStandardStringPW.ps1` again as the task's account. |
| A second forest can't be reached | Open TCP 3268 plus TCP 3269 from the Entra Connect server to that forest's global catalog. |
| `findSsoUsage.ps1` returns nothing | Turn on success auditing for Kerberos Service Ticket Operations, then give it a day. |

## Microsoft docs

- [Seamless SSO frequently asked questions](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-faq)
- [How seamless SSO works](https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-how-it-works)
- [Troubleshoot seamless SSO](https://learn.microsoft.com/entra/identity/hybrid/connect/tshoot-connect-sso)

## License

MIT. See [LICENSE.md](LICENSE.md).
