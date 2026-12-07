# Handling the evidence: storage, access and retention

What a TenantKeep Posture run leaves on disk, how sensitive each part is, who can read it, and how long to keep it.
The module only reads the tenant; everything here is about the files it writes on the machine that runs it, or, for
the scheduled run, in the customer's own storage account. Nothing on this page leaves your environment
([footprint.md](footprint.md)).

## What a run writes, and where

A run made by `Start-PostureRun` goes in its own new folder under the output root, `~/tenantkeep/evidence` unless the
profile's `outputRoot` or `-OutRoot` says otherwise. The client folder, one per tenant, is `~/tenantkeep/clients/<name>`
unless `-Client` names another.

| Where | What | How sensitive |
|---|---|---|
| `<run>/evidence/` | Every collector's file, as Microsoft returned it: Entra ID, Intune, Exchange, Purview, SharePoint, Teams, Defender, Azure, the Conditional Access snapshot, the sign-in tallies, and for a hybrid tenant the Active Directory files | High. The tenant's directory in files: user principal names and display names, group, device, mailbox and site names, role assignments, app registrations, policy settings |
| `<run>/affected/` | One CSV per failed check, every account, device, site or app it names | High. Names of people and objects, not redacted |
| `<run>/report.html`, `report.md`, `ai-brief.md`, `findings.csv`, `findings.json` | The report and the findings | High. They name the tenant and the objects behind each finding |
| `<run>/share/` | Only with `-Redact`: copies of the report, the AI brief and findings.json with the names of the tenant and its objects replaced by placeholders; the diagnostics zip (`Export-PostureDiagnostics`) goes here too | Lower. Meant to be sent outside the team, after someone reads it: a name in no evidence file, such as one in a service's error message, can survive |
| `<run>/logs/` | The console transcript, the run plan (`run.json`), the check results (`checks.json`), the call ledger, the journal of each step, the run lock; with `-Redact`, `redaction-key.csv` | Medium. The transcript holds what the console showed, including the signed-in account. `redaction-key.csv` maps every placeholder back to the real name: as sensitive as the evidence, and never sent with the share copy |
| `<run>/errors/` | What could not be read and why | Medium. Service error messages, which can name objects |
| `<run>/evidence/*.part`, the cursor in `logs/` | While a list is being read: the rows so far, and where to carry on | High while they exist; they go when the list finishes |
| `~/tenantkeep/clients/<name>/` | `profile.json`, `brand.json`, `exceptions.json`, `tenantkeep.lic`, `imports/` (reports filed with `Import-PostureSharingReport`), `hybrid/` (the AD collector's files for later runs) | Medium to high. The profile and exceptions name accounts and groups; `hybrid/` holds the domain's accounts. The licence is a signed file naming the customer and the tenant, not a secret |
| A temporary folder, while it runs | `Export-PostureDiagnostics` builds its zip in one, `-Format Pdf` gives the browser a throwaway profile in one, and `Import-PostureEvidence` unpacks a zip into one | As what they hold; each is removed when the command finishes |

### No passwords, secrets or tokens

The evidence is configuration and object metadata. It holds no mail or file content and no passwords. BitLocker is
read as which devices have a recovery key escrowed, never the key (`BitlockerKey.ReadBasic.All`). The banned password
list is kept as a count. The sign-in read's checkpoint holds keyed hashes, not account names.

The module writes no access token, refresh token or secret to disk. Its own sign-in keeps its tokens in memory for the
life of the PowerShell session, and `Disconnect-PostureSession` clears them. The Exchange and Purview collection runs in
a second process that receives a Graph access token over standard input and asks the first process for a fresh one
through a local pipe guarded by a one-time secret held in memory; neither is written to a file. Azure is opened with
`Connect-AzAccount -Scope Process`, so the token never reaches the saved Az context. The scheduled run's Purview
certificate is read from the customer's Key Vault into memory with an ephemeral key, never saved.

Two sign-ins are made by Microsoft's own modules rather than by TenantKeep: Purview, when the Exchange module opens its
own window, and the Teams module's own sign-in that `-TeamsAppSignIn` asks for. How those modules keep their tokens is
theirs to decide (verify for each module version). The manual path's tokens from the Azure CLI ([collection.md](collection.md))
come from the Azure CLI's own token cache under `~/.azure`, which is the Azure CLI's, not the module's.

## Who can read it

Every folder the module creates for evidence, run output or client data is readable and writable by its owner only,
from the moment it exists: the permissions are given in the call that creates the folder.

- **macOS and Linux:** mode 700. No other account on the machine can list or open the folder, so the files inside are
  out of reach whatever their own mode. Files are not changed one by one. Root, like an administrator on Windows, can
  read any file whatever its mode.
- **Windows:** the folder's access list grants full control to the signed-in user, SYSTEM and the local Administrators
  group, inherited by everything inside, with inheritance from the parent turned off. Those are the three a Windows
  profile folder grants by default. SYSTEM runs backup, indexing and the antivirus scan; a local administrator can take
  ownership of any file whatever the list says, so naming the group says plainly what was already true. Everyone else,
  including Users and Authenticated Users, has no access. If Windows refuses to create the folder with its list (verify
  which file systems do), the module creates it plainly and sets the list straight after: for that moment the folder
  has what its parent grants.

That covers `~/tenantkeep` itself and `clients/` when the module makes them, each client folder and its `imports/` and
`hybrid/`, the output root, each run folder and its `evidence/`, `errors/`, `logs/`, `affected/` and `share/`, a report
or findings folder named with `-OutputPath` that did not exist yet, and the temporary folders above.

A folder that was already there is left as it is, whoever made it. The module never loosens a permission, and it does
not tighten a folder you made or shared on purpose: an output root on a team share stays as the share's owner set it.
Each run folder is always new, so a run's evidence is protected whatever the folder above it allows. A
`~/tenantkeep` or client folder made by a release before 0.4.3 keeps what it had; to tighten one yourself:

```text
macOS, Linux:  chmod 700 ~/tenantkeep ~/tenantkeep/clients ~/tenantkeep/clients/*
Windows:       icacls "$HOME\tenantkeep" /inheritance:r /grant:r "*$([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value):(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
```

The Windows line names SYSTEM and Administrators by their security identifiers, so it works in any language of
Windows. `/grant:r` replaces only what those three had; an account the folder names itself keeps its access. Run
`icacls "$HOME\tenantkeep"` to list them, and `icacls "$HOME\tenantkeep" /remove "<account>"` for each one that should
go. The same goes for `clients` and each client folder.

A file written straight into a folder that was already there, such as `New-PostureReport -OutputPath` pointing at an
existing folder, gets the permissions that folder gives new files. Choose a folder that is yours.

When a permission cannot be set (a file system without Unix modes or access lists, some network shares), the command
warns once, naming the folder, and carries on: the folder keeps what its parent grants. A run records the folders that
could not be protected when it started (the client folder, the output root, the run folder with its `evidence/`,
`errors/` and `logs/`) in `logs/run.json` under `unprotectedFolders`, which the diagnostics zip carries. A folder made
later in the run, such as `affected/` or `share/`, is named in the warning only.

## Recommended storage

- **Encrypt the disk.** The module does not encrypt files at rest. Use the operating system's full-disk encryption:
  FileVault on macOS, BitLocker on Windows, LUKS on Linux.
- **Keep it off synced folders** (OneDrive, iCloud Drive, Dropbox, Google Drive) unless your organisation has approved
  that location for data of this kind. A synced folder copies the evidence to the provider and to every device signed
  in to it, and the sync client may not keep the folder's permissions.
- **Run it from a managed machine** or a cloud PC that your organisation's own controls cover
  ([security-review.md](security-review.md)).
- **Send the share copy, not the run.** For an AI service, a consultant or anyone outside the team, run with `-Redact`
  and send `share/` after reading it. Never send `evidence/`, `affected/` or `logs/redaction-key.csv`. For a support
  question, `Export-PostureDiagnostics` writes a redacted zip with no evidence or report in it.

## Retention

The module deletes nothing by itself on the admin's machine. Runs stay until someone removes them, so set a retention
period that fits your organisation's policy: for example, keep the last few runs for the trend and comparison, and
delete the rest once their report has been delivered. A later run compares with the previous run's `checks.json`, so
keep at least the newest run you want the next report to compare with.

Delete one run:

```powershell
Remove-Item -LiteralPath ~/tenantkeep/evidence/2026-12-04-0930 -Recurse -Force
```

Delete runs older than a number of days (here 180), under the default output root:

```powershell
Get-ChildItem -LiteralPath ~/tenantkeep/evidence -Directory |
    Where-Object { $_.CreationTimeUtc -lt (Get-Date).ToUniversalTime().AddDays(-180) } |
    Remove-Item -Recurse -Force
```

Delete everything for a client, its profile and licence copy included:

```powershell
Remove-Item -LiteralPath ~/tenantkeep/clients/contoso -Recurse -Force
```

Run folders for that client live under the output root, not in the client folder; delete them as well. A run's
`logs/run.json` names its client folder.

What prunes for you: the Conditional Access cycle script, `deploy/schedules/ca-snapshot-cycle.ps1 -KeepRuns <n>`,
deletes the oldest snapshot runs beyond the count in its own `-OutRoot`, keeping the last run that read the whole
snapshot ([scheduling.md](scheduling.md)). There is no pruning command for full posture runs on the admin's machine.

## The scheduled run in Azure

The Automation deployment ([scheduling.md](scheduling.md)) works in the job's temporary folder in the Automation sandbox
(or on a Hybrid Runbook Worker), which Azure discards with the job, and keeps its results in the customer's own storage
account:

- `posture-runs`: one folder per monthly run (evidence, report, checks.json, findings.csv); the Conditional Access
  cycle's container, one folder per nightly snapshot; `client`: what the customer uploads (profile, brand,
  exceptions, licence, the AD collector's files).
- Access is through Microsoft Entra roles only: shared key access and public blob access are off, and the account's
  managed identity holds Storage Blob Data Contributor. Grant read on these containers only to the people who would
  read the evidence on a laptop.
- Azure Storage encrypts every blob at rest with Microsoft-managed keys; a customer-managed key in your own Key Vault
  is yours to add if your policy asks for one.
- Retention: `TENANTKEEP_POSTURE_KEEP_RUNS` (24 by default) and `TENANTKEEP_KEEP_RUNS` (90 by default) delete the
  oldest runs beyond the count after each job; 0 keeps everything. Blob soft delete keeps a deleted run for 30 days.
  Change the variables, or set a lifecycle management rule on the storage account, to match your policy.

Both runbooks make their working folders through the module: the posture runbook its work folder, the evidence root
and the client folder (profile, licence, the AD collector's files), and the Conditional Access runbook its work folder,
which holds the previous night's snapshot it downloads and the new one. So they and every run folder inside are
owner-only for the job's account, as on an admin's machine: an access list in the Azure sandbox or on a Windows worker, mode 700 on a Linux Hybrid Runbook Worker (verify
on each). If the sandbox refuses the permissions, the job warns and carries on.

## Outside the module

The two Windows collectors that run on their own, `Get-ADBaseline.ps1` on a domain-joined machine and
`Get-SpoBaseline.ps1`, write a folder where they are run and change no permissions on it. Run them in a folder that
is yours, carry the folder (or its zip) to the run, bring it in with `Import-PostureEvidence`, and delete the copy on
the collecting machine afterwards.
