# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# Every folder the module makes to hold evidence, run output or client data is made here, and is the owner's alone
# from the moment it exists: mode 700 on macOS and Linux, an access list of the owner, SYSTEM and Administrators on
# Windows, each given in the call that creates the folder. On Windows, if that call is refused, the folder is made
# plainly and its list set just after, so for that moment it has what its parent grants. A run folder holds every
# user, device, mailbox and site of a tenant. tests/PrivateFolder.Tests.ps1 fails the build when module code makes a
# folder any other way. docs/evidence-handling.md says what this protects.

# The folders of this session that could not be protected, for the run plan. Start-PostureRun empties it.
$script:PostureFolderProtectionFailures = [System.Collections.Generic.List[string]]::new()

function New-PosturePrivateFolder {
    <#
    .SYNOPSIS
        Creates each folder in -Path that is not there yet, every level it creates the owner's alone. Returns the full
        paths, created or not.
    .DESCRIPTION
        Only a folder this call creates is changed. One that is already there, whoever made it, keeps its permissions:
        the module never loosens anything, and never tightens a folder an admin made or shared on purpose. A run folder
        is always new, so a run's evidence is protected whatever the folder above it allows.

        Levels above the target that are missing are created and protected too: with no ~/tenantkeep yet, the first
        client folder makes ~/tenantkeep, ~/tenantkeep/clients and the client's folder, each the owner's alone.

        A permission that cannot be set (a file system without Unix modes or access lists, a network share) never
        stops the caller: one warning per call names the first folder, the folder stays as created, and the paths are
        kept for the run plan (Get-PostureFolderProtectionFailure).
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string[]] $Path)

    $ErrorActionPreference = 'Stop'
    $separators = [char[]]@([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
    $failed = [System.Collections.Generic.List[string]]::new()
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($p in $Path) {
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($p)
        $trimmed = $full.TrimEnd($separators)
        if ($trimmed) { $full = $trimmed }
        # The levels that are not there yet, the top one first. Directory.Exists, not Test-Path: no listing of a
        # folder that holds thousands of files.
        $missing = [System.Collections.Generic.List[string]]::new()
        $cursor = $full
        while ($cursor -and -not [System.IO.Directory]::Exists($cursor)) {
            $missing.Insert(0, $cursor)
            $cursor = [System.IO.Path]::GetDirectoryName($cursor)
        }
        $out.Add($full)
        if ($missing.Count -eq 0 -or -not $PSCmdlet.ShouldProcess($full, 'Create the folder, readable by its owner only')) { continue }
        foreach ($level in $missing) {
            # The owner-only mode or access list is given in the call that creates the folder, so no other account
            # can open it even for a moment. On Windows, a refusal of that call (verify which file systems refuse it)
            # falls back to a plain create, and the folder has its parent's list until Protect-PostureFolder sets its
            # own just after. Protect-PostureFolder runs either way: it is what finds a folder whose permissions did
            # not hold (a file system without access lists or modes) and records it.
            if (Test-PostureWindows) {
                try { New-PostureWindowsFolder -Path $level -Confirm:$false }
                catch {
                    Write-Verbose "The folder $level could not be created with its access list ($($_.Exception.Message)); it is created and protected just after."
                    $null = [System.IO.Directory]::CreateDirectory($level)
                }
            }
            else { $null = [System.IO.Directory]::CreateDirectory($level, (Get-PostureOwnerOnlyMode)) }
            try { Protect-PostureFolder -Path $level }
            catch { $failed.Add("$level ($($_.Exception.Message))") }
        }
    }
    if ($failed.Count -gt 0) {
        foreach ($f in $failed) { $null = $script:PostureFolderProtectionFailures.Add($f) }
        $more = $(if ($failed.Count -gt 1) { " $(Format-PostureCount ($failed.Count - 1) 'more folder in the same place has' 'more folders in the same place have') the same problem." } else { '' })
        Write-Warning "The folder $($failed[0]) could not be made readable by its owner only, so it has the permissions of the folder above it. The run carries on. Keep it on a disk only you can read (docs/evidence-handling.md).$more"
    }
    return $out.ToArray()
}

function Test-PostureWindows {
    <#
    .SYNOPSIS
        True on Windows. One place for New-PosturePrivateFolder to ask, so a test on macOS or Linux can follow the
        Windows path.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    return [bool]$IsWindows
}

function Get-PostureOwnerOnlyMode {
    <#
    .SYNOPSIS
        Read, write and list for the owner, nothing for anyone else: 700.
    #>
    [CmdletBinding()]
    [OutputType([System.IO.UnixFileMode])]
    param()
    return [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite -bor [System.IO.UnixFileMode]::UserExecute
}

function Protect-PostureFolder {
    <#
    .SYNOPSIS
        Makes one existing folder the owner's alone, or throws. New-PosturePrivateFolder calls it for each folder it
        creates and turns a failure into its warning; nothing else should call it on a folder the module did not make.
    .DESCRIPTION
        macOS and Linux: mode 700. Files written inside afterwards cannot be reached by another account whatever their
        own mode, so files are not changed one by one. Windows: Protect-PostureWindowsFolder.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)

    $ErrorActionPreference = 'Stop'
    if (Test-PostureWindows) { Protect-PostureWindowsFolder -Path $Path; return }
    # Set again after creation: the mode given to CreateDirectory is reduced by the process's umask, which can only
    # take bits away, and the folder may come from a platform that ignored it.
    [System.IO.File]::SetUnixFileMode($Path, (Get-PostureOwnerOnlyMode))
}

# ---- Windows only. Everything below runs on Windows alone; it is called only when Test-PostureWindows is true. ----

function New-PostureWindowsFolder {
    <#
    .SYNOPSIS
        Windows only: creates one folder whose parent exists, with the access list of Get-PostureWindowsFolderSecurity
        given in the same call, so the folder never exists with its parent's list. Throws when the call is refused.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] [string] $Path)

    $ErrorActionPreference = 'Stop'
    if (-not $PSCmdlet.ShouldProcess($Path, 'Create the folder with an owner-only access list')) { return }
    # FileSystemAclExtensions.Create passes the security descriptor to CreateDirectory itself (System.IO.FileSystem.
    # AccessControl, in .NET 5 and later; verify on the .NET 8 of PowerShell 7.4).
    [System.IO.FileSystemAclExtensions]::Create([System.IO.DirectoryInfo]::new($Path), (Get-PostureWindowsFolderSecurity))
}

function Protect-PostureWindowsFolder {
    <#
    .SYNOPSIS
        Windows only: replaces an existing folder's access list with Get-PostureWindowsFolderSecurity's.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)

    $ErrorActionPreference = 'Stop'
    [System.IO.FileSystemAclExtensions]::SetAccessControl([System.IO.DirectoryInfo]::new($Path), (Get-PostureWindowsFolderSecurity))
}

function Get-PostureWindowsFolderSecurity {
    <#
    .SYNOPSIS
        Windows only: an access list of full control for the signed-in user, SYSTEM and the local Administrators
        group, inherited by everything created inside, with inheritance from the parent turned off.
    .DESCRIPTION
        SYSTEM and Administrators are the two a Windows profile folder grants besides its user by default, so the
        folder is no more open than the user's own profile. SYSTEM runs backup, indexing and the antivirus scan,
        which would otherwise fail on the folder; a local administrator can take ownership of any file and so read it
        whatever the list says, and naming the group keeps that visible instead of pretending otherwise. Everyone,
        Users, Authenticated Users and any group the parent granted lose access.
    #>
    [CmdletBinding()]
    [OutputType([System.Security.AccessControl.DirectorySecurity])]
    param()

    $ErrorActionPreference = 'Stop'
    $acl = [System.Security.AccessControl.DirectorySecurity]::new()
    # Protected (no inheritance from the parent), and no copy of what the parent granted.
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $none = [System.Security.AccessControl.PropagationFlags]::None
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    foreach ($sid in Get-PostureWindowsFolderIdentity) {
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid, $full, $inherit, $none, $allow))
    }
    return $acl
}

function Get-PostureWindowsFolderIdentity {
    <#
    .SYNOPSIS
        Windows only: the identities a protected folder grants, as security identifiers: the signed-in user,
        SYSTEM (S-1-5-18) and the local Administrators group (S-1-5-32-544).
    #>
    [CmdletBinding()]
    [OutputType([System.Security.Principal.SecurityIdentifier[]])]
    param()
    return @(
        [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
        [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    )
}

function Get-PostureFolderProtectionFailure {
    <#
    .SYNOPSIS
        The folders this session created that could not be made the owner's alone, each with the reason. The run plan
        records them (run.json, unprotectedFolders), which the diagnostics zip carries.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    return @($script:PostureFolderProtectionFailures)
}
