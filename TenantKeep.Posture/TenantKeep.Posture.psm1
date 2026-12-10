#Requires -Version 7.4
# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
Set-StrictMode -Version Latest

$script:ModuleRoot    = $PSScriptRoot
$script:ModuleVersion = (Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot 'TenantKeep.Posture.psd1')).ModuleVersion
# Graph API versions used by the current run, recorded into metadata.json (docs/conventions.md: pin every API version).
$script:GraphApiVersionsUsed = [System.Collections.Generic.HashSet[string]]::new()
# Azure Resource Manager api-versions used by the current run, as '<provider namespace> <api-version>', recorded into
# collection.json beside the Graph versions (Add-PostureAzureApiVersion). Namespaces compare without case, as Azure's do.
$script:AzureApiVersionsUsed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
# The run's sign-in (Connect-PostureSession): refresh tokens and per-resource access tokens, in memory only.
$script:PostureSession = $null

# Public keys the module trusts, by key id, for licence signatures (Test-PostureLicense) and for the release manifest
# checked below. The matching private keys live in Kainor's Azure Key Vault and never in this repository. A second entry
# here is how a key rotation ships: both keys verify for one release cycle, then the old one is removed. The table is in
# this file, and not in Private/, because the release check below needs it before any file of Private/ is loaded.
# docs/licensing.md describes the licence format and what is checked.
$script:PostureLicenceKeys = @{
    'kainor-2026-10' = @'
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE+axLNQOUSb3Tt3hXVANqlEAbXC4E
BN/1sppIu50Y2ywXirjygzSVJKvyvzPq2p3h1C7+04vGIW5WuIFlXYy3yA==
-----END PUBLIC KEY-----
'@
}

# Build integrity (docs/licensing.md, Hardening, layer 1). A signed release ships integrity.json: the SHA-256 of every
# file in the module folder, signed with the same ECDSA key family as licences. The check runs here, before any file of
# Private/ or Public/ is loaded, with only the code in this file, and has three outcomes:
#   release      integrity.json present, signed by a trusted key, and every file matches. The module loads.
#   development  no integrity.json: a source checkout, or a copy someone changed on purpose and took the manifest out of.
#                The module loads, and every report header says Development build.
#   refused      integrity.json present and anything wrong with it or with the files: a file changed, added or removed,
#                a signature that does not verify or a key this build does not trust, a manifest that is not valid JSON
#                or not in the release format or with an entry Get-PostureIntegrityEntryProblem refuses, a folder in
#                the module that is a symbolic link or junction, or any error while checking. Import-Module fails
#                and no command of the module is defined.
# What this cannot catch, said plainly. It runs from this file, so an edit to this file, or to the manifest
# TenantKeep.Posture.psd1, which PowerShell reads first and which names the file to run (RootModule, ScriptsToProcess),
# can remove it, and nothing in the module can detect that. Deleting integrity.json makes any copy a development
# build, by design: the licence allows changing the code, and the report then says it is not a release. The modules
# in RequiredModules (Microsoft.Graph.Authentication) are loaded by PowerShell before this file runs, outside the
# module's control. The enforcement that does reach this file is the operating system's: releases are
# Authenticode-signed, and with the execution policy set to AllSigned, Windows refuses to run an edited file, the .psd1
# included (layer 2).
#
# Hidden and dot-named files are counted like any other, on every platform: a leading dot hides a file from
# Get-ChildItem on macOS and Linux but not on Windows, where a Public/.x.ps1 would otherwise load unhashed. Every place
# the module lists its own files to load them (the loop at the end of this file, the catalog's listings) also skips
# hidden and dot-named files, so such a file refuses a signed copy and is never loaded in a development one. Only the
# exact names below are left out of the hashes.

# Files an installer writes into the installed module folder, at its root, after the package was signed. Install-Module
# (PowerShellGet 2) and Install-PSResource and Save-PSResource -IncludeXml (PSResourceGet) all write PSGetModuleInfo.xml
# there, the record Get-InstalledModule and Get-InstalledPSResource read. .signature.p7s is the Gallery's repository
# signature at the root of the package, which an install may leave in the folder (verify). Exact names at the root only.
$script:PostureInstallerFiles = @('PSGetModuleInfo.xml', '.signature.p7s')
# Files the operating system's file manager writes into any folder a person opens, matched by exact file name in any
# folder: Finder's .DS_Store and Explorer's Thumbs.db and desktop.ini. Refusing a signed install because someone looked
# at its folder would be wrong, and nothing in the module reads a file of these names (tests/Integrity.Tests.ps1).
$script:PostureJunkFiles = @('.DS_Store', 'Thumbs.db', 'desktop.ini')

function Test-PostureLoadableFile {
    <#
    .SYNOPSIS
        Whether a file the module lists from its own folders may be loaded: not hidden and not named with a leading dot.
        Such a file is counted by the integrity check, so in a signed copy it refuses the import, and it is never loaded.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [System.IO.FileSystemInfo] $File)
    return (-not $File.Name.StartsWith('.') -and -not ($File.Attributes -band [System.IO.FileAttributes]::Hidden))
}

function Get-PostureFolderFile {
    <#
    .SYNOPSIS
        The files in one of the module's own folders, with .NET's enumeration rather than Get-ChildItem: on a
        case-sensitive file system, Get-ChildItem -LiteralPath can list a sibling folder whose name differs only in
        case. Hidden and dot-named files are included; the caller decides. -Filter matches file names as -like does.
        With -Recurse it goes into subfolders and refuses a folder that is a link (a symbolic link or junction), whose
        files would otherwise sit outside the folder the integrity check hashed. Every file's full path must start with
        the folder's, by ordinal, or it throws.
    #>
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [string] $Filter = '*',
        [switch] $Recurse
    )
    $ErrorActionPreference = 'Stop'
    $dir = [System.IO.DirectoryInfo]::new($PSCmdlet.GetUnresolvedProviderPathFromPSPath($Path))
    if (-not $dir.Exists) { throw "Folder not found: $Path" }
    $sep = [System.IO.Path]::DirectorySeparatorChar
    $prefix = $dir.FullName.TrimEnd($sep, [System.IO.Path]::AltDirectorySeparatorChar) + $sep
    $options = [System.IO.EnumerationOptions]::new()
    $options.RecurseSubdirectories = $false
    $options.AttributesToSkip = [System.IO.FileAttributes]::None
    $options.IgnoreInaccessible = $false
    $pending = [System.Collections.Generic.Stack[System.IO.DirectoryInfo]]::new()
    $pending.Push($dir)
    while ($pending.Count -gt 0) {
        foreach ($entry in $pending.Pop().EnumerateFileSystemInfos('*', $options)) {
            if (-not $entry.FullName.StartsWith($prefix, [System.StringComparison]::Ordinal)) { throw "A file listed in $($dir.FullName) is outside it: $($entry.FullName)" }
            if ($entry -is [System.IO.DirectoryInfo]) {
                if (-not $Recurse) { continue }
                # LinkTarget is set for a symbolic link or a junction only, not for the other reparse points a folder can
                # carry, such as a OneDrive folder's (verify), so a module installed under a synced Documents folder loads.
                if ($null -ne $entry.LinkTarget) { throw "The folder $($entry.FullName.Substring($prefix.Length)) is a link to somewhere else." }
                $pending.Push($entry)
            }
            elseif ($entry.Name -like $Filter) { $entry }
        }
    }
}

function Get-PostureIntegrityEntryProblem {
    <#
    .SYNOPSIS
        What is wrong with one entry of a release manifest's file list, or nothing. The canonical form gives each file
        one line, "path hash", so a path must not be able to stand for two lines or point outside the module folder: no
        control character (a line break above all), no backslash, no leading slash and no .. segment. The hash is
        exactly 64 lowercase hexadecimal characters. Test-PostureIntegrity refuses a manifest with such an entry, and
        New-PostureIntegrityManifest refuses to sign one.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()] [string] $Path, [AllowEmptyString()] [string] $Hash)
    if (-not $Path) { return 'a file has no path' }
    if ($Path -match '[\x00-\x1F]') { return 'a file path holds a control character' }
    if ($Path.Contains('\')) { return 'a file path holds a backslash' }
    if ($Path.StartsWith('/')) { return 'a file path starts with a slash' }
    if (@($Path.Split('/')) -contains '..') { return 'a file path holds a .. segment' }
    if ($Hash -cnotmatch '^[0-9a-f]{64}$') { return "the hash of $Path is not 64 lowercase hexadecimal characters" }
    return $null
}

function Get-PostureIntegrityFileList {
    <#
    .SYNOPSIS
        The SHA-256 of every file in a module folder, by path relative to it with forward slashes, hidden and
        dot-named files included. Leaves out integrity.json and the files an installer writes at the root
        ($script:PostureInstallerFiles), and the file manager's own files by exact name in any folder
        ($script:PostureJunkFiles). Refuses a subfolder that is a link (Get-PostureFolderFile).
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.Dictionary[string, string]])]
    param([Parameter(Mandatory)] [string] $ModuleRoot)
    $ErrorActionPreference = 'Stop'
    $root = [System.IO.DirectoryInfo]::new($PSCmdlet.GetUnresolvedProviderPathFromPSPath($ModuleRoot)).FullName.TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
    # Keys compare by ordinal: on a case-sensitive file system Test.ps1 and TEst.ps1 are two files, and a table that
    # ignores case would keep one hash for both, so the second file would load uncounted.
    $files = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    foreach ($f in Get-PostureFolderFile -Path $root -Recurse) {
        $rel = $f.FullName.Substring($root.Length + 1)
        # Only the platform's separator becomes a slash: on macOS and Linux a backslash is part of a name, and such a
        # path is never in a signed manifest (Get-PostureIntegrityEntryProblem), so it reads as an added file.
        if ([System.IO.Path]::DirectorySeparatorChar -ne '/') { $rel = $rel.Replace([System.IO.Path]::DirectorySeparatorChar, '/') }
        if ($rel -ceq 'integrity.json' -or $script:PostureInstallerFiles -ccontains $rel) { continue }
        if ($script:PostureJunkFiles -ccontains $f.Name) { continue }
        $stream = [System.IO.File]::OpenRead($f.FullName)
        try { $files[$rel] = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant() }
        finally { $stream.Dispose() }
    }
    return $files
}

function ConvertTo-PostureIntegrityCanonical {
    <#
    .SYNOPSIS
        The exact bytes a release manifest's signature covers: the format tag, version, generation time, key id, then
        one line per file ("path hash"), sorted. New-PostureIntegrityManifest signs these bytes and
        Test-PostureIntegrity verifies them; both call this one function.
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary] $Manifest)
    $ErrorActionPreference = 'Stop'
    $files = $Manifest['files']
    # generatedUtc canonicalises as a UTC round-trip string: ConvertFrom-Json hands it back as a DateTime, not the string
    # that was signed. This file cannot use ConvertTo-PostureUtcDateTime (Private/ is not loaded yet), so the same
    # reading is written out here: an offset or a DateTime converts to UTC, text with no zone is read as UTC.
    $raw = $Manifest['generatedUtc']
    $gen = $null
    if ($raw -is [System.DateTimeOffset]) { $gen = $raw.UtcDateTime }
    elseif ($raw -is [datetime]) { $gen = $(switch ($raw.Kind) { 'Utc' { $raw } 'Local' { $raw.ToUniversalTime() } default { [datetime]::SpecifyKind($raw, [System.DateTimeKind]::Utc) } }) }
    elseif ($null -ne $raw -and [string]$raw -ne '') {
        $parsed = [System.DateTimeOffset]::MinValue
        if ([System.DateTimeOffset]::TryParse([string]$raw, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) { $gen = $parsed.UtcDateTime }
    }
    $lines = @('tenantkeep-integrity/1', [string]$Manifest['version'], $(if ($gen) { $gen.ToString('o') } else { [string]$raw }), [string]$Manifest['keyId'])
    foreach ($k in @($files.get_Keys() | Sort-Object -Culture ([cultureinfo]::InvariantCulture))) { $lines += "$k $([string]$files[$k])" }
    return [System.Text.Encoding]::UTF8.GetBytes(($lines -join "`n"))
}

function Test-PostureIntegrity {
    <#
    .SYNOPSIS
        Compares a module folder with its signed integrity.json. Returns state (release, development, modified), detail,
        reason (what is wrong, for a modified build), version and the changed file list. The import refuses a modified
        build; build.ps1 -Task Integrity calls this on the staged folder after writing the manifest.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $ModuleRoot,
        [System.Collections.IDictionary] $PublicKeys
    )
    $ErrorActionPreference = 'Stop'
    $keys = $(if ($PublicKeys) { $PublicKeys } else { $script:PostureLicenceKeys })
    $root = [System.IO.DirectoryInfo]::new($PSCmdlet.GetUnresolvedProviderPathFromPSPath($ModuleRoot)).FullName.TrimEnd([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
    if (-not [System.IO.Directory]::Exists($root)) { throw "Module folder not found: $ModuleRoot" }
    $manifestPath = Join-Path $root 'integrity.json'
    $version = $(try { [string](Import-PowerShellDataFile -Path (Join-Path $root 'TenantKeep.Posture.psd1')).ModuleVersion } catch { '' })
    if (-not (Test-Path -LiteralPath $manifestPath)) { return @{ state = 'development'; detail = 'Development build: no signed release manifest.'; reason = ''; version = $version; changed = @() } }
    $modified = { param([string] $why, [string[]] $changed = @()) @{ state = 'modified'; detail = "Modified build: $why"; reason = $why; version = $version; changed = @($changed) } }
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { return & $modified 'integrity.json is not a file.' }
    try { $m = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json -AsHashtable -Depth 5 } catch { return & $modified 'integrity.json is not valid JSON.' }
    if (-not ($m -is [System.Collections.IDictionary]) -or [string]$m['format'] -ne 'tenantkeep-integrity/1' -or -not $m.Contains('files') -or -not ($m['files'] -is [System.Collections.IDictionary]) -or -not $m.Contains('signature')) { return & $modified 'integrity.json is not a release manifest.' }
    # Each entry is checked before the signature: the canonical form gives a file one line, so a path holding a line
    # break could stand for two signed lines and drop a file without changing the signed bytes.
    foreach ($k in $m['files'].get_Keys()) {
        $problem = Get-PostureIntegrityEntryProblem -Path ([string]$k) -Hash $(if ($m['files'][$k] -is [string]) { $m['files'][$k] } else { '' })
        if ($problem) { return & $modified "integrity.json is not a release manifest: $problem." }
    }
    $keyId = [string]$m['keyId']
    if (-not $keys.Contains($keyId)) { return & $modified "the release manifest is signed with a key this build does not trust ('$keyId')." }
    try {
        $ecdsa = [System.Security.Cryptography.ECDsa]::Create(); $ecdsa.ImportFromPem([string]$keys[$keyId])
        $ok = $ecdsa.VerifyData((ConvertTo-PostureIntegrityCanonical -Manifest $m), [Convert]::FromBase64String([string]$m['signature']), [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    }
    catch { return & $modified "the release manifest signature could not be checked ($($_.Exception.Message))." }
    if (-not $ok) { return & $modified 'the release manifest signature does not match its contents.' }
    $actual = Get-PostureIntegrityFileList -ModuleRoot $root
    # An ordinal copy of the manifest's list, so that the comparison below is case-sensitive whatever kind of table
    # ConvertFrom-Json returned on this version of PowerShell.
    $expected = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    foreach ($k in $m['files'].get_Keys()) { $expected[[string]$k] = [string]$m['files'][$k] }
    $changed = [System.Collections.Generic.List[string]]::new()
    foreach ($k in $expected.get_Keys()) { if (-not $actual.ContainsKey($k)) { $changed.Add("$k (removed)") } elseif ($actual[$k] -cne $expected[$k]) { $changed.Add("$k (changed)") } }
    foreach ($k in $actual.get_Keys()) { if (-not $expected.ContainsKey($k)) { $changed.Add("$k (added)") } }
    if ($changed.Count -gt 0) { return & $modified "$($changed.Count) $(if ($changed.Count -eq 1) { 'file differs' } else { 'files differ' }) from the signed release $([string]$m['version']): $(@($changed | Sort-Object | Select-Object -First 5) -join ', ')$(if ($changed.Count -gt 5) { ', ...' })." @($changed) }
    return @{ state = 'release'; detail = "Signed release $([string]$m['version'])."; reason = ''; version = [string]$m['version']; changed = @() }
}

# The check, before anything else of the module loads. Any error while checking refuses the import too (fail closed).
$integrity = $null
try { $integrity = Test-PostureIntegrity -ModuleRoot $PSScriptRoot }
catch { $integrity = @{ state = 'modified'; reason = "the release manifest could not be checked ($($_.Exception.Message))."; changed = @() } }
if ($integrity.state -notin 'release', 'development') {
    throw ("TenantKeep.Posture did not load: this copy differs from the signed release it was installed as. $($integrity.reason) " +
        'Reinstall it from the PowerShell Gallery or from the signed zip on the release page. ' +
        'If you changed the code on purpose, which the licence allows, delete integrity.json from the module folder: ' +
        'the copy then loads as a development build, and every report it produces says so.')
}
$script:PostureBuildState = $integrity
Remove-Variable -Name integrity

# Listed with the same enumeration as the check (Get-PostureFolderFile), so the files loaded are the files hashed.
# Hidden and dot-named files are never loaded (Test-PostureLoadableFile): on Windows a leading dot does not hide a file.
$listCode = {
    param([string] $Folder)
    $path = Join-Path $PSScriptRoot $Folder
    if ([System.IO.Directory]::Exists($path)) { Get-PostureFolderFile -Path $path -Filter '*.ps1' | Where-Object { Test-PostureLoadableFile -File $_ } | Sort-Object -Property Name -Culture ([cultureinfo]::InvariantCulture) }
}
$private = @(& $listCode 'Private')
$public  = @(& $listCode 'Public')
Remove-Variable -Name listCode

foreach ($file in ($private + $public)) {
    try { . $file.FullName }
    catch { throw "Failed to load $($file.FullName): $($_.Exception.Message)" }
}

Export-ModuleMember -Function @($public | ForEach-Object BaseName)
