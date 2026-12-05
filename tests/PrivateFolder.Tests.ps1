# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The folders the module makes for evidence, run output and client data are the owner's alone from the moment they
# exist (New-PosturePrivateFolder): mode 700 on macOS and Linux, an access list of the user, SYSTEM and
# Administrators with inheritance off on Windows. A folder that was already there is left as it is, a permission that
# cannot be set is one warning and never a stopped run, and no module code makes a folder any other way.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-private-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:FakeHome = Join-Path $script:Root 'home'
    New-Item -ItemType Directory -Path $script:FakeHome | Out-Null
    Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $script:FakeHome }
    $script:Mine = [System.IO.UnixFileMode]'UserRead, UserWrite, UserExecute'
    $script:Open = [System.IO.UnixFileMode]'UserRead, UserWrite, UserExecute, GroupRead, GroupExecute, OtherRead, OtherExecute'
    $script:Tenant = '33333333-3333-3333-3333-333333333333'
}

AfterAll { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'Folders the module creates, on macOS and Linux' -Skip:$IsWindows {
    It 'are mode 700: the home root, the clients folder and a client folder made by Initialize-PostureClient' {
        # The fake home exists, as a real one does; tenantkeep/ and everything under it is the module's to create.
        [System.IO.File]::SetUnixFileMode($script:FakeHome, $script:Open)
        $null = Initialize-PostureClient -ClientName 'Mode Co' -TenantId $script:Tenant 6>$null
        $top = Join-Path $script:FakeHome 'tenantkeep'
        foreach ($p in $top, (Join-Path $top 'clients'), (Join-Path $top 'clients' 'mode-co'), (Join-Path $top 'clients' 'mode-co' 'imports'), (Join-Path $top 'clients' 'mode-co' 'hybrid')) {
            [System.IO.File]::GetUnixFileMode($p) | Should -Be $script:Mine -Because "$p was created by the module"
        }
        [System.IO.File]::GetUnixFileMode($script:FakeHome) | Should -Be $script:Open -Because 'the home folder was there already and is not the module''s'
    }

    It 'are mode 700: a run folder and each of its parts, with the output root above it when the module made that too' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root; Mine = $script:Mine } {
            param($Root, $Mine)
            $outRoot = Join-Path $Root 'fresh-root' 'runs'
            $run = New-PostureRunFolder -OutRoot $outRoot -Name 'a run' -Confirm:$false
            foreach ($p in $run.root, $run.evidence, $run.errors, $run.logs, $outRoot, (Split-Path $outRoot -Parent)) {
                [System.IO.File]::GetUnixFileMode($p) | Should -Be $Mine -Because "$p was created by the module"
            }
            $flat = New-PostureEvidenceFolder -OutRoot (Join-Path $Root 'flat') -NoTranscript -Confirm:$false
            [System.IO.File]::GetUnixFileMode($flat) | Should -Be $Mine
        }
    }

    It 'are mode 700 when New-PosturePrivateFolder makes a folder and the missing level above it' {
        $out = Join-Path $script:Root 'report-out'
        InModuleScope TenantKeep.Posture -Parameters @{ Out = $out } {
            param($Out)
            $made = New-PosturePrivateFolder -Path (Join-Path $Out 'share') -Confirm:$false
            $made | Should -Be (Join-Path $Out 'share')
        }
        [System.IO.File]::GetUnixFileMode($out) | Should -Be $script:Mine
        [System.IO.File]::GetUnixFileMode((Join-Path $out 'share')) | Should -Be $script:Mine
    }

    It 'leaves a folder that was already there as it was, and protects only what it adds inside' {
        $mine = Join-Path $script:Root 'admins-own'
        New-Item -ItemType Directory -Path $mine | Out-Null
        [System.IO.File]::SetUnixFileMode($mine, $script:Open)
        $null = Initialize-PostureClient -Path $mine -TenantId $script:Tenant 6>$null
        [System.IO.File]::GetUnixFileMode($mine) | Should -Be $script:Open -Because 'the admin made it; the module never changes a folder it did not create'
        [System.IO.File]::GetUnixFileMode((Join-Path $mine 'imports')) | Should -Be $script:Mine
    }

    It 'never loosens a folder that was tighter than 700' {
        $tight = Join-Path $script:Root 'tight'
        New-Item -ItemType Directory -Path $tight | Out-Null
        [System.IO.File]::SetUnixFileMode($tight, [System.IO.UnixFileMode]'UserRead, UserExecute')
        InModuleScope TenantKeep.Posture -Parameters @{ Tight = $tight } { param($Tight); $null = New-PosturePrivateFolder -Path $Tight -Confirm:$false }
        [System.IO.File]::GetUnixFileMode($tight) | Should -Be ([System.IO.UnixFileMode]'UserRead, UserExecute')
        [System.IO.File]::SetUnixFileMode($tight, $script:Mine)
    }
}

Describe 'Folders the module creates, on Windows' {
    It 'have inheritance off and grant the user, SYSTEM and Administrators only, each full control inherited inside' -Skip:(-not $IsWindows) {
        # Skipped on macOS and Linux: there are no access lists there, and the mode test above covers those platforms.
        $target = Join-Path $script:Root 'acl' 'run'
        InModuleScope TenantKeep.Posture -Parameters @{ Target = $target } { param($Target); $null = New-PosturePrivateFolder -Path $Target -Confirm:$false }
        $sid = [System.Security.Principal.SecurityIdentifier]
        $expected = @([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value, 'S-1-5-18', 'S-1-5-32-544') | Sort-Object -Unique
        foreach ($p in $target, (Split-Path $target -Parent)) {
            $acl = [System.IO.FileSystemAclExtensions]::GetAccessControl([System.IO.DirectoryInfo]::new($p))
            $acl.AreAccessRulesProtected | Should -BeTrue -Because "$p must not inherit from its parent"
            $rules = @($acl.GetAccessRules($true, $true, $sid))
            @($rules | Where-Object { $_.IsInherited }) | Should -BeNullOrEmpty
            @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique) | Should -Be $expected
            foreach ($r in $rules) {
                $r.AccessControlType | Should -Be 'Allow'
                ($r.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) | Should -Be ([System.Security.AccessControl.FileSystemRights]::FullControl)
                $r.InheritanceFlags | Should -Be ([System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit')
            }
        }
    }
}

Describe 'On Windows the access list is given in the call that creates the folder' {
    # The test above checks the list a folder ends with; these check when it was set. With Protect-PostureFolder
    # doing nothing, only the create call can have set the list.
    It 'creates the folder with the list already on it, before anything sets it afterwards' -Skip:(-not $IsWindows) {
        # Skipped on macOS and Linux: there are no access lists there. Runs on windows-latest in CI.
        Mock -ModuleName TenantKeep.Posture Protect-PostureFolder { }
        $target = Join-Path $script:Root 'acl-at-create' 'run'
        InModuleScope TenantKeep.Posture -Parameters @{ Target = $target } { param($Target); $null = New-PosturePrivateFolder -Path $Target -Confirm:$false }
        $expected = @([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value, 'S-1-5-18', 'S-1-5-32-544') | Sort-Object -Unique
        foreach ($p in $target, (Split-Path $target -Parent)) {
            $acl = [System.IO.FileSystemAclExtensions]::GetAccessControl([System.IO.DirectoryInfo]::new($p))
            $acl.AreAccessRulesProtected | Should -BeTrue -Because "$p had its list from the call that created it"
            @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique) | Should -Be $expected
        }
    }

    It 'takes the one-call create for each missing level and still checks each with Protect-PostureFolder' {
        # Runs on every platform: Test-PostureWindows says Windows, and the Windows calls are stood in for.
        Mock -ModuleName TenantKeep.Posture Test-PostureWindows { $true }
        Mock -ModuleName TenantKeep.Posture New-PostureWindowsFolder { $null = [System.IO.Directory]::CreateDirectory($Path) }
        Mock -ModuleName TenantKeep.Posture Protect-PostureFolder { }
        $target = Join-Path $script:Root 'win-path' 'run'
        InModuleScope TenantKeep.Posture -Parameters @{ Target = $target } { param($Target); $null = New-PosturePrivateFolder -Path $Target -Confirm:$false }
        Should -Invoke -ModuleName TenantKeep.Posture New-PostureWindowsFolder -Times 2 -Exactly
        Should -Invoke -ModuleName TenantKeep.Posture New-PostureWindowsFolder -Times 1 -Exactly -ParameterFilter { $Path -eq (Split-Path $target -Parent) }
        Should -Invoke -ModuleName TenantKeep.Posture New-PostureWindowsFolder -Times 1 -Exactly -ParameterFilter { $Path -eq $target }
        Should -Invoke -ModuleName TenantKeep.Posture Protect-PostureFolder -Times 2 -Exactly
    }

    It 'falls back to a plain create and protects just after when the one-call create is refused, with no warning' {
        Mock -ModuleName TenantKeep.Posture Test-PostureWindows { $true }
        Mock -ModuleName TenantKeep.Posture New-PostureWindowsFolder { throw 'refused' }
        Mock -ModuleName TenantKeep.Posture Protect-PostureFolder { }
        $target = Join-Path $script:Root 'win-fallback' 'run'
        InModuleScope TenantKeep.Posture -Parameters @{ Target = $target } { param($Target); $null = New-PosturePrivateFolder -Path $Target -Confirm:$false -WarningVariable w -WarningAction SilentlyContinue; @($w).Count | Should -Be 0 }
        Test-Path -LiteralPath $target -PathType Container | Should -BeTrue
        Should -Invoke -ModuleName TenantKeep.Posture Protect-PostureFolder -Times 1 -Exactly -ParameterFilter { $Path -eq $target }
        Should -Invoke -ModuleName TenantKeep.Posture Protect-PostureFolder -Times 1 -Exactly -ParameterFilter { $Path -eq (Split-Path $target -Parent) }
    }
}

Describe 'A permission that cannot be set' {
    It 'is one warning naming the folder, the folders are still made, and the command finishes' {
        Mock -ModuleName TenantKeep.Posture Protect-PostureFolder { throw 'Operation not supported on this file system' }
        InModuleScope TenantKeep.Posture { $script:PostureFolderProtectionFailures.Clear() }
        $target = Join-Path $script:Root 'share-drive' 'client'
        $r = Initialize-PostureClient -Path $target -ClientName 'Share Co' -TenantId $script:Tenant -PassThru -WarningVariable w -WarningAction SilentlyContinue 6>$null
        @($w).Count | Should -Be 1 -Because 'one warning per call, however many folders it made'
        [string]$w[0] | Should -Match ([regex]::Escape((Join-Path $script:Root 'share-drive')))
        [string]$w[0] | Should -Match 'carries on'
        [string]$w[0] | Should -Not -Match ([string][char]0x2014)
        foreach ($p in $target, (Join-Path $target 'imports'), (Join-Path $target 'hybrid')) { Test-Path -LiteralPath $p -PathType Container | Should -BeTrue }
        Test-Path -LiteralPath (Join-Path $target 'profile.json') -PathType Leaf | Should -BeTrue -Because 'the command carried on after the warning'
        $r | Should -Not -BeNullOrEmpty
        InModuleScope TenantKeep.Posture { @(Get-PostureFolderProtectionFailure).Count } | Should -Be 4
    }

    It 'is recorded in the run plan, which the diagnostics zip carries' {
        Mock -ModuleName TenantKeep.Posture Protect-PostureFolder { throw 'Operation not supported on this file system' }
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root } {
            param($Root)
            $script:PostureFolderProtectionFailures.Clear()
            $run = New-PostureRunFolder -OutRoot (Join-Path $Root 'plan-runs') -Name 'r' -Confirm:$false -WarningAction SilentlyContinue
            Write-PostureRunPlan -Folder $run.root -TenantId '33333333-3333-3333-3333-333333333333' -Client (Join-Path $Root 'c') -Confirm:$false
            $plan = Get-Content -Raw -LiteralPath (Join-Path $run.logs 'run.json') | ConvertFrom-Json -AsHashtable
            @($plan['unprotectedFolders']).Count | Should -BeGreaterThan 0
            @($plan['unprotectedFolders'])[0] | Should -Match 'Operation not supported'
        }
    }

    It 'leaves nothing in the run plan when every folder was protected' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root } {
            param($Root)
            $script:PostureFolderProtectionFailures.Clear()
            $run = New-PostureRunFolder -OutRoot (Join-Path $Root 'plan-ok') -Name 'r' -Confirm:$false
            Write-PostureRunPlan -Folder $run.root -TenantId '33333333-3333-3333-3333-333333333333' -Client (Join-Path $Root 'c') -Confirm:$false
            (Get-Content -Raw -LiteralPath (Join-Path $run.logs 'run.json') | ConvertFrom-Json -AsHashtable).Contains('unprotectedFolders') | Should -BeFalse
        }
    }
}

Describe 'Every folder the module makes goes through New-PosturePrivateFolder' {
    # A scan of the module's own code, by its syntax tree, for each way PowerShell code makes a folder:
    #   New-Item (or ni) with -ItemType Directory (any abbreviation of -ItemType, or its alias -Type), mkdir and md, and
    #   the .NET calls CreateDirectory, CreateSubdirectory and ExtractToDirectory (which makes its target).
    # The one file allowed to make folders is the helper's. What it cannot see: a command named in a variable
    # (& $cmd, Invoke-Expression), a parameter splatted from a hashtable, a Copy-Item or Move-Item of a folder, a
    # folder a third-party command makes for itself, and DirectoryInfo.Create() on a variable (the call's name is too
    # common to flag by name). Scripts outside the module (deploy/, collectors/windows/) are not in scope: they cannot
    # call a private function, and docs/evidence-handling.md says what each writes.
    BeforeAll {
        $script:FolderMakers = {
            param([System.Management.Automation.Language.Ast] $Ast)
            foreach ($cmd in $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $name = [string]$cmd.GetCommandName()
                if ($name -in 'mkdir', 'md') { $cmd; continue }
                if ($name -notin 'New-Item', 'ni') { continue }
                $elements = $cmd.CommandElements
                for ($i = 1; $i -lt $elements.Count; $i++) {
                    $e = $elements[$i]
                    if ($e -isnot [System.Management.Automation.Language.CommandParameterAst]) { continue }
                    $p = $e.ParameterName
                    if (-not ($p -eq 'Type' -or ($p.Length -ge 2 -and 'ItemType'.StartsWith($p, [System.StringComparison]::OrdinalIgnoreCase)))) { continue }
                    $value = $(if ($e.Argument) { $e.Argument } elseif ($i + 1 -lt $elements.Count) { $elements[$i + 1] })
                    if ($value -and $value.Extent.Text.Trim([char[]]"'`"") -match '^(Directory|Container)$') { $cmd }
                }
            }
            foreach ($call in $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)) {
                if ($call.Member.Extent.Text.Trim([char[]]"'`"") -in 'CreateDirectory', 'CreateSubdirectory', 'ExtractToDirectory') { $call }
            }
        }
    }

    It 'finds no other way of making a folder in TenantKeep.Posture' {
        $helper = Join-Path $script:Repo 'TenantKeep.Posture' 'Private' 'New-PosturePrivateFolder.ps1'
        # One exception, and why: the zip is unpacked into a temporary folder New-PosturePrivateFolder made on the line
        # before, and ExtractToDirectory writes into a folder that is already there. The file must call the helper.
        $allowed = @{ 'TenantKeep.Posture/Public/Import-PostureEvidence.ps1' = 'ExtractToDirectory' }
        $found = [System.Collections.Generic.List[string]]::new()
        foreach ($f in Get-ChildItem -LiteralPath (Join-Path $script:Repo 'TenantKeep.Posture') -Recurse -File -Include '*.ps1', '*.psm1') {
            if ($f.FullName -eq $helper) { continue }
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            $relative = $f.FullName.Substring($script:Repo.Length + 1) -replace '\\', '/'
            foreach ($node in @(& $script:FolderMakers $ast)) {
                if ($allowed.ContainsKey($relative) -and $node.Extent.Text -match $allowed[$relative]) {
                    (Get-Content -Raw -LiteralPath $f.FullName).Contains('New-PosturePrivateFolder') | Should -BeTrue -Because "$relative is allowed $($allowed[$relative]) only into a folder the helper made"
                    continue
                }
                $found.Add("$($relative):$($node.Extent.StartLineNumber) $($node.Extent.Text)")
            }
        }
        $found | Should -BeNullOrEmpty -Because 'every folder for evidence, run output or client data is made by New-PosturePrivateFolder'
    }

    It 'finds each form it looks for, so a scan that finds nothing means something' {
        $sample = @'
New-Item -ItemType Directory -Path a
New-Item -Path b -ItemType 'Directory' -Force
New-Item -Type Directory c
ni -it Directory d
mkdir e
[System.IO.Directory]::CreateDirectory('f')
[System.IO.Compression.ZipFile]::ExtractToDirectory('g.zip', 'g')
New-Item -ItemType File -Path h
New-Item -Path i
'@
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($sample, [ref]$null, [ref]$null)
        @(& $script:FolderMakers $ast | ForEach-Object { $_.Extent.StartLineNumber }) | Sort-Object | Should -Be @(1, 2, 3, 4, 5, 6, 7)
    }
}
