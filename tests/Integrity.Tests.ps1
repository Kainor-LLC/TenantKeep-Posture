# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    . (Join-Path $PSScriptRoot 'Fixtures' 'PlainText.ps1')
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Source = (Resolve-Path (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture')).Path
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-integrity-$([guid]::NewGuid().ToString('n'))"
    $script:Copy = Join-Path $script:Root 'TenantKeep.Posture'
    New-Item -ItemType Directory -Path $script:Root -Force | Out-Null
    Copy-Item -Path $script:Source -Destination $script:Copy -Recurse
    $k = [System.Security.Cryptography.ECDsa]::Create(); $k.GenerateKey([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $script:Pem = Join-Path $script:Root 'k.pem'; [System.IO.File]::WriteAllText($script:Pem, $k.ExportECPrivateKeyPem())
    $script:Keys = @{ 'test-key' = $k.ExportSubjectPublicKeyInfoPem() }

    # A staged release that trusts the test key: a copy of the module whose key table (in the .psm1, the file that runs
    # the check) also holds the test public key, then a manifest signed with the test private key over that copy. This
    # is what build.ps1 -Task Build, Integrity produces, with the test key standing in for Kainor's.
    function Build-SignedStage {
        param([Parameter(Mandatory)] [string] $Name)
        $parent = Join-Path $script:Root $Name
        $stage = Join-Path $parent 'TenantKeep.Posture'
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
        Copy-Item -Path $script:Source -Destination $stage -Recurse
        $psm1 = Join-Path $stage 'TenantKeep.Posture.psm1'
        $text = [System.IO.File]::ReadAllText($psm1)
        $anchor = '$script:PostureLicenceKeys = @{'
        if (-not $text.Contains($anchor)) { throw "The key table ($anchor) is not in TenantKeep.Posture.psm1." }
        $entry = "$anchor`n    'test-key' = @'`n$($script:Keys['test-key'].Trim())`n'@"
        [System.IO.File]::WriteAllText($psm1, $text.Replace($anchor, $entry), [System.Text.UTF8Encoding]::new($false))
        InModuleScope TenantKeep.Posture -Parameters @{ M = $stage; Pem = $script:Pem } { $null = New-PostureIntegrityManifest -ModuleRoot $M -KeyId test-key -PrivateKeyPath $Pem }
        return $stage
    }

    # Imports a module folder in a new process, so nothing of this session leaks into it, and says what happened:
    # loaded or refused, the build state, the refusal message, and whether any module command exists afterwards.
    $script:Child = Join-Path $script:Root 'import-child.ps1'
    Set-Content -LiteralPath $script:Child -Encoding utf8NoBOM -Value @'
param([string] $Path)
# No module loads by itself, so Get-Command below cannot answer from a TenantKeep.Posture installed elsewhere.
Import-Module Microsoft.PowerShell.Management, Microsoft.PowerShell.Utility
$PSModuleAutoLoadingPreference = 'None'
$r = [ordered]@{ loaded = $false; state = $null; message = $null; commands = 0; startRun = $false; integrityFn = $false; dotLoaded = $false }
try {
    Import-Module (Join-Path $Path 'TenantKeep.Posture.psd1') -ErrorAction Stop
    $r.loaded = $true
    $r.state = & (Get-Module TenantKeep.Posture) { $script:PostureBuildState.state }
}
catch { $r.message = $_.Exception.Message }
$r.commands = @(Get-Command -Module TenantKeep.Posture -ErrorAction SilentlyContinue).Count
$r.startRun = [bool](Get-Command Start-PostureRun -ErrorAction SilentlyContinue)
$r.integrityFn = [bool](Get-Command Test-PostureIntegrity -ErrorAction SilentlyContinue)
# Whether a function from a dot-named file was defined, inside the module or exported.
$r.dotLoaded = $r.loaded -and [bool](& (Get-Module TenantKeep.Posture) { [bool](Get-Command Get-PostureDotPrivate, Get-PostureDotPublic -ErrorAction SilentlyContinue) })
$r | ConvertTo-Json -Compress
'@
    # Whether the temporary folder tells names apart by case. The tests that need two names differing only in case
    # skip, with this reason, where it does not (the default on macOS and Windows); the ubuntu CI job runs them.
    $script:CaseProbe = Join-Path $script:Root 'case-probe'
    Set-Content -LiteralPath $script:CaseProbe -Value 'x'
    $script:CaseSensitive = -not (Test-Path -LiteralPath (Join-Path $script:Root 'CASE-PROBE'))
    $script:CaseSkip = "the temporary folder ($script:Root) is on a file system that ignores case, where two such names cannot both exist"
    function Invoke-ChildImport {
        param([Parameter(Mandatory)] [string] $Path)
        $out = @(& pwsh -NoProfile -NonInteractive -File $script:Child -Path $Path 2>&1 | ConvertTo-PlainText)
        $json = @($out | Where-Object { $_ -is [string] -and $_.StartsWith('{') }) | Select-Object -Last 1
        if (-not $json) { throw "The import process wrote no result: $($out -join "`n")" }
        return ($json | ConvertFrom-Json -AsHashtable)
    }
}
AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Build integrity manifest' {
    It 'a source checkout is a development build' {
        InModuleScope TenantKeep.Posture -Parameters @{ M = $script:Copy } { (Test-PostureIntegrity -ModuleRoot $M).state | Should -Be 'development' }
        InModuleScope TenantKeep.Posture { $script:PostureBuildState.state | Should -BeIn @('development', 'release') }
    }
    It 'a signed manifest over an intact folder is a release; an edited, added or removed file is a modified build; an untrusted key is modified' {
        InModuleScope TenantKeep.Posture -Parameters @{ M = $script:Copy; Pem = $script:Pem; K = $script:Keys } {
            $path = New-PostureIntegrityManifest -ModuleRoot $M -KeyId test-key -PrivateKeyPath $Pem
            $path | Should -Exist
            $r = Test-PostureIntegrity -ModuleRoot $M -PublicKeys $K
            $r.state | Should -Be 'release' -Because $r.detail
            (Test-PostureIntegrity -ModuleRoot $M).state | Should -Be 'modified' -Because 'the shipped key table does not trust the test key'
            $target = Join-Path $M 'Private' 'Test-PostureLicense.ps1'
            Add-Content -LiteralPath $target -Value '# edited'
            $r2 = Test-PostureIntegrity -ModuleRoot $M -PublicKeys $K
            $r2.state | Should -Be 'modified'; $r2.changed | Should -Contain 'Private/Test-PostureLicense.ps1 (changed)'
            Set-Content -LiteralPath (Join-Path $M 'extra.ps1') -Value '# added'
            (Test-PostureIntegrity -ModuleRoot $M -PublicKeys $K).changed | Should -Contain 'extra.ps1 (added)'
            Remove-Item -LiteralPath (Join-Path $M 'extra.ps1')
            Remove-Item -LiteralPath (Join-Path $M 'Public' 'Get-PostureLicense.ps1')
            (Test-PostureIntegrity -ModuleRoot $M -PublicKeys $K).changed | Should -Contain 'Public/Get-PostureLicense.ps1 (removed)'
            $doc = Get-Content -Raw $path | ConvertFrom-Json -AsHashtable; $doc.files['Public/Get-PostureLicense.ps1'] = '0' * 64
            $doc | ConvertTo-Json -Depth 5 | Set-Content $path
            (Test-PostureIntegrity -ModuleRoot $M -PublicKeys $K).detail | Should -Match 'signature does not match'
        }
    }
    It 'the files an installer writes at the module root are left out of the list, and nowhere else' {
        $stage = Join-Path $script:Root 'list'
        New-Item -ItemType Directory -Path (Join-Path $stage 'Private') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $stage 'a.ps1') -Value '# a'
        Set-Content -LiteralPath (Join-Path $stage 'PSGetModuleInfo.xml') -Value '<Objs />'
        Set-Content -LiteralPath (Join-Path $stage 'Private' 'PSGetModuleInfo.xml') -Value '<Objs />'
        Set-Content -LiteralPath (Join-Path $stage '.signature.p7s') -Value 'x'
        Set-Content -LiteralPath (Join-Path $stage 'Private' '.signature.p7s') -Value 'x'
        InModuleScope TenantKeep.Posture -Parameters @{ M = $stage } {
            @((Get-PostureIntegrityFileList -ModuleRoot $M).get_Keys() | Sort-Object -Culture ([cultureinfo]::InvariantCulture)) | Should -Be @('a.ps1', 'Private/.signature.p7s', 'Private/PSGetModuleInfo.xml')
        }
    }
    It 'dot-named files are listed on every platform, and only the file manager''s own names are left out, in any folder' {
        $stage = Join-Path $script:Root 'dots'
        New-Item -ItemType Directory -Path (Join-Path $stage 'Private') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $stage 'Private' '.extra.ps1') -Value '# hidden on macOS and Linux, not on Windows'
        foreach ($junk in '.DS_Store', 'Thumbs.db', 'desktop.ini') {
            Set-Content -LiteralPath (Join-Path $stage $junk) -Value 'x'
            Set-Content -LiteralPath (Join-Path $stage 'Private' $junk) -Value 'x'
        }
        Set-Content -LiteralPath (Join-Path $stage 'Private' '.DS_Store.ps1') -Value '# not the junk name'
        InModuleScope TenantKeep.Posture -Parameters @{ M = $stage } {
            @((Get-PostureIntegrityFileList -ModuleRoot $M).get_Keys() | Sort-Object -Culture ([cultureinfo]::InvariantCulture)) | Should -Be @('Private/.DS_Store.ps1', 'Private/.extra.ps1')
        }
    }
    It 'file names are keys by ordinal, so a name that differs only in case is a different file' {
        $stage = Join-Path $script:Root 'case-list'
        New-Item -ItemType Directory -Path $stage -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $stage 'a.ps1') -Value '# a'
        InModuleScope TenantKeep.Posture -Parameters @{ M = $stage } {
            $list = Get-PostureIntegrityFileList -ModuleRoot $M
            $list.ContainsKey('a.ps1') | Should -BeTrue
            $list.ContainsKey('A.PS1') | Should -BeFalse -Because 'on a case-sensitive file system A.PS1 would be another file, with a hash of its own'
        }
    }
    It 'a manifest entry that could stand for two lines of the canonical form, or a hash that is not 64 hex characters, is not a release manifest' {
        $stage = Build-SignedStage -Name 'folded'
        InModuleScope TenantKeep.Posture -Parameters @{ M = $stage; K = $script:Keys } {
            (Test-PostureIntegrity -ModuleRoot $M -PublicKeys $K).state | Should -Be 'release'
            $path = Join-Path $M 'integrity.json'
            $original = Get-Content -Raw -LiteralPath $path
            # Two neighbouring lines of the signed text, "a <hash a>" and "b <hash b>", folded into one key that holds
            # the line break, valued with the second hash: the signed bytes do not change, and two files drop out.
            $doc = $original | ConvertFrom-Json -AsHashtable
            $sorted = @($doc.files.get_Keys() | Sort-Object -Culture ([cultureinfo]::InvariantCulture))
            $a = $sorted[0]; $b = $sorted[1]
            $folded = [ordered]@{ "$a $($doc.files[$a])`n$b" = $doc.files[$b] }
            foreach ($name in $sorted | Select-Object -Skip 2) { $folded[$name] = $doc.files[$name] }
            $doc.files = $folded
            Set-Content -LiteralPath $path -Value ($doc | ConvertTo-Json -Depth 5)
            $r = Test-PostureIntegrity -ModuleRoot $M -PublicKeys $K
            $r.state | Should -Be 'modified'
            $r.detail | Should -Match 'not a release manifest: a file path holds a control character'
            # A hash that is not 64 lowercase hex characters, refused before the signature is looked at.
            $doc = $original | ConvertFrom-Json -AsHashtable
            $doc.files[$sorted[0]] = 'deadbeef'
            Set-Content -LiteralPath $path -Value ($doc | ConvertTo-Json -Depth 5)
            (Test-PostureIntegrity -ModuleRoot $M -PublicKeys $K).detail | Should -Match 'not a release manifest: the hash of .* is not 64 lowercase hexadecimal characters'
        }
    }
    It 'the rule for a manifest entry, which the import and the build both apply' {
        InModuleScope TenantKeep.Posture {
            $h = 'a' * 64
            Get-PostureIntegrityEntryProblem -Path 'Private/x.ps1' -Hash $h | Should -BeNullOrEmpty
            Get-PostureIntegrityEntryProblem -Path 'Private/x y.ps1' -Hash $h | Should -BeNullOrEmpty
            foreach ($bad in "a`nb", "a`rb", "a`tb", "a$([char]0)b", 'Private\x.ps1', '/x.ps1', '../x.ps1', 'Private/../x.ps1', '') {
                Get-PostureIntegrityEntryProblem -Path $bad -Hash $h | Should -Not -BeNullOrEmpty -Because "the path '$bad' is refused"
            }
            foreach ($bad in ('A' * 64), ('a' * 63), ('a' * 65), ('g' * 64), '') {
                Get-PostureIntegrityEntryProblem -Path 'x.ps1' -Hash $bad | Should -Not -BeNullOrEmpty -Because "the hash '$bad' is refused"
            }
        }
    }
    It 'the build refuses to sign a folder holding a file whose name the rule refuses' {
        if ($IsWindows) { Set-ItResult -Skipped -Because 'Windows does not allow a backslash or a line break in a file name'; return }
        $stage = Join-Path $script:Root 'unsignable'
        New-Item -ItemType Directory -Path $stage -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $script:Source 'TenantKeep.Posture.psd1') -Destination $stage
        [System.IO.File]::WriteAllText((Join-Path $stage "a`nb.ps1"), '# a name with a line break')
        InModuleScope TenantKeep.Posture -Parameters @{ M = $stage; Pem = $script:Pem } {
            { New-PostureIntegrityManifest -ModuleRoot $M -KeyId test-key -PrivateKeyPath $Pem } | Should -Throw '*cannot be signed: a file path holds a control character*'
        }
        Join-Path $stage 'integrity.json' | Should -Not -Exist
    }
    It 'a folder inside the module that is a link refuses a signed copy' {
        $stage = Build-SignedStage -Name 'linked'
        $target = Join-Path $script:Root 'link-target'
        New-Item -ItemType Directory -Path $target -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $target 'Get-PostureLinked.ps1') -Value 'function Get-PostureDotPrivate { }'
        try { New-Item -ItemType SymbolicLink -Path (Join-Path $stage 'Linked') -Target $target -ErrorAction Stop | Out-Null }
        catch { Set-ItResult -Skipped -Because "this account cannot make a symbolic link here ($($_.Exception.Message))"; return }
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeFalse
        $r.message | Should -Match 'Linked is a link'
    }
    It 'nothing in the module reads a file the list leaves out by name' {
        # The names are left out of the hashes only because no code of the module reads them: they match none of the
        # patterns the module loads by (*.ps1, *.json), and no module file but the .psm1, which lists them, names them.
        $names = InModuleScope TenantKeep.Posture { @($script:PostureJunkFiles) + @($script:PostureInstallerFiles) }
        $names | Should -Contain '.DS_Store'
        foreach ($n in $names) { $n | Should -Not -BeLike '*.ps1'; $n | Should -Not -BeLike '*.json' }
        $code = @(Get-ChildItem -LiteralPath $script:Source -Recurse -File -Include '*.ps1', '*.psm1', '*.psd1')
        foreach ($f in $code) {
            if ($f.Name -eq 'TenantKeep.Posture.psm1') { continue }
            $text = [System.IO.File]::ReadAllText($f.FullName)
            foreach ($n in $names) { $text.Contains($n) | Should -BeFalse -Because "$($f.Name) names $n, which the integrity check leaves out of the hashes" }
        }
    }
    It 'a hidden or dot-named file is never read as a catalog file' {
        $checks = Join-Path $script:Root 'checks-dot'
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'checks') -Destination $checks -Recurse
        Set-Content -LiteralPath (Join-Path $checks '.x.json') -Value '{ not json'
        Set-Content -LiteralPath (Join-Path $checks 'references' '.x.json') -Value '{ not json'
        InModuleScope TenantKeep.Posture -Parameters @{ P = $checks } { { $null = Import-PostureCheckCatalog -Path $P } | Should -Not -Throw }
        InModuleScope TenantKeep.Posture -Parameters @{ D = $checks } {
            $dot = Get-Item -LiteralPath (Join-Path $D '.x.json') -Force
            Test-PostureLoadableFile -File $dot | Should -BeFalse
            Test-PostureLoadableFile -File (Get-Item -LiteralPath (Join-Path $D 'catalog.json')) | Should -BeTrue
        }
    }
}

Describe 'Import refuses a build that differs from its signed release' {
    # Each case imports in a process of its own. The refusal happens in TenantKeep.Posture.psm1 before any file of
    # Private/ or Public/ is loaded, so a refused import defines no command at all.
    It 'a signed, unchanged copy imports as a release' {
        $r = Invoke-ChildImport -Path (Build-SignedStage -Name 'intact')
        $r.loaded | Should -BeTrue -Because $r.message
        $r.state | Should -Be 'release'
        $r.startRun | Should -BeTrue
    }
    It 'a changed Private file refuses the import, names the file, says what to do, and leaves no command behind' {
        $stage = Build-SignedStage -Name 'changed'
        Add-Content -LiteralPath (Join-Path $stage 'Private' 'Test-PostureLicense.ps1') -Value '# edited'
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeFalse
        $r.message | Should -Match 'Private/Test-PostureLicense\.ps1 \(changed\)'
        $r.message | Should -Match 'differs from the signed release'
        $r.message | Should -Match 'PowerShell Gallery'
        $r.message | Should -Match 'signed zip'
        $r.message | Should -Match 'delete integrity\.json'
        $r.message | Should -Match 'development build'
        $r.message | Should -Not -Match ([char]0x2014) -Because 'user-facing text has no em dash'
        $r.commands | Should -Be 0
        $r.startRun | Should -BeFalse
        $r.integrityFn | Should -BeFalse
    }
    It 'names at most five files' {
        $stage = Build-SignedStage -Name 'many'
        foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $stage 'Private') -Filter '*.ps1' | Select-Object -First 7)) { Add-Content -LiteralPath $f.FullName -Value '# edited' }
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeFalse
        ([regex]::Matches($r.message, '\(changed\)')).Count | Should -Be 5
        $r.message | Should -Match '7 file'
    }
    It 'an added file refuses the import' {
        $stage = Build-SignedStage -Name 'added'
        Set-Content -LiteralPath (Join-Path $stage 'Private' 'Get-PostureExtra.ps1') -Value 'function Get-PostureExtra { }'
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeFalse
        $r.message | Should -Match 'Private/Get-PostureExtra\.ps1 \(added\)'
        $r.commands | Should -Be 0
    }
    It 'a removed file refuses the import' {
        $stage = Build-SignedStage -Name 'removed'
        Remove-Item -LiteralPath (Join-Path $stage 'Public' 'Get-PostureLicense.ps1')
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeFalse
        $r.message | Should -Match 'Public/Get-PostureLicense\.ps1 \(removed\)'
        $r.commands | Should -Be 0
    }
    It 'a tampered signature refuses the import' {
        $stage = Build-SignedStage -Name 'signature'
        $path = Join-Path $stage 'integrity.json'
        $doc = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable
        $sig = [Convert]::FromBase64String($doc.signature); $sig[10] = $sig[10] -bxor 0xff; $doc.signature = [Convert]::ToBase64String($sig)
        Set-Content -LiteralPath $path -Value ($doc | ConvertTo-Json -Depth 5)
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeFalse
        $r.message | Should -Match 'signature'
        $r.commands | Should -Be 0
    }
    It 'a manifest signed with a key the build does not trust refuses the import' {
        $stage = Build-SignedStage -Name 'untrusted'
        $path = Join-Path $stage 'integrity.json'
        $doc = Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable
        $doc.keyId = 'someone-else'
        Set-Content -LiteralPath $path -Value ($doc | ConvertTo-Json -Depth 5)
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeFalse
        $r.message | Should -Match 'someone-else'
        $r.commands | Should -Be 0
    }
    It 'an integrity.json that is not valid JSON, or not a release manifest, refuses the import' {
        $stage = Build-SignedStage -Name 'badjson'
        Set-Content -LiteralPath (Join-Path $stage 'integrity.json') -Value '{ not json'
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeFalse
        $r.message | Should -Match 'not valid JSON'
        $r.commands | Should -Be 0
        Set-Content -LiteralPath (Join-Path $stage 'integrity.json') -Value '{ "format": "something-else/1", "files": {}, "signature": "" }'
        $r2 = Invoke-ChildImport -Path $stage
        $r2.loaded | Should -BeFalse
        $r2.message | Should -Match 'not a release manifest'
        $r2.commands | Should -Be 0
    }
    It 'with integrity.json deleted, the copy imports as a development build' {
        $stage = Build-SignedStage -Name 'deleted'
        Add-Content -LiteralPath (Join-Path $stage 'Private' 'Test-PostureLicense.ps1') -Value '# edited on purpose'
        Remove-Item -LiteralPath (Join-Path $stage 'integrity.json')
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeTrue -Because $r.message
        $r.state | Should -Be 'development'
    }
    It 'a PSGetModuleInfo.xml at the root, as Install-PSResource and Install-Module write it, still imports as a release' {
        $stage = Build-SignedStage -Name 'gallery'
        Set-Content -LiteralPath (Join-Path $stage 'PSGetModuleInfo.xml') -Value '<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04" />'
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeTrue -Because $r.message
        $r.state | Should -Be 'release'
    }
    It 'a dot-named file in Private/ refuses the import, on macOS and Linux too, where the listing hides it' {
        $stage = Build-SignedStage -Name 'dot-private'
        Set-Content -LiteralPath (Join-Path $stage 'Private' '.extra.ps1') -Value 'function Get-PostureExtra { }'
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeFalse
        $r.message | Should -Match 'Private/\.extra\.ps1 \(added\)'
        $r.commands | Should -Be 0
    }
    It 'a dot-named catalog file refuses the import' {
        $stage = Build-SignedStage -Name 'dot-checks'
        New-Item -ItemType Directory -Path (Join-Path $stage 'checks') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $stage 'checks' '.x.json') -Value '{ "checks": [] }'
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeFalse
        $r.message | Should -Match 'checks/\.x\.json \(added\)'
    }
    It 'a .DS_Store at the root and in Private/, as Finder writes it, still imports as a release' {
        $stage = Build-SignedStage -Name 'finder'
        Set-Content -LiteralPath (Join-Path $stage '.DS_Store') -Value 'x'
        Set-Content -LiteralPath (Join-Path $stage 'Private' '.DS_Store') -Value 'x'
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeTrue -Because $r.message
        $r.state | Should -Be 'release'
    }
    It 'in a development copy a dot-named file in Private/ or Public/ is not loaded' {
        $stage = Build-SignedStage -Name 'dot-development'
        Remove-Item -LiteralPath (Join-Path $stage 'integrity.json')
        Set-Content -LiteralPath (Join-Path $stage 'Private' '.x.ps1') -Value 'function Get-PostureDotPrivate { }'
        Set-Content -LiteralPath (Join-Path $stage 'Public' '.y.ps1') -Value 'function Get-PostureDotPublic { }'
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeTrue -Because $r.message
        $r.state | Should -Be 'development'
        $r.dotLoaded | Should -BeFalse
    }
    It 'on a case-sensitive file system, a file whose name differs from a signed one only in case refuses the import' {
        # The attacker's pick is the casing that the listing returns before the signed file. Both run in the loader.
        if (-not $script:CaseSensitive) { Set-ItResult -Skipped -Because $script:CaseSkip; return }
        $stage = Build-SignedStage -Name 'case-variant'
        Set-Content -LiteralPath (Join-Path $stage 'Private' 'TEst-PostureLicense.ps1') -Value 'function Get-PostureDotPrivate { }'
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeFalse -Because 'the variant must be counted as a file of its own'
        $r.message | Should -CMatch 'Private/TEst-PostureLicense\.ps1 \(added\)'
        $r.commands | Should -Be 0
    }
    It 'on a case-sensitive file system, a sibling folder whose name differs only in case is never read in place of the signed one' {
        # Get-ChildItem -LiteralPath on such a volume can list the sibling. The check and the loader list with .NET.
        if (-not $script:CaseSensitive) { Set-ItResult -Skipped -Because $script:CaseSkip; return }
        $stage = Build-SignedStage -Name 'case-sibling'
        Copy-Item -LiteralPath $script:Source -Destination (Join-Path (Split-Path $stage -Parent) 'tenantkeep.posture') -Recurse
        Add-Content -LiteralPath (Join-Path $stage 'Private' 'Test-PostureLicense.ps1') -Value '# edited'
        Set-Content -LiteralPath (Join-Path $stage 'Private' 'Get-PostureEvil2.ps1') -Value 'function Get-PostureDotPrivate { }'
        $r = Invoke-ChildImport -Path $stage
        $r.state | Should -Not -Be 'release' -Because 'the signed folder was changed'
        $r.loaded | Should -BeFalse -Because $r.message
        $r.message | Should -CMatch 'Private/Test-PostureLicense\.ps1 \(changed\)'
        $r.message | Should -CMatch 'Private/Get-PostureEvil2\.ps1 \(added\)'
        $r.dotLoaded | Should -BeFalse
    }
    It 'on Windows, a file marked hidden in Private/ refuses a signed copy and is not loaded in a development copy' {
        if (-not $IsWindows) { Set-ItResult -Skipped -Because 'only Windows has a Hidden attribute apart from the leading dot, which other tests cover'; return }
        $hide = { param([string] $Path) $i = Get-Item -LiteralPath $Path -Force; $i.Attributes = $i.Attributes -bor [System.IO.FileAttributes]::Hidden }
        $stage = Build-SignedStage -Name 'hidden-attr'
        $file = Join-Path $stage 'Private' 'Get-PostureHidden.ps1'
        Set-Content -LiteralPath $file -Value 'function Get-PostureDotPrivate { }'
        & $hide $file
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeFalse
        $r.message | Should -Match 'Private/Get-PostureHidden\.ps1 \(added\)'
        $r.commands | Should -Be 0
        Remove-Item -LiteralPath (Join-Path $stage 'integrity.json')
        $r2 = Invoke-ChildImport -Path $stage
        $r2.loaded | Should -BeTrue -Because $r2.message
        $r2.state | Should -Be 'development'
        $r2.dotLoaded | Should -BeFalse -Because 'a hidden file is never dot-sourced'
    }
    It 'a PSGetModuleInfo.xml anywhere but the root is an added file' {
        $stage = Build-SignedStage -Name 'gallery-deep'
        Set-Content -LiteralPath (Join-Path $stage 'Private' 'PSGetModuleInfo.xml') -Value '<Objs />'
        $r = Invoke-ChildImport -Path $stage
        $r.loaded | Should -BeFalse
        $r.message | Should -Match 'Private/PSGetModuleInfo\.xml \(added\)'
    }
}
