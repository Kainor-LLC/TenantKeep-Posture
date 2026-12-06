# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The software bill of materials the release attaches beside the zip (build.ps1 -Task Sbom), and the dependency
# tables in docs/supply-chain.md. Both are held to the lists the repository already keeps, read here from their own
# files and not through build.ps1, so neither can drift from what the module needs, what the workflows install and
# which actions they run:
#   - runtime, required: the manifest's RequiredModules;
#   - runtime, optional: the rows of Get-PostureModuleRequirement the manifest does not require;
#   - build: BUILD_DEPENDENCIES in release.yml (ci.yml carries the same list, tests/ReleaseWorkflow.Tests.ps1);
#   - the actions: every uses: line of the workflows, pinned to a commit with its version beside it.
# The SBOM is checked against CycloneDX's own 1.6 JSON schema and its SPDX licence list, vendored under
# tests/Fixtures/cyclonedx at the hashes the CycloneDX specification published for release 1.6.2, so the check needs no
# network. The schema's third file, the JSON Signature Format, is not vendored: it holds its author's personal mail
# address, which the commit guard rightly refuses. It defines only the optional signature member, which the SBOM never
# carries, so a stand-in that refuses any signature takes its place.
BeforeAll {
    Set-StrictMode -Version Latest
    . (Join-Path $PSScriptRoot 'Fixtures' 'PlainText.ps1')
    $script:Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $script:Workflows = Join-Path $script:Root '.github' 'workflows'
    $script:ManifestData = Import-PowerShellDataFile -LiteralPath (Join-Path $script:Root 'TenantKeep.Posture' 'TenantKeep.Posture.psd1')

    # The module's table of service modules, from its own file, without importing the module.
    $file = Join-Path $script:Root 'TenantKeep.Posture' 'Private' 'Get-PostureModuleRequirement.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-PostureModuleRequirement' }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
    $script:Requirements = @(Get-PostureModuleRequirement)

    $script:Required = [ordered]@{}
    foreach ($r in @($script:ManifestData.RequiredModules)) {
        if ($r -is [string]) { $script:Required[$r] = '' } else { $script:Required[$r.ModuleName] = [string]$r.ModuleVersion }
    }
    $script:Optional = @($script:Requirements | Where-Object { -not $script:Required.Contains($_.name) })

    function Get-TestBuildDependency([string] $Name) {
        $line = @(Get-Content -LiteralPath (Join-Path $script:Workflows $Name) | Where-Object { $_ -match '^\s*BUILD_DEPENDENCIES:' })
        $line.Count | Should -Be 1
        $pins = [ordered]@{}
        foreach ($entry in -split (($line[0] -split ':', 2)[1])) { $module, $exact = $entry -split '@', 2; $pins[$module] = $exact }
        $pins
    }

    function Get-TestAction([string[]] $Name) {
        # Every action the named workflow files run, once each, as { Name; Commit; Version; Files }.
        $found = [ordered]@{}
        foreach ($n in $Name) {
            foreach ($line in Get-Content -LiteralPath (Join-Path $script:Workflows $n)) {
                if ($line -notmatch '^\s*(?:-\s+)?uses:\s*(?<name>[^@\s]+)@(?<commit>\S+)\s+#\s*(?<version>\S+)\s*$') { continue }
                $key = "$($Matches['name'])@$($Matches['commit'])"
                if (-not $found.Contains($key)) { $found[$key] = [pscustomobject]@{ Name = $Matches['name']; Commit = $Matches['commit']; Version = $Matches['version']; Files = [System.Collections.Generic.List[string]]::new() } }
                if ($n -notin $found[$key].Files) { $found[$key].Files.Add($n) }
            }
        }
        @($found.Values)
    }

    $script:BuildPins = Get-TestBuildDependency 'release.yml'
    $script:ReleaseActions = @(Get-TestAction 'release.yml')
    # -Force: a workflow file the file system marks hidden still runs on GitHub.
    $script:WorkflowNames = @(Get-ChildItem -LiteralPath $script:Workflows -Filter '*.yml' -Force | Sort-Object Name | ForEach-Object Name)
    $script:AllActions = @(Get-TestAction $script:WorkflowNames)

    # CycloneDX 1.6 refers to its SPDX licence list and its signature format by relative name. Each is put in the
    # schema's definitions with its own $id, which is the address the relative names resolve to, so the validator
    # finds them without fetching anything.
    $schemaFolder = Join-Path $PSScriptRoot 'Fixtures' 'cyclonedx'
    $schema = Get-Content -Raw -LiteralPath (Join-Path $schemaFolder 'bom-1.6.schema.json') | ConvertFrom-Json -AsHashtable
    $schema['definitions']['vendored:spdx.schema.json'] = Get-Content -Raw -LiteralPath (Join-Path $schemaFolder 'spdx.schema.json') | ConvertFrom-Json -AsHashtable
    $schema['definitions']['stand-in:jsf-0.82.schema.json'] = [ordered]@{ '$id' = 'http://cyclonedx.org/schema/jsf-0.82.schema.json'; definitions = [ordered]@{ signature = [ordered]@{ not = @{} } } }
    $script:Schema = $schema | ConvertTo-Json -Depth 100

    function Test-Sbom([string] $Json) {
        # 'valid', or the validator's reason.
        try { if (Test-Json -Json $Json -Schema $script:Schema -ErrorAction Stop) { 'valid' } else { 'not valid' } } catch { $_.Exception.Message }
    }

    # A staged build in a folder of its own: build.ps1, the module, the release workflow, then Build, a stand-in
    # integrity.json (the real one needs the licence key) and Package -Unsigned, which writes the zip Sbom describes.
    $script:Repo = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-sbom-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path (Join-Path $script:Repo '.github' 'workflows') -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $script:Root 'build.ps1') -Destination $script:Repo
    Copy-Item -LiteralPath (Join-Path $script:Root 'TenantKeep.Posture') -Destination $script:Repo -Recurse
    Copy-Item -LiteralPath (Join-Path $script:Workflows 'release.yml') -Destination (Join-Path $script:Repo '.github' 'workflows')
    $build = Join-Path $script:Repo 'build.ps1'
    $script:BuildLog = & pwsh -NoProfile -File $build -Task Build -SkipInstall 2>&1 | Out-String | ConvertTo-PlainText
    $version = [string]$script:ManifestData.ModuleVersion
    $pre = [string]$script:ManifestData.PrivateData.PSData.Prerelease
    $script:Full = "$version$(if ($pre) { "-$pre" })"
    $stage = Join-Path $script:Repo 'out' 'TenantKeep.Posture' $version
    if (Test-Path -LiteralPath $stage) { Set-Content -LiteralPath (Join-Path $stage 'integrity.json') -Value '{}' }
    # -Command, not -File: -File hands "Package," to the script as one word instead of a list of two tasks.
    $script:PackageLog = & pwsh -NoProfile -Command "& '$($build -replace "'", "''")' -Task Package, Sbom -Unsigned -SkipInstall" 2>&1 | Out-String | ConvertTo-PlainText
    $script:Zip = Join-Path $script:Repo 'out' "TenantKeep.Posture-$($script:Full)-unsigned.zip"
    $script:SbomFile = Join-Path $script:Repo 'out' "TenantKeep.Posture-$($script:Full)-unsigned.cdx.json"
    $script:SbomText = $(if (Test-Path -LiteralPath $script:SbomFile) { Get-Content -Raw -LiteralPath $script:SbomFile } else { '' })
    $script:Sbom = $(if ($script:SbomText) { $script:SbomText | ConvertFrom-Json -AsHashtable } else { $null })

    function Get-SbomComponent([string] $Kind) {
        @($script:Sbom['components'] | Where-Object { @($_['properties'] | Where-Object { $_['name'] -eq 'tenantkeep:dependency' -and $_['value'] -eq $Kind }).Count -eq 1 })
    }
    function Get-SbomProperty([System.Collections.IDictionary] $Component, [string] $Name) {
        $p = @($Component['properties'] | Where-Object { $_['name'] -eq $Name })
        $(if ($p.Count -eq 1) { $p[0]['value'] } else { $null })
    }
}

AfterAll {
    if ($script:Repo -and (Test-Path -LiteralPath $script:Repo)) { Remove-Item -LiteralPath $script:Repo -Recurse -Force }
}

Describe 'The vendored CycloneDX schema' {
    It 'is the files CycloneDX published for specification release 1.6.2, unchanged' {
        $folder = Join-Path $PSScriptRoot 'Fixtures' 'cyclonedx'
        $hashes = @{
            'bom-1.6.schema.json' = '18F57F7482593BAD9F21B4FEED09084640CBEFF419D62AD5090C5CECCCA5B37D'
            'spdx.schema.json'    = 'C41917196639055E9F9670811BAC23EF777732144F3FF5A2F39686F61580DBE6'
        }
        foreach ($name in $hashes.get_Keys()) { (Get-FileHash -LiteralPath (Join-Path $folder $name) -Algorithm SHA256).Hash | Should -Be $hashes[$name] -Because "$name is CycloneDX's own file" }
    }

    It 'is kept out of git''s line-ending conversion, so a Windows checkout has the same bytes' {
        # Without an attribute, a checkout with core.autocrlf (the Windows runner's default) writes the files with CRLF
        # and the hashes above no longer match CycloneDX's. The answer is git's own, from the repository's
        # .gitattributes in a repository of its own, so it holds in a copy of the tree with no .git as well.
        $repo = Join-Path $TestDrive 'attributes'
        $null = New-Item -ItemType Directory -Path $repo
        & git -C $repo init --quiet 2>&1 | Out-Null
        $LASTEXITCODE | Should -Be 0
        Copy-Item -LiteralPath (Join-Path $script:Root '.gitattributes') -Destination $repo
        $names = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'Fixtures' 'cyclonedx') -Filter '*.json' | ForEach-Object { "tests/Fixtures/cyclonedx/$($_.Name)" })
        $names | Should -Contain 'tests/Fixtures/cyclonedx/bom-1.6.schema.json'
        $names | Should -Contain 'tests/Fixtures/cyclonedx/spdx.schema.json'
        foreach ($name in $names) {
            $said = @(& git -C $repo check-attr text eol -- $name)
            $LASTEXITCODE | Should -Be 0
            $said | Should -Be @("${name}: text: unset", "${name}: eol: unspecified") -Because "git must never convert $name"
        }
    }

    It 'refuses a bill of materials that breaks it, so a pass below means something' {
        Test-Sbom '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"x","licenses":[{"license":{"id":"MIT"}}]}]}' | Should -Be 'valid'
        Test-Sbom '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"x","licenses":[{"license":{"id":"Not-A-Licence"}}]}]}' | Should -Match 'not valid'
        Test-Sbom '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"x","scope":"build"}]}' | Should -Match 'not valid'
        Test-Sbom '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"signature":{"algorithm":"ES256","value":"x"}}' | Should -Match 'not valid'
    }
}

Describe 'The software bill of materials of a staged release' {
    It 'is written by build.ps1 -Task Sbom beside the zip Package wrote' {
        Test-Path -LiteralPath $script:Zip | Should -BeTrue -Because "Build and Package ran:`n$($script:BuildLog)`n$($script:PackageLog)"
        Test-Path -LiteralPath $script:SbomFile | Should -BeTrue -Because "Sbom ran after Package:`n$($script:PackageLog)"
    }

    It 'is valid CycloneDX 1.6' {
        Test-Sbom $script:SbomText | Should -Be 'valid'
        $script:Sbom['bomFormat'] | Should -Be 'CycloneDX'
        $script:Sbom['specVersion'] | Should -Be '1.6'
        $script:Sbom['serialNumber'] | Should -Match '^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    }

    It 'describes the module as the zip it ships in: name, version, the zip''s SHA-256 and the PolyForm Shield licence' {
        $module = $script:Sbom['metadata']['component']
        $module['name'] | Should -Be 'TenantKeep.Posture'
        $module['version'] | Should -Be $script:Full
        $hash = (Get-FileHash -LiteralPath $script:Zip -Algorithm SHA256).Hash.ToLowerInvariant()
        @($module['hashes']).Count | Should -Be 1
        $module['hashes'][0]['alg'] | Should -Be 'SHA-256'
        $module['hashes'][0]['content'] | Should -Be $hash
        # The .sha256 file Package writes says the same.
        (Get-Content -Raw -LiteralPath "$($script:Zip).sha256").Split(' ')[0] | Should -Be $hash
        @($module['licenses']).Count | Should -Be 1
        $module['licenses'][0]['license']['name'] | Should -Be 'PolyForm-Shield-1.0.0'
        $module['licenses'][0]['license']['url'] | Should -Be 'https://polyformproject.org/licenses/shield/1.0.0'
        $module['supplier']['name'] | Should -Be 'Kainor LLC'
        Get-SbomProperty $module 'tenantkeep:package' | Should -Be (Split-Path -Leaf $script:Zip)
        # The hash is the release zip's, so the package URL names the GitHub release the zip is attached to, not the
        # Gallery package (which is a different file); the Gallery stays as where the module is also distributed.
        $module['purl'] | Should -BeExactly "pkg:github/kainor-llc/tenantkeep-posture@v$($script:Full)"
        $module['bom-ref'] | Should -Be $module['purl']
        @($module['externalReferences'] | Where-Object { $_['type'] -eq 'distribution' } | ForEach-Object { $_['url'] }) | Should -Be @('https://www.powershellgallery.com/packages/TenantKeep.Posture')
    }

    It 'names the release by its repository in the package URL''s lowercase form, whichever way the manifest writes the address' {
        # Get-SbomDocument on its own, from build.ps1, with a made-up manifest and zip.
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root 'build.ps1'), [ref]$null, [ref]$null)
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-SbomDocument' }, $true)
        . ([scriptblock]::Create($fn.Extent.Text))
        $zip = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-sbom-purl-$([guid]::NewGuid().ToString('n')).zip"
        Set-Content -LiteralPath $zip -Value 'stand-in' -NoNewline
        try {
            $sbomFor = {
                param([string] $ProjectUri)
                $psData = @{ Prerelease = 'alpha'; ProjectUri = $ProjectUri; LicenseUri = 'https://example.com/licence' }
                $manifest = @{ ModuleName = 'TenantKeep.Posture'; ModuleVersion = '1.2.3'; CompanyName = 'Kainor LLC'; Description = 'x'; RequiredModules = @(); PrivateData = @{ PSData = $psData } }
                $row = [pscustomobject]@{ name = 'Some.Module'; tested = '1.0.0'; collectors = @('one') }
                $action = [pscustomobject]@{ Name = 'actions/checkout'; Commit = 'a' * 40; Version = 'v1.0.0' }
                Get-SbomDocument -ZipPath $zip -Manifest $manifest -ModuleRequirement @($row) -BuildDependency @{} -Action @($action)
            }
            foreach ($uri in 'https://github.com/Kainor-LLC/TenantKeep-Posture', 'https://github.com/Kainor-LLC/TenantKeep-Posture/', 'https://github.com/Kainor-LLC/TenantKeep-Posture.git') {
                (& $sbomFor $uri)['metadata']['component']['purl'] | Should -BeExactly 'pkg:github/kainor-llc/tenantkeep-posture@v1.2.3-alpha' -Because "the manifest says $uri"
            }
            { & $sbomFor 'https://example.com/Kainor-LLC/TenantKeep-Posture' } | Should -Throw '*not a GitHub repository address*'
        }
        finally { Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue }
    }

    It 'lists the manifest''s required modules, scope required, with the version range the manifest accepts' {
        $listed = @(Get-SbomComponent 'runtime')
        @($listed | ForEach-Object { $_['name'] }) | Should -Be @($script:Required.get_Keys())
        foreach ($c in $listed) {
            $c['scope'] | Should -Be 'required'
            $row = @($script:Requirements | Where-Object name -EQ $c['name'])
            $c['version'] | Should -Be $row[0].tested -Because 'the version is the one the collectors were tested with'
            Get-SbomProperty $c 'tenantkeep:versionRange' | Should -Be "[$($script:Required[$c['name']]),)"
        }
    }

    It 'lists every other module the collectors use, scope optional, with the tested version and the range Install-PostureRequirement installs' {
        $script:Optional.Count | Should -BeGreaterOrEqual 5
        $listed = @(Get-SbomComponent 'runtime-optional')
        @($listed | ForEach-Object { $_['name'] }) | Should -Be @($script:Optional | ForEach-Object { $_.name })
        foreach ($c in $listed) {
            $row = @($script:Optional | Where-Object name -EQ $c['name'])[0]
            $c['scope'] | Should -Be 'optional'
            $c['version'] | Should -Be $row.tested
            $tested = [version]$row.tested
            Get-SbomProperty $c 'tenantkeep:versionRange' | Should -Be "[$tested, $($tested.Major + 1).0.0)"
        }
    }

    It 'lists the build dependencies at the exact versions the workflows install, as build tools outside the runtime' {
        $listed = @(Get-SbomComponent 'build')
        @($listed | ForEach-Object { $_['name'] }) | Should -Be @($script:BuildPins.get_Keys())
        foreach ($c in $listed) {
            $c['scope'] | Should -Be 'excluded'
            $c['version'] | Should -Be $script:BuildPins[$c['name']]
            Get-SbomProperty $c 'tenantkeep:versionRange' | Should -Be "[$($script:BuildPins[$c['name']])]"
        }
    }

    It 'lists each action the release workflow runs, once, at the commit it is pinned to' {
        $script:ReleaseActions.Count | Should -BeGreaterOrEqual 4
        $listed = @(Get-SbomComponent 'ci-action')
        @($listed | ForEach-Object { "$($_['name'])@$(Get-SbomProperty $_ 'tenantkeep:commit')" }) | Should -Be @($script:ReleaseActions | ForEach-Object { "$($_.Name)@$($_.Commit)" })
        foreach ($c in $listed) {
            $a = @($script:ReleaseActions | Where-Object Name -EQ $c['name'])[0]
            $c['type'] | Should -Be 'application'
            $c['scope'] | Should -Be 'excluded'
            $c['version'] | Should -Be $a.Version
            $c['purl'] | Should -Be "pkg:github/$($a.Name)@$($a.Commit)"
        }
        @($listed | ForEach-Object { $_['name'] }) | Should -Contain 'actions/attest-build-provenance'
    }

    It 'lists nothing else, and its dependency graph names the runtime modules under the module' {
        $kinds = @($script:Sbom['components'] | ForEach-Object { Get-SbomProperty $_ 'tenantkeep:dependency' })
        @($kinds | Where-Object { $_ -notin 'runtime', 'runtime-optional', 'build', 'ci-action' }) | Should -BeNullOrEmpty
        @($script:Sbom['components']).Count | Should -Be ($script:Required.get_Count() + $script:Optional.Count + $script:BuildPins.get_Count() + $script:ReleaseActions.Count)
        $refs = @($script:Sbom['components'] | ForEach-Object { $_['bom-ref'] })
        @($refs | Select-Object -Unique).Count | Should -Be $refs.Count -Because 'every bom-ref is unique'
        $root = @($script:Sbom['dependencies'] | Where-Object { $_['ref'] -eq $script:Sbom['metadata']['component']['bom-ref'] })
        $root.Count | Should -Be 1
        $runtime = @(@(Get-SbomComponent 'runtime') + @(Get-SbomComponent 'runtime-optional') | ForEach-Object { $_['bom-ref'] })
        @($root[0]['dependsOn']) | Should -Be $runtime
    }

    It 'holds no machine path, tenant name or secret' {
        $text = $script:SbomText
        $text | Should -Not -BeNullOrEmpty
        $text | Should -Not -Match ([regex]::Escape($script:Repo))
        $text | Should -Not -Match ([regex]::Escape([System.IO.Path]::GetTempPath().TrimEnd('/', '\')))
        $text | Should -Not -Match ([regex]::Escape($HOME))
        # Absolute paths of any form: a drive letter, a UNC share, or a Unix root folder.
        $text | Should -Not -Match '[A-Za-z]:\\\\|\\\\\\\\[A-Za-z]|"/(?:Users|home|private|tmp|var|etc|opt|mnt|root)/|file:'
        $text | Should -Not -Match '(?i)onmicrosoft\.com|tenantId|password|secret|-----BEGIN'
        # Every address in it is a public web address or a package URL.
        foreach ($m in [regex]::Matches($text, '"(?:url|purl)":\s*"(?<v>[^"]+)"')) { $m.Groups['v'].Value | Should -Match '^(https://|pkg:)' }
    }

    It 'stops when no package has been made, naming the task to run' {
        $empty = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-sbom-empty-$([guid]::NewGuid().ToString('n'))"
        try {
            New-Item -ItemType Directory -Path (Join-Path $empty '.github' 'workflows') -Force | Out-Null
            Copy-Item -LiteralPath (Join-Path $script:Root 'build.ps1') -Destination $empty
            Copy-Item -LiteralPath (Join-Path $script:Root 'TenantKeep.Posture') -Destination $empty -Recurse
            Copy-Item -LiteralPath (Join-Path $script:Workflows 'release.yml') -Destination (Join-Path $empty '.github' 'workflows')
            # The staged module is there; the zip is not.
            & pwsh -NoProfile -File (Join-Path $empty 'build.ps1') -Task Build -SkipInstall *> $null
            $command = "try { & '$((Join-Path $empty 'build.ps1') -replace "'", "''")' -Task Sbom -SkipInstall *> `$null } catch { `$_.Exception.Message; exit 1 }"
            $out = & pwsh -NoProfile -Command $command 2>&1 | Out-String | ConvertTo-PlainText
            $LASTEXITCODE | Should -Be 1
            $out | Should -Match 'No package of TenantKeep\.Posture \S+ in .*; run Package first\.'
            Test-Path -LiteralPath (Join-Path $empty 'out') -PathType Container | Should -BeTrue
            @(Get-ChildItem -LiteralPath (Join-Path $empty 'out') -Filter '*.cdx.json').Count | Should -Be 0
        }
        finally { Remove-Item -LiteralPath $empty -Recurse -Force }
    }
}

Describe 'The dependency tables in docs/supply-chain.md' {
    BeforeAll {
        $script:Doc = Get-Content -LiteralPath (Join-Path $script:Root 'docs' 'supply-chain.md')
        function Get-DocTable([string] $Heading) {
            # The rows of the first table after the heading, as arrays of trimmed cells, header and rule left out.
            $at = [array]::IndexOf($script:Doc, $Heading)
            if ($at -lt 0) { throw "docs/supply-chain.md has no '$Heading' heading." }
            $rows = [System.Collections.Generic.List[object]]::new()
            $started = $false
            for ($i = $at + 1; $i -lt $script:Doc.Count; $i++) {
                $line = $script:Doc[$i]
                if ($line -match '^#') { break }
                if ($line -match '^\|') { $started = $true; $rows.Add(@(($line.Trim().Trim('|') -split '\|') | ForEach-Object { $_.Trim() })) }
                elseif ($started) { break }
            }
            @($rows | Select-Object -Skip 2)
        }
    }

    It 'list the modules exactly as the manifest, the module''s table and the workflows have them' {
        $expected = @(
            foreach ($name in $script:Required.get_Keys()) {
                $row = @($script:Requirements | Where-Object name -EQ $name)[0]
                "$name | Runtime, required | $($row.tested) | ``[$($script:Required[$name]),)`` | the module manifest (RequiredModules); tested version in Get-PostureModuleRequirement"
            }
            foreach ($row in $script:Optional) {
                $t = [version]$row.tested
                "$($row.name) | Runtime, optional | $($row.tested) | ``[$t, $($t.Major + 1).0.0)`` | Get-PostureModuleRequirement; the range is what Install-PostureRequirement installs"
            }
            foreach ($name in $script:BuildPins.get_Keys()) { "$name | Build | $($script:BuildPins[$name]) | ``[$($script:BuildPins[$name])]`` | BUILD_DEPENDENCIES in ci.yml and release.yml" }
        )
        @(Get-DocTable '## The modules' | ForEach-Object { $_ -join ' | ' }) | Should -Be $expected
    }

    It 'list every action every workflow runs, at its commit and version' {
        $expected = @($script:AllActions | Sort-Object Name | ForEach-Object { "$($_.Name) | $($_.Version) | ``$($_.Commit)`` | $(($_.Files | Sort-Object) -join ', ')" })
        @(Get-DocTable '## The actions' | ForEach-Object { $_ -join ' | ' }) | Should -Be $expected
    }

    It 'are linked from the security review and the README' {
        Get-Content -Raw -LiteralPath (Join-Path $script:Root 'docs' 'security-review.md') | Should -Match '\(supply-chain\.md\)'
        Get-Content -Raw -LiteralPath (Join-Path $script:Root 'README.md') | Should -Match '\(docs/supply-chain\.md\)'
        Get-Content -LiteralPath (Join-Path $script:Root '.gitignore') | Should -Contain '!docs/supply-chain.md'
    }
}
