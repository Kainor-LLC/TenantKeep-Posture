# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# build.ps1 -Task Upkeep and .github/workflows/upkeep.yml. Every source the report reads from the network is stood in for
# here (Invoke-WebRequest, Invoke-RestMethod, Find-Module, git, and the child build), so no test downloads anything,
# and the workflow's own steps are run on what the task wrote, with gh stood in for, to see when the issue closes and
# when the run fails. Start-Sleep is stood in for too, so the waits between Learn links take no time.
BeforeAll {
    $script:Repo = Join-Path $PSScriptRoot '..'
    $script:Schemas = Join-Path $PSScriptRoot 'Fixtures' 'graph-schema'
    $script:UpkeepFixtures = Join-Path $PSScriptRoot 'Fixtures' 'upkeep'
    . (Join-Path $PSScriptRoot 'Fixtures' 'GraphInventory.ps1')
    . (Join-Path $PSScriptRoot 'Fixtures' 'UpkeepSources.ps1')

    # A copy of what the task reads: build.ps1, the licensing data, a catalog of one check, the module requirement
    # list, the inventory parser, and an inventory whose reads the made-up schemas answer without a finding.
    function Copy-UpkeepTree {
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path (Join-Path $root 'checks'), (Join-Path $root 'upkeep'), (Join-Path $root 'tests' 'Fixtures'), (Join-Path $root 'TenantKeep.Posture' 'Private') -Force | Out-Null
        Copy-Item (Join-Path $script:Repo 'build.ps1') $root
        Copy-Item (Join-Path $script:Repo 'licensing') $root -Recurse
        Copy-Item (Join-Path $script:Repo 'checks' 'catalog.json') (Join-Path $root 'checks')
        Copy-Item (Join-Path $script:Repo 'checks' 'references') (Join-Path $root 'checks') -Recurse
        foreach ($f in 'GraphInventory.ps1', 'CmdletInventory.ps1', 'AzureInventory.ps1', 'UpkeepSources.ps1') { Copy-Item (Join-Path $script:Repo 'tests' 'Fixtures' $f) (Join-Path $root 'tests' 'Fixtures') }
        Copy-Item (Join-Path $script:Repo 'TenantKeep.Posture' 'Private' 'Get-PostureModuleRequirement.ps1') (Join-Path $root 'TenantKeep.Posture' 'Private')
        Copy-Item (Join-Path $script:Repo 'TenantKeep.Posture' 'Private' 'Test-PostureAppOnlySignIn.ps1') (Join-Path $root 'TenantKeep.Posture' 'Private')
        Copy-Item (Join-Path $script:Repo 'TenantKeep.Posture' 'app*.json') (Join-Path $root 'TenantKeep.Posture')
        @{ domain = 'identity'; checks = @(@{ id = 'ID-001'; learn = 'https://learn.microsoft.com/entra/fundamentals/whatis' }) } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $root 'checks' 'identity.json')
        # The cmdlets and api-versions the stand-ins below answer for: a module's own cmdlets, one the Exchange session
        # hands over, a Resource Manager version the made-up specifications list, and a Power Platform one.
        [ordered]@{ description = 'made up'; cmdlets = @(
                [ordered]@{ name = 'Search-AzGraph'; module = 'Az.ResourceGraph'; live = $false; files = @('Invoke-PostureAzureCommand.ps1') }
                [ordered]@{ name = 'Get-AntiPhishPolicy'; module = 'ExchangeOnlineManagement'; live = $true; files = @('Invoke-PostureExchangeCollection.ps1') }
                [ordered]@{ name = 'Get-PnPTenant'; module = 'PnP.PowerShell'; live = $false; files = @('Invoke-PostureSharePointCollection.ps1') }
                [ordered]@{ name = 'Get-PnPTenantSite'; module = 'PnP.PowerShell'; live = $false; files = @('Invoke-PostureSharePointCollection.ps1') }
                [ordered]@{ name = 'Get-ADUser'; module = 'ActiveDirectory'; live = $false; windows = $true; files = @('Get-ADBaseline.ps1') }
            )
        } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $root 'upkeep' 'cmdlet-inventory.json')
        # One step an application reads with a Graph permission of its own, which the vendored reference lists with
        # an application form.
        [ordered]@{ collectors = [ordered]@{ Entra = [ordered]@{ service = 'Microsoft Graph'; scopes = @('Directory.Read.All') } }; steps = @(
                [ordered]@{ collector = 'Entra'; match = 'Sign-in log'; scopes = @('AuditLog.Read.All'); applicationScopes = @('AuditLog.Read.All') }
            )
        } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $root 'TenantKeep.Posture' 'requirements.json')
        [ordered]@{ description = 'made up'; versions = @(
                [ordered]@{ namespace = 'Microsoft.Authorization'; version = '2022-04-01'; arm = $true; paths = @('/subscriptions/{id}/providers/Microsoft.Authorization/roleAssignments'); files = @('Invoke-PostureAzureCollection.ps1') }
                [ordered]@{ namespace = 'Microsoft.BusinessAppPlatform'; version = '2023-06-01'; arm = $false; paths = @('/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments'); files = @('Invoke-PosturePowerCollection.ps1') }
            ); unparsed = @()
        } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $root 'upkeep' 'azure-inventory.json')
        @{ unparsed = @(); notArm = @(@{ namespace = 'Microsoft.BusinessAppPlatform'; reason = 'the Power Platform admin API' }); accepted = @() } | ConvertTo-Json -Depth 4 | Set-Content (Join-Path $root 'upkeep' 'azure-inventory-rules.json')
        $inventory = [ordered]@{ description = 'made up'; reads = @(
                [ordered]@{ path = 'users'; version = 'v1.0'; method = 'GET'; select = @('displayName', 'id'); expand = @(); files = @('Read-MadeUp.ps1') }
                [ordered]@{ path = 'policies/authorizationPolicy'; version = 'v1.0'; method = 'GET'; select = @(); expand = @(); files = @('Read-MadeUp.ps1') }
                [ordered]@{ path = 'gadgets'; version = 'beta'; method = 'GET'; select = @('name'); expand = @(); files = @('Read-MadeUp.ps1') }
            ); unparsed = @()
        }
        $inventory | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $root 'upkeep' 'graph-inventory.json')
        @{ unparsed = @(); betaKept = @(); accepted = @() } | ConvertTo-Json | Set-Content (Join-Path $root 'upkeep' 'graph-inventory-rules.json')
        $root
    }

    # A package of Microsoft.Graph.Authentication as the Gallery hands it over (a zip), whose assembly defines the
    # AuthenticationType enum with the values given: compiled here, never downloaded and never loaded. Beside it, a
    # file named .dll that is not an assembly, as the package's native libraries are to the metadata reader.
    function Build-AuthTypePackage {
        param([AllowEmptyCollection()] [string[]] $Value, [string] $Namespace = 'Microsoft.Graph.PowerShell.Authentication')
        $folder = Join-Path $TestDrive "authtype-$([guid]::NewGuid().ToString('n'))"
        $content = Join-Path $folder 'content'
        New-Item -ItemType Directory -Path (Join-Path $content 'Dependencies') -Force | Out-Null
        Add-Type -TypeDefinition "namespace $Namespace { public enum AuthenticationType { $($Value -join ', ') } }" -OutputAssembly (Join-Path $content 'Microsoft.Graph.Authentication.Core.dll') -OutputType Library
        [System.IO.File]::WriteAllBytes((Join-Path $content 'Dependencies' 'msalruntime.dll'), [byte[]](1..64))
        $zip = Join-Path $folder 'package.zip'
        Compress-Archive -Path (Join-Path $content '*') -DestinationPath $zip
        $zip
    }
    $script:AuthTypes = @((& { . (Join-Path $script:Repo 'tests' 'Fixtures' 'UpkeepSources.ps1'); Get-ExpectedGraphAuthType -Path (Join-Path $script:Repo 'TenantKeep.Posture' 'Private' 'Test-PostureAppOnlySignIn.ps1') }).Values)
    $script:AuthPackage = Build-AuthTypePackage -Value $script:AuthTypes

    # The versions the collectors were tested with, which the Gallery stand-in answers by default.
    $script:Tested = @{}
    foreach ($m in [regex]::Matches((Get-Content -Raw (Join-Path $script:Repo 'TenantKeep.Posture' 'Private' 'Get-PostureModuleRequirement.ps1')), "name = '([^']+)'; tested = '([^']+)'")) { $script:Tested[$m.Groups[1].Value] = $m.Groups[2].Value }
    $script:AttackPin = (Get-Content -Raw (Join-Path $script:Repo 'checks' 'catalog.json') | ConvertFrom-Json).attack.version
    # The release each reference pins, which the GitHub stand-in answers as the newest by default.
    $script:ReferencePins = @{}
    foreach ($p in @(Get-ReferencePin -Folder (Join-Path $script:Repo 'checks' 'references'))) { $script:ReferencePins["$($p.Owner)/$($p.Repo)"] = $p.Version }

    # A run step of the upkeep workflow, as the script GitHub hands pwsh.
    function Get-UpkeepStep([string] $Name) {
        $lines = @(Get-Content -LiteralPath (Join-Path $script:Repo '.github' 'workflows' 'upkeep.yml'))
        $at = [array]::IndexOf($lines, @($lines | Where-Object { $_ -match "^\s+- name: $([regex]::Escape($Name))\s*$" })[0])
        if ($at -lt 0) { throw "No step named '$Name' in upkeep.yml." }
        for ($i = $at + 1; $i -lt $lines.Count -and $lines[$i] -notmatch '^\s+- '; $i++) {
            if ($lines[$i] -match '^(\s+)run: \|\s*$') {
                $indent = $Matches[1].Length
                $body = for ($j = $i + 1; $j -lt $lines.Count -and ($lines[$j] -eq '' -or ($lines[$j].Length - $lines[$j].TrimStart().Length) -gt $indent); $j++) { $lines[$j] }
                $cut = (@($body | Where-Object { $_.Trim() })[0] -replace '^(\s*).*', '$1').Length
                return (@($body | ForEach-Object { if ($_.Length -ge $cut) { $_.Substring($cut) } else { $_.Trim() } }) -join "`n")
            }
        }
        throw "Step '$Name' has no run block."
    }

    # The two steps after the report, run in the folder the report was written to, with gh answering from a list.
    # Returns the gh calls and whether the last step failed the run.
    function Invoke-UpkeepWorkflow {
        param([string] $Folder, [string] $Existing = '')
        $calls = [System.Collections.Generic.List[string]]::new()
        function gh { $calls.Add(($args -join ' ')); if ($args[0] -eq 'issue' -and $args[1] -eq 'list') { $Existing } }
        Push-Location $Folder
        try {
            & ([scriptblock]::Create("`$ErrorActionPreference = 'Stop'`n" + (Get-UpkeepStep 'File it as the upkeep issue'))) *> $null
            $failure = $null
            try { & ([scriptblock]::Create("`$ErrorActionPreference = 'Stop'`n" + (Get-UpkeepStep 'Fail the run when a source could not be checked'))) *> $null }
            catch { $failure = $_.Exception.Message }
        }
        finally { Pop-Location }
        [pscustomobject]@{ Calls = @($calls); Failure = $failure }
    }

    # build.ps1 -Task Upkeep in this process, so the stand-ins below answer its calls. Returns the folder of the report.
    function Invoke-UpkeepTask {
        param([string] $Root)
        $out = Join-Path $Root 'out'
        & (Join-Path $Root 'build.ps1') -Task Upkeep -UpkeepReport (Join-Path $out 'upkeep.md') *> $null
        $out
    }
}

Describe 'Upkeep task' {
    It 'reports a licensing file past its review date and lists each network source as skipped with -Offline' {
        $root = Join-Path $TestDrive 'build'
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        Copy-Item (Join-Path $PSScriptRoot '..' 'build.ps1') $root
        Copy-Item (Join-Path $PSScriptRoot '..' 'licensing') $root -Recurse
        $file = Join-Path $root 'licensing' 'bundle-list.json'
        $doc = Get-Content -Raw $file | ConvertFrom-Json -AsHashtable -Depth 20
        $doc['reviewed'] = '2020-01-01'
        $doc | ConvertTo-Json -Depth 20 | Set-Content $file

        $report = Join-Path $TestDrive 'upkeep.md'
        & pwsh -NoProfile -File (Join-Path $root 'build.ps1') -Task Upkeep -Offline -UpkeepReport $report *> $null
        $LASTEXITCODE | Should -Be 0
        $md = Get-Content -Raw $report
        $md | Should -Match '^# Weekly upkeep, \d{4}-\d{2}-\d{2}'
        $md | Should -Match '- \[ \] licensing/bundle-list\.json was last reviewed on 2020-01-01'
        foreach ($source in 'Licensing list', 'ATT&CK', 'Module versions', 'Cmdlets', 'Graph AuthType values', 'Graph schema', 'Permission scopes', 'References', 'Azure api-versions', 'Learn links') { $md | Should -Match "(?m)^- $([regex]::Escape($source)): skipped \(run with -Offline\)$" }
        $md | Should -Match '(?m)^- Licensing review dates: checked$'
        $md | Should -Not -Match ([char]0x2014)
        $status = Get-Content -Raw (Join-Path $TestDrive 'upkeep.json') | ConvertFrom-Json
        @($status.sources | Where-Object state -EQ 'skipped').Count | Should -Be 10
    }

    It 'files the report from a workflow that only reads the repository and writes issues' {
        $yml = Get-Content -Raw (Join-Path $PSScriptRoot '..' '.github' 'workflows' 'upkeep.yml')
        # \r? because a Windows checkout ends the lines of this file with a carriage return as well.
        $yml | Should -Match '(?m)^\s+contents: read\r?$'
        $yml | Should -Match '(?m)^\s+issues: write\r?$'
        $yml | Should -Not -Match 'secrets\.'
        $yml | Should -Match 'build\.ps1 -Task Upkeep'
        # The report's own step reads GitHub's API with the job's token, which carries those two permissions and no more.
        $yml | Should -Match '(?m)^\s+GITHUB_TOKEN: \$\{\{ github\.token \}\}\r?$'
        @([regex]::Matches($yml, '(?m)^\s+[a-z-]+: (read|write)\r?$')).Count | Should -Be 2
    }
}

Describe 'Each source checked, failed or skipped, and the issue' {
    BeforeAll {
        # What the stand-ins answer, from a global function, because they are called from inside build.ps1, where
        # $script: is build.ps1's own.
        $standIn = @{ Fail = @(); ChildExit = 0; Schemas = $script:Schemas; Tested = $script:Tested; AttackPin = $script:AttackPin; Fixtures = $script:UpkeepFixtures; Releases = @{}; Gallery = @{}; Pins = $script:ReferencePins; AuthPackage = $script:AuthPackage; DefaultAuthPackage = $script:AuthPackage; AuthPackages = @{}; Newest = @{} }
        Set-Item -Path function:global:Get-TkpUpkeepStandIn -Value { $standIn }.GetNewClosure()
    }
    AfterAll { Remove-Item -Path Function:\Get-TkpUpkeepStandIn -ErrorAction SilentlyContinue }
    BeforeEach {
        (Get-TkpUpkeepStandIn).Fail = @()
        (Get-TkpUpkeepStandIn).ChildExit = 0
        (Get-TkpUpkeepStandIn).Releases = @{}
        (Get-TkpUpkeepStandIn).Gallery = @{}
        (Get-TkpUpkeepStandIn).AuthPackage = (Get-TkpUpkeepStandIn).DefaultAuthPackage
        (Get-TkpUpkeepStandIn).AuthPackages = @{}
        (Get-TkpUpkeepStandIn).Newest = @{}
        Mock Invoke-WebRequest {
            $s = Get-TkpUpkeepStandIn
            $what = $(switch -Wildcard ($Uri) { '*licensing.csv' { 'Licensing list' } '*clean_v10_metadata*' { 'Graph v1.0' } '*clean_beta_metadata*' { 'Graph beta' } '*learn.microsoft.com*' { 'Learn links' } '*powershellgallery.com/api/v2/Packages*' { 'Gallery' } '*powershellgallery.com/api/v2/package/*' { 'Graph package' } '*permissions-reference.md' { 'Permissions' } default { 'other' } })
            if ($s.Fail -contains $what) { throw "The remote name could not be resolved ($what)" }
            if ($what -eq 'Graph v1.0') { Copy-Item (Join-Path $s.Schemas 'v1.0.xml') $OutFile; return }
            if ($what -eq 'Graph beta') { Copy-Item (Join-Path $s.Schemas 'beta.xml') $OutFile; return }
            if ($what -eq 'Permissions') { Copy-Item (Join-Path $s.Fixtures 'permissions-reference.md') $OutFile; return }
            # The package of the version asked for when the test gives one, otherwise the default.
            if ($what -eq 'Graph package') { $v = ($Uri -split '/')[-1]; Copy-Item $(if ($s.AuthPackages.ContainsKey($v)) { $s.AuthPackages[$v] } else { $s.AuthPackage }) $OutFile; return }
            if ($what -eq 'Gallery') {
                # The vendored entry, as the module and version asked for, listing the commands the test gives, or
                # by default every cmdlet the made-up inventory names for that module.
                $null = $Uri -match "Id='([^']+)',Version='([^']+)'"
                $id = $Matches[1]; $version = $Matches[2]
                $commands = $(if ($s.Gallery.ContainsKey($id)) { $s.Gallery[$id] } else { @('Search-AzGraph', 'Get-PnPTenant', 'Get-PnPTenantSite', 'Get-PnPList') })
                $xml = Get-Content -Raw -LiteralPath (Join-Path $s.Fixtures 'gallery-entry.xml')
                $xml = $xml -replace '<d:Id>[^<]*</d:Id>', "<d:Id>$id</d:Id>" -replace '<d:Version>[^<]*</d:Version>', "<d:Version>$version</d:Version>" -replace '<d:Tags>[^<]*</d:Tags>', "<d:Tags>PSModule $(@($commands | ForEach-Object { "PSCommand_$_" }) -join ' ')</d:Tags>"
                Set-Content -LiteralPath $OutFile -Value $xml; return
            }
            if ($OutFile) { Set-Content -LiteralPath $OutFile -Value 'made up'; return }
            [pscustomobject]@{ StatusCode = 200 }
        }
        Mock Invoke-RestMethod {
            $s = Get-TkpUpkeepStandIn
            if ($Uri -like 'https://api.github.com/repos/*') {
                if ($s.Fail -contains 'References') { throw 'Response status code does not indicate success: 403 (rate limit exceeded).' }
                $repo = ($Uri -replace '^https://api\.github\.com/repos/', '' -replace '/releases/latest$', '')
                $tag = $(if ($s.Releases.ContainsKey($repo)) { $s.Releases[$repo] } else { $s.Pins[$repo] })
                return [pscustomobject]@{ tag_name = $tag; published_at = [datetime]::new(2026, 11, 30, 5, 18, 43, [System.DateTimeKind]::Utc); html_url = "https://github.com/$repo/releases/tag/$tag" }
            }
            if ($s.Fail -contains 'ATT&CK') { throw 'The remote name could not be resolved (ATT&CK)' }
            [pscustomobject]@{ collections = @([pscustomobject]@{ name = 'Enterprise ATT&CK'; versions = @([pscustomobject]@{ version = $s.AttackPin; url = 'https://example.invalid/enterprise.json' }) }) }
        }
        # A clone of azure-rest-api-specs that lists the vendored file paths.
        Mock git {
            $s = Get-TkpUpkeepStandIn
            if ($s.Fail -contains 'Azure api-versions') { 'fatal: unable to access ''https://github.com/Azure/azure-rest-api-specs.git/'': Could not resolve host: github.com'; $global:LASTEXITCODE = 128; return }
            if ($args -contains 'ls-tree') { Get-Content -LiteralPath (Join-Path $s.Fixtures 'azure-specs-paths.txt') }
            $global:LASTEXITCODE = 0
        }
        Mock Start-Sleep { }
        Mock Find-Module {
            $s = Get-TkpUpkeepStandIn
            if ($s.Fail -contains 'Module versions') { throw 'Unable to resolve package source https://www.powershellgallery.com/api/v2' }
            # The newest version the test gives, otherwise the one the collectors were tested with.
            [pscustomobject]@{ Version = $(if ($s.Newest.ContainsKey([string]$Name)) { $s.Newest[[string]$Name] } else { $s.Tested[[string]$Name] }) }
        }
        # The child build that rebuilds bundles.json from the downloaded list: it leaves the copy as it was, and ends
        # with the exit code the test asks for.
        Mock pwsh { 'LicensingData: done'; $global:LASTEXITCODE = (Get-TkpUpkeepStandIn).ChildExit }
    }

    It 'closes the issue only when every source was checked and nothing was found' {
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        $status = Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json
        @($status.sources | ForEach-Object { "$($_.name)=$($_.state)" }) | Should -Be @('Licensing review dates=checked', 'Licensing list=checked', 'ATT&CK=checked', 'Module versions=checked', 'Cmdlets=checked', 'Graph AuthType values=checked', 'Graph schema=checked', 'Permission scopes=checked', 'References=checked', 'Azure api-versions=checked', 'Learn links=checked')
        @($status.findings).Count | Should -Be 0
        $md = Get-Content -Raw (Join-Path $out 'upkeep.md')
        $md | Should -Match 'Nothing has gone stale: every source was checked\.'
        # What cannot be checked from here is said, as information, and does not keep the issue open.
        $md | Should -Match '(?m)^- 1 ExchangeOnlineManagement cmdlet\(s\) come from the service when a session opens and are not listed on the Gallery, so they can only be checked live: Get-AntiPhishPolicy\.$'
        $md | Should -Match '(?m)^- 1 ActiveDirectory cmdlet\(s\) ship with Windows \(RSAT or a server role\), not the PowerShell Gallery, so nothing here can check them: Get-ADUser\.$'
        Should -Invoke Find-Module -ParameterFilter { $Name -eq 'ActiveDirectory' } -Times 0 -Exactly -Scope It -Because 'a module that ships with Windows is not looked up on the Gallery'
        $md | Should -Match '(?m)^- Not checked: Microsoft\.BusinessAppPlatform 2023-06-01 is not a Resource Manager API \(the Power Platform admin API\)\.$'
        $md | Should -Match '(?m)^- Not checked: Office 365 SharePoint Online AllSites\.FullControl \(app-sharepoint\.json\)\. Microsoft publishes no machine-readable list'
        foreach ($api in 'Azure Service Management', 'Skype and Teams Tenant Admin API', 'Power BI Service', 'Power Platform \(PowerApps Service\)') { $md | Should -Match "(?m)^- Not checked: $api " }

        $run = Invoke-UpkeepWorkflow -Folder (Split-Path $out -Parent) -Existing '4'
        $run.Calls | Should -Contain "issue close 4 --comment Every source was checked and nothing has gone stale this week."
        @($run.Calls | Where-Object { $_ -like 'issue edit*' -or $_ -like 'issue create*' }).Count | Should -Be 0
        $run.Failure | Should -BeNullOrEmpty
    }

    It 'keeps the issue open and fails the run when every network source fails' {
        (Get-TkpUpkeepStandIn).Fail = @('Licensing list', 'ATT&CK', 'Module versions', 'Graph v1.0', 'Graph beta', 'Permissions', 'References', 'Azure api-versions', 'Learn links')
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        $status = Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json
        @($status.sources | Where-Object state -EQ 'failed' | ForEach-Object name) | Should -Be @('Licensing list', 'ATT&CK', 'Module versions', 'Cmdlets', 'Graph AuthType values', 'Graph schema', 'Permission scopes', 'References', 'Azure api-versions', 'Learn links')
        @($status.sources | Where-Object state -EQ 'failed' | ForEach-Object detail) | Should -Not -Contain ''
        $md = Get-Content -Raw (Join-Path $out 'upkeep.md')
        $md | Should -Not -Match 'Nothing has gone stale'
        $md | Should -Match 'not an all clear'
        $md | Should -Match '(?m)^- Graph schema: failed \(.*could not be resolved \(Graph v1\.0\)\)$'

        $run = Invoke-UpkeepWorkflow -Folder (Split-Path $out -Parent) -Existing '4'
        @($run.Calls | Where-Object { $_ -like 'issue close*' }).Count | Should -Be 0
        $run.Calls | Should -Contain 'issue edit 4 --body-file out/upkeep.md'
        $run.Failure | Should -BeLike 'Upkeep could not check 10 source(s): Licensing list (*'
    }

    It 'opens the issue and fails the run, naming the source, when one source fails and nothing is found' {
        (Get-TkpUpkeepStandIn).Fail = @('Graph beta')
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        $status = Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json
        @($status.sources | Where-Object state -NE 'checked' | ForEach-Object name) | Should -Be @('Graph schema')
        @($status.findings).Count | Should -Be 0

        $run = Invoke-UpkeepWorkflow -Folder (Split-Path $out -Parent)
        @($run.Calls | Where-Object { $_ -like 'issue close*' }).Count | Should -Be 0
        $run.Calls | Should -Contain 'issue create --title Weekly upkeep --label upkeep --body-file out/upkeep.md'
        $run.Failure | Should -BeLike 'Upkeep could not check 1 source(s): Graph schema (*Graph beta*'
    }

    It 'counts a licensing rebuild that failed as the licensing list not checked, never as no change' {
        (Get-TkpUpkeepStandIn).ChildExit = 1
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        $status = Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json
        $licensing = @($status.sources | Where-Object name -EQ 'Licensing list')[0]
        $licensing.state | Should -Be 'failed'
        $licensing.detail | Should -BeLike 'build.ps1 -Task LicensingData failed on the new list*'
        (Invoke-UpkeepWorkflow -Folder (Split-Path $out -Parent) -Existing '4').Failure | Should -BeLike '*Licensing list*'
    }

    It 'counts an ATT&CK rebuild that failed without naming a mapping as ATT&CK not checked, never as every mapping current' {
        # MITRE's index answers a release newer than the pin, so the child AttackData build runs; it fails and prints no
        # "ATT&CK mapping:" line, which says nothing about the mappings.
        $s = Get-TkpUpkeepStandIn
        $newer = "$(([version]$script:AttackPin).Major + 1).0"
        $s.AttackPin = $newer
        $s.ChildExit = 1
        try { $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree) }
        finally { $s.AttackPin = $script:AttackPin }
        $status = Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json
        $attack = @($status.sources | Where-Object name -EQ 'ATT&CK')[0]
        "$($attack.name)=$($attack.state)" | Should -Be 'ATT&CK=failed'
        $attack.detail | Should -BeLike "build.ps1 -Task AttackData failed on ATT&CK $newer*"
        @($status.findings | Where-Object { "$_" -like '*Every mapped technique is still current*' }).Count | Should -Be 0
        (Invoke-UpkeepWorkflow -Folder (Split-Path $out -Parent) -Existing '4').Failure | Should -BeLike '*ATT&CK (*'
    }

    It 'fails the Graph schema source on a file that is not a schema' {
        Mock Invoke-WebRequest -ParameterFilter { $Uri -like '*clean_beta_metadata*' } { Set-Content -LiteralPath $OutFile -Value '<html><body>Rate limited</body></html>' }
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        $graph = @((Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json).sources | Where-Object name -EQ 'Graph schema')[0]
        $graph.state | Should -Be 'failed'
        $graph.detail | Should -Be 'the beta schema has no entity sets or types'
    }

    It 'puts what the schema check finds into the report' {
        $root = Copy-UpkeepTree
        $file = Join-Path $root 'upkeep' 'graph-inventory.json'
        $doc = Get-Content -Raw $file | ConvertFrom-Json -AsHashtable
        $doc['reads'] += [ordered]@{ path = 'networkAccess/deployments'; version = 'beta'; method = 'GET'; select = @(); expand = @(); files = @('Invoke-PostureNetworkAccessCollection.ps1') }
        $doc | ConvertTo-Json -Depth 6 | Set-Content $file
        $out = Invoke-UpkeepTask -Root $root
        $md = Get-Content -Raw (Join-Path $out 'upkeep.md')
        $md | Should -Match '(?m)^1 thing\(s\) to look at:$'
        $md | Should -Match '- \[ \] Graph beta has no networkAccess/deployments: microsoft\.graph\.networkaccess\.networkAccessRoot has no deployments\.'
        (Invoke-UpkeepWorkflow -Folder (Split-Path $out -Parent) -Existing '4').Calls | Should -Contain 'issue edit 4 --body-file out/upkeep.md'
    }

    It 'reports a cmdlet the newest Gallery version no longer exports, and fails on an answer from the Gallery that is not an entry' {
        (Get-TkpUpkeepStandIn).Gallery = @{ 'PnP.PowerShell' = @('Get-PnPTenant') }
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        $status = Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json
        @($status.findings) | Should -Be @("Get-PnPTenantSite is not exported by PnP.PowerShell $($script:Tested['PnP.PowerShell']), the newest on the PowerShell Gallery; the collectors were tested with $($script:Tested['PnP.PowerShell']). Called from Invoke-PostureSharePointCollection.ps1. Find what replaced it before moving to that version.")
        @($status.sources | Where-Object name -EQ 'Cmdlets')[0].state | Should -Be 'checked'

        Mock Invoke-WebRequest -ParameterFilter { $Uri -like '*powershellgallery.com/api/v2/Packages*' } { Set-Content -LiteralPath $OutFile -Value '<html><body>Service unavailable</body></html>' }
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        $cmdlets = @((Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json).sources | Where-Object name -EQ 'Cmdlets')[0]
        "$($cmdlets.state): $($cmdlets.detail)" | Should -Be 'failed: the Gallery''s answer is not a package entry'
    }

    It 'reports an AuthType value the newest Graph SDK adds or removes, and fails on a package without the enum' {
        $graphVersion = $script:Tested['Microsoft.Graph.Authentication']
        (Get-TkpUpkeepStandIn).AuthPackage = Build-AuthTypePackage -Value (@($script:AuthTypes) + 'FederatedToken')
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        $status = Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json
        @($status.findings) | Should -Be @("Microsoft.Graph.Authentication $graphVersion has the AuthType value FederatedToken, which the module does not know; it lists those of 2.39.0. Decide whether each is a person's sign-in or an application's own, add it to Get-PostureGraphAuthType (TenantKeep.Posture/Private/Test-PostureAppOnlySignIn.ps1), and check Test-PostureAppOnlySignIn and Assert-PostureGraphSessionPermission.")
        @($status.sources | Where-Object name -EQ 'Graph AuthType values')[0].state | Should -Be 'checked'
        Should -Invoke Invoke-WebRequest -ParameterFilter { $Uri -eq "https://www.powershellgallery.com/api/v2/package/Microsoft.Graph.Authentication/$graphVersion" } -Scope It

        (Get-TkpUpkeepStandIn).AuthPackage = Build-AuthTypePackage -Value @($script:AuthTypes | Where-Object { $_ -ne 'EnvironmentVariable' })
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        @((Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json).findings) | Should -Be @("Microsoft.Graph.Authentication $graphVersion no longer has the AuthType value EnvironmentVariable, which the module reads; it lists those of 2.39.0. Find what the SDK reports instead before moving to that version, and update Get-PostureGraphAuthType (TenantKeep.Posture/Private/Test-PostureAppOnlySignIn.ps1).")

        (Get-TkpUpkeepStandIn).AuthPackage = Build-AuthTypePackage -Value @($script:AuthTypes) -Namespace 'Somewhere.Else'
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        $graph = @((Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json).sources | Where-Object name -EQ 'Graph AuthType values')[0]
        "$($graph.state): $($graph.detail)" | Should -Be 'failed: no assembly under the package defines Microsoft.Graph.PowerShell.Authentication.AuthenticationType'
    }

    It 'reports an AuthType value of the Graph SDK version the module is tested with, apart from the newest, and reads one package when they are the same' {
        $graphVersion = $script:Tested['Microsoft.Graph.Authentication']
        $where = 'Get-PostureGraphAuthType (TenantKeep.Posture/Private/Test-PostureAppOnlySignIn.ps1)'
        # The newest matches the module's list; the tested version has a value the list lacks and lacks one it has.
        (Get-TkpUpkeepStandIn).Newest = @{ 'Microsoft.Graph.Authentication' = '9.9.0' }
        (Get-TkpUpkeepStandIn).AuthPackages = @{ $graphVersion = Build-AuthTypePackage -Value (@($script:AuthTypes | Where-Object { $_ -ne 'EnvironmentVariable' }) + 'FederatedToken') }
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        $status = Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json
        @($status.findings | Where-Object { $_ -like '*AuthType*' }) | Should -Be @(
            "Microsoft.Graph.Authentication $graphVersion, the version the module is tested with (Get-PostureModuleRequirement), has the AuthType value FederatedToken, which the module does not know. Decide whether each is a person's sign-in or an application's own, add it to $where, and check Test-PostureAppOnlySignIn and Assert-PostureGraphSessionPermission."
            "Microsoft.Graph.Authentication $graphVersion, the version the module is tested with (Get-PostureModuleRequirement), does not have the AuthType value EnvironmentVariable, which the module reads. Remove it from $where, or move the tested version to one that has it."
        )
        @($status.sources | Where-Object name -EQ 'Graph AuthType values')[0].state | Should -Be 'checked'
        Should -Invoke Invoke-WebRequest -ParameterFilter { $Uri -eq 'https://www.powershellgallery.com/api/v2/package/Microsoft.Graph.Authentication/9.9.0' } -Exactly -Times 1 -Scope It
        Should -Invoke Invoke-WebRequest -ParameterFilter { $Uri -eq "https://www.powershellgallery.com/api/v2/package/Microsoft.Graph.Authentication/$graphVersion" } -Exactly -Times 1 -Scope It

        # The newest is the tested version: one download, and one finding in the newest's words.
        (Get-TkpUpkeepStandIn).Newest = @{}
        (Get-TkpUpkeepStandIn).AuthPackages = @{ $graphVersion = Build-AuthTypePackage -Value (@($script:AuthTypes) + 'FederatedToken') }
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        @((Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json).findings | Where-Object { $_ -like '*AuthType*' }) | Should -Be @("Microsoft.Graph.Authentication $graphVersion has the AuthType value FederatedToken, which the module does not know; it lists those of $graphVersion. Decide whether each is a person's sign-in or an application's own, add it to $where, and check Test-PostureAppOnlySignIn and Assert-PostureGraphSessionPermission.")
        Should -Invoke Invoke-WebRequest -ParameterFilter { $Uri -like 'https://www.powershellgallery.com/api/v2/package/Microsoft.Graph.Authentication/*' } -Exactly -Times 3 -Scope It -Because 'two versions in the first run, and the one version of the second run downloaded once'
    }

    It 'fails the Graph AuthType source, naming why, when the module lists no tested version of the Graph SDK' {
        $root = Copy-UpkeepTree
        $file = Join-Path $root 'TenantKeep.Posture' 'Private' 'Get-PostureModuleRequirement.ps1'
        $text = Get-Content -Raw -LiteralPath $file
        $text | Should -Match "name = 'Microsoft\.Graph\.Authentication'; tested = '"
        # The row stays, with its tested version blank.
        Set-Content -LiteralPath $file -Value ($text -replace "(name = 'Microsoft\.Graph\.Authentication'; tested = ')[^']+'", '$1''')
        $out = Invoke-UpkeepTask -Root $root
        $graph = @((Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json).sources | Where-Object name -EQ 'Graph AuthType values')[0]
        "$($graph.state): $($graph.detail)" | Should -Be 'failed: no tested version of Microsoft.Graph.Authentication found in Get-PostureModuleRequirement.ps1'
    }

    It 'reports a reference with a newer release than its pin, and fails when GitHub does not answer' {
        (Get-TkpUpkeepStandIn).Releases = @{ 'maester365/maester' = '3.1.0' }
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        $status = Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json
        @($status.findings) | Should -Be @("Maester tests 3.1.0 is out (2026-11-30); checks/references/maester.json pins $($script:ReferencePins['maester365/maester']). Run build.ps1 -Task MaesterData with that release, then the tests, and work through what they name.")

        (Get-TkpUpkeepStandIn).Releases = @{}
        (Get-TkpUpkeepStandIn).Fail = @('References')
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        $refs = @((Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json).sources | Where-Object name -EQ 'References')[0]
        "$($refs.state): $($refs.detail)" | Should -BeLike 'failed: *403 (rate limit exceeded)*'
    }

    It 'sends the workflow''s token to GitHub when there is one, and asks without one otherwise' {
        $saved = $env:GITHUB_TOKEN
        try {
            $env:GITHUB_TOKEN = 'made-up-token'
            $null = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
            Should -Invoke Invoke-RestMethod -ParameterFilter { $Uri -like 'https://api.github.com/*' -and $Headers['Authorization'] -eq 'Bearer made-up-token' } -Times 3 -Exactly -Scope It
            Remove-Item Env:GITHUB_TOKEN
            $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
            Should -Invoke Invoke-RestMethod -ParameterFilter { $Uri -like 'https://api.github.com/*' -and -not $Headers.ContainsKey('Authorization') } -Times 3 -Exactly -Scope It
            @((Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json).sources | Where-Object name -EQ 'References')[0].state | Should -Be 'checked'
        }
        finally { if ($null -ne $saved) { $env:GITHUB_TOKEN = $saved } else { Remove-Item Env:GITHUB_TOKEN -ErrorAction SilentlyContinue } }
    }

    It 'reports a Graph permission the permissions reference no longer lists' {
        Mock Invoke-WebRequest -ParameterFilter { $Uri -like '*permissions-reference.md' } {
            $s = Get-TkpUpkeepStandIn
            $text = Get-Content -Raw -LiteralPath (Join-Path $s.Fixtures 'permissions-reference.md')
            Set-Content -LiteralPath $OutFile -Value ($text -replace '(?m)^### NetworkAccess\.Read\.All\r?$', '### NetworkAccess.Read.Retired')
        }
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        @((Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json).findings) | Should -Be @("Microsoft Graph permission NetworkAccess.Read.All (app.json) is not in Microsoft's permissions reference any more. Find what replaced it before a tenant's consent breaks.")
    }

    It 'reports an application permission of requirements.json the permissions reference no longer lists' {
        $root = Copy-UpkeepTree
        $file = Join-Path $root 'TenantKeep.Posture' 'requirements.json'
        $doc = Get-Content -Raw $file | ConvertFrom-Json -AsHashtable
        $doc['steps'] += [ordered]@{ collector = 'Entra'; match = 'Company branding'; scopes = @('User.Read'); applicationScopes = @('OrganizationalBranding.Read.All') }
        $doc | ConvertTo-Json -Depth 6 | Set-Content $file
        $out = Invoke-UpkeepTask -Root $root
        $status = Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json
        @($status.findings) | Should -Be @("Microsoft Graph application permission OrganizationalBranding.Read.All (requirements.json) is not in Microsoft's permissions reference any more. Find what replaced it before the scheduled run's identity loses the read.")
        @($status.sources | Where-Object name -EQ 'Permission scopes')[0].state | Should -Be 'checked'
    }

    It 'reports an api-version azure-rest-api-specs no longer publishes, and fails when the clone fails' {
        $root = Copy-UpkeepTree
        $file = Join-Path $root 'upkeep' 'azure-inventory.json'
        $doc = Get-Content -Raw $file | ConvertFrom-Json -AsHashtable
        $doc['versions'] += [ordered]@{ namespace = 'Microsoft.Authorization'; version = '2016-09-01'; arm = $true; paths = @('/subscriptions/{id}/providers/Microsoft.Authorization/locks'); files = @('Invoke-PostureAzureCollection.ps1') }
        $doc | ConvertTo-Json -Depth 6 | Set-Content $file
        $out = Invoke-UpkeepTask -Root $root
        @((Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json).findings) | Should -Be @('azure-rest-api-specs has no Microsoft.Authorization 2016-09-01 (it publishes 2022-04-01, 2015-06-01). The version may be retired. Used by /subscriptions/{id}/providers/Microsoft.Authorization/locks (Invoke-PostureAzureCollection.ps1).')

        (Get-TkpUpkeepStandIn).Fail = @('Azure api-versions')
        $out = Invoke-UpkeepTask -Root (Copy-UpkeepTree)
        $azure = @((Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json).sources | Where-Object name -EQ 'Azure api-versions')[0]
        "$($azure.state): $($azure.detail)" | Should -BeLike 'failed: git clone of azure-rest-api-specs failed: fatal: unable to access*'
    }
}

Describe 'The Learn links under a rate limit' {
    BeforeAll {
        # Eight checks, each with its own link, and a stand-in for learn.microsoft.com that answers from a script the
        # test sets: the link and how many times it has been asked, to a status and the seconds of a Retry-After.
        $state = @{ Answer = $null; Asked = @{} }
        Set-Item -Path function:global:Get-TkpLearnStandIn -Value { $state }.GetNewClosure()
        function Copy-LinkTree {
            $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path (Join-Path $root 'checks') -Force | Out-Null
            Copy-Item (Join-Path $script:Repo 'build.ps1') $root
            Copy-Item (Join-Path $script:Repo 'licensing') $root -Recurse
            @{ domain = 'identity'; checks = @(1..8 | ForEach-Object { @{ id = "ID-00$_"; learn = "https://learn.microsoft.com/page-$_" } }) } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $root 'checks' 'identity.json')
            $root
        }
        # The Learn links source alone: the others are failed by their stand-ins, which is not what is looked at here.
        function Invoke-LinkCheck {
            $root = Copy-LinkTree
            $out = Join-Path $root 'out'
            & (Join-Path $root 'build.ps1') -Task Upkeep -UpkeepReport (Join-Path $out 'upkeep.md') *> $null
            $status = Get-Content -Raw (Join-Path $out 'upkeep.json') | ConvertFrom-Json
            [pscustomobject]@{ Source = @($status.sources | Where-Object name -EQ 'Learn links')[0]; Findings = @($status.findings | Where-Object { $_ -like 'Learn link*' }) }
        }
    }
    AfterAll { Remove-Item -Path Function:\Get-TkpLearnStandIn -ErrorAction SilentlyContinue }
    BeforeEach {
        (Get-TkpLearnStandIn).Asked = @{}
        Mock Invoke-WebRequest -ParameterFilter { $Uri -notlike '*learn.microsoft.com*' } { throw 'not part of this test' }
        Mock Invoke-RestMethod { throw 'not part of this test' }
        Mock Find-Module { throw 'not part of this test' }
        Mock git { $global:LASTEXITCODE = 1 }
        Mock pwsh { $global:LASTEXITCODE = 1 }
        Mock Start-Sleep { }
        Mock Invoke-WebRequest -ParameterFilter { $Uri -like '*learn.microsoft.com*' } {
            $s = Get-TkpLearnStandIn
            $key = "$Uri $Method"
            $s.Asked[$key] = 1 + $(if ($s.Asked.ContainsKey($key)) { $s.Asked[$key] } else { 0 })
            $code, $after = & $s.Answer $Uri $s.Asked[$key]
            if ($code -lt 400) { return [pscustomobject]@{ StatusCode = $code } }
            $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]$code)
            if ($after) { $response.Headers.RetryAfter = [System.Net.Http.Headers.RetryConditionHeaderValue]::new([timespan]::FromSeconds($after)) }
            throw [Microsoft.PowerShell.Commands.HttpResponseException]::new("Response status code does not indicate success: $code.", $response)
        }
    }

    It 'waits as long as Retry-After asks when a link is refused for the rate, then asks again and takes the answer' {
        (Get-TkpLearnStandIn).Answer = { param($Uri, $n) if ($Uri -like '*page-3' -and $n -eq 1) { 429, 7 } else { 200, 0 } }
        $r = Invoke-LinkCheck
        $r.Source.state | Should -Be 'checked'
        $r.Findings | Should -BeNullOrEmpty
        Should -Invoke Start-Sleep -ParameterFilter { $Seconds -eq 7 } -Times 1 -Exactly -Scope It
        Should -Invoke Start-Sleep -ParameterFilter { $Milliseconds -gt 0 } -Times 7 -Exactly -Scope It -Because 'there is a short pause between one link and the next'
    }

    It 'calls a link gone only when it answers 404 twice' {
        (Get-TkpLearnStandIn).Answer = { param($Uri, $n) if ($Uri -like '*page-2') { if ($n -eq 1) { 404, 0 } else { 200, 0 } } elseif ($Uri -like '*page-5') { 404, 0 } else { 200, 0 } }
        $r = Invoke-LinkCheck
        $r.Source.state | Should -Be 'checked'
        $r.Findings | Should -Be @('Learn link gone (404) for ID-005: https://learn.microsoft.com/page-5')
    }

    It 'counts a link that answers 503 and then 404 as unreached, not gone, and one that answers 404 and then 410 as gone' {
        # The first look asks HEAD and then GET, so a link's first answer is its first HEAD and GET, and its second
        # the next HEAD.
        (Get-TkpLearnStandIn).Answer = {
            param($Uri, $n)
            if ($Uri -like '*page-3') { if ($n -eq 1) { 503, 0 } else { 404, 0 } }
            elseif ($Uri -like '*page-6') { if ($n -eq 1) { 404, 0 } else { 410, 0 } }
            else { 200, 0 }
        }
        $r = Invoke-LinkCheck
        $r.Findings | Should -Be @('Learn link gone (410) for ID-006: https://learn.microsoft.com/page-6')
        "$($r.Source.state): $($r.Source.detail)" | Should -Be 'failed: 1 of 8 link(s) gave no usable answer after a retry, the first: https://learn.microsoft.com/page-3 (503, then 404)'
    }

    It 'fails the source as rate limited, with no dead links reported, when the links stay refused for the rate' {
        (Get-TkpLearnStandIn).Answer = { param($Uri, $n) 429, 0 }
        $r = Invoke-LinkCheck
        $r.Findings | Should -BeNullOrEmpty
        "$($r.Source.state): $($r.Source.detail)" | Should -Be 'failed: rate limited by learn.microsoft.com: 5 link(s) still answered 429 after a wait, and 3 of 8 were not asked once 5 in a row had. Run it again later.'
        Should -Invoke Start-Sleep -ParameterFilter { $Seconds -eq 30 } -Times 5 -Exactly -Scope It -Because 'a 429 with no Retry-After waits half a minute before the second try'
    }

    It 'fails the source, naming the link, when a link still gives no usable answer after a retry' {
        (Get-TkpLearnStandIn).Answer = { param($Uri, $n) if ($Uri -like '*page-4') { 503, 0 } else { 200, 0 } }
        $r = Invoke-LinkCheck
        $r.Findings | Should -BeNullOrEmpty
        "$($r.Source.state): $($r.Source.detail)" | Should -Be 'failed: 1 of 8 link(s) gave no usable answer after a retry, the first: https://learn.microsoft.com/page-4 (503)'
    }
}

Describe 'The permission scope check' {
    BeforeAll {
        # The vendored excerpt of Microsoft's permissions reference, with one change the test makes to it.
        function Read-ChangedReference {
            param([string] $Pattern, [string] $Replacement)
            $text = Get-Content -Raw -LiteralPath (Join-Path $script:UpkeepFixtures 'permissions-reference.md')
            $changed = [regex]::Replace($text, $Pattern, $Replacement)
            if ($Pattern -and $changed -eq $text) { throw "The pattern $Pattern changes nothing in the vendored reference." }
            $path = Join-Path $TestDrive "reference-$([guid]::NewGuid().ToString('n')).md"
            [System.IO.File]::WriteAllText($path, $changed)
            Read-GraphPermissionReference -Path $path
        }
        $script:Graph = '00000003-0000-0000-c000-000000000000'
        function Get-GraphScopeRow([string] $Scope) { @{ AppId = $script:Graph; Label = 'Microsoft Graph'; Scope = $Scope; Files = @('app.json') } }
    }

    It 'finds nothing for permissions the reference lists in the form they are asked for' {
        $r = Test-PermissionScope -Scopes @(Get-GraphScopeRow 'AuditLog.Read.All') -ApplicationScopes @(@{ Scope = 'AuditLog.Read.All'; Service = 'Microsoft Graph'; Files = @('requirements.json') }) -Reference (Read-ChangedReference)
        $r.Findings | Should -BeNullOrEmpty
        $r.Notes | Should -BeNullOrEmpty
    }

    It 'reports a delegated permission the reference lists as an application permission only' {
        # AuditLog.Read.All's delegated identifier, as Microsoft writes a form that does not exist.
        $reference = Read-ChangedReference -Pattern '(?m)^(\| Identifier \| b0afded3-3588-46d8-8b3d-9842eff778da \| )e4c9e354-4dc5-45b8-9e7c-e1393b0b1a20( \|)' -Replacement '$1-$2'
        $r = Test-PermissionScope -Scopes @(Get-GraphScopeRow 'AuditLog.Read.All') -Reference $reference
        $r.Findings | Should -Be @('Microsoft Graph permission AuditLog.Read.All (app.json) is listed by Microsoft as an application permission only; every sign-in of the module is delegated.')
    }

    It 'reports an application permission of requirements.json the reference does not list, or lists with no application form' {
        $apps = @(
            @{ Scope = 'OrganizationalBranding.Read.All'; Service = 'Microsoft Graph'; Files = @('requirements.json') }
            @{ Scope = 'User.Read'; Service = 'Microsoft Graph'; Files = @('requirements.json') }
        )
        $r = Test-PermissionScope -Scopes @(Get-GraphScopeRow 'User.Read') -ApplicationScopes $apps -Reference (Read-ChangedReference)
        $r.Findings | Should -Be @(
            "Microsoft Graph application permission OrganizationalBranding.Read.All (requirements.json) is not in Microsoft's permissions reference any more. Find what replaced it before the scheduled run's identity loses the read."
            'Microsoft Graph permission User.Read (requirements.json) is listed by Microsoft as a delegated permission only, and requirements.json says an application reads with it. Find the application permission that makes the read.'
        )
    }

    It 'names an application permission of another API as not checked' {
        $r = Test-PermissionScope -Scopes @(Get-GraphScopeRow 'AuditLog.Read.All') -ApplicationScopes @(@{ Scope = 'Exchange.ManageAsApp'; Service = 'Exchange Online PowerShell'; Files = @('requirements.json') }) -Reference (Read-ChangedReference)
        $r.Findings | Should -BeNullOrEmpty
        $r.Notes | Should -Be @('Not checked: Exchange Online PowerShell application permission Exchange.ManageAsApp (requirements.json). Microsoft publishes no machine-readable list of this API''s permissions.')
    }

    It 'reads the application permissions of each step of requirements.json, with the service of its collector' {
        $rows = @(Get-RequirementApplicationScope -Path (Join-Path $script:Repo 'TenantKeep.Posture' 'requirements.json'))
        @($rows | ForEach-Object { "$($_.Service): $($_.Scope)" } | Sort-Object) | Should -Be @('Microsoft Graph: OrganizationalBranding.Read.All', 'Microsoft Graph: Policy.Read.DeviceConfiguration')
        @($rows[0].Files) | Should -Be @('requirements.json')
    }
}

Describe 'The Graph schema check' {
    BeforeAll {
        $script:V1 = Read-GraphSchema -Path (Join-Path $script:Schemas 'v1.0.xml')
        $script:Beta = Read-GraphSchema -Path (Join-Path $script:Schemas 'beta.xml')
        # Each read as 'version path [select,select]': 'v1.0 users id,displayName'.
        function Test-Read {
            param([string[]] $Reads, [hashtable] $Rules = @{})
            $inventory = @{ reads = @($Reads | ForEach-Object {
                        $version, $path, $select = $_ -split ' '
                        @{ path = $path; version = $version; method = 'GET'; select = @(if ($select) { $select -split ',' }); expand = @(); files = @('Read-MadeUp.ps1') }
                    })
            }
            Test-GraphInventorySchema -Inventory $inventory -V1 $script:V1 -Beta $script:Beta -Rules $Rules
        }
    }

    It 'finds nothing to say about reads the schema has' {
        $r = Test-Read 'v1.0 users id,displayName,accountEnabled', 'v1.0 users/{id}/memberOf id', 'v1.0 policies/authorizationPolicy allowInvitesFrom', 'v1.0 directoryObjects/getByIds', 'v1.0 groups/{id}/members displayName', 'beta gadgets name', 'beta networkAccess/forwardingProfiles name'
        $r.Findings | Should -BeNullOrEmpty
        $r.Notes | Should -BeNullOrEmpty
    }

    It 'reports a deprecated property with its dates and Microsoft''s words, written in a block or inside the property' {
        $r = Test-Read 'v1.0 users id,legacyFlag', 'v1.0 groups oldClassification'
        @($r.Findings).Count | Should -Be 2
        $r.Findings[0] | Should -Be 'Graph v1.0 marks microsoft.graph.user/legacyFlag deprecated since 2026-01-15, to be removed on 2027-01-15. Read by GET v1.0/users (Read-MadeUp.ps1). Microsoft says: legacyFlag is deprecated. Use newFlag.'
        $r.Findings[1] | Should -BeLike 'Graph v1.0 marks microsoft.graph.group/oldClassification deprecated since 2025-06-01, to be removed on 2026-06-01.*'
    }

    It 'reports a path the schema does not have, and a property it does not have' {
        $r = Test-Read 'beta networkAccess/deployments', 'beta groups/{id} displayName,dynamicMembershipPriority', 'v1.0 users/microsoft.graph.AgentUser id', 'v1.0 printers'
        $r.Findings | Should -Be @(
            'Graph beta has no networkAccess/deployments: microsoft.graph.networkaccess.networkAccessRoot has no deployments. Read by GET beta/networkAccess/deployments (Read-MadeUp.ps1).'
            'Graph beta groups/{id} has no property dynamicMembershipPriority, which the read selects or expands. Read by GET beta/groups/{id} (Read-MadeUp.ps1).'
            'Graph v1.0 has no users/microsoft.graph.AgentUser: microsoft.graph.user has no microsoft.graph.AgentUser. Read by GET v1.0/users/microsoft.graph.AgentUser (Read-MadeUp.ps1).'
            'Graph v1.0 has no printers: no entity set or singleton named printers. Read by GET v1.0/printers (Read-MadeUp.ps1).'
        )
    }

    It 'reports a beta read that v1.0 now has with every property it selects, and only notes one that selects nothing' {
        $r = Test-Read 'beta widgets name', 'beta widgets/{id}', 'beta gadgets/{id} name'
        $r.Findings | Should -Be @('beta/widgets is in Graph v1.0 now, with every property the read selects. Move it to v1.0, or say in graph-inventory-rules.json why it stays on beta. Read by GET beta/widgets (Read-MadeUp.ps1).')
        @($r.Notes) | Should -Be @('beta/widgets/{id} is in v1.0 too, but the read selects no properties, so whether v1.0 has everything it reads is not known. Read by GET beta/widgets/{id} (Read-MadeUp.ps1).')
    }

    It 'turns a finding into a note, with its reason, when the rules say why it stands' {
        $rules = @{
            betaKept = @(@{ path = 'widgets'; reason = 'it filters on colour, which is beta only' })
            accepted = @(@{ version = 'v1.0'; path = 'users/microsoft.graph.AgentUser'; reason = 'a fallback' })
        }
        $r = Test-Read 'beta widgets name', 'v1.0 users/microsoft.graph.AgentUser id' -Rules $rules
        $r.Findings | Should -BeNullOrEmpty
        $r.Notes | Should -Be @(
            'beta/widgets is in v1.0 too, and stays on beta: it filters on colour, which is beta only'
            'Known, and stands (a fallback): Graph v1.0 has no users/microsoft.graph.AgentUser: microsoft.graph.user has no microsoft.graph.AgentUser. Read by GET v1.0/users/microsoft.graph.AgentUser (Read-MadeUp.ps1).'
        )
    }

    It 'reads the deprecation notices of a namespace without an alias, and keeps only Deprecated revisions' {
        $script:Beta.Deprecated.ContainsKey('microsoft.graph.networkaccess.deployment') | Should -BeTrue
        $script:Beta.Deprecated['microsoft.graph.networkaccess.deployment'].RemovalDate | Should -Be '2024-10-10'
        $script:V1.Deprecated.ContainsKey('microsoft.graph.widget') | Should -BeFalse -Because 'an Added revision is not a deprecation'
        $script:V1.Sets['users'] | Should -Be 'microsoft.graph.user'
        $script:Beta.Types['microsoft.graph.widget'].Base | Should -Be 'microsoft.graph.entity' -Because 'graph. is the alias of microsoft.graph'
    }
}

Describe 'The Graph AuthType check' {
    It 'finds nothing when the enum has the values the module lists, in any order' {
        $expected = @{ Module = 'Microsoft.Graph.Authentication'; Version = '2.39.0'; Values = @('Delegated', 'AppOnly') }
        (Test-GraphAuthType -Expected $expected -Found @('AppOnly', 'Delegated') -Version '2.40.0').Findings | Should -BeNullOrEmpty
    }

    It 'reports a value added and a value removed, each naming the version' {
        $expected = @{ Module = 'Microsoft.Graph.Authentication'; Version = '2.39.0'; Values = @('Delegated', 'AppOnly', 'ManagedIdentity') }
        $r = Test-GraphAuthType -Expected $expected -Found @('Delegated', 'AppOnly', 'WorkloadIdentity', 'Federated') -Version '2.40.0'
        @($r.Findings).Count | Should -Be 2
        $r.Findings[0] | Should -BeLike 'Microsoft.Graph.Authentication 2.40.0 has the AuthType values WorkloadIdentity, Federated, which the module does not know; it lists those of 2.39.0.*'
        $r.Findings[1] | Should -BeLike 'Microsoft.Graph.Authentication 2.40.0 no longer has the AuthType value ManagedIdentity, which the module reads;*'
        @($r.Findings) | Should -Not -Match ([char]0x2014)
    }

    It 'reads the enum from an assembly''s metadata, past a file that is not an assembly' {
        $zip = Build-AuthTypePackage -Value 'Delegated', 'AppOnly', 'NewKind'
        $dir = Join-Path $TestDrive "unpacked-$([guid]::NewGuid().ToString('n'))"
        Expand-Archive -LiteralPath $zip -DestinationPath $dir
        @(Read-GraphAuthTypeEnum -Path $dir) | Should -Be @('Delegated', 'AppOnly', 'NewKind')
    }

    It 'reads the one list the module keeps, which is what the module judges a sign-in by' {
        $expected = Get-ExpectedGraphAuthType -Path (Join-Path $script:Repo 'TenantKeep.Posture' 'Private' 'Test-PostureAppOnlySignIn.ps1')
        $expected.Module | Should -Be 'Microsoft.Graph.Authentication'
        $expected.Version | Should -Be $script:Tested['Microsoft.Graph.Authentication'] -Because 'the list is of the version the collectors were tested with'
        @($expected.Values | Sort-Object) | Should -Be @('AppOnly', 'Delegated', 'EnvironmentVariable', 'ManagedIdentity', 'UserProvidedAccessToken')
        Import-Module (Join-Path $script:Repo 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
        try {
            InModuleScope TenantKeep.Posture -Parameters @{ Values = $expected.Values } {
                param($Values)
                $known = Get-PostureGraphAuthType
                foreach ($v in $Values) { Test-PostureAppOnlySignIn -AuthType $v | Should -Be ($v -in $known.application) -Because $v }
                @($known.person) | Should -Be @('Delegated', 'UserProvidedAccessToken')
            }
        }
        finally { Remove-Module TenantKeep.Posture -ErrorAction SilentlyContinue }
    }
}
