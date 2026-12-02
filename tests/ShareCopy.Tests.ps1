# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Nothing of the customer's survives a copy made to share: a run in which every object the tenant names is a marker
# (tests/Fixtures/ShareCopyFixture.ps1), rendered with -Redact, and every file under share/, the diagnostics zip and
# the Copy for Support blocks searched for each of them.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'ShareCopyFixture.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-share-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null

    # Azure, as the collector writes it from the made-up tenant of the Azure collection tests.
    $env:TKP_AZ_FIXTURE = (Join-Path $PSScriptRoot 'Fixtures' 'AzureFixture.ps1')
    Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All') } }
    Mock -ModuleName TenantKeep.Posture Start-Transcript { }
    Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
    Mock -ModuleName TenantKeep.Posture Write-Host { }
    Mock -ModuleName TenantKeep.Posture Test-PostureAzureSession { $true }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery { . $env:TKP_AZ_FIXTURE; @(Get-AzureFixtureQuery -Query $Query) }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureRequest { . $env:TKP_AZ_FIXTURE; @(Get-AzureFixtureRequest -Path $Path) }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureCostQuery { @() }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest -ParameterFilter { $Uri -like 'solutions/backupRestore*' } { @{ serviceStatus = @{ status = 'enabled' } } }
    $azure = Join-Path $script:Root 'azure'
    $null = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $azure -WarningAction SilentlyContinue

    # One run of a form, rendered with -Redact and with its diagnostics, and what is left of its markers. Azure and Global
    # Secure Access are judged: the profile is of a tenant that uses them.
    $script:Make = {
        param([string] $Form, [switch] $Custom, [switch] $Twice)
        $at = Join-Path $script:Root $Form
        $run = New-ShareCopyRun -Path $at -AzureFolder $azure -Naming $Form
        $profileFile = Join-Path $run.Client 'profile.json'
        $doc = Get-Content -Raw -LiteralPath $profileFile | ConvertFrom-Json -AsHashtable
        $doc['azure'] = 'workloads'; $doc['licenses'] = @(@($doc['licenses']) + 'EntraSuite')
        [System.IO.File]::WriteAllText($profileFile, (ConvertTo-Json -InputObject $doc -Depth 10))
        $more = @{}
        if ($Custom) {
            $ours = @($run.Markers | Where-Object { $_.Kind -eq 'group' -and $_.Form -eq 'plain' })[0].Value
            $c = @(Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'checks' 'identity.json') | ConvertFrom-Json -AsHashtable)[0]['checks'][0]
            $c['id'] = 'ZZ-901'; $c['title'] = "Ours: $ours is watched"; $c['narrative'] = "Because $ours says so."; $c['remediation'] = "Ask $ours."; $c['pass'] = 'facts.globalAdmins == 999'
            foreach ($k in 'references', 'attack') { $c.Remove($k) }
            $folder = Join-Path $script:Root "custom-$Form"
            New-Item -ItemType Directory -Path $folder | Out-Null
            [System.IO.File]::WriteAllText((Join-Path $folder 'ours.json'), (ConvertTo-Json -InputObject @{ domain = 'identity'; checks = @($c) } -Depth 20))
            $more.CustomChecks = @($folder)
        }
        if ($Twice) {
            # An earlier run, of a folder that names the customer, in which half of the checks stood otherwise.
            $null = New-PostureReport -Evidence $run.Evidence -Client $run.Client -Format Markdown -OutputPath (Join-Path $script:Root "before-$Form") 6>$null 3>$null
            $before = Join-Path $script:Root "before-$Form" 'checks.json'
            $old = Get-Content -Raw -LiteralPath $before | ConvertFrom-Json -AsHashtable -Depth 30
            $n = 0; foreach ($x in $old['results']) { $n++; if ($n % 2) { $x['status'] = $(if ($x['status'] -eq 'fail') { 'pass' } else { 'fail' }) } }
            $old['evidence'] = '/work/zqkdom/before'
            [System.IO.File]::WriteAllText($before, (ConvertTo-Json -InputObject $old -Depth 30))
            $more.Previous = $before
        }
        $report = New-PostureReport -Evidence $run.Evidence -Client $run.Client -Redact -PassThru @more 6>$null 3>$null
        $zip = Export-PostureDiagnostics -Run $run.Path
        $out = Join-Path $script:Root "unzipped-$Form"
        Expand-Archive -LiteralPath $zip.Path -DestinationPath $out
        $files = @(Get-ChildItem -LiteralPath (Join-Path $run.Path 'share') -File | Where-Object Extension -NE '.zip') + @(Get-ChildItem -LiteralPath $out -File)
        $html = [System.IO.File]::ReadAllText((Join-Path $run.Path 'report.html'))
        $blocks = @([regex]::Matches($html, '(?s)<pre class="support-text"[^>]*>(.*?)</pre>') | ForEach-Object { $_.Groups[1].Value }) -join "`n"
        $left = @(
            foreach ($f in $files) { foreach ($hit in Find-ShareCopyMarker -Text ([System.IO.File]::ReadAllText($f.FullName)) -Marker $run.Markers) { [pscustomobject]@{ File = $f.Name; Kind = $hit.Kind; Value = $hit.Value; Count = $hit.Count } } }
            foreach ($hit in Find-ShareCopyMarker -Text $blocks -Marker $run.Markers) { [pscustomobject]@{ File = 'support blocks'; Kind = $hit.Kind; Value = $hit.Value; Count = $hit.Count } })
        [pscustomobject]@{ Run = $run; R = $report; Left = $left; Files = @($files.Name); Out = $out; Private = $html; Blocks = $blocks }
    }
    $script:Mixed = & $script:Make -Form 'Mixed' -Custom -Twice
    $script:Run = $script:Mixed.Run; $script:R = $script:Mixed.R; $script:Left = $script:Mixed.Left
    $script:Share = Join-Path $script:Run.Path 'share'
    if ($env:TKP_SHARE_LIST) { $script:Left | Export-Csv -LiteralPath $env:TKP_SHARE_LIST; $script:Run.Markers | Export-Csv -LiteralPath "$($env:TKP_SHARE_LIST).markers" }
}

AfterAll {
    Remove-Item Env:TKP_AZ_FIXTURE -ErrorAction SilentlyContinue
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'A copy made to share' {
    It 'is made of a run that names objects of every kind, and the private report prints them' {
        $private = [System.IO.File]::ReadAllText((Join-Path $script:Run.Path 'report.html'))
        $printed = @(Find-ShareCopyMarker -Text $private -Marker $script:Run.Markers | ForEach-Object { $_.Kind } | Sort-Object -Unique)
        foreach ($kind in 'tenant', 'person', 'group', 'device', 'app', 'policy', 'site', 'subscription', 'azure', 'domain') { $printed | Should -Contain $kind -Because "a $kind the private report does not print shows nothing" }
        foreach ($d in 'azure', 'network') { @($script:R.Run.results | Where-Object { $_.domain -eq $d -and $_.status -eq 'fail' }).Count | Should -BeGreaterThan 0 -Because "$d is judged" }
    }

    It 'holds no name of the tenant''s in <_>' -ForEach 'report.html', 'report.md', 'ai-brief.md', 'findings.json', 'summary.txt', 'errors.jsonl', 'errors.txt', 'run.json', 'imports.json', 'collection.json', 'support blocks' {
        $file = $_
        @($script:Left | Where-Object { $_.File -eq $file } | ForEach-Object { "$($_.Kind): $($_.Value) x$($_.Count)" }) | Should -BeNullOrEmpty
    }

    # A live run of 0.4.1 kept the tenant id in the copy made to share, inside the links to Microsoft's Defender portal in
    # the Secure Score recommendations table (...&tid=<tenant id>).
    It 'holds neither the tenant id nor any id the key hides, in a link, an attribute or a sentence, in any file or the support text' {
        $tenant = $script:Run.TenantId
        $tenant | Should -Match '^[0-9a-f]{8}-'
        $script:Mixed.Private.Contains("tid=$tenant") | Should -BeTrue -Because 'the private report links to the tenant''s own portal'
        $ids = @(@(Import-Csv -LiteralPath (Join-Path $script:Run.Path 'logs' 'redaction-key.csv')) | Where-Object { $_.Value -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' } | ForEach-Object { $_.Value })
        $ids | Should -Contain $tenant
        $files = @(Get-ChildItem -LiteralPath $script:Share -File | Where-Object Extension -NE '.zip') + @(Get-ChildItem -LiteralPath $script:Mixed.Out -File)
        $left = @(foreach ($f in $files) { $text = [System.IO.File]::ReadAllText($f.FullName); foreach ($id in $ids) { if ($text.Contains($id, [System.StringComparison]::OrdinalIgnoreCase)) { "$($f.Name): $id" } } })
        $left += @(foreach ($id in $ids) { if ($script:Mixed.Blocks.Contains($id, [System.StringComparison]::OrdinalIgnoreCase)) { "support blocks: $id" } })
        $left | Should -BeNullOrEmpty
        $share = [System.IO.File]::ReadAllText((Join-Path $script:Share 'report.html'))
        $share.Contains('&amp;tid=00000000-0000-0000-0000-000000000000"') | Should -BeTrue -Because 'the link stays, with the placeholder for the id'
    }

    # R1-4: an id the key hides can key a map as well as stand in a value.
    It 'hides an id the key holds where it keys a map, in a part the walk leaves as it is' {
        $tenant = '5a5a0000-0000-4000-8000-00000000aa01'
        $made = InModuleScope TenantKeep.Posture -Parameters @{ T = $tenant } {
            param($T)
            $actions = [ordered]@{ all = @([ordered]@{ id = 'a1'; url = "https://security.microsoft.com/securescore?tid=$T" }); byTenant = [ordered]@{ $T = 3 } }
            ConvertTo-PostureRedactedReport -Report ([ordered]@{ charts = [ordered]@{ secureScoreActions = $actions }; catalogText = @{}; admins = @(); tenantId = $T; tenantName = $null; clientName = $null; results = @() })
        }
        $json = ConvertTo-Json -InputObject $made.report -Depth 20
        $json.Contains($tenant) | Should -BeFalse
        @($made.report['charts']['secureScoreActions']['byTenant'].get_Keys()) | Should -Be @('00000000-0000-0000-0000-000000000000')
    }

    It 'was searched whole: every other file under share/ and in the zip is clean too' {
        @($script:Left | ForEach-Object { "$($_.File) $($_.Kind): $($_.Value)" }) | Should -BeNullOrEmpty
    }

    It 'hides a name that is also a word of the catalog, in its own field and in what a check says' {
        $words = @($script:Run.Markers | Where-Object { $_.Form -eq 'word' } | ForEach-Object { $_.Value })
        $words.Count | Should -BeGreaterThan 3
        $own = Get-Content -Raw -LiteralPath (Join-Path $script:Run.Path 'findings.json') | ConvertFrom-Json -AsHashtable -Depth 30
        $copy = Get-Content -Raw -LiteralPath (Join-Path $script:Share 'findings.json') | ConvertFrom-Json -AsHashtable -Depth 30
        $said = { param($Doc) foreach ($f in @($Doc['findings'])) { [string]$f['finding']; foreach ($a in @($f['affectedSample'])) { [string]$a['name']; [string]$a['detail'] } }; foreach ($l in 'notEvaluated', 'passedWithReason') { foreach ($x in @($Doc[$l])) { [string]$x['reason'] } } }
        $match = { param($Doc) $t = @(& $said $Doc) -join "`n"; @($words | Where-Object { [regex]::IsMatch($t, "(?<![\p{L}\p{N}])$_(?![\p{L}\p{N}])") }) }
        @(& $match $own).Count | Should -BeGreaterThan 2 -Because 'the private copy says some of them'
        @(& $match $copy) | Should -BeNullOrEmpty
    }

    It 'holds none of them when every name is <Form>: the copy, the zip and the support blocks' -ForEach @(@{ Form = 'Lower' }, @{ Form = 'Camel' }, @{ Form = 'Digits' }, @{ Form = 'Three' }, @{ Form = 'Hyphen' }, @{ Form = 'Decimal' }) {
        $made = & $script:Make -Form $Form
        $private = @(Find-ShareCopyMarker -Text ($made.Private + "`n" + [System.IO.File]::ReadAllText((Join-Path $made.Run.Path 'findings.json'))) -Marker $made.Run.Markers)
        if ($Form -eq 'Three') { @($private | Where-Object Kind -EQ 'three digits').Count | Should -BeGreaterThan 100 -Because 'the private findings say them' }
        else { @($private | ForEach-Object { $_.Kind } | Sort-Object -Unique).Count | Should -BeGreaterThan 8 -Because 'the private report prints them' }
        foreach ($f in 'report.html', 'report.md', 'ai-brief.md', 'findings.json', 'run.json', 'imports.json', 'errors.jsonl') { $made.Files | Should -Contain $f }
        @($made.Left | ForEach-Object { "$($_.File) $($_.Kind): $($_.Value) x$($_.Count)" }) | Should -BeNullOrEmpty
    }

    It 'leaves out who accepted a risk and why, in every place it is said' {
        $own = Get-Content -Raw -LiteralPath (Join-Path $script:Run.Path 'findings.json') | ConvertFrom-Json -AsHashtable -Depth 30
        $copy = Get-Content -Raw -LiteralPath (Join-Path $script:Share 'findings.json') | ConvertFrom-Json -AsHashtable -Depth 30
        [string]@($own['acceptedRisks'])[0]['reason'] | Should -Match 'Wren Ode of zqkmade.*zqkowner.*zqkapprover'
        [string]@($copy['acceptedRisks'])[0]['reason'] | Should -Be 'Accepted risk. Who accepted it, and why, is left out of the copy made to share.'
        foreach ($f in 'report.html', 'report.md', 'ai-brief.md', 'findings.json') { [System.IO.File]::ReadAllText((Join-Path $script:Share $f)) | Should -Not -Match 'Wren Ode|zqkmade|zqkowner|zqkapprover' -Because $f }
        # One accepted for an object, and a justification quoted in another sentence.
        $made = InModuleScope TenantKeep.Posture {
            ConvertTo-PostureRedactedReport -Report ([ordered]@{ charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null
                    results = @(@{ id = 'XX-001'; title = 'T'; status = 'acceptedRisk'; affected = @(); reason = 'Accepted risk for 1 object(s): Old printer: Ada said so.'; exception = @(@{ object = 'Old printer'; justification = 'Ada said so.'; owner = 'Ada'; approver = 'Bo' }) }, @{ id = 'XX-002'; title = 'T'; status = 'fail'; affected = @(); reason = 'Earlier: ada said so. Now open.' })
                })
        }
        $made.report['results'][0]['reason'] | Should -Be 'Accepted risk. Who accepted it, and why, is left out of the copy made to share.'
        $made.report['results'][1]['reason'] | Should -Be 'Earlier: the reason is left out of this copy Now open.'
    }

    It 'cleans the zip''s logs by field: no property and no word of the module''s is changed' {
        $plan = Get-Content -Raw -LiteralPath (Join-Path $script:Mixed.Out 'run.json') | ConvertFrom-Json -AsHashtable -Depth 10
        $plan['client'] | Should -Be '{client}'
        $plan['runAs']['account'] | Should -Be '{user}'
        $plan['resumes'][0]['runAs']['account'] | Should -Be '{user}'
        $plan['resumes'][0]['collectors'] | Should -Be @('Entra')
        $import = @(Get-Content -Raw -LiteralPath (Join-Path $script:Mixed.Out 'imports.json') | ConvertFrom-Json -AsHashtable -Depth 10)[0]
        $import['source'] | Should -Be '{folder}'
        $import['account'] | Should -Be '{user}'
        $import['files'] | Should -Be @('ad-01-forest-domain.json')
        InModuleScope TenantKeep.Posture {
            $names = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($n in 'name', 'user', 'kind', 'message') { $names[$n] = 'group' }
            $index = New-PostureNameIndex -Name $names
            ConvertTo-PostureSupportText -Text 'clients of client: name, a.b@x.example and name' -Name 'client' -Index $index | Should -Be 'clients of {name}: {name}, {user} and {name}'
            ConvertTo-PostureSupportLog -Text '{"kind":"ad","message":"the name of it"}' -Index $index -Lines | Should -Be '{"kind":"ad","message":"the {name} of it"}'
            ConvertTo-PostureSupportText -Text 'in /work/clients/client/x, for clients' -Folder 'client' | Should -Be 'in /work/clients/{client}/x, for clients'
        }
    }

    Context 'a name of digits only' {
        BeforeAll {
            $script:Compound = '0042-01', '555-0100', '2024-25', '0042_01', '941001-77', '941001.5', '12-34-56', '+15550100', '1.2.3', '2026-11-16', '16:42', '10.0'
            # Every name a number of one to six digits, and the sentence as a check says it.
            $script:Say = {
                param([string] $Sentence, [string[]] $Also = @())
                $at = Join-Path $script:Root "digits-$([guid]::NewGuid().ToString('n'))"
                New-Item -ItemType Directory -Path $at | Out-Null
                $held = @('900003', '1200', '113', '114', '468', '469', '204', '101', '365', '042', '42', '7', '12', '341', '40', '2026', '16', '171', '22', '3') + $Also
                [System.IO.File]::WriteAllText((Join-Path $at '07-groups.json'), (ConvertTo-Json -InputObject @(foreach ($n in $held) { @{ DisplayName = $n } })))
                InModuleScope TenantKeep.Posture -Parameters @{ At = $at; Sentence = $Sentence } {
                    param($At, $Sentence)
                    [string]@((ConvertTo-PostureRedactedReport -Evidence $At -Report ([ordered]@{ charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null; results = @([ordered]@{ id = 'XX-001'; title = 'T'; affected = @(); affectedCount = 1; reason = $Sentence }) })).report['results'])[0]['reason'] -replace 'group-\d{3}', '#'
                }
            }
        }

        It 'is hidden in: <Said>' -ForEach @(
            @{ Said = 'excludes more than break-glass: 113, 114, 468, 469'; Shown = 'excludes more than break-glass: #, #, #, #' }
            @{ Said = 'Excludes 113, 114, 468 (12 members), 469 (341 members)'; Shown = 'Excludes #, #, # (12 members), # (341 members)' }
            @{ Said = 'allow listed in 42'; Shown = 'allow listed in #' }
            @{ Said = '365 (12 members)'; Shown = '# (12 members)' }
            @{ Said = 'Exempt: 042'; Shown = 'Exempt: #' }
            @{ Said = 'Policy 101 targets 204'; Shown = 'Policy # targets #' }
            @{ Said = '101 is excluded from 204'; Shown = '# is excluded from #' }
            @{ Said = 'MX 101; nothing stops mail'; Shown = 'MX #; nothing stops mail' }
            @{ Said = '3 policies exclude 101 and 204.'; Shown = '3 policies exclude # and #.' }
            @{ Said = '42 has no owner, 7 holds a role, 101 can join, 204 was removed'; Shown = '# has no owner, # holds a role, # can join, # was removed' }
            @{ Said = 'Group 1200 and 900003; through the group 42.'; Shown = 'Group # and #; through the group #.' }
            @{ Said = 'user 113 members of 114'; Shown = 'user # members of #' }
        ) {
            & $script:Say $Said | Should -BeExactly $Shown
        }

        It 'is hidden as a name with no letter that is more than digits: <Said>' -ForEach @(
            @{ Said = 'Owner of 0042-01; device 0042-01 is stale; 555-0100, 2024-25 and 0042_01; seen on 941001-77.'; Shown = 'Owner of #; device # is stale; #, # and #; seen on #.' }
            @{ Said = '941001.5, 12-34-56, +15550100 and 1.2.3'; Shown = '#, #, # and #' }
            @{ Said = 'server 0042-01 and 0042-01 members, port 0042-01x'; Shown = 'server # and # members, port 0042-01x' }
            @{ Said = 'port 0042-01 and ports 941001-77'; Shown = 'port # and ports #' }
            @{ Said = 'plan 0042-01, code 941001-77'; Shown = 'plan #, code #' }
            @{ Said = 'through 113-365, 042_7'; Shown = 'through #-#, #_#' }
            @{ Said = 'group 2026-11-16 and device 16:42'; Shown = 'group # and device #' }
        ) {
            & $script:Say $Said -Also $script:Compound | Should -BeExactly $Shown
        }

        It 'stays what it is in: <_>, though such a name exists' -ForEach 'CA-0042-01, 0042-01-9 and 941001.5.2', 'on 2026-11-16 at 16:42', '2026-11-16T16:42:12Z', '941001.5 GB', 'Windows Server 2022, Windows 10.0.26100' {
            & $script:Say $_ -Also $script:Compound | Should -BeExactly $_
        }

        It 'is taken out of the support text too' {
            $at = Join-Path $script:Root 'digits-support'
            New-Item -ItemType Directory -Path $at | Out-Null
            [System.IO.File]::WriteAllText((Join-Path $at '08-entra-devices.json'), (ConvertTo-Json -InputObject @(foreach ($n in $script:Compound) { @{ DisplayName = $n } })))
            InModuleScope TenantKeep.Posture -Parameters @{ At = $at } {
                param($At)
                $said = 'Owner of 0042-01; 555-0100, 2024-25 and 0042_01; seen on 941001-77, 941001.5, 12-34-56, +15550100.'
                ConvertTo-PostureSupportText -Text $said -Index (Get-PostureSupportNameIndex -Evidence $At -Text $said) | Should -Be 'Owner of {name}; {name}, {name} and {name}; seen on {name}, {name}, {name}, {name}.'
            }
        }

        It 'is found by the fixture wherever the redactor would not keep it, by the same rule' {
            $m = @([pscustomobject]@{ Value = '113'; Kind = 'policy'; Form = 'three'; Was = 'x' })
            foreach ($left in '113 sweep', '113 stops them', 'in 113.') { @(Find-ShareCopyMarker -Text "  `"detail`": `"$left`"" -Marker $m).Count | Should -Be 1 -Because $left }
            foreach ($number in '113 members', 'more than 113', 'PRJ-113', '113%') { @(Find-ShareCopyMarker -Text "  `"detail`": `"$number`"" -Marker $m).Count | Should -Be 0 -Because $number }
            @(Find-ShareCopyMarker -Text 'seen 941001-77-x and 941002.5' -Marker @([pscustomobject]@{ Value = '941001-77'; Kind = 'device'; Form = 'plain'; Was = 'x' })).Count | Should -Be 2
        }

        It 'stays a number in: <_>' -ForEach @(
            'sign-in from 204 countries', '12 of 40 devices', '1200 devices on 2026-11-16 at 16:42:12 in 10.0.2026', '42% of them, 7 days, 12 hours', '(12 members) and (341 members)'
            'See XX-042, AZ-101, CVE-2026-1200, NIST SP 800-171 and Microsoft 365', 'Defender for Office 365 on Windows 12, port 22 open', '3 policies, 7 of the 14 administrator roles', 'excluded from 204 policies'
            '12 enabled members, 40 high-severity alerts, 7 other groups', 'limit 12, at least 40, more than 101, score 42', 'TLS1_2 and CA-101-Admins and PRJ-042'
        ) {
            & $script:Say $_ | Should -BeExactly $_
        }

        It 'is hidden in its own field, and a count in another stays' {
            $at = Join-Path $script:Root 'digits-field'
            New-Item -ItemType Directory -Path $at | Out-Null
            [System.IO.File]::WriteAllText((Join-Path $at '07-groups.json'), (ConvertTo-Json -InputObject @(@{ DisplayName = '42' }, @{ DisplayName = '7' })))
            $made = InModuleScope TenantKeep.Posture -Parameters @{ At = $at } {
                param($At)
                ConvertTo-PostureRedactedReport -Evidence $At -Report ([ordered]@{ charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null
                        results = @([ordered]@{ id = 'XX-001'; title = 'T'; affected = @([ordered]@{ name = '7'; detail = 'in 42' }); affectedCount = 1; reason = '' })
                        inventory = @([ordered]@{ key = 'x'; title = 'X'; columns = @('Name', 'Total'); rows = @([ordered]@{ Name = '42'; Total = '42' }) })
                    })
            }
            $a = $made.report['results'][0]['affected'][0]
            $a['name'] | Should -Be 'group-001'
            $a['detail'] | Should -Be 'in group-002'
            $made.report['inventory'][0]['rows'][0]['Name'] | Should -Be 'group-002'
            $made.report['inventory'][0]['rows'][0]['Total'] | Should -Be '42'
        }
    }

    It 'gives the same placeholders whatever the order a table keeps' {
        $made = InModuleScope TenantKeep.Posture {
            $key = @('zeta', 'alpha', 'mid', 'omega', 'beta', 'kappa', 'nu', 'xi')
            foreach ($way in 0, 1) {
                $table = @{}
                foreach ($k in $(if ($way) { $key | Sort-Object -Descending } else { $key })) { $table[$k] = [ordered]@{ owner = "Owner of $k" } }
                # The same keys in a table of another size: another order.
                if ($way) { foreach ($i in 1..500) { $table["pad$i"] = 1 }; foreach ($i in 1..500) { $table.Remove("pad$i") } }
                $r = ConvertTo-PostureRedactedReport -Report @{ charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null; results = @(); exceptions = @($table) }
                ($key | Sort-Object | ForEach-Object { "$_=$($r.report['exceptions'][0][$_]['owner'])" }) -join ';'
            }
        }
        $made[1] | Should -Be $made[0]
        $made[0] | Should -Match '^alpha=person-001;beta=person-002;'
    }

    It 'hides a custom recommendation of Defender for Cloud and a quarantine tag, and keeps Microsoft''s' {
        $at = Join-Path $script:Root 'custom-recommendation'
        New-Item -ItemType Directory -Path $at | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $at 'az-02-assessments-top.json'), (ConvertTo-Json -InputObject @(@{ Recommendation = 'Pit storage uses our key'; AssessmentType = 'CustomPolicy'; Severity = 'High'; Affected = 3 }, @{ Recommendation = 'Management ports should be closed'; AssessmentType = 'BuiltIn'; Severity = 'High'; Affected = 3 }, @{ Recommendation = 'Pit crew rule'; AssessmentType = 'CustomerManaged'; Severity = 'High'; Affected = 3 }, @{ Recommendation = 'Pit yard rule'; AssessmentType = 'ManualCustomPolicy'; Severity = 'High'; Affected = 3 }, @{ Recommendation = 'Pit gate rule'; AssessmentType = ''; Severity = 'High'; Affected = 3 }, @{ Recommendation = 'Ports should be shut'; Severity = 'High'; Affected = 3 })))
        [System.IO.File]::WriteAllText((Join-Path $at 'exo-04-antispam.json'), (ConvertTo-Json -InputObject @(@{ Name = 'Default'; HighConfidencePhishQuarantineTag = 'pittag'; SpamQuarantineTag = 'Pit Tag B'; BulkQuarantineTag = 'DefaultFullAccessPolicy'; PhishQuarantineTag = 'pitc'; HighConfidenceSpamQuarantineTag = 'pitd'; QuarantineTag = 'pite' })))
        $said = InModuleScope TenantKeep.Posture -Parameters @{ At = $at } {
            param($At)
            [string](ConvertTo-PostureRedactedReport -Evidence $At -Report ([ordered]@{ charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null; results = @([ordered]@{ id = 'XX-001'; title = 'T'; affected = @(); reason = 'Pit storage uses our key; Management ports should be closed; pittag; Pit Tag B; DefaultFullAccessPolicy; pitc; pitd; pite; Pit crew rule; Pit yard rule; Pit gate rule; Ports should be shut' }) })).report['results'][0]['reason']
        }
        $said | Should -Match '^policy-\d{3}; Management ports should be closed; policy-\d{3}; policy-\d{3}; DefaultFullAccessPolicy; policy-\d{3}; policy-\d{3}; policy-\d{3}; policy-\d{3}; policy-\d{3}; policy-\d{3}; policy-\d{3}$' -Because 'a row that does not say its type may be the customer''s own'
    }

    It 'hides the resource id of a Sentinel workspace whole, where the resource group''s name has a bracket and the file is too large to hold too' {
        $at = Join-Path $script:Root 'sentinel-id'
        New-Item -ItemType Directory -Path $at | Out-Null
        # Azure takes round brackets in a resource group's name, where the pattern of a path stops.
        $id = '/subscriptions/7f0c1d52-5a0e-4c55-9d3b-2f2f6f0a1c11/resourceGroups/pit(logs)/providers/Microsoft.OperationalInsights/workspaces/pit-sentinel'
        [System.IO.File]::WriteAllText((Join-Path $at 'az-15-sentinel.json'), (ConvertTo-Json -InputObject @(@{ Workspace = 'pit-sentinel'; SubscriptionId = '7f0c1d52-5a0e-4c55-9d3b-2f2f6f0a1c11'; WorkspaceId = $id; Connectors = 'Office365' })))
        $made = InModuleScope TenantKeep.Posture -Parameters @{ At = $at; Id = $id } {
            param($At, $Id)
            $text = "sent to $($Id.ToLowerInvariant())"
            @{
                copy    = (ConvertTo-PostureRedactedReport -Evidence $At -Report ([ordered]@{ charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null; results = @([ordered]@{ id = 'XX-001'; title = 'T'; affected = @([ordered]@{ name = 'XX-001'; detail = $text }); affectedCount = 1; reason = "$Id was not read." }) })).report['results'][0]
                support = ConvertTo-PostureSupportText -Text $text -Index (Get-PostureSupportNameIndex -Evidence $At -Text $text)
                large   = $(
                    $word = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                    Add-PostureWord -Text $text -Word $word
                    $limit = $script:PostureEvidenceCacheLimit
                    try { $script:PostureEvidenceCacheLimit = 0; @((Get-PostureRunName -Evidence $At -Word $word).names.get_Keys()) } finally { $script:PostureEvidenceCacheLimit = $limit }
                )
            }
        }
        [string]$made.copy['reason'] | Should -Match '^resource-\d{3} was not read\.$'
        [string]$made.copy['affected'][0]['detail'] | Should -Match '^sent to resource-\d{3}$'
        $made.support | Should -Be 'sent to {resource}'
        $made.large | Should -Contain $id
    }

    It 'hides the resource id in <Property> whole, where a name in it has a bracket and the file is too large to hold too' -ForEach @(
        @{ Property = 'EventHub'; File = 'az-04-activity-log-exports'; Id = '/subscriptions/7f0c1d52-5a0e-4c55-9d3b-2f2f6f0a1c11/resourceGroups/pit(logs)/providers/Microsoft.EventHub/namespaces/pit-hub/authorizationRules/pit-send' }
        @{ Property = 'PolicyDefinitionId'; File = 'az-03-policy-assignments'; Id = '/providers/Microsoft.Management/managementGroups/pit(yard)/providers/Microsoft.Authorization/policyDefinitions/pit-tags' }
    ) {
        $at = Join-Path $script:Root "id-$Property"
        New-Item -ItemType Directory -Path $at | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $at "$File.json"), (ConvertTo-Json -InputObject @(@{ $Property = $Id })))
        $made = InModuleScope TenantKeep.Posture -Parameters @{ At = $at; Id = $Id } {
            param($At, $Id)
            $text = "sent to $($Id.ToLowerInvariant())"
            @{
                copy    = (ConvertTo-PostureRedactedReport -Evidence $At -Report ([ordered]@{ charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null; results = @([ordered]@{ id = 'XX-001'; title = 'T'; affected = @([ordered]@{ name = 'XX-001'; detail = $text }); affectedCount = 1; reason = "$Id was not read." }) })).report['results'][0]
                support = ConvertTo-PostureSupportText -Text $text -Index (Get-PostureSupportNameIndex -Evidence $At -Text $text)
                large   = $(
                    $word = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                    Add-PostureWord -Text $text -Word $word
                    $limit = $script:PostureEvidenceCacheLimit
                    try { $script:PostureEvidenceCacheLimit = 0; @((Get-PostureRunName -Evidence $At -Word $word).names.get_Keys()) } finally { $script:PostureEvidenceCacheLimit = $limit }
                )
            }
        }
        [string]$made.copy['reason'] | Should -Match '^resource-\d{3} was not read\.$'
        [string]$made.copy['affected'][0]['detail'] | Should -Match '^sent to resource-\d{3}$'
        $made.support | Should -Be 'sent to {resource}'
        $made.large | Should -Contain $Id
    }

    It 'hides a label and a subscription in a chart by their own kind, though they share a name, and keeps each cell with its row' {
        $report = [ordered]@{
            charts  = [ordered]@{
                azureSecureScore    = [ordered]@{ item = @([ordered]@{ label = 'Keys'; value = 50; tone = 'warn' }, [ordered]@{ label = 'Pit | Yard'; value = 40; tone = 'bad' }) }
                sensitivityExposure = [ordered]@{ rows = @('Keys', 'Anyone', 'Pit | Yard', 'No label'); columns = @('Anyone', 'Internal only'); cells = [ordered]@{ 'Keys|Anyone' = 1; 'Anyone|Internal only' = 2; 'Pit | Yard|Anyone' = 3; 'No label|Anyone' = 4 } }
            }
            catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null
            results = @([ordered]@{ id = 'XX-001'; title = 'T'; affected = @(); reason = 'Judged without Pit | Yard.' })
        }
        $made = InModuleScope TenantKeep.Posture -Parameters @{ R = $report } { param($R) ConvertTo-PostureRedactedReport -Report $R }
        $c = $made.report['charts']
        @($c['azureSecureScore']['item'].label) | ForEach-Object { $_ | Should -Match '^subscription-\d{3}$' }
        $rows = @($c['sensitivityExposure']['rows'])
        @($rows | Select-Object -First 3) | ForEach-Object { $_ | Should -Match '^label-\d{3}$' }
        @($rows | Select-Object -Unique).Count | Should -Be 4
        $rows[3] | Should -Be 'No label'
        $c['sensitivityExposure']['columns'] | Should -Be @('Anyone', 'Internal only')
        $c['sensitivityExposure']['cells']["$($rows[0])|Anyone"] | Should -Be 1
        $c['sensitivityExposure']['cells']["$($rows[1])|Internal only"] | Should -Be 2
        $c['sensitivityExposure']['cells']["$($rows[2])|Anyone"] | Should -Be 3
        $c['sensitivityExposure']['cells'].get_Count() | Should -Be 4
        [string]$made.report['results'][0]['reason'] | Should -Not -Match 'Pit|Yard'
        @($made.key | Where-Object { $_.Value -eq 'Keys' } | ForEach-Object { $_.Kind } | Sort-Object) | Should -Be @('label', 'subscription')
        @($made.key.Placeholder | Group-Object | Where-Object { $_.Count -gt 1 -and $_.Name -ne 'Tenant' }) | Should -BeNullOrEmpty
        $report['charts']['azureSecureScore']['item'][0]['label'] | Should -Be 'Keys' -Because 'the copy is made beside the report, not of it'
    }

    It 'hides the names in the rows of the newer charts by field, whatever they are called, and keeps what the charts are drawn by' {
        # Every name is also a word the chart is drawn by: a state, a column, a kind, a file or a month.
        $words = 'on', 'off', 'unread', 'MFA', 'Approval', 'Federation certificate', 'Subscription', 'plain', 'notSeen', 'gone', '2026-12', '2026-11-20', 'policies', 'AZ-003', 'Maester'
        $ev = Join-Path $TestDrive 'charts-by-field'; New-Item -ItemType Directory -Path $ev | Out-Null
        ConvertTo-Json @($words | ForEach-Object { @{ Id = 'g'; DisplayName = $_ } }) | Set-Content (Join-Path $ev '07-groups.json')
        $cell = { param($State, $Text) [ordered]@{ state = $State; text = $Text; check = 'AZ-003' } }
        $report = [ordered]@{
            charts      = [ordered]@{
                azureSecureScore = [ordered]@{ item = @([ordered]@{ label = 'Subscription'; value = 5; tone = 'c1' }) }
                reportOnly       = [ordered]@{ days = 7; rows = @([ordered]@{ name = 'unread'; state = 'notSeen'; segment = @(); users = $null; people = '' }, [ordered]@{ name = 'Keys'; state = 'gone'; segment = @(); users = 1; people = '1 person' }, [ordered]@{ name = 'Global'; state = 'seen'; segment = @(); users = 1; people = '1 person' }); more = 0; takeaway = 't' }
                privilegedAccess = [ordered]@{ rows = @([ordered]@{ role = 'MFA'; builtIn = $false; cells = @{ MFA = (& $cell 'on' 'Asked'); Approval = (& $cell 'unread' '') } }, [ordered]@{ role = 'Global Administrator'; builtIn = $true; cells = @{ MFA = (& $cell 'off' 'Not asked'); Approval = (& $cell 'plain' 'x') } }) }
                defenderPlans    = [ordered]@{ rows = @([ordered]@{ plan = 'Arm'; check = 'AZ-003'; label = 'Resource Manager' }); worst = @([ordered]@{ name = 'Subscription'; gaps = 2; plans = 'Servers' }, [ordered]@{ name = 'Keys'; gaps = 1; plans = 'Servers' }) }
                lapses           = [ordered]@{
                    asOf = '2026-11-20'; lanes = @([ordered]@{ kind = 'Federation certificate'; read = $true; months = @([ordered]@{ month = '2026-12'; count = 3 }) })
                    items = @([ordered]@{ kind = 'Federation certificate'; label = 'Federation certificate'; date = '2026-11-20'; days = 0; own = $true }, [ordered]@{ kind = 'Apple app token'; label = 'Keys'; date = '2026-12-01'; days = 9; own = $true }, [ordered]@{ kind = 'Subscription'; label = 'SPE_E5'; date = '2026-12-01'; days = 9; own = $false })
                    undated = @([ordered]@{ kind = 'Apple enrolment token'; label = '2026-12'; own = $true })
                }
                notDrawn         = @([ordered]@{ title = 'Report-Only Policies'; why = 'policies.json was not collected.' })
                references       = @([ordered]@{ name = 'maester'; title = 'Maester tests'; groups = @([ordered]@{ label = 'Maester''s own'; total = 1; segment = @() }) })
            }
            catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null; results = @()
        }
        $made = InModuleScope TenantKeep.Posture -Parameters @{ R = $report; Ev = $ev } { param($R, $Ev) ConvertTo-PostureRedactedReport -Report $R -Evidence $Ev }
        $c = $made.report['charts']
        @($c['reportOnly']['rows'].name) | ForEach-Object { $_ | Should -Match '^policy-\d{3}$' }
        @($c['reportOnly']['rows'].state) | Should -Be @('notSeen', 'gone', 'seen')
        $c['privilegedAccess']['rows'][0]['role'] | Should -Match '^role-\d{3}$'
        $c['privilegedAccess']['rows'][1]['role'] | Should -Be 'Global Administrator'
        @($c['privilegedAccess']['rows'][0]['cells'].get_Keys() | Sort-Object) | Should -Be @('Approval', 'MFA')
        "$($c['privilegedAccess']['rows'][0]['cells']['MFA']['state']) $($c['privilegedAccess']['rows'][0]['cells']['Approval']['state']) $($c['privilegedAccess']['rows'][1]['cells']['MFA']['state']) $($c['privilegedAccess']['rows'][1]['cells']['Approval']['state'])" | Should -Be 'on unread off plain'
        $c['privilegedAccess']['rows'][0]['cells']['MFA']['check'] | Should -Be 'AZ-003'
        @($c['defenderPlans']['worst'].name) | ForEach-Object { $_ | Should -Match '^subscription-\d{3}$' }
        $c['defenderPlans']['worst'][0]['name'] | Should -Be $c['azureSecureScore']['item'][0]['label'] -Because 'one name has one placeholder of a kind, in every chart'
        $c['defenderPlans']['rows'][0]['check'] | Should -Be 'AZ-003'
        $c['lapses']['items'][0]['label'] | Should -Match '^domain-\d{3}$'
        $c['lapses']['items'][1]['label'] | Should -Match '^token-\d{3}$'
        $c['lapses']['items'][2]['label'] | Should -Be 'SPE_E5'
        $c['lapses']['undated'][0]['label'] | Should -Match '^token-\d{3}$'
        @($c['lapses']['items'].kind) + @($c['lapses']['undated'].kind) + @($c['lapses']['lanes'].kind) | Should -Be @('Federation certificate', 'Apple app token', 'Subscription', 'Apple enrolment token', 'Federation certificate')
        "$($c['lapses']['asOf']) $($c['lapses']['items'][0]['date']) $($c['lapses']['lanes'][0]['months'][0]['month'])" | Should -Be '2026-11-20 2026-11-20 2026-12'
        $c['notDrawn'][0]['why'] | Should -Be 'policies.json was not collected.'
        $c['references'][0]['groups'][0]['label'] | Should -Be 'Maester''s own'
        @($made.key | Where-Object { $_.Value -eq 'Keys' } | ForEach-Object { $_.Kind } | Sort-Object) | Should -Be @('policy', 'subscription', 'token')
        @($made.key.Placeholder | Group-Object | Where-Object { $_.Count -gt 1 -and $_.Name -ne 'Tenant' }) | Should -BeNullOrEmpty
        $report['charts']['reportOnly']['rows'][1]['name'] | Should -Be 'Keys' -Because 'the copy is made beside the report, not of it'
    }

    It 'gives an Apple token one placeholder, in the chart and in a sentence' {
        $ev = Join-Path $TestDrive 'apple-token'; New-Item -ItemType Directory -Path $ev | Out-Null
        '[{"TokenName":"Zorblax ADE","TokenExpirationDateTime":null}]' | Set-Content (Join-Path $ev '09-apple-ade-tokens.json')
        '[{"DisplayName":"Quuxly Apps","ExpirationDateTime":null}]' | Set-Content (Join-Path $ev '09-apple-vpp-tokens.json')
        $report = [ordered]@{
            charts      = [ordered]@{ lapses = [ordered]@{ items = @([ordered]@{ kind = 'Apple enrolment token'; label = 'Zorblax ADE'; own = $true }, [ordered]@{ kind = 'Apple app token'; label = 'Quuxly Apps'; own = $true }) } }
            catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null
            results     = @([ordered]@{ id = 'XX-001'; title = 'T'; affected = @(); reason = 'Zorblax ADE and Quuxly Apps lapse.' })
        }
        $made = InModuleScope TenantKeep.Posture -Parameters @{ R = $report; Ev = $ev } { param($R, $Ev) ConvertTo-PostureRedactedReport -Report $R -Evidence $Ev }
        $label = @($made.report['charts']['lapses']['items'].label)
        $label | ForEach-Object { $_ | Should -Match '^token-\d{3}$' }
        $made.report['results'][0]['reason'] | Should -Be "$($label[0]) and $($label[1]) lapse."
    }

    It 'finds names that share a first word nearly as fast as names that share none' {
        $time = InModuleScope TenantKeep.Posture {
            foreach ($form in 'DESKTOP-{0:x7}', 'd{0:x7}x') {
                $names = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($i in 1..20000) { $names[($form -f $i)] = 'device' }
                $index = New-PostureNameIndex -Name $names
                $sw = [System.Diagnostics.Stopwatch]::StartNew()
                foreach ($i in 1..300) { $n = $form -f (15000 + $i); if ((Hide-PostureName -Text "$n was last seen" -Index $index -Replace { '#' }) -ne '# was last seen') { throw $n } }
                $sw.Elapsed.TotalMilliseconds
            }
        }
        $time[0] | Should -BeLessThan (5 * $time[1] + 500)
    }

    It 'finds a name however the sentence writes it' {
        $made = InModuleScope TenantKeep.Posture {
            $ev = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-forms-$([guid]::NewGuid().ToString('n'))"
            New-Item -ItemType Directory -Path $ev | Out-Null
            $e = [string][char]0x301; $q = [string][char]0x2019
            [System.IO.File]::WriteAllText((Join-Path $ev '07-groups.json'), (ConvertTo-Json -InputObject @(@{ DisplayName = "Cafe$e Crew" }, @{ DisplayName = "O'Dell & Co" }, @{ DisplayName = 'Night  Shift' }, @{ DisplayName = 'Pit &amp; Yard' }, @{ DisplayName = 'user-001' }, @{ DisplayName = 'name' }, @{ DisplayName = "Tab`tbed" }, @{ DisplayName = 'Back\ Room' })))
            $cafe = "Caf$([char]0xE9) Crew"
            try {
                ConvertTo-PostureRedactedReport -Evidence $ev -Report ([ordered]@{ charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null
                        results = @(@{ id = 'XX-001'; title = 'T'; affected = @(); reason = "In $cafe; Cafe$e  Crew; O${q}Dell &amp; Co; O'Dell &  Co; Night Shift; Pit & Yard; user-001; {name}; a.b@x.example; Tab bed; Back\ Room." })
                    })
            }
            finally { Remove-Item -LiteralPath $ev -Recurse -Force }
        }
        $said = [string]@($made.report['results'])[0]['reason']
        $said | Should -Match '^In (group-\d{3}); \1; (group-\d{3}); \2; group-\d{3}; group-\d{3}; group-\d{3}; \{name\}; user-002; group-\d{3}; group-\d{3}\.$' -Because 'a placeholder is never a name of the tenant''s'
    }

    It 'takes a long run of letters in no more than a moment' {
        $long = 'a' * 200000
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        InModuleScope TenantKeep.Posture -Parameters @{ Long = $long } { param($Long) (ConvertTo-PostureSupportText -Text $Long).Length; $script:PostureShapePattern.Matches($Long).Count } | Out-Null
        $sw.Elapsed.TotalSeconds | Should -BeLessThan 10
    }

    It 'replaces the labels that key a chart''s cells and what a check observed, and leaves the logo out' {
        $made = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Run.Evidence; Label = @($script:Run.Markers | Where-Object { $_.Kind -eq 'policy' -and $_.Was -eq 'Confidential' })[0].Value } {
            param($Ev, $Label)
            ConvertTo-PostureRedactedReport -Evidence $Ev -Report ([ordered]@{
                    tenantLogo = @{ banner = 'data:image/png;base64,AAAA' }; catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null
                    charts = @{ sensitivityExposure = @{ rows = @($Label); columns = @('Anyone'); cells = @{ "$Label|Anyone" = 3 } } }
                    results = @(@{ id = 'XX-001'; title = 'T'; affected = @(); affectedCount = 1; reason = ''; observed = @{ perLabel = @{ $Label = 3 } } })
                })
        }
        $made.report['tenantLogo'] | Should -BeNullOrEmpty
        $c = $made.report['charts']['sensitivityExposure']
        $c['rows'][0] | Should -Match '^[a-z]+-\d{3}$'
        @($c['cells'].get_Keys()) | Should -Be @("$($c['rows'][0])|Anyone") -Because 'a cell is found by its row''s label'
        @($made.report['results'][0]['observed'].get_Keys()) | Should -Be @('perLabel')
        @($made.report['results'][0]['observed']['perLabel'].get_Keys()) | Should -Be @($c['rows'][0])
    }

    It 'gives an object the kind it is, and keeps Microsoft''s own values' {
        $key = @(Import-Csv -LiteralPath (Join-Path $script:Run.Path 'logs' 'redaction-key.csv'))
        $by = @{}; foreach ($k in $key) { $by[$k.Value] = $k }
        $wrong = foreach ($m in $script:Run.Markers | Where-Object { $_.Kind -in 'group', 'device', 'app', 'site', 'subscription' -and $_.Form -eq 'plain' -and $by.ContainsKey($_.Value) }) { if ($by[$m.Value].Kind -ne $m.Kind) { "$($m.Kind) as $($by[$m.Value].Placeholder): $($m.Was)" } }
        $wrong | Should -BeNullOrEmpty
        $share = [System.IO.File]::ReadAllText((Join-Path $script:Share 'report.md'))
        $share | Should -Not -Match 'Tenant Tenant'
        $copy = Get-Content -Raw -LiteralPath (Join-Path $script:Share 'findings.json') | ConvertFrom-Json -AsHashtable -Depth 30
        $own = Get-Content -Raw -LiteralPath (Join-Path $script:Run.Path 'findings.json') | ConvertFrom-Json -AsHashtable -Depth 30
        $kept = 0
        foreach ($id in 'ID-073', 'EP-008', 'PV-012', 'NET-008') {
            $a = @($own['findings'] | Where-Object { $_['id'] -eq $id }); if ($a.Count -eq 0) { continue }
            $kept++
            @(@($copy['findings'] | Where-Object { $_['id'] -eq $id })[0]['affectedSample'] | ForEach-Object { $_['name'] }) | Should -Be @($a[0]['affectedSample'] | ForEach-Object { $_['name'] }) -Because $id
        }
        $kept | Should -BeGreaterThan 1
        # The four lists are the providers' own, word for word.
        $source = @(foreach ($f in 'Identity', 'Endpoint', 'Purview', 'Network') { [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private' "Get-Posture$($f)Fact.ps1")) }) -join "`n"
        foreach ($name in InModuleScope TenantKeep.Posture { @($script:PostureMicrosoftValue) }) { $source.Contains("'$name'") | Should -BeTrue -Because "$name is in a provider" }
        foreach ($m in [regex]::Matches($source, '(?s)\$(?:wantedLogs|asrRules) = (.*?)\r?\n\s*\$')) { foreach ($v in [regex]::Matches($m.Groups[1].Value, "'([^']+)'")) { InModuleScope TenantKeep.Posture -Parameters @{ V = $v.Groups[1].Value } { param($V) $script:PostureMicrosoftValue.Contains($V) } | Should -BeTrue -Because $v.Groups[1].Value } }
    }

    It 'knows of every property the collectors and the fixtures write whether its text is a name' {
        $found = @{}
        $walk = { param($Node, [string] $Key, [string] $From) if ($Node -is [System.Collections.IDictionary]) { foreach ($e in $Node.GetEnumerator()) { & $walk $e.Value ([string]$e.Key) $From } } elseif ($Node -is [System.Collections.IList]) { foreach ($x in $Node) { & $walk $x $Key $From } } elseif ($Node -is [string] -and $Key -match '^[A-Za-z]\w*$') { $found[$Key] = $From } }
        foreach ($f in Get-ChildItem -LiteralPath $script:Run.Evidence -File -Filter '*.json') { & $walk (ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($f.FullName)) -AsHashtable -Depth 40 -DateKind String -NoEnumerate) '' $f.Name }
        $private = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private'
        $sources = @(Get-ChildItem -LiteralPath $private -File -Filter 'Invoke-Posture*Collection.ps1') + @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'collectors' 'windows') -Recurse -File -Filter '*.ps1') + @('Write-PostureSharingSummary.ps1', 'Read-PostureGroupProtection.ps1', 'Read-PostureSharePointSetting.ps1', 'Resolve-PostureCaName.ps1', 'Resolve-PostureDirectoryObject.ps1', 'Get-PostureGroupScope.ps1' | ForEach-Object { Get-Item -LiteralPath (Join-Path $private $_) }) + @('GraphFixture', 'ExchangeFixture', 'PurviewFixture', 'CollaborationFixture', 'AzureFixture', 'CollectionFixture' | ForEach-Object { Get-Item -LiteralPath (Join-Path $PSScriptRoot 'Fixtures' "$_.ps1") })
        foreach ($f in $sources) {
            $fixture = $f.Name -like '*Fixture.ps1'
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($h in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true)) {
                foreach ($kv in $h.KeyValuePairs) {
                    if ($kv.Item1 -isnot [System.Management.Automation.Language.StringConstantExpressionAst] -or $kv.Item1.Value -notmatch '^[A-Za-z]\w*$') { continue }
                    if ($fixture -and $kv.Item2.Extent.Text -notmatch '^\s*(@\(\s*)?[''"]') { continue }
                    if (-not $found.ContainsKey($kv.Item1.Value)) { $found[$kv.Item1.Value] = $f.Name }
                }
            }
        }
        $found.get_Count() | Should -BeGreaterThan 1000
        $lists = InModuleScope TenantKeep.Posture { @{ name = @($script:PostureNameProperty); not = @($script:PostureNotNameProperty) } }
        $name = [System.Collections.Generic.HashSet[string]]::new([string[]]$lists.name, [System.StringComparer]::OrdinalIgnoreCase); $not = [System.Collections.Generic.HashSet[string]]::new([string[]]$lists.not, [System.StringComparer]::OrdinalIgnoreCase)
        @($found.get_Keys() | Where-Object { -not $name.Contains($_) -and -not $not.Contains($_) } | Sort-Object | ForEach-Object { "$_ ($($found[$_]))" }) | Should -BeNullOrEmpty -Because 'a new property is listed in Get-PostureNameProperty.ps1 as a name or as none'
        @($name | Where-Object { $not.Contains($_) }) | Should -BeNullOrEmpty
        # One that is in neither is taken for a name.
        InModuleScope TenantKeep.Posture -Parameters @{ At = $script:Root } {
            param($At)
            $ev = Join-Path $At 'unlisted'; New-Item -ItemType Directory -Path $ev | Out-Null
            [System.IO.File]::WriteAllText((Join-Path $ev 'new-01-things.json'), '[{"BrandNewThing":"payroll","Members":["hubvnet"]}]')
            $word = [System.Collections.Generic.HashSet[string]]::new([string[]]@('payroll', 'hubvnet'), [System.StringComparer]::OrdinalIgnoreCase)
            @((Get-PostureRunName -Evidence $ev -Word $word).names.get_Keys() | Sort-Object)
        } | Should -Be @('hubvnet', 'payroll')
    }

    # A live run of 0.4.1 printed "Device setting for MFA to register or join (required or notRequired): policy-167": a
    # value of Microsoft's, in a property that was in neither list, was taken for a name.
    Context 'the Graph documents the collectors save whole' {
        BeforeAll {
            . (Join-Path $PSScriptRoot 'Fixtures' 'RawGraphFixture.ps1')
            $script:Raw = Get-RawGraphDocument
            $script:RawText = @{}
            $walkRaw = { param($Node, [string] $Key) if ($Node -is [System.Collections.IDictionary]) { foreach ($e in $Node.GetEnumerator()) { & $walkRaw $e.Value ([string]$e.Key) } } elseif ($Node -is [System.Collections.IList]) { foreach ($x in $Node) { & $walkRaw $x $Key } } elseif ($Node -is [string] -and $Key -match '^[A-Za-z]\w*$') { if (-not $script:RawText.ContainsKey($Key)) { $script:RawText[$Key] = [System.Collections.Generic.List[string]]::new() }; $script:RawText[$Key].Add($Node) } }
            foreach ($doc in $script:Raw.get_Values()) { & $walkRaw $doc '' }
        }

        It 'lists every property that holds text in them as a name or as none' {
            $script:RawText.get_Count() | Should -BeGreaterThan 60
            $lists = InModuleScope TenantKeep.Posture { @{ name = @($script:PostureNameProperty); not = @($script:PostureNotNameProperty) } }
            $name = [System.Collections.Generic.HashSet[string]]::new([string[]]$lists.name, [System.StringComparer]::OrdinalIgnoreCase); $not = [System.Collections.Generic.HashSet[string]]::new([string[]]$lists.not, [System.StringComparer]::OrdinalIgnoreCase)
            @($script:RawText.get_Keys() | Where-Object { -not $name.Contains($_) -and -not $not.Contains($_) } | Sort-Object) | Should -BeNullOrEmpty -Because 'a property of a document saved whole is listed in Get-PostureNameProperty.ps1 as a name or as none'
        }

        It 'keeps Microsoft''s values in them and finds the tenant''s names' {
            $ev = Join-Path $script:Root 'raw-graph'
            New-Item -ItemType Directory -Path $ev -Force | Out-Null
            foreach ($n in $script:Raw.get_Keys()) { [System.IO.File]::WriteAllText((Join-Path $ev "$n.json"), (ConvertTo-Json -InputObject $script:Raw[$n] -Depth 20)) }
            $values = @($script:RawText.get_Values() | ForEach-Object { $_ } | Sort-Object -Unique)
            $found = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev; Said = $values } {
                param($Ev, $Said)
                Clear-PostureEvidenceCache -Confirm:$false
                $word = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                foreach ($x in $Said) { Add-PostureWord -Text $x -Word $word }
                @((Get-PostureRunName -Evidence $Ev -Word $word).names.get_Keys())
            }
            $found = [System.Collections.Generic.HashSet[string]]::new([string[]]@($found), [System.StringComparer]::OrdinalIgnoreCase)
            foreach ($n in 'CN=Fernvale Issuing CA, O=Fernvale Holdings', 'Fernvale Issuing CA', 'Fernvale plant keys', 'FVSYNC01', 'Sync_FVSYNC01_1a2b@contoso.onmicrosoft.com', 'fernvale-partners.example') { $found.Contains($n) | Should -BeTrue -Because "$n is the tenant's" }
            $theirs = @(Get-RawGraphName) + 'Fernvale Issuing CA', 'O=Fernvale Holdings', 'Sync_FVSYNC01_1a2b'
            @($found | Where-Object { $_ -notin $theirs -and $_ -notmatch '^[0-9a-f]{8}-' } | Sort-Object) | Should -BeNullOrEmpty -Because 'every other text in them is a value Microsoft sends to every tenant'
            $found.Contains('notRequired') | Should -BeFalse
        }

        It 'never hides a value a check prints from a known set, though another file holds it in a property of no list' {
            $ev = Join-Path $script:Root 'raw-enum'
            New-Item -ItemType Directory -Path $ev -Force | Out-Null
            [System.IO.File]::WriteAllText((Join-Path $ev '09-intune-new-things.json'), '[{"BrandNewSetting":"notRequired","OtherNewSetting":"selected","Owner":"Pemberly Quay"}]')
            $made = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } {
                param($Ev)
                Clear-PostureEvidenceCache -Confirm:$false
                $result = @{ id = 'CA-036'; title = 'T'; status = 'fail'; affected = @(); reason = 'Asked by Pemberly Quay.'; observed = [ordered]@{ deviceRegistrationMfaSetting = 'notRequired'; deviceJoinAllowed = 'selected' } }
                ConvertTo-PostureRedactedReport -Evidence $Ev -Report ([ordered]@{ charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null; results = @($result) })
            }
            $r = @($made.report['results'])[0]
            $r['observed']['deviceRegistrationMfaSetting'] | Should -Be 'notRequired'
            $r['observed']['deviceJoinAllowed'] | Should -Be 'selected'
            $r['reason'] | Should -Not -Match 'Pemberly' -Because 'a name in a property of no list is still hidden'
            InModuleScope TenantKeep.Posture { $known = Get-PostureKnownValue; foreach ($v in 'required', 'notRequired', 'all', 'selected', 'none') { $known.Contains($v) | Should -BeTrue -Because "facts.json names $v as a value" }; $known.Contains('days') | Should -BeFalse -Because 'a word in brackets alone is not a set of values' }
        }
    }

    It 'finds a name of every kind wherever a sentence says it, whether or not this run''s checks do' {
        $sentences = @($script:Run.Markers | Where-Object { $_.Form -ne 'word' } | ForEach-Object { "Judged without $($_.Value), which is off; see `"$($_.Value)`" ($($_.Value))." })
        $made = InModuleScope TenantKeep.Posture -Parameters @{ Said = $sentences; Ev = $script:Run.Evidence } {
            param($Said, $Ev)
            ConvertTo-PostureRedactedReport -Evidence $Ev -Report ([ordered]@{ charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null; results = @($Said | ForEach-Object { @{ id = 'XX-001'; title = 'T'; affected = @(); reason = $_; judgedOnPart = $_ } }) })
        }
        $left = @(foreach ($m in @($made.report['results'])) { foreach ($hit in Find-ShareCopyMarker -Text ([string]$m['reason'] + ' ' + [string]$m['judgedOnPart']) -Marker $script:Run.Markers) { "$($hit.Kind): $($hit.Value)" } }) | Sort-Object -Unique
        $left | Should -BeNullOrEmpty
        @($made.report['results'])[0]['reason'] | Should -Match '^Judged without \S+-?\d*, which is off; see "\S+" \(\S+\)\.$' -Because 'the sentence around it stays'
    }

    It 'reads the names of a file too large to hold a line at a time, the stream writer''s rows and an indented file alike' {
        $ev = Join-Path $script:Root 'large'
        New-Item -ItemType Directory -Path $ev | Out-Null
        $names = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } {
            param($Ev)
            $s = Open-PostureEvidenceStream -Folder $Ev -Name '07-groups' -Csv -Confirm:$false
            Add-PostureEvidenceRow -Stream $s -Row ([ordered]@{ Id = 'g1'; DisplayName = 'Quarry "A" \ crew'; OwnerUpns = @('wren@x.example', 'Ode Crew'); Count = 3 })
            $null = Close-PostureEvidenceStream -Stream $s -Quiet
            [System.IO.File]::WriteAllText((Join-Path $Ev 'ad-03-admin-accounts.json'), (ConvertTo-Json -InputObject @(@{ SamAccountName = 'adm-wren'; Groups = @('Pit One', 'Pit Two'); Notes = @('Not a name') }) -Depth 5))
            [System.IO.File]::WriteAllText((Join-Path $Ev '10-service-principals.json'), '[' + "`n" + '{"DisplayName":"Quarry Helper","AppOwnerOrganizationId":"f8cdef31-a31e-4b4a-93e4-5f571e91255a"}' + "`n]")
            $word = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            Add-PostureWord -Text 'Quarry "A"; Ode Crew; adm-wren; Pit One; Pit Two; Not a name; Quarry Helper' -Word $word
            $limit = $script:PostureEvidenceCacheLimit
            try { $script:PostureEvidenceCacheLimit = 0; @((Get-PostureRunName -Evidence $Ev -Word $word).names.get_Keys() | Sort-Object) } finally { $script:PostureEvidenceCacheLimit = $limit }
        }
        $names | Should -Be @('adm-wren', 'Ode Crew', 'Pit One', 'Pit Two', 'Quarry "A" \ crew', 'wren')
    }

    It 'hides the part number of a subscription the report does not know, where its row <Case>, in every file of the copy' -ForEach @(
        @{ Case = 'lists a plan without its id'; Says = 'lists a service plan without its id'; Edit = { param($s) $s['servicePlans'] = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) } }
        @{ Case = 'does not say its state'; Says = 'does not say its state'; Edit = { param($s) $s.Remove('capabilityStatus') } }
        @{ Case = 'lists no plans'; Says = 'does not list its service plans'; Edit = { param($s) $s.Remove('servicePlans') } }
        @{ Case = 'does not say how many it holds'; Says = 'does not say how many licences'; Edit = { param($s) $s['prepaidUnits'].Remove('enabled') } }
    ) {
        $run = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $script:Root "sku-$([guid]::NewGuid().ToString('n'))")
        $f = Join-Path $run.Evidence '01-subscribed-skus.json'
        $row = @{ skuPartNumber = 'ZQ_UNHEARD_OF'; skuId = 'x'; capabilityStatus = 'Enabled'; consumedUnits = 1; prepaidUnits = @{ enabled = 5 }; servicePlans = @(@{ servicePlanId = 'efb87545-963c-4e0d-99df-69c6916d9eb0'; servicePlanName = 'EXCHANGE_S_ENTERPRISE'; provisioningStatus = 'Success' }) }
        & $Edit $row
        $rows = @(Get-Content -Raw -LiteralPath $f | ConvertFrom-Json -AsHashtable -Depth 10) + $row
        ConvertTo-Json -InputObject $rows -Depth 10 | Set-Content -LiteralPath $f
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $null = New-PostureReport -Evidence $run.Evidence -Client $run.Client -Redact 6>$null 3>$null
        $reason = { param([string] $At) $doc = Get-Content -Raw -LiteralPath (Join-Path $At 'findings.json') | ConvertFrom-Json -AsHashtable -Depth 30; [string]@($doc['notEvaluated'] | Where-Object { $_['id'] -eq 'EM-043' })[0]['reason'] }
        & $reason $run.Path | Should -Match "ZQ_UNHEARD_OF $Says"
        [System.IO.File]::ReadAllText((Join-Path $run.Path 'report.md')) | Should -Match 'ZQ.{1,2}UNHEARD'
        # The demo's own licences the report does not know have a placeholder each too.
        $hidden = [string]@(Import-Csv -LiteralPath (Join-Path $run.Path 'logs' 'redaction-key.csv') | Where-Object { $_.Value -eq 'ZQ_UNHEARD_OF' }).Placeholder
        $hidden | Should -Match '^licence-\d{3}$'
        & $reason (Join-Path $run.Path 'share') | Should -Match "$hidden $Says"
        $files = @(Get-ChildItem -LiteralPath (Join-Path $run.Path 'share') -File)
        foreach ($name in 'report.html', 'report.md', 'findings.json', 'ai-brief.md') { $files.Name | Should -Contain $name }
        @($files | Where-Object { [System.IO.File]::ReadAllText($_.FullName) -match 'UNHEARD' } | ForEach-Object Name) | Should -BeNullOrEmpty
        # The page's licence advisor still has its data, as it was but for that name.
        $page = { param([string] $At) $x = [regex]::Match([System.IO.File]::ReadAllText((Join-Path $At 'report.html')), '(?s)<script type="application/json" id="data-licensing">(.*?)</script>').Groups[1].Value; $x | Should -Not -BeNullOrEmpty; $x }
        (& $page (Join-Path $run.Path 'share')).Replace($hidden, 'ZQ_UNHEARD_OF') | Should -BeExactly (& $page $run.Path)
        # A subscription the report knows is Microsoft's word, and stays.
        [System.IO.File]::ReadAllText((Join-Path $run.Path 'share' 'report.html')) | Should -Match 'SPE_E5'
    }

    Context 'a part number in the subscriptions'' list (01-subscriptions.json)' {
        BeforeAll {
            # A run with a trial that ends soon and one past its term, of part numbers the report does not know, and a
            # known one whose name holds the name of a group. -Held: in 01-subscribed-skus.json too, or that file is gone.
            $script:SkuRun = {
                param([string] $Held)
                $run = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $script:Root "cal-$([guid]::NewGuid().ToString('n'))")
                $read = { param([string] $Name) @(Get-Content -Raw -LiteralPath (Join-Path $run.Evidence "$Name.json") | ConvertFrom-Json -AsHashtable -Depth 10) }
                $write = { param([string] $Name, $Rows) ConvertTo-Json -InputObject @($Rows) -Depth 10 | Set-Content -LiteralPath (Join-Path $run.Evidence "$Name.json") }
                $soon = [datetime]::UtcNow.AddDays(9).ToString('yyyy-MM-ddTHH:mm:ssZ')
                $bought = { param([string] $Part, [string] $Status, [bool] $Trial) @{ SkuPartNumber = $Part; SkuId = 'x'; Status = $Status; IsTrial = $Trial; TotalLicenses = 5; CreatedDateTime = '2026-01-01T00:00:00Z'; NextLifecycleDateTime = $soon } }
                & $write '01-subscriptions' (@(& $read '01-subscriptions') + (& $bought 'ZQG_CALENDAR_ONLY' 'Enabled' $true) + (& $bought 'ZQG_LAPSED' 'Suspended' $false) + (& $bought 'TEAMS_EXPLORATORY' 'Enabled' $true))
                $groups = @(& $read '07-groups'); $groups[0]['DisplayName'] = 'EXPLORATORY'; & $write '07-groups' $groups
                if ($Held -eq 'gone') { Remove-Item -LiteralPath (Join-Path $run.Evidence '01-subscribed-skus.json') }
                if ($Held -eq 'both') { & $write '01-subscribed-skus' (@(& $read '01-subscribed-skus') + @{ skuPartNumber = 'ZQG_CALENDAR_ONLY'; skuId = 'x'; capabilityStatus = 'Enabled'; consumedUnits = 1; prepaidUnits = @{ enabled = 5 }; servicePlans = @(@{ servicePlanId = 'y'; servicePlanName = 'Z' }) }) }
                InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
                $null = New-PostureReport -Evidence $run.Evidence -Client $run.Client -Redact 6>$null 3>$null
                $run
            }
        }

        It 'is hidden in every file of the copy where it is <Case>, and a known one is whole' -ForEach @(
            @{ Case = 'in that list only'; Held = 'list' }, @{ Case = 'in that list and 01-subscribed-skus.json is not there'; Held = 'gone' }, @{ Case = 'in both'; Held = 'both' }
        ) {
            $run = & $script:SkuRun $Held
            $private = [System.IO.File]::ReadAllText((Join-Path $run.Path 'report.html'))
            foreach ($part in 'ZQG_CALENDAR_ONLY', 'ZQG_LAPSED', 'TEAMS_EXPLORATORY', 'Microsoft_Teams_Premium') { $private | Should -Match $part -Because 'the private page names it' }
            $files = @(Get-ChildItem -LiteralPath (Join-Path $run.Path 'share') -File)
            foreach ($name in 'report.html', 'report.md', 'findings.json', 'ai-brief.md') { $files.Name | Should -Contain $name }
            @($files | Where-Object { [System.IO.File]::ReadAllText($_.FullName) -match 'ZQG|CALENDAR.{1,2}ONLY|Microsoft.{1,2}Teams.{1,2}Premium|Microsoft_\w+-\d{3}_Premium' } | ForEach-Object Name) | Should -BeNullOrEmpty
            $key = @(Import-Csv -LiteralPath (Join-Path $run.Path 'logs' 'redaction-key.csv'))
            foreach ($part in 'ZQG_CALENDAR_ONLY', 'ZQG_LAPSED', 'Microsoft_Teams_Premium') { @($key | Where-Object Value -EQ $part).Placeholder | Should -Match '^licence-\d{3}$' -Because $part }
            $share = [System.IO.File]::ReadAllText((Join-Path $run.Path 'share' 'report.html'))
            $share | Should -Match 'TEAMS_EXPLORATORY'
            $share | Should -Not -Match 'TEAMS_(group|object)-\d'
            @($key | Where-Object Value -EQ 'TEAMS_EXPLORATORY') | Should -BeNullOrEmpty
        }
    }

    It 'hides a group called as a licence the report knows is, though the licence keeps its name elsewhere' {
        $ev = Join-Path $TestDrive 'sku-group'; New-Item -ItemType Directory -Path $ev | Out-Null
        '[{"SkuPartNumber":"STREAM"},{"SkuPartNumber":"TEAMS_EXPLORATORY"},{"SkuPartNumber":"ZQG_ONE"}]' | Set-Content (Join-Path $ev '01-subscriptions.json')
        '[{"DisplayName":"STREAM"},{"DisplayName":"EXPLORATORY"}]' | Set-Content (Join-Path $ev '07-groups.json')
        $report = [ordered]@{
            charts      = [ordered]@{ lapses = [ordered]@{ items = @([ordered]@{ kind = 'Subscription'; label = 'ZQG_TWO'; own = $false }) } }
            catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null
            results     = @([ordered]@{ id = 'XX-001'; title = 'T'; affected = @(); reason = 'STREAM, EXPLORATORY, TEAMS_EXPLORATORY, ZQG_ONE.' })
        }
        $made = InModuleScope TenantKeep.Posture -Parameters @{ R = $report; Ev = $ev } { param($R, $Ev) Clear-PostureEvidenceCache -Confirm:$false; ConvertTo-PostureRedactedReport -Report $R -Evidence $Ev }
        $made.report['results'][0]['reason'] | Should -Match '^group-\d{3}, group-\d{3}, TEAMS_EXPLORATORY, licence-\d{3}\.$'
        $made.report['charts']['lapses']['items'][0]['label'] | Should -Match '^licence-\d{3}$' -Because 'the chart names it, whether or not the evidence does'
        # The support text has the same names.
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } {
            param($Ev)
            $word = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase); Add-PostureWord -Text 'ZQG_ONE ended beside TEAMS_EXPLORATORY' -Word $word
            $index = New-PostureNameIndex -Name (Get-PostureRunName -Evidence $Ev -Word $word).names
            ConvertTo-PostureSupportText -Text 'ZQG_ONE ended beside TEAMS_EXPLORATORY' -Index $index
        } | Should -Be '{name} ended beside TEAMS_EXPLORATORY'
    }

    It 'takes the customer out of the paths and the commands, and an accepted risk''s people and reason with it' {
        $made = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Run.Evidence } {
            param($Ev)
            ConvertTo-PostureRedactedReport -Evidence $Ev -ClientFolder '/work/clients/count' -Report ([ordered]@{
                    charts = $null; results = @(); catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null
                    appendix = @{ evidence = '/work/zqkdom/evidence'; profile = '/work/clients/count/profile.json'; exceptions = @(@{ check = 'XX-001'; object = 'Old printer'; owner = 'Wren Ode'; approver = 'Ada Lim'; justification = 'Wren Ode asked for it.' }) }
                    runHealth = @{ calls = @{ notReads = @('POST /users/wren.ode@zqkdom.example') }; resume = "Resume-PostureRun -Path '/work/clients/count'" }
                })
        }
        $said = ConvertTo-Json -InputObject $made.report -Depth 10
        $said | Should -Not -Match 'zqkdom|clients/count|Wren|Ada|Old printer'
        $made.report['appendix']['profile'] | Should -Be '/work/clients/Tenant/profile.json'
        $made.report['appendix']['exceptions'][0]['check'] | Should -Be 'XX-001'
    }

    It 'leaves the catalog''s own text as it is' {
        $own = Get-Content -Raw -LiteralPath (Join-Path $script:Run.Path 'findings.json') | ConvertFrom-Json -AsHashtable -Depth 30
        $copy = Get-Content -Raw -LiteralPath (Join-Path $script:Share 'findings.json') | ConvertFrom-Json -AsHashtable -Depth 30
        @($copy['findings']).Count | Should -Be @($own['findings']).Count
        for ($i = 0; $i -lt @($own['findings']).Count; $i++) {
            # The customer's own check is not the catalog's.
            if (@($own['findings'])[$i]['id'] -eq 'ZZ-901') { @($copy['findings'])[$i]['title'] | Should -Match '^Ours: group-\d{3} is watched$'; continue }
            foreach ($k in 'id', 'title', 'severity', 'effort', 'whyItMatters', 'howToFix', 'learn', 'portal', 'affectedCount') { [string]@($copy['findings'])[$i][$k] | Should -BeExactly ([string]@($own['findings'])[$i][$k]) -Because "$k of $(@($own['findings'])[$i]['id'])" }
        }
    }

    It 'gives one name one placeholder throughout, and writes the key beside the private copy only' {
        $key = @(Import-Csv -LiteralPath (Join-Path $script:Run.Path 'logs' 'redaction-key.csv'))
        $key.Count | Should -BeGreaterThan 50
        @($key | Where-Object Kind -NE 'tenant' | Group-Object Placeholder | Where-Object Count -GT 1) | Should -BeNullOrEmpty
        @($key | Group-Object { $_.Value.ToLowerInvariant() } | Where-Object Count -GT 1) | Should -BeNullOrEmpty
        @(Get-ChildItem -LiteralPath $script:Share -Recurse -File -Filter '*key*').Count | Should -Be 0
    }
}
