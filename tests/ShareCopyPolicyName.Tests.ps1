# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A policy the tenant named in Microsoft's own words ("Defender for Endpoint baseline", "Microsoft Defender Antivirus")
# is hidden in every file of the copy made to share, and the catalog's and the facts' own sentences that happen to hold
# the same words stay whole. The demo run, with its settings catalog policies stripped of whom they reach (so the
# Intune checks fail with rows not judged), is rendered with -Redact twice: once with two policies under those names,
# once with the same two under names no text of the module holds. What the first copy says around each of the names
# must be said in the second as well: the module's own text, the same in every tenant, and never the tenant's policy.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
    $script:Made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive 'fernquill')
    $script:Product = 'Defender for Endpoint baseline', 'Microsoft Defender Antivirus'

    # The demo with the two policies renamed, every settings catalog policy without its assignments and targets, and
    # the report made with -Redact.
    $script:Render = {
        param([string] $Label, [hashtable] $Rename)
        $to = Join-Path $TestDrive $Label
        Copy-Item -LiteralPath $script:Made.Path -Destination $to -Recurse
        $evidence = Join-Path $to 'evidence'
        $file = Join-Path $evidence '09-intune-config-profiles-settings-catalog.json'
        $rows = @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable -Depth 20)
        foreach ($row in $rows) {
            $row.Remove('Assignments'); $row.Remove('Targets')
            if ($Rename.ContainsKey([string]$row['Id'])) { $row['Name'] = $Rename[[string]$row['Id']] }
        }
        ConvertTo-Json -InputObject $rows -Depth 20 | Set-Content -LiteralPath $file
        # M135: EM-049 fails on its two parts the module names and on a Safe Links policy the tenant named, and EP-022
        # on an ASR configuration whose name is none of Microsoft's rules beside the demo's two that are.
        $edit = {
            param([string] $Name, [scriptblock] $Change)
            $at = Join-Path $evidence "$Name.json"
            $doc = Get-Content -Raw -LiteralPath $at | ConvertFrom-Json -AsHashtable -Depth 20
            $doc = & $Change $doc
            ConvertTo-Json -InputObject $doc -Depth 20 | Set-Content -LiteralPath $at
        }
        & $edit 'exo-05-mdo-global' { param($d) $d['EnableATPForSPOTeamsODB'] = $false; $d }
        & $edit 'exo-13-report-submission' { param($d) foreach ($r in @($d)) { $r['ReportChatMessageEnabled'] = $false }; , @($d) }
        & $edit 'exo-05-mdo-safelinks' { param($d) foreach ($r in @($d)) { if ($r['Name'] -eq 'Standard Preset Security Policy') { $r['Name'] = 'Qzv links for chat'; $r['EnableSafeLinksForTeams'] = $false } }; , @($d) }
        & $edit 'def-03-secure-config' { param($d) $extra = [ordered]@{}; foreach ($k in @($d)[0].get_Keys()) { $extra[$k] = @($d)[0][$k] }; $extra['ConfigurationId'] = 'scid-9999'; $extra['ConfigurationName'] = 'Qzv hardening rule'; $extra['Subcategory'] = 'Attack Surface Reduction'; $extra['Compliant'] = 0; $extra['CompliantPct'] = 0; , @(@($d) + $extra) }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $out = Join-Path $TestDrive "$Label-out"
        $null = New-PostureReport -Evidence $evidence -Client (Join-Path $to 'client') -OutputPath $out -Redact 6>$null 3>$null
        @{ Out = $out; Share = Join-Path $out 'share'; Names = @($rows | ForEach-Object { [string]$_['Name'] }) }
    }
    # The named run also calls the Windows baseline policy by the label EP-001 gives a missing Windows baseline.
    $script:Named = & $script:Render 'named' @{ 'sc-mde' = 'Defender for Endpoint baseline'; 'sc-av' = 'Microsoft Defender Antivirus'; 'sc-base' = 'Windows baseline' }
    $script:Plain = & $script:Render 'plain' @{ 'sc-mde' = 'Qzv first policy'; 'sc-av' = 'Qzv second policy'; 'sc-base' = 'Qzv third policy' }
    $script:Labels = 'Windows baseline', 'Defender for Endpoint baseline', 'Edge baseline'

    # A placeholder's number can differ between the two copies; what stands around a name is compared without it.
    $script:Flat = { param([string] $Text) [regex]::Replace($Text, '(?<![\p{L}\p{N}-])[a-z]+-\d{3}(?![\p{L}\p{N}-])', '#') }
    $script:Read = { param([string] $Path) & $script:Flat ([System.IO.File]::ReadAllText($Path)) }
}

AfterAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null } }

Describe 'A policy named in Microsoft''s words, in a copy made to share' {
    It 'is named in the private copy, and the key gives it a policy placeholder' {
        $private = [System.IO.File]::ReadAllText((Join-Path $script:Named.Out 'report.html'))
        $key = @(Import-Csv -LiteralPath @(Get-ChildItem -LiteralPath $script:Named.Out -Recurse -File -Filter 'redaction-key.csv')[0].FullName)
        foreach ($name in $script:Product) {
            $private | Should -Match ([regex]::Escape("<td>$name</td>")) -Because 'the private inventory lists the policy'
            @($key | Where-Object Value -EQ $name).Placeholder | Should -Match '^policy-\d{3}$' -Because $name
        }
    }

    It 'stands as its placeholder where the private copy names it: <_>' -ForEach 'report.html', 'report.md' {
        $key = @(Import-Csv -LiteralPath @(Get-ChildItem -LiteralPath $script:Named.Out -Recurse -File -Filter 'redaction-key.csv')[0].FullName)
        $share = [System.IO.File]::ReadAllText((Join-Path $script:Named.Share $_))
        foreach ($name in $script:Product) {
            $placeholder = @($key | Where-Object Value -EQ $name)[0].Placeholder
            $share | Should -Match "(?<![\p{L}\p{N}-])$([regex]::Escape($placeholder))(?![\p{L}\p{N}-])" -Because "$name is in the inventory of $_"
        }
    }

    It 'is in no file of the copy but in the module''s own text: <_>' -ForEach 'report.html', 'report.md', 'findings.json', 'ai-brief.md' {
        $file = $_
        $named = & $script:Read (Join-Path $script:Named.Share $file)
        $plain = & $script:Read (Join-Path $script:Plain.Share $file)
        $left = @(foreach ($name in $script:Product) {
                foreach ($m in [regex]::Matches($named, "(?<![\p{L}\p{N}])$([regex]::Escape($name))(?![\p{L}\p{N}])", 'IgnoreCase')) {
                    $from = [Math]::Max(0, $m.Index - 40); $to = [Math]::Min($named.Length, $m.Index + $m.Length + 40)
                    $around = $named.Substring($from, $to - $from)
                    if (-not $plain.Contains($around)) { "${name}: ...$around..." }
                }
            })
        $left | Should -BeNullOrEmpty -Because 'a name the tenant chose is the tenant''s, though Microsoft uses the same words'
    }

    It 'leaves the catalog and the facts saying the same words whole' {
        $md = [System.IO.File]::ReadAllText((Join-Path $script:Named.Share 'report.md'))
        $md | Should -Match ([regex]::Escape('Defender for Endpoint baseline assigned: no')) -Because 'EP-001''s fact label is the module''s'
        $md | Should -Match ([regex]::Escape('the Defender for Endpoint baseline is not asked for')) -Because 'EP-001''s narrative is the catalog''s'
    }
}

# M116 review R1-2: a real fail with rows not judged says them once, in the shared brief too, by placeholder.
Describe 'The rows not judged, in the shared brief' {
    It 'are said once per finding that has them, with no policy name on the line' {
        $brief = [System.IO.File]::ReadAllText((Join-Path $script:Named.Share 'ai-brief.md'))
        $section = [regex]::Match($brief, '(?ms)^## 5\. [^\n]*\n(.*?)(?=^## \d\. |\z)').Groups[1].Value
        $blocks = @([regex]::Matches($section, '(?ms)^- \*\*([A-Z]+-\d+)\*\*.*?(?=^- \*\*[A-Z]+-\d+\*\*|\z)'))
        $withRows = @($blocks | Where-Object { $_.Value -match '(?m)^  - Rows not judged' })
        $withRows.Count | Should -BeGreaterThan 2 -Because 'the Intune checks fail with policies they could not judge'
        foreach ($b in $withRows) {
            $id = $b.Groups[1].Value
            @([regex]::Matches($b.Value, '(?m)^  - Rows not judged')).Count | Should -Be 1 -Because "$id has one line for its rows not judged"
            # Every not-judged sentence says "The check fails whether or not" (Get-PostureUnknownReachText) or "The
            # check fails whichever state" (Get-PostureCaFact and the engine's own default); the brief's line keeps the
            # sentence and drops its "Not judged: " opening, which the lead-in already says (M125).
            @([regex]::Matches($b.Value, 'The check fails wh(ether or not|ichever)')).Count | Should -Be 1 -Because "$id says the not-judged sentence once"
            $line = [regex]::Match($b.Value, '(?m)^  - Rows not judged[^\n]*').Value
            $line | Should -Match 'The check fails wh(ether or not|ichever)' -Because "$id says the sentence on its Rows not judged line"
            @([regex]::Matches($b.Value, '(?i)not judged:')).Count | Should -Be 0 -Because "$id does not open the sentence with a second Not judged"
            $line | Should -Match '\(policy-\d{3}, ' -Because "$id names the policies by placeholder"
            @($script:Named.Names | Where-Object { $line.Contains($_, [System.StringComparison]::OrdinalIgnoreCase) }) | Should -BeNullOrEmpty -Because "$id names no policy"
        }
    }

    # M127 review R1-3: the Found line said again what the Rows not judged line says, as "Judged without what
    # TenantKeep does not know: ...".
    It 'say the policies that do not say whom they reach once per finding, on the Rows not judged line' {
        $brief = [System.IO.File]::ReadAllText((Join-Path $script:Named.Share 'ai-brief.md'))
        $section = [regex]::Match($brief, '(?ms)^## 5\. [^\n]*\n(.*?)(?=^## \d\. |\z)').Groups[1].Value
        $blocks = @([regex]::Matches($section, '(?ms)^- \*\*([A-Z]+-\d+)\*\*.*?(?=^- \*\*[A-Z]+-\d+\*\*|\z)') | Where-Object { $_.Value -match '(?m)^  - Rows not judged' })
        @($blocks | Where-Object { $_.Groups[1].Value -eq 'EP-001' }).Count | Should -Be 1 -Because 'EP-001 fails with policies it could not judge'
        foreach ($b in $blocks) {
            $id = $b.Groups[1].Value
            @([regex]::Matches($b.Value, 'do not say whom they reach')).Count | Should -BeLessOrEqual 1 -Because "$id says once which policies it could not judge"
            $b.Value | Should -Not -Match 'Judged without what TenantKeep does not know' -Because "$id has a Rows not judged line that says it"
        }
    }
}

# M130: EP-001 lists the security baselines it misses by the module's own labels. They are the same words in every
# tenant, so the copy made to share writes them as text, whatever the tenant named its policies, and a tenant policy of
# the same name keeps its placeholder where the policy itself is meant.
Describe 'EP-001''s rows, named in the module''s own words, in a copy made to share' {
    BeforeAll {
        $script:RunOf = { param([string] $Label) if ($Label -eq 'named') { $script:Named } else { $script:Plain } }
    }

    It 'are the three labels as text in report.md, in the <_> run' -ForEach 'named', 'plain' {
        $md = [System.IO.File]::ReadAllText((Join-Path (& $script:RunOf $_).Share 'report.md'))
        $row = [regex]::Match($md, '(?m)^\| EP-001 \|[^\n]*$').Value
        $row | Should -Not -BeNullOrEmpty -Because 'EP-001 fails in the demo with every settings catalog policy unassigned'
        $row.TrimEnd().TrimEnd('|').Split('|')[-1].Trim() | Should -BeExactly ($script:Labels -join ', ')
        $row | Should -Not -Match '(?<![\p{L}\p{N}-])(policy|object)-\d{3}(?![\p{L}\p{N}-])' -Because 'a label of the module''s is no name of the tenant''s'
    }

    It 'are the three labels as text in findings.json, in the <_> run' -ForEach 'named', 'plain' {
        $doc = Get-Content -Raw -LiteralPath (Join-Path (& $script:RunOf $_).Share 'findings.json') | ConvertFrom-Json
        $finding = @($doc.findings | Where-Object { $_.id -eq 'EP-001' })
        $finding.Count | Should -Be 1
        @($finding[0].affectedSample | ForEach-Object { [string]$_.name }) | Should -BeExactly $script:Labels
    }

    It 'leave the intent the demo made in 2020 out of every shared file, in the <_> run' -ForEach 'named', 'plain' {
        $share = (& $script:RunOf $_).Share
        $holding = @(Get-ChildItem -LiteralPath $share -Recurse -File | Where-Object { [System.IO.File]::ReadAllText($_.FullName).Contains('baseline (2020)', [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.Name })
        $holding | Should -BeNullOrEmpty -Because 'the intent''s name is the tenant''s'
    }

    # The redactor keeps the name of a row marked moduleLabel whole. So only a name the module wrote itself may carry
    # the mark: a string in the provider's code, or one drawn from a list of such strings, each looked at here. How
    # many rows of each file draw their name is pinned too (M135, review R1-1 of M130): a new one fails here until it
    # is looked at and counted, though it draws its name by an expression already listed.
    It 'are marked only where the provider wrote the name itself' {
        $drawn = @{
            'Get-PostureEndpointFact.ps1' = @{ by = '$_[0]', '$_.label', '$Label', '$title[0]'; rows = 6 }
            'Get-PostureDevicesFact.ps1'  = @{ by = , '$_'; rows = 1 }
            'Get-PostureCaFact.ps1'       = @{ by = , '$_'; rows = 1 }
            'Get-PosturePurviewFact.ps1'  = @{ by = , '$_'; rows = 1 }
        }
        $marked = 0
        $drawnRows = @{}
        $wrong = @(foreach ($file in Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture') -Recurse -File -Filter '*.ps1') {
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
                foreach ($table in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true)) {
                    # By the key's value, so a quoted key ('moduleLabel' = $true) is found as well as a bare one.
                    $keyOf = { param($Pair) $(if ($Pair.Item1 -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $Pair.Item1.Value } else { $Pair.Item1.Extent.Text }) }
                    $flag = @($table.KeyValuePairs | Where-Object { (& $keyOf $_) -eq 'moduleLabel' })
                    if ($flag.Count -eq 0) { continue }
                    $marked++
                    if ($flag[0].Item2.Extent.Text -ne '$true') { "$($file.Name):$($table.Extent.StartLineNumber) moduleLabel is not `$true: $($table.Extent.Text)"; continue }
                    $pair = @($table.KeyValuePairs | Where-Object { (& $keyOf $_) -eq 'name' })
                    $value = $(if ($pair.Count -eq 1) { $pair[0].Item2.GetPureExpression() })
                    $literal = $value -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $value.StringConstantType -eq 'SingleQuoted'
                    if ($literal) { continue }
                    if ($value -and $drawn.ContainsKey($file.Name) -and $value.Extent.Text -in $drawn[$file.Name].by) { $drawnRows[$file.Name] = 1 + [int]$drawnRows[$file.Name]; continue }
                    "$($file.Name):$($table.Extent.StartLineNumber) $($table.Extent.Text)"
                }
            })
        $marked | Should -BeGreaterThan 20
        $wrong | Should -BeNullOrEmpty -Because 'a row named from the evidence is the tenant''s, and its name must be hidden'
        foreach ($file in $drawn.get_Keys()) { [int]$drawnRows[$file] | Should -Be $drawn[$file].rows -Because "the rows of $file that draw their name from a list are each looked at" }
    }

    # Nor is the mark put on a row afterwards ($row.moduleLabel = $true, $row['moduleLabel'] = ..., Add-Member,
    # .Add('moduleLabel', ...)), where the test above cannot see what the row is named: the word is a key of a table
    # written out, or the redactor reading it, and nothing else in the module.
    It 'is set nowhere but in a table written out with the row''s name' {
        $elsewhere = @(foreach ($file in Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture') -Recurse -File -Include '*.ps1', '*.psm1') {
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
                $said = $ast.FindAll({ param($n) ($n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) -and $n.Value -match '(?i)moduleLabel' }, $true)
                foreach ($n in $said) {
                    $parent = $n.Parent
                    if ($parent -is [System.Management.Automation.Language.HashtableAst] -and @($parent.KeyValuePairs | Where-Object { [object]::ReferenceEquals($_.Item1, $n) }).Count -eq 1) { continue }
                    # The redactor reads it ($Node['moduleLabel']), on the right of a comparison, never on the left of an assignment.
                    $assigned = $false; $up = $n; while ($up) { if ($up -is [System.Management.Automation.Language.AssignmentStatementAst] -and $up.Left.Extent.StartOffset -le $n.Extent.StartOffset -and $n.Extent.EndOffset -le $up.Left.Extent.EndOffset) { $assigned = $true }; $up = $up.Parent }
                    if ($file.Name -eq 'ConvertTo-PostureRedactedReport.ps1' -and $parent -is [System.Management.Automation.Language.IndexExpressionAst] -and -not $assigned) { continue }
                    "$($file.Name):$($n.Extent.StartLineNumber) $($parent.Extent.Text)"
                }
            })
        $elsewhere | Should -BeNullOrEmpty -Because 'a mark set after the row is made can name the row from the evidence'
    }

    It 'are marked, in the run, only on names the module''s code holds' {
        $code = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture') -Recurse -File -Filter '*.ps1') {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            foreach ($x in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true)) { $null = $code.Add($x.Value) }
        }
        $results = (Get-Content -Raw -LiteralPath (Join-Path $script:Named.Out 'checks.json') | ConvertFrom-Json -AsHashtable).results
        $rows = @(foreach ($r in $results) { foreach ($a in @($r['affected'])) { if ($a -is [System.Collections.IDictionary] -and $a['moduleLabel'] -eq $true) { @{ id = $r['id']; name = [string]$a['name'] } } } })
        @($rows | Where-Object { $_.id -eq 'EP-001' }).Count | Should -Be 3
        @($rows | Where-Object { -not $code.Contains($_.name) } | ForEach-Object { "$($_.id): $($_.name)" }) | Should -BeNullOrEmpty
    }

    It 'leave a tenant policy named like one of them hidden where the policy is meant' {
        $key = @(Import-Csv -LiteralPath @(Get-ChildItem -LiteralPath $script:Named.Out -Recurse -File -Filter 'redaction-key.csv')[0].FullName)
        $private = [System.IO.File]::ReadAllText((Join-Path $script:Named.Out 'report.html'))
        foreach ($name in 'Windows baseline', 'Defender for Endpoint baseline') {
            $private | Should -Match ([regex]::Escape("<td>$name</td>")) -Because "the private inventory lists the policy $name"
            $placeholder = @($key | Where-Object Value -EQ $name)[0].Placeholder
            $placeholder | Should -Match '^policy-\d{3}$' -Because "$name is a policy of the tenant's"
            foreach ($file in 'report.html', 'report.md') {
                $share = [System.IO.File]::ReadAllText((Join-Path $script:Named.Share $file))
                $share | Should -Match "(?<![\p{L}\p{N}-])$([regex]::Escape($placeholder))(?![\p{L}\p{N}-])" -Because "the inventory of $file lists the policy $name by its placeholder"
                $share | Should -Not -Match ([regex]::Escape("<td>$name</td>")) -Because "the inventory of $file does not name the policy $name"
            }
        }
    }
}

# M135: a row named in Microsoft's fixed words or the module's, beside rows named by the tenant in the same list. The
# first kind is written as text in the copy made to share; the second keeps its placeholder.
Describe 'Rows named by the module beside rows named by the tenant, in a copy made to share' {
    BeforeAll {
        $script:RowOf = { param([string] $Id) [regex]::Match([System.IO.File]::ReadAllText((Join-Path $script:Named.Share 'report.md')), "(?m)^\| $Id \|[^\n]*$").Value }
        $script:SampleOf = { param([string] $Id) @(@((Get-Content -Raw -LiteralPath (Join-Path $script:Named.Share 'findings.json') | ConvertFrom-Json).findings | Where-Object { $_.id -eq $Id })[0].affectedSample | ForEach-Object { [string]$_.name }) }
    }

    It 'writes EP-022''s ASR rules by Microsoft''s names, and hides a configuration of another name' {
        $names = & $script:SampleOf 'EP-022'
        $names | Should -Contain 'Block Win32 API calls from Office macros'
        $names | Should -Contain 'Block process creations originating from PSExec and WMI commands'
        @($names | Where-Object { $_ -match 'Qzv' }) | Should -BeNullOrEmpty -Because 'a configuration name that is none of Microsoft''s rules is not marked'
        @($names | Where-Object { $_ -match '^object-\d{3}$' }).Count | Should -Be 1 -Because 'the configuration of another name is still listed, by its placeholder'
        (& $script:RowOf 'EP-022') | Should -Match 'Block Win32 API calls from Office macros'
    }

    It 'writes EM-049''s parts the module names as text, and the tenant''s Safe Links policy by its placeholder' {
        $names = & $script:SampleOf 'EM-049'
        $names | Should -Contain 'Safe Attachments for SharePoint, OneDrive and Teams'
        $names | Should -Contain 'User reported settings'
        @($names | Where-Object { $_ -match 'Qzv' }) | Should -BeNullOrEmpty
        @($names | Where-Object { $_ -match '^(policy|object)-\d{3}$' }).Count | Should -Be 1 -Because 'the tenant''s Safe Links policy is listed by its placeholder'
    }

    It 'marks only the module''s parts of EM-049 in checks.json' {
        $results = (Get-Content -Raw -LiteralPath (Join-Path $script:Named.Out 'checks.json') | ConvertFrom-Json -AsHashtable).results
        $rows = @(@($results | Where-Object { $_['id'] -eq 'EM-049' })[0]['affected'])
        @($rows | Where-Object { $_['moduleLabel'] -eq $true } | ForEach-Object { [string]$_['name'] } | Sort-Object) | Should -BeExactly @('Safe Attachments for SharePoint, OneDrive and Teams', 'User reported settings')
        @($rows | Where-Object { [string]$_['name'] -eq 'Qzv links for chat' }).Count | Should -Be 1
        @($rows | Where-Object { [string]$_['name'] -eq 'Qzv links for chat' -and $_.Contains('moduleLabel') }).Count | Should -Be 0
    }
}

# M135, review R1-5 of M130: a provider that put an evidence row into affected whole would carry a moduleLabel the
# evidence file holds, and a hand-edited file can hold one. The redactor keeps a marked name only where it is text the
# module's own code holds, so a mark from anywhere else hides nothing less.
Describe 'A row marked moduleLabel with a name the module does not hold' {
    It 'is hidden in the copy made to share, and one the module holds stays' {
        $made = InModuleScope TenantKeep.Posture {
            ConvertTo-PostureRedactedReport -Report ([ordered]@{
                    charts = $null; catalogText = @{}; admins = @(); appendix = @{}
                    results = @([ordered]@{
                            id = 'XX-001'; status = 'fail'; title = 'A check'
                            affected = @(
                                [ordered]@{ name = 'Qzv Alice Person'; detail = 'from a file someone edited'; moduleLabel = $true }
                                [ordered]@{ name = 'Windows baseline'; detail = 'not assigned'; moduleLabel = $true }
                            )
                        })
                })
        }
        $rows = @($made.report['results'][0]['affected'])
        $rows[0]['name'] | Should -Match '^object-\d{3}$' -Because 'the name is in no code of the module'
        $rows[1]['name'] | Should -BeExactly 'Windows baseline' -Because 'EP-001 writes it in its own code'
        @($made.key | Where-Object Value -EQ 'Qzv Alice Person').Count | Should -Be 1
    }
}
