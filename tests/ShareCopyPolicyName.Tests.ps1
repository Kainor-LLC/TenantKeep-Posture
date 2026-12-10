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
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $out = Join-Path $TestDrive "$Label-out"
        $null = New-PostureReport -Evidence $evidence -Client (Join-Path $to 'client') -OutputPath $out -Redact 6>$null 3>$null
        @{ Out = $out; Share = Join-Path $out 'share'; Names = @($rows | ForEach-Object { [string]$_['Name'] }) }
    }
    $script:Named = & $script:Render 'named' @{ 'sc-mde' = 'Defender for Endpoint baseline'; 'sc-av' = 'Microsoft Defender Antivirus' }
    $script:Plain = & $script:Render 'plain' @{ 'sc-mde' = 'Qzv first policy'; 'sc-av' = 'Qzv second policy' }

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
            @([regex]::Matches($b.Value, 'Not judged:')).Count | Should -Be 1 -Because "$id says Not judged once"
            $line = [regex]::Match($b.Value, '(?m)^  - Rows not judged[^\n]*').Value
            $line | Should -Match '\(policy-\d{3}, ' -Because "$id names the policies by placeholder"
            @($script:Named.Names | Where-Object { $line.Contains($_, [System.StringComparison]::OrdinalIgnoreCase) }) | Should -BeNullOrEmpty -Because "$id names no policy"
        }
    }
}
