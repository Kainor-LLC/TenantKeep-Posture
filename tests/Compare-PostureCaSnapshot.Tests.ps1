# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    . (Join-Path $PSScriptRoot 'Fixtures' 'CaDiffFixture.ps1')
    $script:Sample = Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot'
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-cmp-$([guid]::NewGuid().ToString('n'))"
    $script:Fx = Initialize-CaDiffFixture -Root $script:Root -Sample $script:Sample
    $script:Out = Join-Path $script:Root 'out'
}

AfterAll {
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'Compare-PostureCaSnapshot' {
    Context 'default run' {
        BeforeAll {
            $script:R = Compare-PostureCaSnapshot -Before $script:Fx.Before -After $script:Fx.After -OutputPath $script:Out -PassThru -WarningAction SilentlyContinue
            $script:Md = Get-Content -Raw -LiteralPath ($script:R.Files | Where-Object { $_ -like '*.md' })
            $script:Html = Get-Content -Raw -LiteralPath ($script:R.Files | Where-Object { $_ -like '*.html' })
        }

        It 'writes ca-changes.md and ca-changes.html' {
            @($script:R.Files | ForEach-Object { Split-Path $_ -Leaf } | Sort-Object) | Should -Be @('ca-changes.html', 'ca-changes.md')
            $script:R.Files | Should -Exist
        }

        It 'counts and flags risk' {
            $script:R.RiskRelevantCount | Should -Be 9
            $script:R.HasRiskRelevantChanges | Should -BeTrue
            $script:R.Counts.added | Should -Be 1
            $script:R.Counts.removed | Should -Be 1
            $script:R.Counts.renamed | Should -Be 1
            $script:R.Counts.stateChanged | Should -Be 1
            $script:R.Counts.modified | Should -Be 3
            $script:R.Counts.scope | Should -Be 2
        }

        It 'puts risk-relevant changes first in Markdown' {
            $script:Md.IndexOf('## Risk-relevant changes') | Should -BeLessThan $script:Md.IndexOf('## Summary')
            $script:Md | Should -Match '\*\*9 change\(s\) need a look\.\*\*'
            $script:Md | Should -Match '\| breakGlassExclusionRemoved \| CA-001-Admins-Require phishing-resistant MFA \|'
            $script:Md | Should -Match '\| stateWeakened \| CA-002-Users-Require MFA for all cloud apps \| Moved from enabled to disabled'
        }

        It 'renders field-level before and after with names' {
            $script:Md | Should -Match '\| assignments\.excludeUsers \| BreakGlass-01; BreakGlass-02 \| BreakGlass-01 \|'
            $script:Md | Should -Match '\| grant\.authenticationStrength \| Phishing-resistant MFA \| Multifactor authentication \|'
            $script:Md | Should -Match '- Renamed from \*\*Block legacy authentication\*\*'
            $script:Md | Should -Match '- State: \*\*Enabled\*\* to \*\*Disabled\*\*'
            $script:Md | Should -Not -Match '22222222-2222-2222-2222-222222222203'
        }

        It 'lists added and removed policies with their summaries' {
            $script:Md | Should -Match '\| CA-009-Users-Require MFA for admin portals \| Enabled \| Require MFA for all users, members of &lt;deleted group [0-9-]+&gt;, Microsoft admin portals' -Because 'the angle brackets are written as entities, so no viewer reads them as a tag'
            $script:Md | Should -Match '\| Sign-in risk: require MFA \(report-only pilot\) \| Report-only \| Report-only: Require MFA'
        }

        It 'reports scope drift with member detail where available' {
            $script:Md | Should -Match '\| CA-Exclude-ServiceAccounts \| 2 \| 2 \| 0 \| three@contoso\.example \| one@contoso\.example \|'
            $script:Md | Should -Match '\| CA-Exclude-MFA-Legacy \| 341 \| 350 \| \+9 \| n/a \(no -IncludeMembers\) \| n/a \(no -IncludeMembers\) \|'
        }

        It 'shows location and strength changes' {
            $script:Md | Should -Match 'Added: Branch VPN'
            $script:Md | Should -Match '### HQ egress'
            $script:Md | Should -Match '\| ipRanges \| .*203\.0\.113\.0/24.* \| .*198\.51\.100\.0/24.* \|'
            $script:Md | Should -Match '\| allowedCombinations \| fido2; windowsHelloForBusiness; x509CertificateMultiFactor \| fido2; password,sms; windowsHelloForBusiness; x509CertificateMultiFactor \|'
        }

        It 'produces self-contained HTML with the risk table first' {
            $script:Html | Should -Match '^<!DOCTYPE html>'
            $script:Html | Should -Not -Match '<script'
            $script:Html | Should -Not -Match '(src|href)="https?://'
            $script:Html.IndexOf('<section id="risk">') | Should -BeLessThan $script:Html.IndexOf('<section id="summary">')
            ([regex]::Matches($script:Html, '<table class="risk">')).Count | Should -Be 1
            $script:Html | Should -Match '<td class="before">BreakGlass-01; BreakGlass-02</td><td class="after">BreakGlass-01</td>'
            $script:Html | Should -Match '<td class="before">compliantDevice</td><td class="after">mfa</td>'
        }
    }

    Context 'Markdown in the tenant''s names, and snapshots under the home folder' {
        # A policy name and a group name are the tenant's text. Rendered through Markdig, the renderer PowerShell
        # carries (ConvertFrom-Markdown), which makes links, images, struck-through text and code of them when they
        # are not escaped. Both snapshots sit under a made-up home folder, which the file names as ~.
        BeforeAll {
            $script:HostileName = 'Pwn [click](https://evil.example/a) ![t](https://tracker.example/p.png) <https://auto.example/b> https://bare.example/c www.wwwbare.example ~~struck~~ `tick` **loud** \[x]'
            $script:FakeHome = Join-Path $script:Root 'operator'
            $before = Join-Path $script:FakeHome 'snaps' 'before'
            $after = Join-Path $script:FakeHome 'snaps' 'after'
            New-Item -ItemType Directory -Path (Split-Path $before) -Force | Out-Null
            Copy-Item -Path $script:Fx.Before -Destination $before -Recurse
            Copy-Item -Path $script:Fx.After -Destination $after -Recurse
            # The added policy (p-009) gets the name, and so does a group whose membership drifted: both reach tables.
            $policiesPath = Join-Path $after 'policies.json'
            $policies = @(Get-Content -Raw -LiteralPath $policiesPath | ConvertFrom-Json -AsHashtable -Depth 30)
            @($policies | Where-Object { $_['id'] -eq 'p-009' })[0]['displayName'] = $script:HostileName
            ConvertTo-Json -InputObject $policies -Depth 30 | Set-Content -LiteralPath $policiesPath
            foreach ($dir in $before, $after) {
                $namesPath = Join-Path $dir 'resolved-names.json'
                $names = Get-Content -Raw -LiteralPath $namesPath | ConvertFrom-Json -AsHashtable -Depth 30
                $names['22222222-2222-2222-2222-222222222202']['displayName'] = "Group $($script:HostileName)"
                ConvertTo-Json -InputObject $names -Depth 30 | Set-Content -LiteralPath $namesPath
            }
            Mock Get-PostureHomeRoot -ModuleName TenantKeep.Posture { $script:FakeHome }
            $script:HostileResult = Compare-PostureCaSnapshot -Before $before -After $after -OutputPath (Join-Path $script:Root 'hostile') -Format Markdown -PassThru -WarningAction SilentlyContinue
            $script:HostileMd = Get-Content -Raw -LiteralPath $script:HostileResult.Files[0]
            $script:HostileHtml = (ConvertFrom-Markdown -InputObject $script:HostileMd).Html
        }

        It 'finds the same changes as with the plain names' {
            $script:HostileResult.RiskRelevantCount | Should -Be $script:R.RiskRelevantCount
            foreach ($k in 'added', 'removed', 'renamed', 'stateChanged', 'modified', 'scope') { $script:HostileResult.Counts[$k] | Should -Be $script:R.Counts[$k] -Because "the $k count" }
        }

        It 'makes no link, image, struck-through text or code out of the names' {
            ([regex]::Matches($script:HostileHtml, '<img')).Count | Should -Be 0 -Because 'an image would be fetched when the file is opened'
            ([regex]::Matches($script:HostileHtml, '<del>')).Count | Should -Be 0
            ([regex]::Matches($script:HostileHtml, '<strong>loud')).Count | Should -Be 0
            ([regex]::Matches($script:HostileHtml, '<code>tick')).Count | Should -Be 0
            ([regex]::Matches($script:HostileHtml, '<a href=')).Count | Should -Be 0 -Because 'this file writes no link of its own'
        }

        It 'shows the names as the text they are, in the added policies and the scope drift' {
            $shown = [regex]::Escape([System.Net.WebUtility]::HtmlEncode($script:HostileName))
            $script:HostileHtml | Should -Match "<td>$shown</td>\s*<td>Enabled</td>" -Because 'the added policy'
            $script:HostileHtml | Should -Match "<td>Group $shown</td>\s*<td>341</td>" -Because 'the group that grew'
        }

        It 'writes a reference to a deleted object as text, not as a tag' {
            $script:HostileMd | Should -Not -Match '<deleted'
            $script:HostileMd | Should -Match '&lt;deleted group [0-9a-f-]+&gt;'
        }

        It 'shows both snapshot folders as ~, not the home folder' {
            $sep = [System.IO.Path]::DirectorySeparatorChar
            $script:HostileMd | Should -Not -Match ([regex]::Escape($script:FakeHome))
            $script:HostileHtml | Should -Match ('<td>Before snapshot</td>\s*<td>' + [regex]::Escape("~$($sep)snaps$($sep)before") + '</td>')
            $script:HostileHtml | Should -Match ('<td>After snapshot</td>\s*<td>' + [regex]::Escape("~$($sep)snaps$($sep)after") + '</td>')
        }

        It 'shows both snapshot folders as ~ in the HTML file too' {
            $sep = [System.IO.Path]::DirectorySeparatorChar
            $before = Join-Path $script:FakeHome 'snaps' 'before'
            $after = Join-Path $script:FakeHome 'snaps' 'after'
            $r = Compare-PostureCaSnapshot -Before $before -After $after -OutputPath (Join-Path $script:Root 'hostile-html') -Format Html -PassThru -WarningAction SilentlyContinue
            $page = Get-Content -Raw -LiteralPath $r.Files[0]
            $page | Should -Not -Match ([regex]::Escape($script:FakeHome))
            $page | Should -Match ('<th>Before snapshot</th><td>' + [regex]::Escape([System.Net.WebUtility]::HtmlEncode("~$($sep)snaps$($sep)before")) + '</td>')
            $page | Should -Match ('<th>After snapshot</th><td>' + [regex]::Escape([System.Net.WebUtility]::HtmlEncode("~$($sep)snaps$($sep)after")) + '</td>')
        }
    }

    Context 'exit behaviour' {
        It 'throws after writing the report with -FailOnRiskRelevantChange' {
            $dir = Join-Path $script:Root 'fail'
            { Compare-PostureCaSnapshot -Before $script:Fx.Before -After $script:Fx.After -OutputPath $dir -FailOnRiskRelevantChange -WarningAction SilentlyContinue } | Should -Throw '*9 risk-relevant Conditional Access change(s)*'
            Join-Path $dir 'ca-changes.md' | Should -Exist
            Join-Path $dir 'ca-changes.html' | Should -Exist
        }

        It 'gives a non-zero exit code to a pwsh -Command caller' {
            $module = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1'
            $dir = Join-Path $script:Root 'exit'
            $cmd = "Import-Module '$module'; Compare-PostureCaSnapshot -Before '$($script:Fx.Before)' -After '$($script:Fx.After)' -OutputPath '$dir' -FailOnRiskRelevantChange -WarningAction SilentlyContinue"
            $null = & pwsh -NoProfile -NonInteractive -Command $cmd 2>&1
            $LASTEXITCODE | Should -Be 1
        }

        It 'finds no difference when only the subscription list differs, or one snapshot has none' {
            # 01-subscribed-skus.json says which licences the tenant holds; it is not Conditional Access
            # configuration, so a licence bought or a snapshot taken before the file was added is no policy change.
            $before = Join-Path $script:Root 'skus-before'; $after = Join-Path $script:Root 'skus-after'
            Copy-Item -LiteralPath $script:Sample -Destination $before -Recurse
            Copy-Item -LiteralPath $script:Sample -Destination $after -Recurse
            Remove-Item -LiteralPath (Join-Path $before '01-subscribed-skus.json')
            '[{ "skuId": "id-other", "skuPartNumber": "SPE_E3", "capabilityStatus": "Enabled", "servicePlans": [] }]' | Set-Content -LiteralPath (Join-Path $after '01-subscribed-skus.json')
            $dir = Join-Path $script:Root 'skus-out'
            $r = Compare-PostureCaSnapshot -Before $before -After $after -OutputPath $dir -FailOnRiskRelevantChange -PassThru
            $r.RiskRelevantCount | Should -Be 0
            foreach ($k in 'added', 'removed', 'renamed', 'stateChanged', 'modified', 'scope') { $r.Counts[$k] | Should -Be 0 -Because $k }
            Get-Content -Raw -LiteralPath (Join-Path $dir 'ca-changes.md') | Should -Match 'No differences between the two snapshots\.'
        }

        It 'does not throw when nothing is risk-relevant' {
            $dir = Join-Path $script:Root 'same'
            $r = Compare-PostureCaSnapshot -Before $script:Fx.Before -After $script:Fx.Before -OutputPath $dir -FailOnRiskRelevantChange -PassThru
            $r.HasRiskRelevantChanges | Should -BeFalse
            $r.RiskRelevantCount | Should -Be 0
            Get-Content -Raw -LiteralPath (Join-Path $dir 'ca-changes.md') | Should -Match 'No differences between the two snapshots\.'
        }
    }

    Context 'options' {
        It 'honours -BreakGlass and -Brand and records them in the appendix' {
            $dir = Join-Path $script:Root 'opts'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $brand = Join-Path $dir 'brand.json'
            @{ preparedBy = @{ name = 'Example MSP' }; client = @{ name = 'Contoso Ltd' }; footer = 'Prepared by Example MSP' } | ConvertTo-Json | Set-Content -LiteralPath $brand
            $r = Compare-PostureCaSnapshot -Before $script:Fx.Before -After $script:Fx.After -OutputPath $dir -Brand $brand -BreakGlass 'nobody@contoso.example' -Format Markdown -PassThru -WarningAction SilentlyContinue
            $r.RiskRelevantCount | Should -Be 8
            $md = Get-Content -Raw -LiteralPath $r.Files[0]
            $md | Should -Match '^# Conditional Access changes: Contoso Ltd'
            $md | Should -Match 'Prepared by Example MSP for Contoso Ltd\.'
            $md | Should -Match '\| Break-glass accounts \| nobody@contoso\.example \|'
            $r.Files.Count | Should -Be 1
        }

        It 'warns when the tenants differ' {
            $dir = Join-Path $script:Root 'tenants'
            $other = Join-Path $script:Root 'other-tenant'
            Copy-Item -Path $script:Fx.Before -Destination $other -Recurse
            $metaPath = Join-Path $other 'metadata.json'
            (Get-Content -Raw -LiteralPath $metaPath).Replace('00000000-aaaa-bbbb-cccc-000000000000', '99999999-aaaa-bbbb-cccc-000000000000') | Set-Content -LiteralPath $metaPath
            Compare-PostureCaSnapshot -Before $script:Fx.Before -After $other -OutputPath $dir -WarningVariable w -WarningAction SilentlyContinue | Out-Null
            @($w | Where-Object { $_ -like '*different tenants*' }).Count | Should -Be 1
        }

        It 'rejects a folder that is not a snapshot' {
            { Compare-PostureCaSnapshot -Before $script:Fx.Before -After $script:Root } | Should -Throw '*Not a CA snapshot folder*'
        }
    }
}
