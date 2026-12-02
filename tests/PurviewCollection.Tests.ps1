# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-purview-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $env:TKP_PV_FIXTURE = (Join-Path $PSScriptRoot 'Fixtures' 'PurviewFixture.ps1')

    Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Group.Read.All') } }
    Mock -ModuleName TenantKeep.Posture Start-Transcript { }
    Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
    Mock -ModuleName TenantKeep.Posture Test-PosturePurviewSession { $env:TKP_PV_CONNECTED -eq '1' }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureExoCommand { . $env:TKP_PV_FIXTURE; @(Get-PurviewFixtureObject -Name $Name) }
}

AfterAll {
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
    Remove-Item Env:TKP_PV_FIXTURE, Env:TKP_PV_CONNECTED -ErrorAction SilentlyContinue
}

Describe 'Invoke-PostureCollection -Collector Purview' {
    Context 'connected' {
        BeforeAll {
            $env:TKP_PV_CONNECTED = '1'
            $script:Folder = Join-Path $script:Root 'run1'
            $script:Result = Invoke-PostureCollection -Collector Purview -SkipCaSnapshot -OutputFolder $script:Folder -PassThru -WarningAction SilentlyContinue
            $script:Read = { param([string] $n) Get-Content -Raw (Join-Path $script:Folder "$n.json") | ConvertFrom-Json -AsHashtable }
            '{ "UnifiedAuditLogIngestionEnabled": true }' | Set-Content -LiteralPath (Join-Path $script:Folder 'exo-01-audit-config.json')
            '{ "Total": 10, "Labeled": 0 }' | Set-Content -LiteralPath (Join-Path $script:Folder 'spo-sites-summary.json')
        }

        It 'writes the A.2 pv-* files' {
            foreach ($n in 'pv-01-sensitivity-labels', 'pv-01-label-policies', 'pv-01-autolabel-policies', 'pv-02-dlp-policies', 'pv-02-dlp-rules', 'pv-03-retention-policies', 'pv-03-retention-rules', 'pv-03-retention-labels', 'pv-04-insider-risk-policies', 'pv-05-audit-retention-policies', 'pv-06-ediscovery-cases', 'pv-07-alert-policies', 'pv-08-role-groups') {
                Join-Path $script:Folder "$n.json" | Should -Exist
            }
            Join-Path $script:Folder 'pv-02-dlp-policies.csv' | Should -Exist
            $script:Result.Collectors | Should -Be @('Purview')
            $script:Result.Errors.Count | Should -Be 0
            @(& $script:Read 'pv-01-label-policies')[0].ExchangeLocation | Should -Be @('All')
            @(& $script:Read 'pv-01-label-policies')[0].Settings | Should -Contain '[attachmentaction, Automatic]' -Because 'a label policy''s settings are where PV-009 finds its answer'
            @(& $script:Read 'pv-07-alert-policies')[0].NotifyUser | Should -Be @('TenantAdmins') -Because 'PV-013 reads who an alert is sent to'
            $rule = @(& $script:Read 'pv-02-dlp-rules')[0]
            @($rule.SensitiveInformationTypes | ForEach-Object { "$($_.Name)|$($_.Id)" }) | Should -Be @('Credit Card Number|50842eb7-edc8-4019-85dd-5a5c1f2bb085') -Because 'PV-014 reads which sensitive information types a rule looks for, from the same response'
            $rule.IsAdvancedRule | Should -BeFalse
            $rule.UsesInsiderRiskLevel | Should -BeFalse -Because 'the rule''s own condition came back empty, and it is not an advanced rule'
            @(& $script:Read 'pv-04-insider-risk-policies')[0].OptInDrpForDlp | Should -BeFalse -Because 'PV-025 reads whether a policy feeds Adaptive Protection'
            $review = @(& $script:Read 'pv-04-communication-compliance')[0]
            $review.Guid | Should -Be '5d5d0000-0000-4000-8000-000000000001'
            $review.HasReviewMailbox | Should -BeTrue
            $review.Contains('ReviewMailbox') | Should -BeFalse -Because 'PV-026 needs whether there is one, not its address'
            $reviewRule = @(& $script:Read 'pv-04-communication-compliance-rules')[0]
            $reviewRule.Policy | Should -Be '5d5d0000-0000-4000-8000-000000000001'
            $reviewRule.ReadsCopilot | Should -BeTrue
            $reviewRule.Contains('RuleXml') | Should -BeFalse -Because 'the rule''s conditions are not needed, only whether it reads Copilot'
            $rule.Contains('ContentContainsSensitiveInformation') | Should -BeFalse -Because 'the types are saved by name and id, not as the list of dictionaries the cmdlet returns'
        }

        It 'writes the DLP rules table with the sensitive information types as text a person can read' {
            $csvRow = @(Import-Csv -LiteralPath (Join-Path $script:Folder 'pv-02-dlp-rules.csv'))[0]
            $csvRow.Name | Should -Be 'Block CC external'
            $csvRow.SensitiveInformationTypes | Should -Be 'Credit Card Number (50842eb7-edc8-4019-85dd-5a5c1f2bb085)' -Because 'the CSV is for people to open; a type name of a .NET class tells them nothing'
            $csvRow.NotifyUser | Should -Be 'SiteAdmin; LastModifier' -Because 'a list with two values is its values, not System.Object[]'
            @(& $script:Read 'pv-02-dlp-rules')[0].NotifyUser | Should -Be @('SiteAdmin', 'LastModifier') -Because 'the JSON keeps the list'
            $policy = @(Import-Csv -LiteralPath (Join-Path $script:Folder 'pv-02-dlp-policies.csv'))[0]
            $policy.ExchangeLocation | Should -Be 'All'
            (Get-Content -Raw -LiteralPath (Join-Path $script:Folder 'pv-02-dlp-policies.csv')) | Should -Not -Match 'System\.Object\[\]'
            $csvRow.BlockAccess | Should -Be 'True'
            # The JSON beside it keeps the list of name and id that PV-014 reads.
            @(& $script:Read 'pv-02-dlp-rules')[0].SensitiveInformationTypes[0].Id | Should -Be '50842eb7-edc8-4019-85dd-5a5c1f2bb085'
        }

        It 'feeds the purview checks' {
            $profilePath = Join-Path $script:Root 'profile.json'
            '{ "version": 1, "licenses": ["E5"] }' | Set-Content -LiteralPath $profilePath
            $run = Invoke-PostureChecks -Evidence $script:Folder -Domain purview -ProfilePath $profilePath -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by['PV-001'].status | Should -Be 'pass' -Because $by['PV-001'].reason
            $by['PV-002'].status | Should -Be 'pass'
            $by['PV-003'].status | Should -Be 'fail' -Because 'the auto-labeling policy is in simulation'
            $by['PV-004'].status | Should -Be 'fail' -Because 'container labels exist but no site is labeled'
            $by['PV-005'].status | Should -Be 'fail'
            @($by['PV-005'].affected | ForEach-Object { $_.name }) | Should -Be @('Teams', 'EndpointDevices') -Because 'the Teams policy is in test mode and E5 expects Endpoint DLP'
            $by['PV-006'].status | Should -Be 'fail' -Because 'retention covers Exchange only'
            $by['PV-007'].status | Should -Be 'fail'
            $by['PV-008'].status | Should -Be 'fail' -Because 'six distinct members across the two admin groups'
            $by['PV-008'].affectedCount | Should -Be 6
            $by['PV-009'].status | Should -Be 'pass' -Because 'the label policy gives an email the label of its attachment'
            $by['PV-014'].status | Should -Be 'fail' -Because 'the one blocking rule looks for credit card numbers, not ITINs or Social Security numbers'
            @($by['PV-014'].affected | ForEach-Object { $_.name }) | Should -Be @('U.S. Individual Taxpayer Identification Number (ITIN)', 'U.S. Social Security Number (SSN)')
            $by['PV-015'].status | Should -Be 'pass' -Because 'the policy for everyone publishes two labels'
            $by['PV-016'].status | Should -Be 'pass' -Because 'the policy makes a label mandatory'
            $by['PV-017'].status | Should -Be 'fail' -Because 'the policy sets no default label'
            $by['PV-018'].status | Should -Be 'fail' -Because 'the policy does not ask why a label is lowered'
            $by['PV-019'].status | Should -Be 'notEvaluated' -Because 'the SharePoint settings were not collected here'
            $by['PV-024'].status | Should -Be 'fail' -Because 'no rule looks at the insider risk level'
            $by['PV-025'].status | Should -Be 'fail' -Because 'the one policy is off'
            $by['PV-026'].status | Should -Be 'pass' -Because "a policy that is on reads Copilot and has a reviewer ($($by['PV-026'].reason))"
            $by['PV-027'].status | Should -Be 'fail' -Because 'no policy works in the browser'
        }

        It 'does not fail audit retention it could not read' {
            $partial = Join-Path $script:Root 'run-partial'
            Copy-Item -LiteralPath $script:Folder -Destination $partial -Recurse
            Remove-Item -LiteralPath (Join-Path $partial 'pv-05-audit-retention-policies.json')
            $run = Invoke-PostureChecks -Evidence $partial -Domain purview -ProfilePath (Join-Path $script:Root 'profile.json') -PassThru
            $pv1 = $run.results | Where-Object id -EQ 'PV-001'
            $pv1.status | Should -Be 'notEvaluated' -Because 'on E5 an unread list is not proof of no policies'
            $pv1.reason | Should -Match 'pv-05-audit-retention-policies'
        }
    }

    Context 'not connected' {
        It 'refuses when Purview was asked for by name' {
            $env:TKP_PV_CONNECTED = '0'
            { Invoke-PostureCollection -Collector Purview -SkipCaSnapshot -OutputFolder (Join-Path $script:Root 'run2') } | Should -Throw '*Connect-IPPSSession*'
        }
    }
}

Describe 'PV-009: an email takes the sensitivity label of its attachment' {
    BeforeAll {
        $script:Judge = {
            param([object[]] $Policies)
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            ConvertTo-Json -InputObject @(@{ DisplayName = 'General'; Name = 'l1'; Guid = 'g1'; Priority = 0; ContentType = 'File, Email'; ParentId = $null; Disabled = $false; EncryptionEnabled = $false; SiteAndGroupProtectionEnabled = $false; Settings = @() }) -Depth 5 | Set-Content (Join-Path $dir 'pv-01-sensitivity-labels.json')
            # A collection saves every property it selects, empty when the tenant has none; Settings is the one a case may leave out.
            $saved = @($Policies | ForEach-Object { $row = [ordered]@{ Name = $_.Name; Enabled = $_.Enabled; Mode = 'Enforce'; Labels = @('l1'); ExchangeLocation = @('All'); ModernGroupLocation = @() }; if ($_.ContainsKey('Settings')) { $row['Settings'] = $_.Settings }; $row })
            ConvertTo-Json -InputObject $saved -Depth 5 | Set-Content (Join-Path $dir 'pv-01-label-policies.json')
            '{ "version": 1, "licenses": ["E5"] }' | Set-Content (Join-Path $dir 'profile.json')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $run = Invoke-PostureChecks -Evidence $dir -Domain purview -ProfilePath (Join-Path $dir 'profile.json') -PassThru
            @($run.results | Where-Object id -EQ 'PV-009')[0]
        }
    }

    It 'passes when a label policy applies the attachment''s label, automatically or as a recommendation' {
        (& $script:Judge @(@{ Name = 'Everyone'; Enabled = $true; ExchangeLocation = @('All'); Settings = @('[mandatory, true]', '[AttachmentAction, Recommended]') })).status | Should -Be 'pass'
        (& $script:Judge @(@{ Name = 'Pilot'; Enabled = $true; Settings = @() }, @{ Name = 'Everyone'; Enabled = $true; Settings = @('[attachmentaction, automatic]') })).status | Should -Be 'pass' -Because 'one policy with it is what Microsoft''s own assessment asks for'
    }

    It 'fails and names the policies when none does' {
        $r = & $script:Judge @(@{ Name = 'Everyone'; Enabled = $true; ExchangeLocation = @('All'); Settings = @('[mandatory, true]') }, @{ Name = 'Off'; Enabled = $false; Settings = @('[attachmentaction, Automatic]') })
        $r.status | Should -Be 'fail' -Because 'the only policy with the setting is disabled'
        @($r.affected.name) | Should -Be @('Everyone')
        (& $script:Judge @(@{ Name = 'Everyone'; Enabled = $true; Settings = $null })).status | Should -Be 'fail' -Because 'settings saved as empty are an answer: the policy has no such setting'
    }

    It 'has no answer for evidence collected before label policy settings were saved' {
        $r = & $script:Judge @(@{ Name = 'Everyone'; Enabled = $true; ExchangeLocation = @('All') })
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'collected before label policy settings were saved'
    }
}


Describe 'The label policy settings and container labels Microsoft''s Zero Trust Assessment asks for' {
    # PV-004 (35012), PV-015 (35015), PV-016 (35016), PV-017 (35017), PV-018 (35018) and PV-019 (35005), judged from
    # what a collection already saves.
    BeforeAll {
        $script:Pv = {
            param([object[]] $Policies, [object[]] $Labels, $Spo = @{ EnableAIPIntegration = $true; EnableSensitivityLabelforPDF = $true; DisableDocumentLibraryDefaultLabeling = $false }, $Irm = @{ AzureRMSLicensingEnabled = $true; InternalLicensingEnabled = $true }, $Auto)
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            if (-not $Labels) { $Labels = @(@{ DisplayName = 'General'; Name = 'l1'; Guid = 'g1'; Priority = 0; ContentType = 'File, Email, Site, UnifiedGroup'; ParentId = $null; Disabled = $false; EncryptionEnabled = $false; SiteAndGroupProtectionEnabled = $true; Settings = @() }) }
            ConvertTo-Json -InputObject @($Labels) -Depth 5 | Set-Content (Join-Path $dir 'pv-01-sensitivity-labels.json')
            $saved = @($Policies | ForEach-Object {
                    $row = [ordered]@{ Name = $_.Name; Enabled = $_.Enabled; Mode = 'Enforce'; Labels = $(if ($_.ContainsKey('Labels')) { $_.Labels } else { @('l1') }); ExchangeLocation = $(if ($_.ContainsKey('ExchangeLocation')) { $_.ExchangeLocation } else { @('All') }); ModernGroupLocation = @() }
                    if ($_.ContainsKey('Settings')) { $row['Settings'] = $_.Settings }
                    if ($_.ContainsKey('Drop')) { foreach ($d in $_.Drop) { $row.Remove($d) } }
                    $row
                })
            ConvertTo-Json -InputObject $saved -Depth 5 | Set-Content (Join-Path $dir 'pv-01-label-policies.json')
            if ($null -ne $Irm) { ConvertTo-Json -InputObject $Irm | Set-Content (Join-Path $dir 'exo-15-irm-configuration.json') }
            if ($null -ne $Auto) { ConvertTo-Json -InputObject @($Auto) -Depth 5 | Set-Content (Join-Path $dir 'pv-01-autolabel-policies.json') }
            if ($null -ne $Spo) { ConvertTo-Json -InputObject $Spo | Set-Content (Join-Path $dir 'spo-tenant-settings.json') }
            '{ "Total": 10, "Labeled": 3 }' | Set-Content (Join-Path $dir 'spo-sites-summary.json')
            '{ "version": 1, "licenses": ["E5"] }' | Set-Content (Join-Path $dir 'profile.json')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $run = Invoke-PostureChecks -Evidence $dir -Domain purview -ProfilePath (Join-Path $dir 'profile.json') -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by
        }
        $script:Everyone = @{ Name = 'Everyone'; Enabled = $true; Settings = @('[mandatory, true]', '[defaultlabelid, b7a3c0de-0000-4000-8000-000000000001]', '[requiredowngradejustification, true]') }
    }

    It 'passes a tenant with a policy that asks for a label, sets a default and asks why a label is lowered' {
        $by = & $script:Pv @($script:Everyone)
        foreach ($id in 'PV-004', 'PV-015', 'PV-016', 'PV-017', 'PV-018', 'PV-019') { $by[$id].status | Should -Be 'pass' -Because "$id $($by[$id].reason)" }
    }

    It 'PV-004 counts a container label only when it applies to both sites and Microsoft 365 groups (35012)' {
        $siteOnly = @{ DisplayName = 'Sites'; Name = 'l1'; Guid = 'g1'; Priority = 0; ContentType = 'File, Email, Site'; ParentId = $null; Disabled = $false; EncryptionEnabled = $false; SiteAndGroupProtectionEnabled = $true; Settings = @('[siteandgroupprotectionenabled, true]') }
        (& $script:Pv @($script:Everyone) @($siteOnly))['PV-004'].status | Should -Be 'fail' -Because 'Microsoft''s test asks for Site and UnifiedGroup in the label''s scope, whatever its protection settings say'
        $noType = $siteOnly.Clone(); $noType.Remove('ContentType')
        (& $script:Pv @($script:Everyone) @($noType))['PV-004'].status | Should -Be 'notEvaluated' -Because 'a label that does not say its scope has no answer'
    }

    It 'PV-015 fails more than 25 labels published to everyone, each counted once (35015)' {
        $many = @(1..26 | ForEach-Object { "label$_" })
        $r = (& $script:Pv @($script:Everyone + @{ Labels = $many }))['PV-015']
        $r.status | Should -Be 'fail'
        (& $script:Pv @(($script:Everyone + @{ Labels = $many[0..12] }), @{ Name = 'Second'; Enabled = $true; Settings = @(); Labels = $many[0..24] }))['PV-015'].status | Should -Be 'pass' -Because 'a label in two policies for everyone is one label'
        (& $script:Pv @(($script:Everyone + @{ Labels = $many[0..12] }), @{ Name = 'Pilot'; Enabled = $true; Settings = @(); Labels = $many; ExchangeLocation = @('pilot@contoso.example') }))['PV-015'].status | Should -Be 'pass' -Because 'a policy for named people is not published to everyone'
        (& $script:Pv @(($script:Everyone + @{ Labels = $many[0..12] }), @{ Name = 'Off'; Enabled = $false; Settings = @(); Labels = $many }))['PV-015'].status | Should -Be 'pass' -Because 'a policy that is off publishes nothing'
        (& $script:Pv @(($script:Everyone + @{ Labels = $many[0..2] }), @{ Name = 'Unknown'; Enabled = $true; Settings = @(); Labels = $many; ExchangeLocation = @('x@contoso.example'); Drop = @('ModernGroupLocation') }))['PV-015'].status | Should -Be 'notEvaluated' -Because 'a policy that does not say where it is published could be for everyone'
        (& $script:Pv @(($script:Everyone + @{ Labels = $many }), @{ Name = 'Unknown'; Enabled = $true; Settings = @(); Labels = $many; ExchangeLocation = @('x@contoso.example'); Drop = @('ModernGroupLocation') }))['PV-015'].status | Should -Be 'fail' -Because 'the policies known to be for everyone are already over the limit'
    }

    It 'PV-015 counts two label names that differ only by case as two labels, as Microsoft''s test does (35015)' {
        # 25 distinct names, then 'LABEL1' beside 'label1': Select-Object -Unique in the test is case-sensitive.
        $cased = @(@(1..25 | ForEach-Object { "label$_" }) + 'LABEL1')
        $r = (& $script:Pv @($script:Everyone + @{ Labels = $cased }))['PV-015']
        $r.status | Should -Be 'fail' -Because "26 names that differ by case are 26 labels to Microsoft's test ($($r.reason))"
    }

    It 'PV-016 asks for mandatory labeling in an enabled policy, and Outlook''s exemption takes email out (35016)' {
        (& $script:Pv @(@{ Name = 'Everyone'; Enabled = $true; Settings = @('[mandatory, false]') }))['PV-016'].status | Should -Be 'fail'
        (& $script:Pv @(@{ Name = 'Everyone'; Enabled = $true; Settings = @('[mandatory, true]', '[disablemandatoryinoutlook, true]') }))['PV-016'].status | Should -Be 'fail' -Because 'mandatory for email that Outlook is told to skip is not mandatory'
        (& $script:Pv @(@{ Name = 'Everyone'; Enabled = $true; Settings = @('[SiteAndGroupMandatory, True]') }))['PV-016'].status | Should -Be 'pass'
        (& $script:Pv @(@{ Name = 'Everyone'; Enabled = $true; Settings = @('[powerbimandatory, true]') }))['PV-016'].status | Should -Be 'pass'
        (& $script:Pv @(@{ Name = 'Off'; Enabled = $false; Settings = @('[mandatory, true]') }, @{ Name = 'On'; Enabled = $true; Settings = @() }))['PV-016'].status | Should -Be 'fail' -Because 'only enabled policies count'
        (& $script:Pv @(@{ Name = 'Everyone'; Enabled = $true }))['PV-016'].status | Should -Be 'notEvaluated' -Because 'a collection that did not save the settings has no answer'
    }

    It 'PV-017 asks for a default label given by its id (35017)' {
        (& $script:Pv @(@{ Name = 'Everyone'; Enabled = $true; Settings = @('[defaultlabelid, None]') }))['PV-017'].status | Should -Be 'fail' -Because 'None is no label'
        (& $script:Pv @(@{ Name = 'Everyone'; Enabled = $true; Settings = @('[outlookdefaultlabel, b7a3c0de-0000-4000-8000-000000000001]') }))['PV-017'].status | Should -Be 'pass'
        (& $script:Pv @(@{ Name = 'Everyone'; Enabled = $true; Settings = @('[siteandgroupdefaultlabelid, b7a3c0de-0000-4000-8000-000000000001]') }))['PV-017'].status | Should -Be 'pass'
        (& $script:Pv @(@{ Name = 'Everyone'; Enabled = $true; Settings = @() }))['PV-017'].status | Should -Be 'fail'
        (& $script:Pv @(@{ Name = 'Everyone'; Enabled = $true }))['PV-017'].status | Should -Be 'notEvaluated'
    }

    It 'PV-018 asks for a justification to lower a label (35018)' {
        (& $script:Pv @(@{ Name = 'Everyone'; Enabled = $true; Settings = @('[requiredowngradejustification, false]') }))['PV-018'].status | Should -Be 'fail'
        (& $script:Pv @(@{ Name = 'Pilot'; Enabled = $true; Settings = @(); ExchangeLocation = @('pilot@contoso.example') }, @{ Name = 'Everyone'; Enabled = $true; Settings = @('[RequireDowngradeJustification, True]') }))['PV-018'].status | Should -Be 'pass'
        (& $script:Pv @(@{ Name = 'Everyone'; Enabled = $true }))['PV-018'].status | Should -Be 'notEvaluated'
    }

    It 'PV-019 asks for sensitivity labels turned on for SharePoint and OneDrive files (35005)' {
        (& $script:Pv @($script:Everyone) -Spo @{ EnableAIPIntegration = $false })['PV-019'].status | Should -Be 'fail'
        (& $script:Pv @($script:Everyone) -Spo @{ SharingCapability = 'Disabled' })['PV-019'].status | Should -Be 'notEvaluated' -Because 'settings that do not carry the switch have no answer'
        $r = (& $script:Pv @($script:Everyone) -Spo $null)['PV-019']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'spo-tenant-settings'
    }

    It 'PV-003 asks for an auto-labeling policy in enforcement on SharePoint or OneDrive (35019, 35020, 35021)' {
        $p = { param([hashtable] $Set = @{}) $row = @{ Name = 'Cards'; Enabled = $true; Mode = 'Enable'; Workload = 'Exchange, SharePoint, OneDriveForBusiness' }; foreach ($k in @($Set.get_Keys())) { if ($null -eq $Set[$k]) { $row.Remove($k) } else { $row[$k] = $Set[$k] } }; $row }
        $status = { param($Policies) $x = (& $script:Pv @($script:Everyone) -Auto $Policies)['PV-003']; "$($x.status)" }
        & $status @(& $p) | Should -Be 'pass'
        & $status @(& $p @{ Workload = 'OneDriveForBusiness' }) | Should -Be 'pass'
        & $status @(& $p @{ Workload = @('Exchange', 'SharePoint') }) | Should -Be 'pass' -Because 'a workload saved as a list reads the same'
        & $status @(& $p @{ Workload = 'Exchange' }) | Should -Be 'fail' -Because 'a policy for mail alone labels no file'
        & $status @(& $p @{ Mode = 'TestWithNotifications' }) | Should -Be 'fail'
        & $status @(& $p @{ Enabled = $false }) | Should -Be 'fail'
        & $status @((& $p @{ Workload = 'Exchange' }), (& $p @{ Workload = 'SharePoint'; Mode = 'TestWithoutNotifications' })) | Should -Be 'fail' -Because 'the one in enforcement and the one on files must be the same policy'
        foreach ($k in 'Workload', 'Mode', 'Enabled') { & $status @(& $p @{ $k = $null }) | Should -Be 'notEvaluated' -Because "a policy that does not say its $k has no answer" }
    }

    It 'PV-021 asks for Azure Rights Management and internal licensing (35024, 35025)' {
        $status = { param($Irm) $x = (& $script:Pv @($script:Everyone) -Irm $Irm)['PV-021']; "$($x.status)" }
        & $status @{ AzureRMSLicensingEnabled = $true; InternalLicensingEnabled = $true } | Should -Be 'pass'
        & $status @{ AzureRMSLicensingEnabled = $false; InternalLicensingEnabled = $true } | Should -Be 'fail'
        & $status @{ AzureRMSLicensingEnabled = $true; InternalLicensingEnabled = $false } | Should -Be 'fail'
        & $status @{ InternalLicensingEnabled = $false } | Should -Be 'fail' -Because 'one known to be off is a finding whatever the other says'
        & $status @{ AzureRMSLicensingEnabled = $true } | Should -Be 'notEvaluated'
        & $status @{ InternalLicensingEnabled = $true } | Should -Be 'notEvaluated'
        (& $script:Pv @($script:Everyone) -Irm $null)['PV-021'].reason | Should -Match 'exo-15-irm-configuration'
    }

    It 'PV-022 asks for labels on PDF files (35006), and PV-023 for the library default labels left available (35008)' {
        $run = { param($Spo) & $script:Pv @($script:Everyone) -Spo $Spo }
        $good = & $run @{ EnableAIPIntegration = $true; EnableSensitivityLabelforPDF = $true; DisableDocumentLibraryDefaultLabeling = $false }
        foreach ($id in 'PV-022', 'PV-023') { $good[$id].status | Should -Be 'pass' -Because $good[$id].reason }
        $bad = & $run @{ EnableAIPIntegration = $true; EnableSensitivityLabelforPDF = $false; DisableDocumentLibraryDefaultLabeling = $true }
        foreach ($id in 'PV-022', 'PV-023') { $bad[$id].status | Should -Be 'fail' -Because $id }
        $old = & $run @{ EnableAIPIntegration = $true }
        foreach ($id in 'PV-022', 'PV-023') { $old[$id].status | Should -Be 'notEvaluated'; $old[$id].reason | Should -Match 'Collect SharePoint again' }
        $none = & $run $null
        foreach ($id in 'PV-022', 'PV-023') { $none[$id].status | Should -Be 'notEvaluated'; $none[$id].reason | Should -Match 'spo-tenant-settings' }
    }
}

Describe 'Insider risk, Copilot review and browser DLP (PV-024 to PV-027)' {
    # PV-025 (35038), PV-026 (35039) and PV-027 (35041) as Microsoft's Zero Trust Assessment 3.1.0 reads them. PV-024 is
    # beside 35032, which reads AdvancedRule alone and so fails a rule made with -SharedByIRMUserRisk; it is not filed there.
    BeforeAll {
        $script:Guid = '5d5d0000-0000-4000-8000-000000000001'
        # A file is left out where its value is $null; -Drop takes a property out of every row of the file it names.
        $script:Run4 = {
            param($Irm = @(), $Review = @(), $ReviewRules = @(), $Dlp = @(), $Rules = @(), [string[]] $Licenses = @('E5'))
            $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            $files = @{ 'pv-04-insider-risk-policies' = $Irm; 'pv-04-communication-compliance' = $Review; 'pv-04-communication-compliance-rules' = $ReviewRules; 'pv-02-dlp-policies' = $Dlp; 'pv-02-dlp-rules' = $Rules }
            foreach ($n in @($files.get_Keys())) { if ($null -ne $files[$n]) { ConvertTo-Json -InputObject @($files[$n]) -Depth 8 | Set-Content (Join-Path $dir "$n.json") } }
            '[]' | Set-Content (Join-Path $dir 'pv-05-audit-retention-policies.json')
            ConvertTo-Json -InputObject @{ version = 1; licenses = $Licenses } | Set-Content (Join-Path $dir 'profile.json')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $run = Invoke-PostureChecks -Evidence $dir -Domain purview -ProfilePath (Join-Path $dir 'profile.json') -OutputPath (Join-Path $dir 'out') -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by
        }
        # A row with some of its properties set, and those given as '-' taken out.
        $script:With = { param([hashtable] $Row, [hashtable] $Set = @{}) $x = $Row.Clone(); foreach ($k in @($Set.get_Keys())) { if ([string]$Set[$k] -eq '-') { $x.Remove($k) } else { $x[$k] = $Set[$k] } }; $x }
        $script:IrmRow = @{ Name = 'Data leaks'; Enabled = $true; OptInDrpForDlp = $true; InsiderRiskScenario = 'LeakOfInformation' }
        $script:ReviewRow = @{ Name = 'Copilot'; Enabled = $true; Guid = $script:Guid; HasReviewMailbox = $true }
        $script:ReviewRuleRow = @{ Name = 'Copilot rule'; Policy = $script:Guid; ReadsCopilot = $true }
        $script:DlpRow = @{ Name = 'Browser'; Enabled = $true; Mode = 'Enable'; Workload = 'Applications'; EnforcementPlanes = @('Browser') }
        $script:RuleRow = @{ Name = 'Block'; ParentPolicyName = 'Browser'; Disabled = $false; UsesInsiderRiskLevel = $true; BlockAccess = $true }
        $script:Is = { param([string] $Id, [hashtable] $With) [string](& $script:Run4 @With)[$Id].status }
    }

    It 'PV-025 asks for an insider risk policy that is on and feeds Adaptive Protection (35038)' {
        $s = { param($Rows, [string[]] $Licenses = @('E5')) & $script:Is 'PV-025' @{ Irm = $Rows; Licenses = $Licenses } }
        & $s @($script:IrmRow) | Should -Be 'pass'
        & $s @((& $script:With $script:IrmRow @{ Enabled = $false })) | Should -Be 'fail'
        & $s @((& $script:With $script:IrmRow @{ OptInDrpForDlp = $false })) | Should -Be 'fail'
        & $s @((& $script:With $script:IrmRow @{ Enabled = $false }), (& $script:With $script:IrmRow @{ OptInDrpForDlp = $false })) | Should -Be 'fail' -Because 'it must be one policy that is both'
        & $s @() | Should -Be 'fail' -Because 'Microsoft''s test fails a tenant with no policy'
        & $s @((& $script:With $script:IrmRow @{ OptInDrpForDlp = '-' })) | Should -Be 'notEvaluated'
        & $s @((& $script:With $script:IrmRow @{ Enabled = '-' })) | Should -Be 'notEvaluated'
        & $s @((& $script:With $script:IrmRow @{ Enabled = $false; OptInDrpForDlp = '-' })) | Should -Be 'fail' -Because 'a policy that is off feeds nothing, whatever it says'
        & $s $null | Should -Be 'notEvaluated'
        & $s @() @('E3') | Should -Be 'notApplicable' -Because 'Insider Risk Management is not in E3 (not applicable since 2026-12-01: the tenant does not hold the licence)'
        & $s @() @('InsiderRisk') | Should -Be 'fail'
    }

    It 'PV-024 asks for a rule on the insider risk level in a DLP policy that is on and enforced' {
        $s = { param($Policy, $Rules) & $script:Is 'PV-024' @{ Dlp = $Policy; Rules = $Rules } }
        & $s @($script:DlpRow) @($script:RuleRow) | Should -Be 'pass'
        & $s @((& $script:With $script:DlpRow @{ Mode = 'TestWithNotifications' })) @($script:RuleRow) | Should -Be 'fail' -Because 'quick setup leaves the policy in simulation'
        & $s @((& $script:With $script:DlpRow @{ Enabled = $false })) @($script:RuleRow) | Should -Be 'fail'
        & $s @($script:DlpRow) @((& $script:With $script:RuleRow @{ Disabled = $true })) | Should -Be 'fail'
        & $s @($script:DlpRow) @((& $script:With $script:RuleRow @{ ParentPolicyName = 'Other' })) | Should -Be 'fail'
        & $s @($script:DlpRow) @((& $script:With $script:RuleRow @{ UsesInsiderRiskLevel = $false })) | Should -Be 'fail'
        & $s @() @() | Should -Be 'fail'
        & $s @($script:DlpRow) @((& $script:With $script:RuleRow @{ UsesInsiderRiskLevel = '-' })) | Should -Be 'notEvaluated'
        & $s @($script:DlpRow) @((& $script:With $script:RuleRow @{ UsesInsiderRiskLevel = '-' }), $script:RuleRow) | Should -Be 'pass' -Because 'one that says so is enough'
        foreach ($k in 'ParentPolicyName', 'Disabled') { & $s @($script:DlpRow) @((& $script:With $script:RuleRow @{ $k = '-' })) | Should -Be 'notEvaluated' -Because $k }
        foreach ($k in 'Name', 'Enabled', 'Mode') { & $s @((& $script:With $script:DlpRow @{ $k = '-' })) @($script:RuleRow) | Should -Be 'notEvaluated' -Because $k }
        & $s $null @() | Should -Be 'notEvaluated'
        & $s @() $null | Should -Be 'notEvaluated'
    }

    It 'PV-027 asks for a browser DLP policy that is on, enforced and has a rule that is on (35041)' {
        $s = { param($Policy, $Rules) & $script:Is 'PV-027' @{ Dlp = $Policy; Rules = $Rules } }
        & $s @($script:DlpRow) @($script:RuleRow) | Should -Be 'pass'
        & $s @((& $script:With $script:DlpRow @{ EnforcementPlanes = 'Entra, Browser' })) @($script:RuleRow) | Should -Be 'pass' -Because 'a list saved as text reads the same'
        & $s @((& $script:With $script:DlpRow @{ EnforcementPlanes = @('CopilotExperiences') })) @($script:RuleRow) | Should -Be 'fail'
        & $s @((& $script:With $script:DlpRow @{ EnforcementPlanes = @() })) @($script:RuleRow) | Should -Be 'fail'
        & $s @((& $script:With $script:DlpRow @{ EnforcementPlanes = $null })) @($script:RuleRow) | Should -Be 'fail' -Because 'returned empty is an answer'
        & $s @((& $script:With $script:DlpRow @{ Enabled = $false })) @($script:RuleRow) | Should -Be 'fail'
        & $s @((& $script:With $script:DlpRow @{ Mode = 'TestWithoutNotifications' })) @($script:RuleRow) | Should -Be 'fail'
        & $s @($script:DlpRow) @() | Should -Be 'fail' -Because 'Microsoft''s test fails a policy with no rule'
        & $s @($script:DlpRow) @((& $script:With $script:RuleRow @{ Disabled = $true })) | Should -Be 'fail'
        & $s @($script:DlpRow) @((& $script:With $script:RuleRow @{ ParentPolicyName = 'Other' })) | Should -Be 'fail'
        & $s @() @() | Should -Be 'fail'
        foreach ($k in 'Name', 'Enabled', 'Mode', 'EnforcementPlanes') { & $s @((& $script:With $script:DlpRow @{ $k = '-' })) @($script:RuleRow) | Should -Be 'notEvaluated' -Because $k }
        foreach ($k in 'ParentPolicyName', 'Disabled') { & $s @($script:DlpRow) @((& $script:With $script:RuleRow @{ $k = '-' })) | Should -Be 'notEvaluated' -Because $k }
        & $s $null @() | Should -Be 'notEvaluated'
        & $s @() $null | Should -Be 'notEvaluated'
    }

    It 'PV-026 asks for a communication compliance policy on Copilot that is on and has a reviewer (35039)' {
        $s = { param($Policy, $Rules, [string[]] $Licenses = @('E5')) & $script:Is 'PV-026' @{ Review = $Policy; ReviewRules = $Rules; Licenses = $Licenses } }
        & $s @($script:ReviewRow) @($script:ReviewRuleRow) | Should -Be 'pass'
        & $s @($script:ReviewRow) @((& $script:With $script:ReviewRuleRow @{ Policy = $script:Guid.ToUpperInvariant() })) | Should -Be 'pass'
        & $s @((& $script:With $script:ReviewRow @{ Enabled = $false })) @($script:ReviewRuleRow) | Should -Be 'fail'
        & $s @((& $script:With $script:ReviewRow @{ HasReviewMailbox = $false })) @($script:ReviewRuleRow) | Should -Be 'fail'
        & $s @((& $script:With $script:ReviewRow @{ Guid = '5d5d0000-0000-4000-8000-000000000002' })) @($script:ReviewRuleRow) | Should -Be 'fail' -Because 'the rule is another policy''s'
        & $s @($script:ReviewRow) @((& $script:With $script:ReviewRuleRow @{ ReadsCopilot = $false })) | Should -Be 'fail'
        & $s @() @() | Should -Be 'fail'
        foreach ($k in 'Enabled', 'Guid', 'HasReviewMailbox') { & $s @((& $script:With $script:ReviewRow @{ $k = '-' })) @($script:ReviewRuleRow) | Should -Be 'notEvaluated' -Because $k }
        foreach ($k in 'Policy', 'ReadsCopilot') { & $s @($script:ReviewRow) @((& $script:With $script:ReviewRuleRow @{ $k = '-' })) | Should -Be 'notEvaluated' -Because $k }
        & $s $null @() | Should -Be 'notEvaluated'
        & $s @() $null | Should -Be 'notEvaluated'
        & $s @() @() @('E3') | Should -Be 'notApplicable' -Because 'Communication Compliance is not in E3 (not applicable since 2026-12-01: the tenant does not hold the licence)'
        & $s @() @() @('CommsCompliance') | Should -Be 'fail'
    }

    It 'reads the insider risk level of a DLP rule from its own condition and from an advanced rule' {
        InModuleScope TenantKeep.Posture {
            $of = { param([hashtable] $Rule) $v = Test-PostureDlpInsiderRisk -Rule ([pscustomobject]$Rule); if (Test-PostureNotReturned $v) { 'unknown' } else { [string]$v } }
            $advanced = '{ "Version": "1.0", "Condition": { "Operator": "And", "SubConditions": [ { "ConditionName": "SharedByIRMUserRisk", "Value": [ "FCB9FA93-6269-4ACF-A756-832E79B36A2A" ] } ] } }'
            & $of @{ AdvancedRule = $advanced } | Should -Be 'True'
            & $of @{ AdvancedRule = $null; SharedByIRMUserRisk = @('FCB9FA93-6269-4ACF-A756-832E79B36A2A') } | Should -Be 'True'
            & $of @{ SharedByIRMUserRisk = @('FCB9FA93-6269-4ACF-A756-832E79B36A2A') } | Should -Be 'True'
            & $of @{ AdvancedRule = ''; SharedByIRMUserRisk = $null } | Should -Be 'False'
            & $of @{ AdvancedRule = '{ "Condition": { "Operator": "And", "SubConditions": [ { "ConditionName": "ContentContainsSensitiveInformation", "Value": [] } ] } }' } | Should -Be 'False'
            & $of @{ AdvancedRule = '{ "Condition": { "Operator": "Not", "SubConditions": [ { "ConditionName": "SharedByIRMUserRisk", "Value": [ "x" ] } ] } }' } | Should -Be 'False' -Because 'under Not it is an exception'
            & $of @{ AdvancedRule = 'not json' } | Should -Be 'unknown'
            & $of @{ AdvancedRule = $null } | Should -Be 'unknown' -Because 'a plain rule''s condition was not returned'
            & $of @{ SharedByIRMUserRisk = @() } | Should -Be 'unknown' -Because 'an advanced rule keeps its conditions in AdvancedRule, which was not returned'
            & $of @{ SharedByIRMUserRisk = @(); IsAdvancedRule = $false } | Should -Be 'False'
            & $of @{ Name = 'x' } | Should -Be 'unknown'
        }
    }

    It 'reads whether a communication compliance rule reads Copilot from its XML' {
        InModuleScope TenantKeep.Posture {
            $of = { param([hashtable] $Rule) $v = Test-PostureReviewRuleCopilot -Rule ([pscustomobject]$Rule); if (Test-PostureNotReturned $v) { 'unknown' } else { [string]$v } }
            & $of @{ RuleXml = '<rule><value>{"Workloads":["Exchange","Copilot"]}</value></rule><rule name="b"/>' } | Should -Be 'True' -Because 'the text can hold more than one rule element'
            & $of @{ RuleXml = '<rule><value>[{"Workloads":["Teams"]},{"Workloads":["Copilot"]}]</value></rule>' } | Should -Be 'True'
            & $of @{ RuleXml = '<rule><value>{"Workloads":["Exchange"],"Note":"Copilot"}</value></rule>' } | Should -Be 'False'
            & $of @{ RuleXml = '<rule><value>Copilot</value><value>{not json</value></rule>' } | Should -Be 'False' -Because 'Microsoft''s test passes over a value that is not JSON'
            & $of @{ RuleXml = '<rule><value>{"workloads":["Teams","copilot"]}</value></rule>' } | Should -Be 'True' -Because 'a property is found in any casing, as Microsoft''s test finds it'
            & $of @{ RuleXml = '<rule><value><note>{"Workloads":["Copilot"]}</note></value></rule>' } | Should -Be 'False' -Because 'Microsoft''s test reads the value''s own text, not what an element in it says'
            & $of @{ RuleXml = '<rule><value><![CDATA[{"Workloads":["Copilot"]}]]></value></rule>' } | Should -Be 'False' -Because 'a CDATA section is not #text'
            & $of @{ RuleXml = '' } | Should -Be 'False' -Because 'a rule returned with no conditions reads nothing'
            & $of @{ RuleXml = '<rule>' } | Should -Be 'unknown'
            & $of @{ Name = 'x' } | Should -Be 'unknown'
        }
    }
}
