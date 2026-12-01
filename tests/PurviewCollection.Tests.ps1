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
