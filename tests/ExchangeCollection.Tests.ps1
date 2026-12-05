# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'ExchangeFixture.ps1')
    . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-exo-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    # A tenant that holds every licence: this made-up evidence has no subscription list, and the checks are judged on
    # their facts, not on the licence gate.
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    $script:Licensed = Write-TestLicensedProfile -Folder (Join-Path $script:Root 'licensed')
    $env:TKP_EXO_FIXTURE = (Join-Path $PSScriptRoot 'Fixtures' 'ExchangeFixture.ps1')

    Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Group.Read.All') } }
    Mock -ModuleName TenantKeep.Posture Start-Transcript { }
    Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
    Mock -ModuleName TenantKeep.Posture Test-PostureExoSession { $env:TKP_EXO_CONNECTED -eq '1' }
    # Mock bodies run in the module scope, so the fixture is dot-sourced from the path in the environment.
    Mock -ModuleName TenantKeep.Posture Invoke-PostureExoCommand { . $env:TKP_EXO_FIXTURE; if ($Name -eq 'Get-RoleGroup' -and $env:TKP_EXO_FAIL -eq '1') { throw 'Access denied: View-Only Organization Management required' }; $items = @(Get-ExchangeFixtureObject -Name $Name -Parameters $(if ($PesterBoundParameters.ContainsKey('Parameters')) { $PesterBoundParameters['Parameters'] } else { @{} })); if ($PesterBoundParameters.ContainsKey('OnItem')) { foreach ($i in $items) { & $PesterBoundParameters['OnItem'] $i }; return }; $items }
    Mock -ModuleName TenantKeep.Posture Resolve-PostureDnsRecord { . $env:TKP_EXO_FIXTURE; @(Get-ExchangeFixtureDnsRecord -Name $Name -Type $Type) }
}

AfterAll {
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
    Remove-Item Env:TKP_EXO_FIXTURE, Env:TKP_EXO_CONNECTED, Env:TKP_EXO_FAIL -ErrorAction SilentlyContinue
}

Describe 'Invoke-PostureCollection -Collector Exchange' {
    Context 'connected' {
        BeforeAll {
            $env:TKP_EXO_CONNECTED = '1'; $env:TKP_EXO_FAIL = '1'
            $script:Folder = Join-Path $script:Root 'run1'
            $script:Result = Invoke-PostureCollection -Collector Exchange -SkipCaSnapshot -OutputFolder $script:Folder -PassThru -WarningAction SilentlyContinue
            $script:Read = { param([string] $n) Get-Content -Raw (Join-Path $script:Folder "$n.json") | ConvertFrom-Json -AsHashtable }
        }

        It 'writes the A.2 files with the audit plan names' {
            foreach ($n in 'exo-01-orgconfig', 'exo-01-transport-config', 'exo-01-audit-config', 'exo-02-accepted-domains', 'exo-02-dkim', 'exo-03-inbound-connectors', 'exo-03-transport-rules', 'exo-04-eop-content-filter', 'exo-04-antiphish', 'exo-04-outbound-spam', 'exo-04-outbound-spam-rules', 'exo-04-preset-rules-eop', 'exo-05-mdo-safelinks', 'exo-05-quarantine-policies', 'exo-09-mailboxes', 'exo-09-mailboxes-by-type', 'exo-09-mailboxes-with-forwarding', 'exo-10-cas-mailboxes', 'exo-10-cas-summary', 'dns-01-mail-records') {
                Join-Path $script:Folder "$n.json" | Should -Exist
            }
            Join-Path $script:Folder 'exo-09-mailboxes.csv' | Should -Exist
            Join-Path $script:Folder 'dns-01-mail-records.csv' | Should -Exist
            $script:Result.Collectors | Should -Be @('Exchange')
            @(& $script:Read 'exo-03-transport-rules')[0].Contains('SetHeaderName') | Should -BeTrue -Because 'EM-038 reads the header a rule sets, and a rule that sets none still says so'
        }

        It 'flattens single objects to one dictionary and lists to arrays of scalars' {
            $org = & $script:Read 'exo-01-orgconfig'
            $org.AuditDisabled | Should -BeFalse
            $org.ContainsKey('Identity') | Should -BeFalse -Because 'the property list for org config does not include Identity'
            $conn = & $script:Read 'exo-03-inbound-connectors'
            $conn.Count | Should -Be 2
            @($conn[0].SenderIPAddresses) | Should -Be @('203.0.113.10')
        }

        It 'reads the trusted ARC sealers from Get-ArcConfig, where Microsoft keeps them' {
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -ParameterFilter { $Name -eq 'Get-ArcConfig' } -Scope Context
            $arc = & $script:Read 'exo-01-arc-config'
            $arc.ArcTrustedSealers | Should -Be 'gateway.example,relay.example'
        }

        It 'summarises mailboxes by type, forwarding and CAS protocols' {
            @(& $script:Read 'exo-09-mailboxes-by-type' | Where-Object { $_.Name -eq 'SharedMailbox' })[0].Count | Should -Be 2
            @(& $script:Read 'exo-09-mailboxes-with-forwarding').Count | Should -Be 3
            $ps = & $script:Read 'exo-12-remote-powershell-summary'
            $ps.RemotePowerShellEnabled | Should -Be 3 -Because 'every account with the setting on is counted'
            $ps.NonAdmin | Should -Be 2 -Because 'the shared mailbox does not sign in'
            $ps.Listed | Should -Be 2
            $ps.AdminsExcluded | Should -BeFalse -Because 'this folder has no role holders to tell administrators by'
            @(& $script:Read 'exo-12-remote-powershell-users' | ForEach-Object { $_.UserPrincipalName }) | Should -Be @('admin1@contoso.example', 'user1@contoso.example')
            $cas = & $script:Read 'exo-10-cas-summary'
            $cas.Total | Should -Be 4
            $cas.ImapEnabled | Should -Be 1
            $cas.SmtpAuthExplicitlyEnabled | Should -Be 1
        }

        It 'writes each mailbox''s primary address and counts those on onmicrosoft.com in a summary, so EM-044 need not read the list' {
            $rows = @(Import-Csv -LiteralPath (Join-Path $script:Folder 'exo-09-mailboxes.csv'))
            @($rows | ForEach-Object { $_.PrimarySmtpAddress }) | Should -Contain 'admin3@contoso.onmicrosoft.com'
            $sum = & $script:Read 'exo-09-mailboxes-summary'
            @($rows | Where-Object { $_.RecipientTypeDetails -eq 'DiscoveryMailbox' }).Count | Should -Be 1 -Because 'the list itself keeps every mailbox'
            $sum.Mailboxes | Should -Be 4 -Because 'the discovery mailbox is not counted'
            $sum.OnMicrosoftPrimary | Should -Be 2 -Because 'a primary address on contoso.mail.onmicrosoft.com is on an onmicrosoft.com domain too, as Maester reads it, and the discovery mailbox on contoso.onmicrosoft.com is left out as Maester leaves it out'
            $sum.PrimaryNotSaid | Should -Be 0
            @($sum.OnMicrosoftPrimaryListed | ForEach-Object { $_.PrimarySmtpAddress }) | Should -Be @('admin3@contoso.onmicrosoft.com', 'support@contoso.mail.onmicrosoft.com')
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -Scope Context -ParameterFilter { $Name -eq 'Get-EXOMailbox' -and $Parameters['Properties'] -notcontains 'PrimarySmtpAddress' } -Because 'Get-EXOMailbox returns the primary address in its smallest property set, so it is not asked for again'
        }

        It 'records the Mailboxes step under a key, so a resume does not keep one an older version finished without the summary' {
            $done = @(Get-Content (Join-Path $script:Folder 'journal.jsonl')) | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.kind -eq 'step' -and $_.state -eq 'done' -and $_.step -eq 'Mailboxes' }
            @($done).Count | Should -BeGreaterThan 0
            @($done)[0].key | Should -Be 'with primary address summary' -Because 'Get-PostureKeptStep keeps a step only under the same key, and a step written before the summary has none'
        }

        It 'reads the delicensing resiliency state with the organisation configuration' {
            (& $script:Read 'exo-01-orgconfig').DelayedDelicensingEnabledState | Should -Be 'Enabled: False'
        }

        It 'reads the outbound spam rules: which policy each applies, whether it is on, and whose mail it covers' {
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -ParameterFilter { $Name -eq 'Get-HostedOutboundSpamFilterRule' } -Scope Context
            $rule = @(& $script:Read 'exo-04-outbound-spam-rules')
            $rule.Count | Should -Be 1
            @($rule[0].get_Keys()) | Should -Be @('Name', 'State', 'Priority', 'HostedOutboundSpamFilterPolicy', 'From', 'FromMemberOf', 'SenderDomainIs', 'ExceptIfFrom', 'ExceptIfFromMemberOf', 'ExceptIfSenderDomainIs')
            $rule[0].State | Should -Be 'Enabled'
            @($rule[0].FromMemberOf) | Should -Be @('Finance team')
        }

        It 'reads the built-in protection rule with its three exception lists, as Exchange gives them' {
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -ParameterFilter { $Name -eq 'Get-ATPBuiltInProtectionRule' } -Scope Context
            $rule = @(& $script:Read 'exo-04-builtin-protection-rule')
            $rule.Count | Should -Be 1
            @($rule[0].get_Keys()) | Should -Be @('Identity', 'State', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs') -Because 'only who the rule leaves out, and nothing else of the rule'
            @($rule[0].ExceptIfSentTo) | Should -Be @('pilot@contoso.example')
            $rule[0].Contains('ExceptIfSentToMemberOf') | Should -BeTrue -Because 'a list Exchange returns empty is written as null, not left out'
            $rule[0].ExceptIfSentToMemberOf | Should -BeNullOrEmpty
        }

        It 'reads the allow entries of the four Tenant Allow/Block Lists, without the note, who changed it or what follows a URL''s path' {
            foreach ($type in 'Sender', 'Url', 'FileHash', 'IP') { Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -ParameterFilter { $Name -eq 'Get-TenantAllowBlockListItems' -and $Parameters['ListType'] -eq $type -and $Parameters['Allow'] -eq $true } -Times 1 -Exactly -Scope Context }
            $rows = @(& $script:Read 'exo-14-allow-block-list')
            @($rows | ForEach-Object { "$($_.ListType) $($_.Value) note=$($_.HasNotes) end=$($null -ne $_.ExpirationDate)" }) | Should -Be @('Sender vendor.example note=True end=False', 'Sender old.example note=False end=False', 'Sender billing#eu@vendor.example note=True end=False', 'Sender what?now@vendor.example note=True end=False', 'Url contoso.example/path note=False end=True', 'Url contoso.example/page note=False end=True') -Because 'a URL ends at its query or its fragment, and a sender may hold either sign'
            $rows[0].Contains('ExpirationDate') | Should -BeTrue -Because 'an end date Exchange returned empty is written as null, which is no end date'
            $text = Get-Content -Raw -LiteralPath (Join-Path $script:Folder 'exo-14-allow-block-list.json')
            foreach ($private in 'FIXTURE-NOTE', 'FIXTURE-MODIFIER', 'FIXTURE-TOKEN') { $text | Should -Not -Match $private }
        }

        It 'reads whether Azure Rights Management and internal licensing are on, and nothing else of the IRM configuration' {
            $irm = & $script:Read 'exo-15-irm-configuration'
            @($irm.get_Keys()) | Should -Be @('AzureRMSLicensingEnabled', 'InternalLicensingEnabled')
            "$($irm.AzureRMSLicensingEnabled) $($irm.InternalLicensingEnabled)" | Should -Be 'True True'
        }

        It 'reads the Teams protection policy, its name and its purge switch only (EM-049)' {
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -ParameterFilter { $Name -eq 'Get-TeamsProtectionPolicy' } -Scope Context
            $policy = @(& $script:Read 'exo-05-teams-protection')
            $policy.Count | Should -Be 1
            @($policy[0].get_Keys()) | Should -Be @('Name', 'ZapEnabled')
            $policy[0].ZapEnabled | Should -BeTrue
        }

        It 'keeps what it read when one of the lists is refused, so a finding stands and nothing passes' {
            $env:TKP_TEST_TABL = 'denied'
            try {
                $folder = Join-Path $script:Root 'run-tabl'
                $r = Invoke-PostureCollection -Collector Exchange -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
                @($r.Errors | Where-Object { $_ -match 'Tenant Allow/Block List.*Url' }).Count | Should -Be 1 -Because ($r.Errors -join ' | ')
                $find = { $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $folder -Domain email -OutputPath (Join-Path $script:Root 'checks-tabl.json') -PassThru).results) { $by[$x.id] = $x }; $by['EM-046'] }
                $bad = & $find
                $bad.status | Should -Be 'fail' -Because $bad.reason
                $bad.reason | Should -Match 'part'
                $rows = @(Get-Content -Raw (Join-Path $folder 'exo-14-allow-block-list.json') | ConvertFrom-Json -AsHashtable | Where-Object { $_['Value'] -ne 'old.example' })
                ConvertTo-Json -InputObject $rows | Set-Content (Join-Path $folder 'exo-14-allow-block-list.json')
                InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
                (& $find).status | Should -Be 'notEvaluated' -Because 'the list that was refused could hold one'
            }
            finally { Remove-Item Env:TKP_TEST_TABL -ErrorAction SilentlyContinue }
        }

        It 'reads the anti-phishing rules with every list that says whom they cover' {
            $rule = @(& $script:Read 'exo-04-antiphish-rules')
            $rule.Count | Should -Be 1
            @($rule[0].get_Keys()) | Should -Be @('Name', 'State', 'Priority', 'AntiPhishPolicy', 'SentTo', 'SentToMemberOf', 'RecipientDomainIs', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs')
            $rule[0].Contains('ExceptIfSentTo') | Should -BeTrue -Because 'a list Exchange returns empty is written as null, not left out'
        }

        It 'reads which roles each role assignment policy has, from the assignments, and keeps nobody else''s' {
            $policies = @(& $script:Read 'exo-08-role-assignment-policies')
            @($policies | ForEach-Object { $_.Name }) | Should -Be @('Default Role Assignment Policy', 'Kiosk')
            $policies[0].IsDefault | Should -BeTrue
            @($policies[0].Roles) | Should -Be @('My Marketplace Apps', 'MyBaseOptions')
            $policies[1].Contains('Roles') | Should -BeTrue
            @($policies[1].Roles).Count | Should -Be 0
        }

        It 'writes no roles when an assignment does not say its role, and logs a read that returned none' {
            $read = { param($Folder) @(Get-Content -Raw (Join-Path $Folder 'exo-08-role-assignment-policies.json') | ConvertFrom-Json -AsHashtable) }
            Mock -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -ParameterFilter { $Name -eq 'Get-ManagementRoleAssignment' } { & $OnItem ([pscustomobject]@{ Name = 'a1'; RoleAssigneeName = 'Default Role Assignment Policy' }) }
            $folder = Join-Path $script:Root 'run-noroles'
            $null = Invoke-PostureCollection -Collector Exchange -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            (& $read $folder)[0].ContainsKey('Roles') | Should -BeFalse -Because 'the role not said could be any'
            Mock -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -ParameterFilter { $Name -eq 'Get-ManagementRoleAssignment' } { }
            $none = Join-Path $script:Root 'run-noassignments'
            $null = Invoke-PostureCollection -Collector Exchange -SkipCaSnapshot -OutputFolder $none -PassThru -WarningAction SilentlyContinue
            Join-Path $none 'exo-08-role-assignment-policies.json' | Should -Not -Exist
            (Get-Content -Raw (Join-Path $none 'errors.txt')) | Should -Match 'Role assignment policies'
        }

        It 'resolves MX, SPF, DMARC, MTA-STS and TLS-RPT for the custom authoritative domains only' {
            $dns = @(& $script:Read 'dns-01-mail-records')
            @($dns | ForEach-Object { $_.Domain }) | Should -Be @('contoso.example', 'legacy.example')
            $dns[0].DMARC | Should -Match '^v=DMARC1; p=reject'
            $dns[0].MTASTS | Should -Match '^v=STSv1'
            $dns[1].TLSRPT | Should -BeNullOrEmpty
        }

        It 'records a lookup that failed as failed, by record, and never as an empty record' {
            # One name does not answer (a timeout); every other lookup does.
            Mock -ModuleName TenantKeep.Posture Resolve-PostureDnsRecord {
                if ($Name -eq '_dmarc.legacy.example') { throw 'DNS lookup failed for TXT _dmarc.legacy.example: no answer (timed out, or no resolver reached)' }
                . $env:TKP_EXO_FIXTURE; @(Get-ExchangeFixtureDnsRecord -Name $Name -Type $Type)
            }
            $folder = Join-Path $script:Root 'run-dns'
            $null = Invoke-PostureCollection -Collector Exchange -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            $rows = @(Get-Content -Raw (Join-Path $folder 'dns-01-mail-records.json') | ConvertFrom-Json -AsHashtable)
            $legacy = @($rows | Where-Object { $_['Domain'] -eq 'legacy.example' })[0]
            $legacy['LookupFailed'] | Should -Be 'DMARC'
            $legacy['DMARC'] | Should -Be ''
            $legacy['SPF'] | Should -Match '^v=spf1' -Because 'the lookups that answered are kept'
            @($rows | Where-Object { $_['Domain'] -eq 'contoso.example' })[0]['LookupFailed'] | Should -Be ''
        }

        It 'skips attack simulations quietly without the scope, and logs a denied cmdlet without stopping' {
            Join-Path $script:Folder 'exo-11-attack-simulations.json' | Should -Not -Exist
            @($script:Result.Errors) | Should -HaveCount 1 -Because ($script:Result.Errors -join ' | ')
            $script:Result.Errors[0] | Should -Match 'Role groups.*Access denied'
            Join-Path $script:Folder 'exo-08-role-groups.json' | Should -Not -Exist
        }

        It 'feeds the email checks from the same folder' {
            Copy-Item -Path (Join-Path (Initialize-CollectionFixture -Root (Join-Path $script:Root 'a1')) '06-users.json') -Destination $script:Folder
            $run = Invoke-PostureChecks -Evidence $script:Folder -Domain email -ProfilePath $script:Licensed -OutputPath (Join-Path $script:Root 'checks.json') -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by['EM-001'].status | Should -Be 'pass'
            $by['EM-002'].status | Should -Be 'fail' -Because 'the MDO preset rule is scoped to a group'
            $by['EM-008'].status | Should -Be 'fail'
            $by['EM-008'].affected[0].detail | Should -Be 'AutoForwardingMode On, for 1 group (rule Allow forward for finance)'
            $by['EM-016'].status | Should -Be 'fail'
            $by['EM-016'].affectedCount | Should -Be 1 -Because 'one external SMTP forward; the internal one is fine, and the recipient forward names no mailbox, so where it goes is not known'
            $by['EM-016'].reason | Should -Match 'Vendor Contact'
            $by['EM-019'].status | Should -Be 'pass'
            $by['EM-020'].status | Should -Be 'notEvaluated'
            $by['EM-021'].status | Should -Be 'pass' -Because 'the partner connector has trusted sealers in the ARC config, though the organisation config lists none'
            $by['EM-045'].status | Should -Be 'fail' -Because 'the built-in protection rule leaves a recipient out'
            $by['EM-045'].affectedCount | Should -Be 1
        }
    }

    Context 'Exchange Online PowerShell access, with the Entra evidence in the folder' {
        It 'leaves the administrators out of the count and the list when it knows who they are' {
            $folder = Join-Path $script:Root 'ps-admins'; New-Item -ItemType Directory -Path $folder | Out-Null
            ConvertTo-Json -InputObject @(@{ Role = 'Exchange Administrator'; AssignmentType = 'Assigned'; PrincipalType = 'user'; PrincipalUpn = 'admin1@contoso.example'; PrincipalName = 'Admin One'; PrincipalId = 'u1' }) | Set-Content -LiteralPath (Join-Path $folder '04-role-assignments-active.json')
            $null = Invoke-PostureCollection -Collector Exchange -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            $ps = Get-Content -Raw (Join-Path $folder 'exo-12-remote-powershell-summary.json') | ConvertFrom-Json
            $ps.RemotePowerShellEnabled | Should -Be 3
            $ps.NonAdmin | Should -Be 1
            $ps.AdminsExcluded | Should -BeTrue
            @(Import-Csv -LiteralPath (Join-Path $folder 'exo-12-remote-powershell-users.csv')).UserPrincipalName | Should -Be 'user1@contoso.example'
        }

        It 'does not read the setting at all when the Exchange Online PowerShell app is closed' {
            $folder = Join-Path $script:Root 'ps-closed'; New-Item -ItemType Directory -Path $folder | Out-Null
            ConvertTo-Json -InputObject @(@{ AppId = 'fb78d390-0c51-40cd-8e17-fdbfab77341b'; DisplayName = 'Microsoft Exchange REST API Based PowerShell'; AccountEnabled = $true; AppRoleAssignmentRequired = $true }) | Set-Content -LiteralPath (Join-Path $folder '10-service-principals.json')
            $null = Invoke-PostureCollection -Collector Exchange -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            $ps = Get-Content -Raw (Join-Path $folder 'exo-12-remote-powershell-summary.json') | ConvertFrom-Json
            $ps.Skipped | Should -Match 'closed to everyone but the people assigned to it'
            $ps.RemotePowerShellEnabled | Should -BeNullOrEmpty
            Join-Path $folder 'exo-12-remote-powershell-users.json' | Should -Not -Exist
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -Times 0 -Exactly -Scope It -ParameterFilter { $Name -eq 'Get-User' }
            # The check passes on the app alone.
            $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $folder -Domain email -PassThru).results) { $by[$x.id] = $x }
            $by['EM-025'].status | Should -Be 'pass'
        }
    }

    Context 'the outbound spam rules, when there are none and when the read is refused' {
        It 'writes an empty list, so the checks can tell that no rule is there from a list that was not read' {
            $env:TKP_EXO_CONNECTED = '1'; $env:TKP_EXO_FAIL = ''
            Mock -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -ParameterFilter { $Name -eq 'Get-HostedOutboundSpamFilterRule' } { }
            $folder = Join-Path $script:Root 'no-spam-rules'
            $null = Invoke-PostureCollection -Collector Exchange -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            (Get-Content -Raw (Join-Path $folder 'exo-04-outbound-spam-rules.json')).Trim() | Should -Be '[]'
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $r = @((Invoke-PostureChecks -Evidence $folder -Domain email -PassThru).results | Where-Object { $_.id -eq 'EM-008' })[0]
            $r.status | Should -Be 'pass' -Because 'no rule applies the one policy that forwards'
            $r.reason | Should -Match 'Allow forward for finance'
        }

        It 'writes no file when the read is refused, records the step, and EM-008 has no answer' {
            $env:TKP_EXO_CONNECTED = '1'; $env:TKP_EXO_FAIL = ''
            Mock -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -ParameterFilter { $Name -eq 'Get-HostedOutboundSpamFilterRule' } { throw 'Access denied: View-Only Organization Management required' }
            $folder = Join-Path $script:Root 'refused-spam-rules'
            $null = Invoke-PostureCollection -Collector Exchange -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            Join-Path $folder 'exo-04-outbound-spam-rules.json' | Should -Not -Exist
            Join-Path $folder 'exo-04-outbound-spam.json' | Should -Exist
            @(InModuleScope TenantKeep.Posture -Parameters @{ F = $folder } { Read-PostureRunFailure -Folder $F }).step | Should -Be @('Outbound spam rules')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $r = @((Invoke-PostureChecks -Evidence $folder -Domain email -PassThru).results | Where-Object { $_.id -eq 'EM-008' })[0]
            $r.status | Should -Be 'notEvaluated'
            $r.reason | Should -Match 'exo-04-outbound-spam-rules\.json'
        }
    }

    Context 'second process into the same folder' {
        It 'keeps the collectors and start time of the manifest already there' {
            $env:TKP_EXO_CONNECTED = '1'; $env:TKP_EXO_FAIL = '0'
            $folder = Join-Path $script:Root 'run-merge'
            $first = Invoke-PostureCollection -Collector Entra -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue -ErrorAction SilentlyContinue
            $second = Invoke-PostureCollection -Collector Exchange -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            $second.Collectors | Should -Be @('Entra', 'Exchange')
            $second.Manifest.timestampUtc | Should -Be $first.Manifest.timestampUtc
            (Get-Content -Raw (Join-Path $folder 'collection.json') | ConvertFrom-Json).collectors | Should -Be @('Entra', 'Exchange')
        }
    }

    Context 'not connected' {
        BeforeAll { $env:TKP_EXO_CONNECTED = '0'; $env:TKP_EXO_FAIL = '0' }

        It 'refuses when Exchange was asked for by name' {
            { Invoke-PostureCollection -Collector Exchange -SkipCaSnapshot -OutputFolder (Join-Path $script:Root 'run2') } | Should -Throw '*Connect-ExchangeOnline*'
        }

        It 'never connects on its own' {
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -Times 0 -Scope It
        }
    }
}

Describe 'Invoke-PostureExoCommand' {
    It 'reads dig: records for an answer, nothing for "no such record", an error when DNS did not answer' {
        InModuleScope TenantKeep.Posture {
            $header = ';; ->>HEADER<<- opcode: QUERY, status: {0}, id: 4242'
            $txt = @(($header -f 'NOERROR'), ';; flags: qr rd ra; QUERY: 1, ANSWER: 2', 'contoso.example.	300	IN	TXT	"v=spf1 include:spf.protection.outlook.com" " -all"', 'contoso.example.	300	IN	TXT	"MS=ms12345678"')
            ConvertFrom-PostureDigAnswer -Line $txt -Name 'contoso.example' -Type TXT | Should -Be @('v=spf1 include:spf.protection.outlook.com -all', 'MS=ms12345678')
            $mx = @(($header -f 'NOERROR'), 'contoso.example.	3600	IN	MX	0 contoso-example.mail.protection.outlook.com.', 'contoso.example.	3600	IN	MX	10 mx2.contoso.example.')
            ConvertFrom-PostureDigAnswer -Line $mx -Name 'contoso.example' -Type MX | Should -Be @('0 contoso-example.mail.protection.outlook.com', '10 mx2.contoso.example')
            # A CNAME on the way to the answer is not the answer.
            $cname = @(($header -f 'NOERROR'), '_dmarc.contoso.example.	300	IN	CNAME	dmarc.vendor.example.', 'dmarc.vendor.example.	300	IN	TXT	"v=DMARC1; p=reject"')
            ConvertFrom-PostureDigAnswer -Line $cname -Name '_dmarc.contoso.example' -Type TXT | Should -Be @('v=DMARC1; p=reject')
            @(ConvertFrom-PostureDigAnswer -Line @(($header -f 'NXDOMAIN')) -Name '_mta-sts.contoso.example' -Type TXT).Count | Should -Be 0 -Because 'the name does not exist is an answer'
            @(ConvertFrom-PostureDigAnswer -Line @(($header -f 'NOERROR')) -Name 'contoso.example' -Type MX).Count | Should -Be 0 -Because 'no record of that type is an answer'
            { ConvertFrom-PostureDigAnswer -Line @(($header -f 'SERVFAIL')) -Name 'contoso.example' -Type TXT } | Should -Throw '*DNS lookup failed for TXT contoso.example: the server answered SERVFAIL*'
            { ConvertFrom-PostureDigAnswer -Line @(';; connection timed out; no servers could be reached') -Name 'contoso.example' -Type MX } | Should -Throw '*no answer*'
            { ConvertFrom-PostureDigAnswer -Line @() -Name 'contoso.example' -Type MX } | Should -Throw '*no answer*'
        }
    }

    It 'accepts Get- names only' {
        InModuleScope TenantKeep.Posture {
            { Invoke-PostureExoCommand -Name 'Set-Mailbox' } | Should -Throw
            { Invoke-PostureExoCommand -Name 'Remove-TransportRule' } | Should -Throw
        }
    }

    It 'projects rich objects to scalars and string lists' {
        InModuleScope TenantKeep.Posture {
            $obj = [pscustomobject]@{ Name = 'x'; When = [datetime]'2026-01-01'; Tags = @('a', 'b'); Nested = [pscustomobject]@{ A = 1 }; Id = [guid]::Empty }
            $flat = $obj | ConvertTo-PostureFlatObject
            $flat.Name | Should -Be 'x'
            $flat.When | Should -BeOfType [datetime]
            @($flat.Tags) | Should -Be @('a', 'b')
            $flat.Nested | Should -BeOfType [string]
            $flat.Id | Should -Be '00000000-0000-0000-0000-000000000000'
            # A property the object does not have is left out, so the file tells it from one returned empty.
            ($obj | ConvertTo-PostureFlatObject -Property Name, Missing).Keys | Should -Be @('Name')
            $empty = [pscustomobject]@{ Name = 'x'; Blank = $null } | ConvertTo-PostureFlatObject -Property Name, Blank
            $empty.Keys | Should -Be @('Name', 'Blank')
            $empty['Blank'] | Should -BeNullOrEmpty
        }
    }
}
