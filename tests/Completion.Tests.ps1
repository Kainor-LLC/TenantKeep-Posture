# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# "To complete this assessment": what a run still lacks, who can add it and how. The rows are data in
# checks/catalog.json; these tests hold the data to the catalog and the commands to the module.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-complete-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Catalog = InModuleScope TenantKeep.Posture { Import-PostureCheckCatalog }
    $script:Entries = @($script:Catalog.completion)
    $script:EntryFor = {
        param([string] $Name)
        foreach ($e in $script:Entries) { foreach ($p in @($e['evidence'])) { if (($p.EndsWith('-') -and $Name.StartsWith($p)) -or $Name -eq $p) { return [string]$e['id'] } } }
    }
    # A run in the folders layout with the collection fixture as its evidence.
    . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
    $script:NewRun = {
        param([string] $Name, [hashtable] $Plan = @{}, [string[]] $Collectors = @('ConditionalAccess', 'Entra'))
        $run = Join-Path $script:Root $Name
        foreach ($d in 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $d) -Force | Out-Null }
        $null = Initialize-CollectionFixture -Root (Join-Path $run 'evidence')
        $client = Join-Path $script:Root "client of $Name"; New-Item -ItemType Directory -Path $client -Force | Out-Null
        $doc = @{ tenantId = '33333333-3333-3333-3333-333333333333'; client = $client; planned = @('Entra'); skipped = @{} }
        foreach ($k in @($Plan.get_Keys())) { $doc[$k] = $Plan[$k] }
        $doc | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $run 'logs' 'run.json')
        @{ tenantId = '33333333-3333-3333-3333-333333333333'; collectors = $Collectors; authType = 'Delegated'; scopes = @('Policy.Read.All', 'Directory.Read.All'); timestampUtc = '2026-11-21T10:00:00Z' } | ConvertTo-Json | Set-Content (Join-Path $run 'evidence' 'collection.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $run
    }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'The completion block of the catalog' {
    It 'covers every evidence file a check names, apart from what no command collects' {
        # The profile and the two attestation files are answers the admin gives, not evidence a collector writes.
        $answers = 'profile', 'portal-evidence', 'admin-center-evidence'
        $names = @($script:Catalog.checks | ForEach-Object { @($_['evidence']) } | ForEach-Object { ([string]$_) -replace '\.(json|csv)$', '' } | Sort-Object -Unique)
        $names.Count | Should -BeGreaterThan 100
        $uncovered = @($names | Where-Object { $_ -notin $answers -and -not (& $script:EntryFor $_) })
        $uncovered | Should -BeNullOrEmpty -Because 'a check whose evidence no row explains waits with no way said to finish it'
    }

    It 'sends the files of the Windows collectors to the rows that say how to run them' {
        & $script:EntryFor 'ad-01-forest-domain' | Should -Be 'active-directory'
        & $script:EntryFor 'spo-sites' | Should -Be 'sharepoint-admin'
        & $script:EntryFor 'spo-tenant-settings' | Should -Be 'sharepoint-admin'
        & $script:EntryFor 'spo-tenant-settings-graph' | Should -Be 'entra' -Because 'the Graph read of the settings comes with the Entra collector'
        & $script:EntryFor 'spo-dag-site-permissions' | Should -Be 'sharing-report'
        & $script:EntryFor '06-signins-summary' | Should -Be 'signins' -Because 'the sign-in log is its own collector, not the user list''s'
        & $script:EntryFor '06-users' | Should -Be 'entra'
    }

    It 'names only commands the module has, and collectors it can collect' {
        $public = @((Get-Module TenantKeep.Posture).ExportedFunctions.Keys)
        $collectors = (Get-Command Invoke-PostureCollection).Parameters['Collector'].Attributes.Where({ $_ -is [System.Management.Automation.ValidateSetAttribute] })[0].ValidValues
        foreach ($e in $script:Entries) {
            foreach ($text in [string]$e['get'], [string]$e['bring']) {
                foreach ($m in [regex]::Matches($text, '\b(?:Export|Import|Resume|Start|New|Invoke)-Posture[A-Za-z]+')) { $public | Should -Contain $m.Value -Because "$($e['id']) tells the reader to run it" }
                foreach ($m in [regex]::Matches($text, '-Collector (\w+)')) { $collectors | Should -Contain $m.Groups[1].Value }
                foreach ($m in [regex]::Matches($text, '\{(\w+)\}')) { $m.Groups[1].Value | Should -BeIn @('run', 'client', 'imports') }
            }
            if ($e.Contains('collector')) { $collectors | Should -Contain ([string]$e['collector']) }
            foreach ($field in 'title', 'who', 'where', 'get', 'bring') { [string]$e[$field] | Should -Not -Match ([string][char]0x2014) }
        }
    }

    It 'is refused by the loader when an entry lacks a field, names no evidence, repeats an id, or shares a file it does not provide' {
        $checks = InModuleScope TenantKeep.Posture { Get-PostureDataFolder -Name checks }
        $copy = Join-Path $script:Root 'bad-catalog'
        foreach ($case in @(
                @{ Break = { param($c) $c.completion[0].Remove('who') }; Says = '*has no who*' }
                @{ Break = { param($c) $c.completion[0].evidence = @() }; Says = '*names no evidence*' }
                @{ Break = { param($c) $c.completion[1].id = $c.completion[0].id }; Says = '*two completion entries*' }
                @{ Break = { param($c) @($c.completion | Where-Object { $_.id -eq 'entra' })[0].shared = @('pv-dlp-policies') }; Says = '*shares pv-dlp-policies, which is not among its evidence*' }
            )) {
            if (Test-Path $copy) { Remove-Item -LiteralPath $copy -Recurse -Force }
            Copy-Item -LiteralPath $checks -Destination $copy -Recurse
            $doc = Get-Content -Raw (Join-Path $copy 'catalog.json') | ConvertFrom-Json -AsHashtable -Depth 20
            & $case.Break $doc
            $doc | ConvertTo-Json -Depth 20 | Set-Content (Join-Path $copy 'catalog.json')
            { InModuleScope TenantKeep.Posture -Parameters @{ P = $copy } { param($P) Import-PostureCheckCatalog -Path $P } } | Should -Throw $case.Says
        }
    }
}

Describe 'What a run still lacks' {
    It 'lists Active Directory for a hybrid tenant with no AD read, with the checks that wait and both commands for this run' {
        # The report and the README write the home folder as ~ (ConvertTo-PostureTildePath). The temporary folder is
        # under the home folder on Windows (C:\Users\<name>\AppData\Local\Temp), so the home folder here is one the
        # run is not in, and the folder is written out in full on every system.
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { Join-Path $script:Root 'home' }
        $run = & $script:NewRun "o'brien run"
        # The tenant syncs from a domain, and the Windows collector has not been run.
        ConvertTo-Json -InputObject @(@{ id = 't'; features = @{ passwordSyncEnabled = $true } }) -Depth 5 | Set-Content (Join-Path $run 'evidence' '01-onprem-sync-features.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $r = New-PostureReport -Evidence (Join-Path $run 'evidence') -PassThru 6>$null
        $ad = @($r.Report.completion | Where-Object { $_.id -eq 'active-directory' })
        $ad.Count | Should -Be 1
        $ad[0].checks | Should -BeGreaterThan 10
        $ad[0].checks | Should -Be @($r.Report.results | Where-Object { $_.domain -eq 'hybrid' -and $_.status -eq 'notEvaluated' -and $_.evidence -match '^ad-' }).Count
        $quoted = "'" + $run.Replace("'", "''") + "'"
        $ad[0].get | Should -Be "Export-PostureCollector -Kind ActiveDirectory -Run $quoted"
        $ad[0].bring | Should -Be "Import-PostureEvidence -Path <the folder the script wrote> -Run $quoted -Client '$((Join-Path $script:Root "client of o'brien run").Replace("'", "''"))'"
        $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
        $html | Should -Match 'To Complete This Assessment'
        $html | Should -Match ([regex]::Escape([System.Net.WebUtility]::HtmlEncode($ad[0].get)))
        $md = Get-Content -Raw (@($r.Files) -like '*.md')[0]
        $md | Should -Match '## To complete this assessment'
        $md | Should -Match 'Active Directory \(the on-premises domain\)'
    }

    It 'lists a collector that was skipped, with why, and not one that ran' {
        $run = & $script:NewRun 'skipped' @{ planned = @('Entra', 'Exchange'); skipped = @{ Exchange = 'ExchangeOnlineManagement is not installed: Install-Module ExchangeOnlineManagement' } }
        $r = New-PostureReport -Evidence (Join-Path $run 'evidence') -PassThru 6>$null
        $exo = @($r.Report.completion | Where-Object { $_.id -eq 'exchange' })
        $exo.Count | Should -Be 1
        $exo[0].note | Should -Be 'Skipped when the run started: ExchangeOnlineManagement is not installed: Install-Module ExchangeOnlineManagement'
        $exo[0].get | Should -Match "^Resume-PostureRun -Path '.*' -Collector Exchange$"
        @($r.Report.completion | Where-Object { $_.id -eq 'entra' }) | Should -BeNullOrEmpty -Because 'Entra ran: a file it lacks is a failed step, which Run Health explains'
    }

    # Export-PostureCaSnapshot writes 01-subscribed-skus beside the policies, as the Entra collector does. A file that
    # two collectors write shows neither ran, so a snapshot on its own still lacks the Entra collection.
    It 'still lists the Entra collection for a Conditional Access snapshot on its own, which holds the subscription list' {
        $snap = Join-Path $script:Root 'snapshot alone'
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot') -Destination $snap -Recurse
        Join-Path $snap '01-subscribed-skus.json' | Should -Exist -Because 'the sample is a snapshot as Export-PostureCaSnapshot writes it'
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $r = New-PostureReport -Evidence $snap -PassThru 6>$null
        $entra = @($r.Report.completion | Where-Object { $_.id -eq 'entra' })
        $entra.Count | Should -Be 1
        $entra[0].note | Should -Be 'Not collected in this run.'
        $entra[0].checks | Should -BeGreaterThan 100
        $source = @($r.Report.runHealth.sources | Where-Object { $_.id -eq 'entra' })[0]
        $source.state | Should -Be 'notCollected'
        $source.detail | Should -Match '^Not collected in this run\. \d+ checks wait for it\.'
    }

    It 'counts a file another collector also writes among the Entra files once the Entra collector ran' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root; Catalog = $script:Catalog } {
            param($Root, $Catalog)
            $ev = Join-Path $Root 'shared-file'; New-Item -ItemType Directory -Path $ev | Out-Null
            '[]' | Set-Content (Join-Path $ev '01-subscribed-skus.json')
            $alone = @(Get-PostureSourceStatus -Catalog $Catalog -Evidence $ev | Where-Object { $_.id -eq 'entra' })[0]
            $alone.state | Should -Be 'notNeeded' -Because 'the subscription list alone does not show the Entra collector ran'
            $alone.files | Should -Be 0
            '[]' | Set-Content (Join-Path $ev '06-users-summary.json')
            $ran = @(Get-PostureSourceStatus -Catalog $Catalog -Evidence $ev | Where-Object { $_.id -eq 'entra' })[0]
            $ran.state | Should -Be 'collected'
            $ran.files | Should -Be 2
        }
    }

    # A live run of 0.4.1 said "Azure: 4 checks waiting (Skipped when the run started: Profile says azure: none; the Azure
    # domain is not applicable to this tenant.)", which contradicts itself: the checks wait on the profile's answer.
    It 'says the Azure checks wait on the profile''s answer where it says azure: none, as Start-PostureRun writes it and as older runs did' -ForEach @(
        @{ Said = 'Profile says azure: none; the Azure domain is not applicable to this tenant.' }
        @{ Said = 'the profile says azure: none' }
    ) {
        $run = & $script:NewRun "azure-none-$($Said.Length)" @{ planned = @('Entra'); skipped = @{ Azure = $Said } }
        $r = New-PostureReport -Evidence (Join-Path $run 'evidence') -PassThru 6>$null
        $az = @($r.Report.completion | Where-Object { $_.id -eq 'azure' })
        $az.Count | Should -Be 1
        $az[0].note | Should -Be 'Waiting on the profile, which says azure: none, so Azure was not read. If the tenant has Azure, set azure in the profile to platform or workloads, then run the command here.'
        $az[0].note | Should -Not -Match 'not applicable'
        $az[0].get | Should -Match "^Resume-PostureRun -Path '.*' -Collector Azure$"
    }

    # A partial or hand-made run: the plan says Azure was skipped, and az-01-subscriptions.json is there all the same.
    # The note says both, as ai-brief.md does, rather than "Skipped when the run started" beside a file that was read.
    It 'says the run plan skipped Azure, yet its file was read, where az-01-subscriptions.json is there (<Case>)' -ForEach @(
        @{ Case = 'skipped for a reason of the run'; Said = 'Azure not read: no Azure session'; Note = 'The run plan says Azure was skipped when the run started (Azure not read: no Azure session), yet az-01-subscriptions.json is in the evidence and was read.' }
        @{ Case = 'skipped for the profile''s none'; Said = 'the profile says azure: none'; Note = 'The run plan says Azure was skipped as the profile says azure: none, yet az-01-subscriptions.json is in the evidence and was read. If the tenant has Azure, set azure in the profile to platform or workloads, then run the command here.' }
    ) {
        $run = & $script:NewRun "azure-read-$($Said.Length)" @{ planned = @('Entra'); skipped = @{ Azure = $Said } }
        '[]' | Set-Content (Join-Path $run 'evidence' 'az-01-subscriptions.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $r = New-PostureReport -Evidence (Join-Path $run 'evidence') -PassThru 6>$null
        $az = @($r.Report.completion | Where-Object { $_.id -eq 'azure' })
        $az.Count | Should -Be 1
        $az[0].note | Should -Be $Note
        $md = Get-Content -Raw (@($r.Files) -like '*.md')[0]
        $md | Should -Not -MatchExactly 'Skipped when the run started:' -Because 'the file was read'
        $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
        $html | Should -Not -MatchExactly 'Skipped when the run started:'
    }

    It 'gives one row for the steps that failed, and names the permissions the sign-in lacks' {
        $run = & $script:NewRun 'failed-step'
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = (Join-Path $run 'evidence') } {
            param($Ev)
            $script:PostureCurrentCollector = 'Entra'
            try { $null = Invoke-PostureStep -Label 'Risky users' -Folder $Ev -Script { throw 'Response status code does not indicate success: Forbidden (Forbidden).' } -WarningAction SilentlyContinue }
            finally { $script:PostureCurrentCollector = $null }
        }
        $r = New-PostureReport -Evidence (Join-Path $run 'evidence') -PassThru 6>$null
        $row = @($r.Report.completion | Where-Object { $_.id -eq 'failed-steps' })
        $row.Count | Should -Be 1
        $row[0].title | Should -Be '1 step that could not be read'
        # The step's scopes from requirements.json, less the ones the run's sign-in has.
        $row[0].note | Should -Match '^The sign-in does not carry: .*IdentityRiskyUser\.Read\.All'
        $row[0].note | Should -Not -Match 'Directory\.Read\.All' -Because 'the sign-in has that one'
        $row[0].get | Should -Match "^Consent again so the sign-in carries .*IdentityRiskyUser\.Read\.All.*, then: Resume-PostureRun -Path '"
        $row[0].where | Should -Match 'Run Health'
    }

    It 'tells a person who signed in through the TenantKeep app to approve it again, and only a scheduled run to grant the identity' {
        # Seen live 2026-11-23: the Graph SDK reports the module's own sign-in as UserProvidedAccessToken, and the
        # advice for a local run named the managed identity script. An app registration of the organisation's own
        # signing in as itself (AppOnly) is not a managed identity either: it is given the permission on its
        # registration.
        foreach ($case in @(@{ AuthType = 'UserProvidedAccessToken'; Expect = '^Consent again so the sign-in carries .*IdentityRiskyUser\.Read\.All' }, @{ AuthType = 'ManagedIdentity'; Expect = '^Grant the identity .*IdentityRiskyUser\.Read\.All.* \(deploy/automation/Grant-ManagedIdentityGraphRole\.ps1 -IncludePosture\)' }, @{ AuthType = 'AppOnly'; Expect = '^Add .*IdentityRiskyUser\.Read\.All.* to the app registration the run signs in as, with admin consent, then start the job again$' })) {
            $run = & $script:NewRun "failed-step-$($case.AuthType)"
            @{ tenantId = '33333333-3333-3333-3333-333333333333'; collectors = @('ConditionalAccess', 'Entra'); authType = $case.AuthType; scopes = @('Policy.Read.All', 'Directory.Read.All'); timestampUtc = '2026-11-21T10:00:00Z' } | ConvertTo-Json | Set-Content (Join-Path $run 'evidence' 'collection.json')
            InModuleScope TenantKeep.Posture -Parameters @{ Ev = (Join-Path $run 'evidence') } {
                param($Ev)
                Clear-PostureEvidenceCache -Confirm:$false
                $script:PostureCurrentCollector = 'Entra'
                try { $null = Invoke-PostureStep -Label 'Risky users' -Folder $Ev -Script { throw 'Response status code does not indicate success: Forbidden (Forbidden).' } -WarningAction SilentlyContinue }
                finally { $script:PostureCurrentCollector = $null }
            }
            $r = New-PostureReport -Evidence (Join-Path $run 'evidence') -PassThru 6>$null
            @($r.Report.completion | Where-Object { $_.id -eq 'failed-steps' })[0].get | Should -Match $case.Expect -Because $case.AuthType
        }
        InModuleScope TenantKeep.Posture {
            foreach ($person in 'Delegated', 'UserProvidedAccessToken', '', $null) { Test-PostureAppOnlySignIn -AuthType $person | Should -BeFalse -Because "'$person' is a person, or unknown" }
            foreach ($app in 'AppOnly', 'ManagedIdentity') { Test-PostureAppOnlySignIn -AuthType $app | Should -BeTrue -Because $app }
        }
    }

    It 'tells an application''s run with a step that failed for another reason to start its job again, and a person''s run the resume command' {
        # A service error, no permission missing: an application's run is collected again by its own job, since the
        # resume command signs a person in (Start-PostureRun, Connect-PostureSession), never as the application.
        foreach ($case in @(@{ AuthType = 'AppOnly'; Expect = '^Start the job again' }, @{ AuthType = 'EnvironmentVariable'; Expect = '^Start the job again' }, @{ AuthType = 'ManagedIdentity'; Expect = '^Start the job again' }, @{ AuthType = 'UserProvidedAccessToken'; Expect = "^Resume-PostureRun -Path '" })) {
            $run = & $script:NewRun "failed-other-$($case.AuthType)"
            @{ tenantId = '33333333-3333-3333-3333-333333333333'; collectors = @('ConditionalAccess', 'Entra'); authType = $case.AuthType; scopes = @('Policy.Read.All', 'Directory.Read.All'); timestampUtc = '2026-11-21T10:00:00Z' } | ConvertTo-Json | Set-Content (Join-Path $run 'evidence' 'collection.json')
            InModuleScope TenantKeep.Posture -Parameters @{ Ev = (Join-Path $run 'evidence') } {
                param($Ev)
                Clear-PostureEvidenceCache -Confirm:$false
                $script:PostureCurrentCollector = 'Entra'
                try { $null = Invoke-PostureStep -Label 'Risky users' -Folder $Ev -Script { throw 'Response status code does not indicate success: ServiceUnavailable (Service Unavailable).' } -WarningAction SilentlyContinue }
                finally { $script:PostureCurrentCollector = $null }
            }
            $r = New-PostureReport -Evidence (Join-Path $run 'evidence') -PassThru 6>$null
            $row = @($r.Report.completion | Where-Object { $_.id -eq 'failed-steps' })[0]
            $row.note | Should -BeNullOrEmpty -Because 'no permission is missing'
            $row.get | Should -Match $case.Expect -Because $case.AuthType
        }
    }

    It 'does not count a check that waits for a licence, and lists nothing when nothing can be added' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root; Catalog = $script:Catalog } {
            param($Root, $Catalog)
            $ev = Join-Path $Root 'unit'; New-Item -ItemType Directory -Path $ev | Out-Null
            $ad = @($Catalog.checks | Where-Object { @($_['evidence']) -match '^ad-' } | Select-Object -First 3)
            $results = @(
                [ordered]@{ id = [string]$ad[0]['id']; status = 'notEvaluated'; reason = 'Requires Entra ID P2.' }
                [ordered]@{ id = [string]$ad[1]['id']; status = 'notApplicable'; reason = 'Cloud-only tenant.' }
                [ordered]@{ id = [string]$ad[2]['id']; status = 'pass'; reason = $null }
            )
            @(Get-PostureCompletion -Catalog $Catalog -Result $results -Evidence $ev) | Should -BeNullOrEmpty
            $results += [ordered]@{ id = [string]$ad[2]['id']; status = 'notEvaluated'; reason = 'ad-01-forest-domain.json was not collected' }
            $rows = @(Get-PostureCompletion -Catalog $Catalog -Result $results -Evidence $ev)
            $rows.Count | Should -Be 1
            $rows[0].checks | Should -Be 1
            $rows[0].bring | Should -Match '-Client <the client folder>$' -Because 'a run that does not record its client folder says so in the command'
        }
    }

    # evidenceAnyOf: one member of a group is enough for the engine, so a check does not wait for a member another
    # member stands in for, unless its own reason names the missing one (ID-088 reads both of its files and says so).
    # Before 2026-12-09 every absent member was counted.
    It 'counts a check against an absent member of its any-of group only when no other member is here or its reason names it' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root; Catalog = $script:Catalog } {
            param($Root, $Catalog)
            $ev = Join-Path $Root 'any-of'; New-Item -ItemType Directory -Path $ev | Out-Null
            $azure = { param([object[]] $Results) @(@(Get-PostureCompletion -Catalog $Catalog -Result $Results -Evidence $ev) | Where-Object { $_.id -eq 'azure' }) }
            # Neither credential file is here: ID-088 waits for both.
            $neither = [ordered]@{ id = 'ID-088'; status = 'notEvaluated'; reason = 'Not enough evidence: none of 10-app-federated-credentials.json, az-25-managed-identity-federated-credentials.json was collected.' }
            $rows = @(& $azure @($neither))
            $rows.Count | Should -Be 1
            $rows[0].checks | Should -Be 1
            $rows[0].checkIds | Should -Be @('ID-088')
            # The app registrations' file is here, and the check lacks something else: Azure would not answer it.
            '[]' | Set-Content (Join-Path $ev '10-app-federated-credentials.json')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $other = [ordered]@{ id = 'ID-088'; status = 'notEvaluated'; reason = 'Whether a GitHub or GitLab credential trusts a path that can be renamed is not known: 10-app-federated-credentials-summary.json was not collected, so whether every app registration was read is not known.' }
            & $azure @($other) | Should -BeNullOrEmpty -Because 'the check waits for the Entra summary, not for Azure'
            # Its reason names the managed identities' file: it waits for Azure.
            $named = [ordered]@{ id = 'ID-088'; status = 'notEvaluated'; reason = 'Whether a GitHub or GitLab credential trusts a path that can be renamed is not known: az-25-managed-identity-federated-credentials.json was not collected, so the federated credentials of user-assigned managed identities are not known.' }
            $rows = @(& $azure @($named))
            $rows.Count | Should -Be 1
            $rows[0].checks | Should -Be 1
        }
    }

    # The other side of the rule: a reason that names none of the check's files says nothing about which one it
    # waits for, so the absent member still counts. Graph's SharePoint settings alone leave CL-002 and its kind waiting
    # for the SharePoint admin read, and an Exchange check whose group has another member here still waits for Exchange.
    It 'still counts a check against an absent member of its any-of group when its reason names none of its files (<Entry>)' -ForEach @(
        @{ Entry = 'sharepoint-admin'; Present = 'spo-tenant-settings-graph'; Ids = @('CL-002', 'CL-003', 'CL-005'); Reason = 'Graph''s SharePoint settings do not include the Anyone link expiry. It needs the SharePoint admin read: the TenantKeep SharePoint app for named admins (deploy/setup/Grant-PostureSharePointAccess.ps1), or the Windows collector, Get-SpoBaseline.ps1.' }
        # M143 item 8: EM-025's reason is the email provider's own, read from it below, not one written for the test.
        @{ Entry = 'exchange'; Present = '10-service-principals'; Ids = @('EM-025'); Reason = $null }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root; Catalog = $script:Catalog; Entry = $Entry; Present = $Present; Ids = $Ids; Reason = $Reason } {
            param($Root, $Catalog, $Entry, $Present, $Ids, $Reason)
            if (-not $Reason) {
                # Exchange read without its mailbox list (an Exchange file is there), and the service principals read.
                $said = Join-Path $Root "any-of-reason-$Entry"; New-Item -ItemType Directory -Path $said | Out-Null
                foreach ($f in '10-service-principals', 'exo-01-organization-config') { '[]' | Set-Content (Join-Path $said "$f.json") }
                $Reason = [string](Get-PostureEmailFact -Evidence $said).notEvaluated['EM-025']
                $Reason | Should -Match '^exo-12-remote-powershell-users was not collected' -Because 'the test stands on the provider''s own reason'
            }
            $ev = Join-Path $Root "any-of-unnamed-$Entry"; New-Item -ItemType Directory -Path $ev | Out-Null
            '[]' | Set-Content (Join-Path $ev "$Present.json")
            $results = @(foreach ($id in $Ids) { [ordered]@{ id = $id; status = 'notEvaluated'; reason = $Reason } })
            $rows = @(@(Get-PostureCompletion -Catalog $Catalog -Result $results -Evidence $ev) | Where-Object { $_.id -eq $Entry })
            $rows.Count | Should -Be 1
            $rows[0].checks | Should -Be $Ids.Count
        }
    }

    # M143 item 7: a present member read in part does not stand in for an absent one. The engine makes the check not
    # evaluated "Read in part" unless one member of the group is there whole (Invoke-PostureCheckEvaluation), so the
    # check waits for the absent member as much as for the one read in part, and counts on the absent member's row
    # even when its reason names the one read in part. Before M143 it was counted on neither.
    It 'counts a check against an absent member of its any-of group when the member that is here was read in part' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root; Catalog = $script:Catalog } {
            param($Root, $Catalog)
            $run = Join-Path $Root 'any-of-in-part'
            foreach ($d in 'evidence', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $d) -Force | Out-Null }
            $ev = Join-Path $run 'evidence'
            '[]' | Set-Content (Join-Path $ev '10-service-principals.json')
            $step = 'Service principals'
            $message = 'Graph stopped after the third page of 10-service-principals.json.'
            @(
                @{ kind = 'step'; state = 'started'; collector = 'Entra'; step = $step }
                @{ kind = 'file'; name = '10-service-principals'; rows = 0; bytes = 2; collector = 'Entra'; step = $step }
                @{ kind = 'step'; state = 'failed'; collector = 'Entra'; step = $step; cause = 'throttled'; message = $message }
            ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath (Join-Path $run 'logs' 'journal.jsonl')
            Clear-PostureEvidenceCache -Confirm:$false
            foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } }
            @(Get-PosturePartialEvidence -Folder $ev | ForEach-Object { [string]$_.name }) | Should -Be @('10-service-principals') -Because 'the test needs the file read in part'
            # The engine's sentence for a file read in part, with the step's message that names it.
            $reason = "Read in part: 10-service-principals was written by the step '$step', which then failed: $($message.TrimEnd('.')). Run Health says why; Resume-PostureRun -Path <run folder> collects it again."
            $rows = @(@(Get-PostureCompletion -Catalog $Catalog -Result @([ordered]@{ id = 'EM-025'; status = 'notEvaluated'; reason = $reason }) -Evidence $ev) | Where-Object { $_.id -eq 'exchange' })
            $rows.Count | Should -Be 1
            $rows[0].checkIds | Should -Be @('EM-025')
        }
    }

    # A run whose plan skipped a collector can hold files of it all the same (a partial or hand-made run; the demo holds
    # az-11-m365-backup.json). Before 2026-12-09 the note said only "Skipped when the run started", and the same for a
    # subscription list read in part.
    It 'says which files of a skipped collector are in the evidence: <Case>' -ForEach @(
        @{ Case = 'another Azure file'; Files = @('az-11-m365-backup'); Partial = @(); Note = 'The run plan says Azure was skipped when the run started (Azure not read: no Azure session), yet az-11-m365-backup.json is in the evidence.' }
        @{ Case = 'the subscription list read in part'; Files = @('az-01-subscriptions'); Partial = @('az-01-subscriptions'); Note = 'The run plan says Azure was skipped when the run started (Azure not read: no Azure session), yet az-01-subscriptions.json (read in part) is in the evidence.' }
        @{ Case = 'seven other Azure files'; Files = @('az-02-defender-pricings', 'az-02-security-contacts', 'az-03-policy-assignments', 'az-03-policy-compliance', 'az-04-activity-log-exports', 'az-05-x', 'az-06-x'); Partial = @(); Note = 'The run plan says Azure was skipped when the run started (Azure not read: no Azure session), yet az-02-defender-pricings.json, az-02-security-contacts.json, az-03-policy-assignments.json, az-03-policy-compliance.json, az-04-activity-log-exports.json and 2 more are in the evidence.' }
        @{ Case = 'the subscription list read whole beside two more'; Files = @('az-01-subscriptions', 'az-11-m365-backup', 'az-02-defender-pricings'); Partial = @('az-11-m365-backup'); Note = 'The run plan says Azure was skipped when the run started (Azure not read: no Azure session), yet az-01-subscriptions.json is in the evidence and was read, and az-02-defender-pricings.json and az-11-m365-backup.json (read in part) are in the evidence.' }
    ) {
        $run = & $script:NewRun "skipped-held-$($Files.Count)-$($Partial.Count)" @{ planned = @('Entra'); skipped = @{ Azure = 'Azure not read: no Azure session' } }
        $ev = Join-Path $run 'evidence'
        foreach ($f in $Files) { '[]' | Set-Content (Join-Path $ev "$f.json") }
        $journal = @(foreach ($f in $Partial) {
                @{ kind = 'step'; state = 'started'; collector = 'Azure'; step = "Read $f" }
                @{ kind = 'file'; name = $f; rows = 0; bytes = 2; collector = 'Azure'; step = "Read $f" }
                @{ kind = 'step'; state = 'failed'; collector = 'Azure'; step = "Read $f"; cause = 'throttled'; message = 'The run stopped.' }
            })
        if ($journal.Count) { $journal | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath (Join-Path $run 'logs' 'journal.jsonl') }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false; foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
        $r = New-PostureReport -Evidence $ev -PassThru 6>$null
        $az = @($r.Report.completion | Where-Object { $_.id -eq 'azure' })
        $az.Count | Should -Be 1
        $az[0].note | Should -Be $Note
        $az[0].note | Should -Not -MatchExactly 'Skipped when the run started'
    }

    It 'lists every source in Run Health with where the run stands, also when nothing is missing' {
        # "To Complete This Assessment" speaks only when a check waits. A run that lacks nothing then explained
        # nothing, and a reader could not tell "not needed for this tenant" from "nobody told me".
        $run = & $script:NewRun 'sources' @{ skipped = @{ Azure = 'the profile says azure: none' } }
        # A cloud-only tenant, by its profile: nothing waits for an Active Directory read.
        $client = Join-Path $script:Root 'client of sources'
        '{ "version": 1, "identityModel": "cloud-only" }' | Set-Content (Join-Path $client 'profile.json')
        $r = New-PostureReport -Evidence (Join-Path $run 'evidence') -Client $client -PassThru 6>$null
        $sources = @($r.Report.runHealth.sources)
        @($sources.id | Sort-Object) | Should -Be @($script:Entries | ForEach-Object { [string]$_['id'] } | Sort-Object) -Because 'every entry of the catalog is a row, once'
        $by = @{}; foreach ($s in $sources) { $by[[string]$s.id] = $s }
        $by['entra'].state | Should -Be 'collected'
        $by['entra'].detail | Should -Match '^\d+ files\.'
        $by['active-directory'].state | Should -Be 'notNeeded' -Because 'the profile says the tenant does not sync from a domain'
        $by['active-directory'].detail | Should -Be 'No check in this run waits for it. Needed by: A tenant that syncs users from an on-premises Active Directory domain.'
        $by['azure'].state | Should -Be 'notCollected'
        $by['azure'].detail | Should -Match '^Waiting on the profile, which says azure: none, so Azure was not read\. .*To Complete This Assessment'
        @($sources.state)[0] | Should -Be 'collected' -Because 'what the run holds comes first'
        @($sources.state)[-1] | Should -Be 'notNeeded'
        $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
        $html | Should -Match '<h3>Where This Run&#39;s Evidence Comes From</h3>|<h3>Where This Run''s Evidence Comes From</h3>'
        $html | Should -Match '<td>Active Directory \(the on-premises domain\)</td><td><span class="status notApplicable">Not needed here</span></td>'
        (Get-Content -Raw (@($r.Files) -like '*.md')[0]) | Should -Match '(?m)^\| Entra ID \| Collected \| \d+ files\. \|\r?$'
    }

    It 'says Active Directory is not collected when a hybrid tenant has no AD read, and collected once it has' {
        $run = & $script:NewRun 'sources-hybrid'
        ConvertTo-Json -InputObject @(@{ id = 't'; features = @{ passwordSyncEnabled = $true } }) -Depth 5 | Set-Content (Join-Path $run 'evidence' '01-onprem-sync-features.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $ad = @((New-PostureReport -Evidence (Join-Path $run 'evidence') -PassThru 6>$null).Report.runHealth.sources | Where-Object { $_.id -eq 'active-directory' })[0]
        $ad.state | Should -Be 'notCollected'
        $ad.detail | Should -Match '^\d+ checks wait for it\. '
        '{ "DomainName": "contoso.example" }' | Set-Content (Join-Path $run 'evidence' 'ad-01-domain.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $after = @((New-PostureReport -Evidence (Join-Path $run 'evidence') -PassThru 6>$null).Report.runHealth.sources | Where-Object { $_.id -eq 'active-directory' })[0]
        $after.files | Should -Be 1
    }

    It 'offers the command to collect again only when collecting again can change something' {
        # Seen on a live run: five steps that wait for a licence or for a read Microsoft does not give the sign-in,
        # under "After granting a role, collect only what failed" and a command that would have said the same again.
        $run = & $script:NewRun 'no-retry'
        $errors = Join-Path $run 'errors' 'errors.jsonl'
        @(
            @{ collector = 'Teams'; step = 'Teams app availability'; message = 'Not readable with this sign-in: the Teams module reads Get-AllM365TeamsApps with a Microsoft 365 token (substrate.office.com) that a session opened with access tokens does not carry.' }
            @{ collector = 'Entra'; step = 'Lifecycle workflows'; message = 'Forbidden: Entra ID Governance (Entra Suite) is not licensed in this tenant, or LifecycleWorkflows.Read.All was not consented. GV-005 needs that licence.' }
        ) | ForEach-Object { $_ | ConvertTo-Json -Compress } | Set-Content $errors
        $r = New-PostureReport -Evidence (Join-Path $run 'evidence') -PassThru 6>$null
        $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
        $html | Should -Match '2 step\(s\) could not be read\. Each row says why\. None of them is fixed by collecting again'
        $html | Should -Not -Match 'id="cmd-resume"'
        $html | Should -Match 'Run Health</a> says why for each; none of them is fixed by collecting again'
        (Get-Content -Raw (@($r.Files) -like '*.md')[0]) | Should -Match '2 step\(s\) could not be read\. None of them is fixed by collecting again'

        Add-Content $errors (@{ collector = 'Entra'; step = 'Risky users'; message = 'Response status code does not indicate success: Forbidden (Forbidden).' } | ConvertTo-Json -Compress)
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $again = Get-Content -Raw (@((New-PostureReport -Evidence (Join-Path $run 'evidence') -PassThru 6>$null).Files) -like '*.html')[0]
        $again | Should -Match 'After granting a role, collect only what failed'
        $again | Should -Match '<code id="cmd-resume">Resume-PostureRun -Path '
    }

    It 'says nothing in the Conditional Access tier, where the other domains are not waiting for evidence' {
        $run = & $script:NewRun 'free-tier'
        # No licence: the one under the home root is looked for in a temporary folder, not the real home folder.
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { Join-Path $script:Root 'home' }
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
        try { $r = New-PostureReport -Evidence (Join-Path $run 'evidence') -PassThru 6>$null 3>$null }
        finally { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } } }
        @($r.Report.completion) | Should -BeNullOrEmpty
        Get-Content -Raw (@($r.Files) -like '*.html')[0] | Should -Not -Match 'To Complete This Assessment'
        Get-Content -Raw (@($r.Files) -like '*.html')[0] | Should -Not -Match 'Evidence Comes From' -Because 'the source list is about every domain, and this tier reports one'
    }
}

Describe 'A site permissions report saved straight into imports' {
    BeforeAll {
        $script:Csv = {
            param([string] $Path, [string] $Tenant = '33333333-3333-3333-3333-333333333333', [switch] $Other)
            if ($Other) { "Name,Value`nA,1" | Set-Content $Path; return }
            "Site URL,Site Name,Anyone link count,People In Your Org link count,EEEU permission count,Everyone permission count,Report Date,TenantID`nhttps://contoso.sharepoint.com/sites/hr,HR,2,5,1,0,2026-11-18,$Tenant" | Set-Content $Path
        }
    }

    It 'is filed once with the cmdlet''s checks, and a CSV of something else is left alone' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root; Csv = $script:Csv } {
            param($Root, $Csv)
            $client = Join-Path $Root 'client-drop'; New-Item -ItemType Directory -Path (Join-Path $client 'imports') -Force | Out-Null
            $report = Join-Path $client 'imports' 'SitePermissions.csv'; & $Csv $report
            $other = Join-Path $client 'imports' 'something-else.csv'; & $Csv $other -Other
            $target = Add-PostureSharingReportFile -Client $client -Path $report -TenantId '33333333-3333-3333-3333-333333333333' -Confirm:$false
            $target | Should -Be (Join-Path $client 'imports' 'sam-dag' 'site-permissions-sharepoint-2026-11-18.csv')
            $target | Should -Exist
            Add-PostureSharingReportFile -Client $client -Path $report -TenantId '33333333-3333-3333-3333-333333333333' -Confirm:$false | Should -BeNullOrEmpty -Because 'it is already filed, byte for byte'
            Add-PostureSharingReportFile -Client $client -Path $other -Confirm:$false | Should -BeNullOrEmpty
            { Add-PostureSharingReportFile -Client $client -Path $other -Strict -Confirm:$false } | Should -Throw '*is not the Site permissions across your organization report*'
            $report | Should -Exist -Because 'the admin''s file is never moved or deleted'
        }
    }

    It 'is refused when it is another tenant''s' {
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root; Csv = $script:Csv } {
            param($Root, $Csv)
            $client = Join-Path $Root 'client-wrong'; New-Item -ItemType Directory -Path (Join-Path $client 'imports') -Force | Out-Null
            $report = Join-Path $client 'imports' 'SitePermissions.csv'; & $Csv $report '44444444-4444-4444-4444-444444444444'
            { Add-PostureSharingReportFile -Client $client -Path $report -TenantId '33333333-3333-3333-3333-333333333333' -Confirm:$false } | Should -Throw '*is for tenant 44444444*Nothing was filed*'
            Join-Path $client 'imports' 'sam-dag' | Should -Not -Exist
        }
    }
}
