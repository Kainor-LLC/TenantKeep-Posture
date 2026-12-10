# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-azure-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $env:TKP_AZ_FIXTURE = (Join-Path $PSScriptRoot 'Fixtures' 'AzureFixture.ps1')

    Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Group.Read.All') } }
    Mock -ModuleName TenantKeep.Posture Start-Transcript { }
    Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
    Mock -ModuleName TenantKeep.Posture Test-PostureAzureSession { $env:TKP_AZ_CONNECTED -eq '1' }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery { . $env:TKP_AZ_FIXTURE; @(Get-AzureFixtureQuery -Query $Query) }
    # The stand-ins record each address's api-version as the real entry points do (Invoke-PostureAzureRest, tested in
    # AzureRequests.Tests.ps1), so the run's collection.json can be held to what the collector asked for. A mock's body
    # runs in this file's scope, so the module's own recorder is called inside the module.
    Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureRequest { & (Get-Module TenantKeep.Posture) { param($p) Add-PostureAzureApiVersion -Target $p } $Path; . $env:TKP_AZ_FIXTURE; @(Get-AzureFixtureRequest -Path $Path) }
    # Microsoft 365 pay-as-you-go: sub-1 pays for Backup; Backup protects SharePoint and OneDrive but not Exchange.
    Mock -ModuleName TenantKeep.Posture Invoke-PostureCostQuery { & (Get-Module TenantKeep.Posture) { param($p) Add-PostureAzureApiVersion -Target $p } $Path; if ($Path -match '/subscriptions/sub-1/') { @([ordered]@{ Cost = 12.5; ServiceName = 'Microsoft 365 Backup'; Currency = 'USD' }, [ordered]@{ Cost = 80; ServiceName = 'Virtual Machines'; Currency = 'USD' }) } else { @() } }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest -ParameterFilter { $Uri -like 'solutions/backupRestore*' } {
        switch -Regex ($Uri) {
            '/sharePointProtectionPolicies' { @(@{ status = 'active' }) }
            '/oneDriveForBusinessProtectionPolicies' { @(@{ status = 'active' }) }
            '/exchangeProtectionPolicies' { @(@{ status = 'inactive' }) }
            default { @{ serviceStatus = @{ status = 'enabled' } } }
        }
    }
}

AfterAll {
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
    Remove-Item Env:TKP_AZ_FIXTURE, Env:TKP_AZ_CONNECTED -ErrorAction SilentlyContinue
}

Describe 'Invoke-PostureCollection -Collector Azure' {
    Context 'connected' {
        BeforeAll {
            $env:TKP_AZ_CONNECTED = '1'
            $script:Folder = Join-Path $script:Root 'run1'
            $script:Result = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $script:Folder -PassThru -WarningAction SilentlyContinue
            $script:Read = { param([string] $n) Get-Content -Raw (Join-Path $script:Folder "$n.json") | ConvertFrom-Json -AsHashtable }
            # An app registration with a GitHub credential on the repository's numeric ids, and its summary: ID-088
            # then turns on the managed identities alone.
            $script:CleanApps = {
                param([string] $Into)
                ConvertTo-Json -InputObject @(@{ Id = 'o1'; AppId = 'a1'; DisplayName = 'Deploy'; CredentialId = 'f1'; CredentialName = 'gh'; Issuer = 'https://token.actions.githubusercontent.com'; Subject = 'repo:owner@1/repo@2:ref:refs/heads/main' }) | Set-Content -LiteralPath (Join-Path $Into '10-app-federated-credentials.json')
                ConvertTo-Json -InputObject @{ Applications = 1; ApplicationsWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 } | Set-Content -LiteralPath (Join-Path $Into '10-app-federated-credentials-summary.json')
            }
            # Identity evidence for the joins and the CA snapshot for the management plane policy.
            $fx = Initialize-CollectionFixture -Root (Join-Path $script:Root 'a1')
            foreach ($f in '06-users', '07-groups', '10-service-principals') { if (Test-Path (Join-Path $fx "$f.json")) { Copy-Item (Join-Path $fx "$f.json") $script:Folder } }
            Copy-Item (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot' 'policies.json') $script:Folder
        }

        It 'records in collection.json the provider namespace and api-version of every Azure request, each one the inventory lists' {
            $m = & $script:Read 'collection'
            $versions = @($m['azureApiVersions'])
            foreach ($v in 'Microsoft.Security 2024-01-01', 'Microsoft.Authorization 2015-06-01', 'Microsoft.CostManagement 2023-11-01', 'Microsoft.SecurityInsights 2024-09-01', 'Microsoft.ManagedIdentity 2024-11-30') { $versions | Should -Contain $v }
            $versions | Should -Be @($versions | Sort-Object -Unique) -Because 'each is listed once, in order'
            # Every version a run records is one upkeep/azure-inventory.json lists, so the weekly check covers it.
            $inventory = Get-Content -Raw (Join-Path $PSScriptRoot '..' 'upkeep' 'azure-inventory.json') | ConvertFrom-Json
            $known = @($inventory.versions | ForEach-Object { "$($_.namespace.ToLowerInvariant()) $($_.version)" })
            foreach ($v in $versions) { $known | Should -Contain $v.ToLowerInvariant() }
            $m['graphApiVersions'] | Should -Not -Contain 'Microsoft.Security 2024-01-01' -Because 'the Graph versions are kept apart'
        }

        It 'writes the az-* files and records the subscriptions' {
            foreach ($n in 'az-01-subscriptions', 'az-01-management-groups', 'az-02-defender-pricings', 'az-02-security-contacts', 'az-02-secure-scores', 'az-02-assessments-summary', 'az-02-assessments-top', 'az-03-policy-assignments', 'az-04-activity-log-exports', 'az-05-role-definitions-custom', 'az-05-role-assignments', 'az-05-classic-administrators', 'az-06-resources-by-type', 'az-06-resources-summary', 'az-06-management-locks', 'az-05-role-assignments-inherited', 'az-06-vaults', 'az-07-keyvaults', 'az-07-storage', 'az-07-sql-servers', 'az-08-entra-connect-health', 'az-09-entra-diagnostic-settings') {
                Join-Path $script:Folder "$n.json" | Should -Exist
            }
            $script:Result.Collectors | Should -Be @('Azure')
            $script:Result.Errors.Count | Should -Be 0
            $ports = @(& $script:Read 'az-12-open-management-ports')
            @($ports | ForEach-Object { "$($_.Rule)=$($_.Ports)" }) | Should -Be @('allow-rdp=3389', 'allow-range=22') -Because 'SSH sits inside 20-25; HTTPS is not a management port'
            (& $script:Read 'az-15-sentinel').Connectors | Should -Be 'AzureActiveDirectory, MicrosoftThreatProtection, Office365'
            (& $script:Read 'az-15-sentinel').WorkspaceId | Should -Be '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/law-sec' -Because 'AZ-058 looks it up among the destinations of the Entra diagnostic settings'
            $onboarding = & $script:Read 'az-15-sentinel-summary'
            "$($onboarding.LogWorkspaces), $($onboarding.Contains('OnboardedWorkspaces'))" | Should -Be '3, False' -Because 'the onboarding state is asked only where no Sentinel workspace is listed'
            # What the workspace is set up to do, one row: counts and names of settings, never a rule or an indicator.
            $sentinel = & $script:Read 'az-22-sentinel-settings'
            $sentinel.Workspace | Should -Be 'law-sec'
            $sentinel.RulesEnabled | Should -Be 2 -Because 'a rule that is off is not counted'
            $sentinel.RuleKinds | Should -Be 'Fusion, Scheduled'
            $sentinel.AutomationActive | Should -Be 1 -Because 'a rule past its expiry date no longer runs'
            $sentinel.PlaybookRules | Should -Be 1
            $sentinel.PlaybooksOff | Should -Be 1 -Because 'the Logic App the rule runs is turned off'
            $sentinel.Watchlists | Should -Be 2
            $sentinel.ActiveWatchlists | Should -Be 1 -Because 'one is marked deleted'
            $sentinel.Ueba | Should -Be 'off' -Because 'the setting answers 404 until behaviour analytics is first turned on'
            $sentinel.ThreatIntelConnectors | Should -Be ''
            $sentinel.ThreatIndicators | Should -Be 4500
            $sentinel.HealthLogs | Should -Be 'on'
            $sentinel.RetentionDays | Should -Be 90
            $sentinel.TableRetention | Should -Be 'SigninLogs=365; AuditLogs=90; NetworkAccessTraffic=30' -Because 'only the security tables are kept'
            $sentinel.TablePlans | Should -Be 'SigninLogs=Analytics; AuditLogs=Basic'
            $sentinel.HuntingQueries | Should -Be 1
            $sentinel.Bookmarks | Should -Be 0
            $sentinel.Workbooks | Should -Be 1
            $sentinel.CollectionRules | Should -Be 1
            $sentinel.Solutions | Should -Be 'Microsoft Defender XDR; Microsoft Entra ID'
            $sentinel.NotRead | Should -Be ''
            (& $script:Read 'az-14-backup-vaults').Immutability | Should -Be 'Disabled'
            @(& $script:Read 'az-01-subscriptions' | Where-Object { $_.AtTenantRoot }).Name | Should -Be 'Sandbox'
            @(& $script:Read 'az-03-policy-assignments' | Where-Object { $_.IsMcsb }).Count | Should -Be 1
            $payg = @(& $script:Read 'az-10-m365-payg')
            $payg.SubscriptionId | Should -Be @('sub-1') -Because 'only Microsoft 365 services count, and only subscriptions that pay for them'
            $payg[0].Services.Name | Should -Be @('Microsoft 365 Backup')
            # A budget alerts when one of its notifications is on and goes to someone (an address, a role or an
            # action group).
            $payg[0].Budgets | Should -Be 2
            $payg[0].BudgetsWithAlert | Should -Be 1 -Because 'the second budget has no notification'
            $budgets = @(& $script:Read 'az-13-budgets')
            @($budgets | ForEach-Object { "$($_.SubscriptionId) $($_.Budgets) $($_.BudgetsWithAlert)" }) | Should -Contain 'sub-1 2 1'
            @($budgets | Where-Object { $_.SubscriptionId -ne 'sub-1' } | ForEach-Object { $_.BudgetsWithAlert }) | Should -Not -Contain $null
            (& $script:Read 'az-11-m365-backup').ExchangePolicies | Should -Be 0
        }

        It 'reads the federated credentials of every user-assigned managed identity, one GET each, and counts one deleted since as gone' {
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery -Scope Context -Times 1 -Exactly -ParameterFilter { $Query -match "^resources \| where type =~ 'microsoft\.managedidentity/userassignedidentities'" }
            foreach ($n in 'id-closed', 'id-deploy', 'id-release') {
                Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureAzureRequest -Scope Context -Times 1 -Exactly -ParameterFilter { $Path -ceq "/subscriptions/$(if ($n -eq 'id-closed') { 'sub-2/resourceGroups/rg-ops' } else { 'sub-1/resourceGroups/rg-ci' })/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$n/federatedIdentityCredentials?api-version=2024-11-30" }
            }
            $rows = @(& $script:Read 'az-25-managed-identity-federated-credentials')
            @($rows | ForEach-Object { "$($_.IdentityName)|$($_.SubscriptionId)|$($_.ResourceGroup)|$($_.CredentialName)|$($_.Issuer)|$($_.Subject)" }) | Should -Be @(
                'id-deploy|sub-1|rg-ci|gh-main|https://token.actions.githubusercontent.com|repo:owner/repo:ref:refs/heads/main'
                'id-deploy|sub-1|rg-ci|aks-worker|https://eastus.oic.prod-aks.azure.com/tenant-guid/cluster-1/|system:serviceaccount:apps:worker'
                'id-release|sub-1|rg-ci|gh-release|https://token.actions.githubusercontent.com|repo:owner@1234/repo@5678:environment:production'
            )
            $rows[0].IdentityId | Should -Be '/subscriptions/sub-1/resourceGroups/rg-ci/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-deploy'
            Join-Path $script:Folder 'az-25-managed-identity-federated-credentials.csv' | Should -Exist
            $summary = & $script:Read 'az-25-managed-identity-federated-credentials-summary'
            "$($summary.Identities) $($summary.IdentitiesWithCredentials) $($summary.Credentials) $($summary.CredentialsNotRead) $($summary.Gone)" | Should -Be '3 2 3 0 1' -Because 'id-closed answered 404: it was deleted after the list was read, which is not a read that failed'
            @($script:Result.Errors | Where-Object { $_ -like 'Managed identity federated credentials ::*' }).Count | Should -Be 0
        }

        It 'takes the resource group from the identity''s id, in Azure''s casing, not from Resource Graph''s lower-case column' {
            $folder = Join-Path $script:Root 'mi-casing'
            Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery -ParameterFilter { $Query -match 'microsoft\.managedidentity/userassignedidentities' } { [pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/RG-Build/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-x'; name = 'id-x'; subscriptionId = 'sub-1'; resourceGroup = 'rg-build' } }
            Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureRequest -ParameterFilter { $Path -match 'userAssignedIdentities/id-x/federatedIdentityCredentials' } { @{ name = 'gh'; properties = @{ issuer = 'https://token.actions.githubusercontent.com'; subject = 'repo:owner/repo:ref:refs/heads/main' } } }
            $null = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            @(Get-Content -Raw (Join-Path $folder 'az-25-managed-identity-federated-credentials.json') | ConvertFrom-Json -AsHashtable)[0]['ResourceGroup'] | Should -BeExactly 'RG-Build'
        }

        It 'leaves out of a managed identity credential row what Azure did not send' {
            $folder = Join-Path $script:Root 'mi-unsaid'
            Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery -ParameterFilter { $Query -match 'microsoft\.managedidentity/userassignedidentities' } { [pscustomobject]@{ id = '/subscriptions/sub-1/resourceGroups/rg-ci/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id-x'; name = 'id-x'; subscriptionId = 'sub-1'; resourceGroup = 'rg-ci' } }
            Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureRequest -ParameterFilter { $Path -match 'userAssignedIdentities/id-x/federatedIdentityCredentials' } { @{ name = 'no-issuer'; properties = @{ subject = 'repo:owner/repo:ref:refs/heads/main' } } }
            $null = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            $row = @(Get-Content -Raw (Join-Path $folder 'az-25-managed-identity-federated-credentials.json') | ConvertFrom-Json -AsHashtable)[0]
            $row.Contains('Issuer') | Should -BeFalse -Because 'a property Azure did not send is left out of the row, never written as empty'
            $row['Subject'] | Should -Be 'repo:owner/repo:ref:refs/heads/main'
        }

        It 'writes no managed identity credential file when Resource Graph refuses the list, and ID-088 does not pass on it, even with azure: none in the profile' {
            $folder = Join-Path $script:Root 'mi-refused'
            Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery -ParameterFilter { $Query -match 'microsoft\.managedidentity/userassignedidentities' } { throw 'Resource Graph answered 403: AuthorizationFailed' }
            $r = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            @($r.Errors | Where-Object { $_ -like 'Managed identity federated credentials ::*AuthorizationFailed*' }).Count | Should -Be 1
            Join-Path $folder 'az-25-managed-identity-federated-credentials.json' | Should -Not -Exist
            Join-Path $folder 'az-25-managed-identity-federated-credentials-summary.json' | Should -Not -Exist
            # Clean app registrations beside it: only the managed identities are unknown.
            & $script:CleanApps $folder
            $profilePath = Join-Path $folder 'mi-profile.json'
            '{ "version": 1, "azure": "none", "licenses": ["E5", "P1", "P2"] }' | Set-Content -LiteralPath $profilePath
            $id088 = @((Invoke-PostureChecks -Evidence $folder -Domain identity -ProfilePath $profilePath -OutputPath (Join-Path $folder 'out-mi') -PassThru).results | Where-Object { $_.id -eq 'ID-088' })[0]
            $id088.status | Should -Be 'notEvaluated' -Because 'Azure was collected, so azure: none does not stand for the identities that were not read'
            $id088.reason | Should -Match 'az-25-managed-identity-federated-credentials\.json was not collected'
        }

        It 'resolves role names, scope levels and subscription ids on the assignments' {
            $ra = @(& $script:Read 'az-05-role-assignments')
            @($ra | Where-Object { $_.Id -eq 'ra2' })[0].ScopeLevel | Should -Be 'root'
            @($ra | Where-Object { $_.Id -eq 'ra4' })[0].RoleName | Should -Be 'Contributor'
            @($ra | Where-Object { $_.Id -eq 'ra6' })[0].ScopeLevel | Should -Be 'resource'
            @($ra | Where-Object { $_.Id -eq 'ra6' })[0].SubscriptionId | Should -Be 'sub-1'
            @(& $script:Read 'az-05-role-definitions-custom')[0].Wildcard | Should -BeTrue
        }

        It 'reads the assignments above the subscriptions and the locks from Resource Manager, each assignment once' {
            $above = @(& $script:Read 'az-05-role-assignments-inherited')
            @($above | ForEach-Object { "$(($_.Id -split '/')[-1]) $($_.RoleName) $($_.ScopeLevel)" }) | Should -Be @('ra2 Owner root', 'ra7 Owner managementGroup') -Because 'both subscriptions list them, and one at a subscription is not above it'
            $locks = @(& $script:Read 'az-06-management-locks')
            $locks.Count | Should -Be 1
            $locks[0].LockedScope | Should -Be '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.KeyVault/vaults/kv1'
            Join-Path $script:Folder 'az-06-locks.json' | Should -Not -Exist
        }

        It 'asks for what the questions mean: a NAT gateway''s address is in use, and every rule of a group is read' {
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery -Scope Context -ParameterFilter { $Query -match 'publicipaddresses.*isnull\(properties\.ipConfiguration\) and isnull\(properties\.natGateway\)' }
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery -Scope Context -ParameterFilter { $Query -match 'mv-expand rule = properties\.securityRules limit 2000' -and $Query -match "'::/0'" -and $Query.Contains("contains '`"::/0`"'") }
        }

        It 'asks Resource Manager about a SQL server whose Entra-only setting Resource Graph leaves out' {
            $folder = Join-Path $script:Root 'sql'
            New-Item -ItemType Directory -Path $folder | Out-Null
            Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery -ParameterFilter { $Query -match 'microsoft\.sql/servers' } {
                foreach ($n in 'sql-passwords', 'sql-entra', 'sql-unseen') { [pscustomobject]@{ id = "/subscriptions/sub-sql/resourceGroups/rg1/providers/Microsoft.Sql/servers/$n"; name = $n; subscriptionId = 'sub-sql'; aadOnly = $null; publicNetworkAccess = 'Enabled' } }
                [pscustomobject]@{ id = '/subscriptions/sub-1/x/sql-said'; name = 'sql-said'; subscriptionId = 'sub-1'; aadOnly = $false; publicNetworkAccess = 'Enabled' }
            }
            $null = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -WarningAction SilentlyContinue
            $sql = @{}; foreach ($x in @(Get-Content -Raw (Join-Path $folder 'az-07-sql-servers.json') | ConvertFrom-Json -AsHashtable)) { $sql[$x.Name] = $x.EntraOnlyAuthentication }
            $sql['sql-passwords'] | Should -BeExactly $false -Because 'asked to expand the administrators, it has none'
            $sql['sql-entra'] | Should -BeTrue
            $sql['sql-said'] | Should -BeFalse
            $null -eq $sql['sql-unseen'] | Should -BeTrue
        }

        It 'keeps the SQL servers of the other subscriptions when one refuses, and a server signed in to with passwords still fails AZ-021' {
            $folder = Join-Path $script:Root 'sql-refused'
            New-Item -ItemType Directory -Path $folder | Out-Null
            Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery -ParameterFilter { $Query -match 'microsoft\.sql/servers' } {
                foreach ($s in 'sub-no', 'sub-sql') { foreach ($n in 'sql-passwords', 'sql-entra') { [pscustomobject]@{ id = "/subscriptions/$s/resourceGroups/rg1/providers/Microsoft.Sql/servers/$n"; name = "$s $n"; subscriptionId = $s; aadOnly = $null; publicNetworkAccess = 'Enabled' } } }
            }
            Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureRequest -ParameterFilter { $Path -match '/subscriptions/sub-no/providers/Microsoft\.Sql/' } { throw 'Forbidden: no read on this subscription.' }
            $null = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -WarningAction SilentlyContinue
            $sql = @{}; foreach ($x in @(Get-Content -Raw (Join-Path $folder 'az-07-sql-servers.json') | ConvertFrom-Json -AsHashtable)) { $sql[$x.Name] = $x.EntraOnlyAuthentication }
            $sql['sub-sql sql-passwords'] | Should -BeExactly $false
            $sql['sub-sql sql-entra'] | Should -BeTrue
            $null -eq $sql['sub-no sql-entra'] | Should -BeTrue
            @(Get-Content -LiteralPath (Join-Path $folder 'errors.txt') | Where-Object { $_ -match 'Azure SQL servers could not be read for 1 of 2 subscriptions' }).Count | Should -Be 1
            $pf = Join-Path $folder 'profile.json'; '{ "version": 1, "azure": "workloads" }' | Set-Content -LiteralPath $pf
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $r = @((Invoke-PostureChecks -Evidence $folder -Domain azure -ProfilePath $pf -PassThru).results | Where-Object { $_.id -eq 'AZ-021' })[0]
            $r.status | Should -Be 'fail' -Because $r.reason
            @($r.affected).name | Should -Be @('sub-sql sql-passwords')
        }

        It 'writes no retention for a Sentinel workspace whose answer does not say it, never 0, and AZ-045 has no answer' {
            $folder = Join-Path $script:Root 'no-retention'
            Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureRequest -ParameterFilter { $Path -match '/workspaces/law-sec\?api-version' } { @{ properties = @{} } }
            $null = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -WarningAction SilentlyContinue
            $sentinel = @(Get-Content -Raw (Join-Path $folder 'az-22-sentinel-settings.json') | ConvertFrom-Json -AsHashtable | Where-Object { $_.Workspace -eq 'law-sec' })[0]
            $sentinel.Contains('RetentionDays') | Should -BeTrue
            $null -eq $sentinel['RetentionDays'] | Should -BeTrue -Because 'a retention Azure did not give is not known, and was written as 0 days'
            $pf = Join-Path $folder 'profile.json'; '{ "version": 1, "azure": "workloads" }' | Set-Content -LiteralPath $pf
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $r = @((Invoke-PostureChecks -Evidence $folder -Domain azure -ProfilePath $pf -PassThru).results | Where-Object { $_.id -eq 'AZ-045' })[0]
            $r.status | Should -Be 'notEvaluated' -Because $r.reason
        }

        It 'leaves out of a row what Azure did not return, and writes a destination that is not set as none' {
            # The Free plans came without a sub-plan: the row leaves it out rather than say it is null.
            $plans = @(& $script:Read 'az-02-defender-pricings')
            $free = @($plans | Where-Object { $_['SubscriptionId'] -eq 'sub-1' -and $_['Plan'] -eq 'StorageAccounts' })[0]
            $free.Contains('SubPlan') | Should -BeFalse
            $free['Tier'] | Should -Be 'Free'
            @($plans | Where-Object { $_['Plan'] -eq 'VirtualMachines' })[0]['SubPlan'] | Should -Be 'P2'
            # A diagnostic setting names the destinations it sends to; one it does not name is none, and the row
            # says so as null on every row, which AZ-006 and ID-014 read as no such destination.
            $export = @(& $script:Read 'az-04-activity-log-exports' | Where-Object { $_['SubscriptionId'] -eq 'sub-1' })[0]
            $export.Contains('EventHub') | Should -BeTrue
            $export['EventHub'] | Should -BeNullOrEmpty
        }

        It 'summarises hygiene and parses the Entra diagnostic categories' {
            $s = & $script:Read 'az-06-resources-summary'
            $s.UnattachedDisks | Should -Be 2
            $s.EmptyResourceGroups | Should -Be 0
            @(& $script:Read 'az-09-entra-diagnostic-settings')[0].Categories | Should -Be @('AuditLogs', 'SignInLogs')
        }

        It 'reads the root management group''s settings and where Intune sends its logs (AZ-054, DEV-048)' {
            $mg = & $script:Read 'az-01-management-group-settings'
            $mg.RootGroup | Should -Be 'tenant-guid'
            $mg.SettingsFound | Should -BeTrue
            $mg.RequireAuthorizationForGroupCreation | Should -BeTrue
            $intune = @(& $script:Read 'az-24-intune-diagnostic-settings')
            $intune.Count | Should -Be 1
            @($intune[0].Categories) | Should -Be @('AuditLogs') -Because 'a log that is off is not sent'
        }

        It 'records a root group that is not there or has no settings, and logs a refusal' {
            try {
                foreach ($c in @(@{ m = 'none'; root = $null; found = $false; errors = 0 }, @{ m = 'unset'; root = 'tenant-guid'; found = $false; errors = 0 }, @{ m = 'refuse'; root = ''; found = $null; errors = 1 })) {
                    $env:TKP_AZ_MGROOT = $c.m
                    $folder = Join-Path $TestDrive "mgroot-$($c.m)"
                    $null = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
                    $file = Join-Path $folder 'az-01-management-group-settings.json'
                    $errorsFile = Join-Path $folder 'errors.txt'
                    @($(if (Test-Path -LiteralPath $errorsFile) { Get-Content -LiteralPath $errorsFile }) | Where-Object { $_ -like 'Azure management group settings*' }).Count | Should -Be $c.errors -Because $c.m
                    if ($c.errors) { Test-Path -LiteralPath $file | Should -BeFalse; continue }
                    $mg = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable
                    $mg['RootGroup'] | Should -Be $c.root
                    $mg['SettingsFound'] | Should -Be $c.found
                    $mg.ContainsKey('RequireAuthorizationForGroupCreation') | Should -BeFalse
                }
            }
            finally { Remove-Item Env:TKP_AZ_MGROOT -ErrorAction SilentlyContinue }
        }

        It 'counts the Azure AI accounts of each subscription by kind, never a row per account' {
            $kinds = @(& $script:Read 'az-06-ai-accounts-by-kind')
            @($kinds | ForEach-Object { "$($_.SubscriptionId)|$($_.Kind)=$($_.Count)" }) | Should -Be @('sub-1|OpenAI=1', 'sub-1|SpeechServices=2')
            $script:Result.Errors.Count | Should -Be 0
        }

        It 'reads what Azure Policy found: resources evaluated and breaking for each subscription, and the assignments most break' {
            $bySub = @(& $script:Read 'az-03-policy-compliance')
            @($bySub | ForEach-Object { "$($_.SubscriptionId) $($_.NonCompliant)/$($_.Resources)" }) | Should -Be @('sub-1 12/40', 'sub-2 3/10')
            @(& $script:Read 'az-03-policy-noncompliant-assignments')[0].Resources | Should -Be 11
        }

        It 'reads the Azure Lighthouse delegations with who manages what, with which roles, and keeps one whose definition cannot be read' {
            # The fixture answers the Resource Graph table Microsoft documents, managedservicesresources, and refuses
            # any other spelling the way Azure does.
            @($script:Result.Errors | Where-Object { $_ -like 'Azure Lighthouse delegations*' }) | Should -BeNullOrEmpty
            $rows = @(& $script:Read 'az-17-lighthouse-delegations')
            $rows.Count | Should -Be 3
            $rows[0].ManagedByTenantName | Should -Be 'Fabrikam Managed Services'
            $rows[0].Roles | Should -Be 'acdd72a7-3385-48ef-bd42-f606fba81ae7;b24988ac-6180-42a0-ab88-20f7382dd24c' -Because 'a role is kept by its id, whether Azure gave the id or its full path'
            $rows[0].Principals | Should -Be 2
            $rows[1].ResourceGroup | Should -Be 'rg1'
            $rows[2].DefinitionRead | Should -BeFalse
            $rows[2].Roles | Should -BeNullOrEmpty
        }

        It 'saves what each firewall and WAF policy does, as flags and counts and not the rules themselves' {
            $fw = @(& $script:Read 'az-18-firewall-policies')
            @($fw.Name) | Should -Be @('fw-hub', 'fw-edge')
            $fw[0].ThreatIntelMode | Should -Be 'Alert'
            $fw[0].TlsInspection | Should -BeFalse
            $waf = @(& $script:Read 'az-19-waf-policies')
            @($waf | ForEach-Object { "$($_.Kind)/$($_.Name)" }) | Should -Be @('ApplicationGateway/waf-shop', 'ApplicationGateway/waf-unused', 'FrontDoor/fd-main')
            $shop = $waf[0]
            $shop.DefaultRuleSet | Should -BeTrue -Because 'OWASP is the default rule set under its older name'
            $shop.BotRuleSet | Should -BeTrue
            $shop.HttpDdosRuleSet | Should -BeFalse
            $shop.RateLimitRules | Should -Be 1
            $shop.ChallengeRules | Should -Be 0 -Because 'the one challenge rule is turned off'
            $waf[2].CaptchaRules | Should -Be 1
            $shop.HttpDdosRulesOff | Should -Be 0
            @($shop.FrontDoorProfiles).Count | Should -Be 0
            @($waf[2].FrontDoorProfiles) | Should -Be @('/subscriptions/sub-2/resourcegroups/rg-edge/providers/microsoft.cdn/profiles/fd1') -Because 'the profile a security policy that uses the WAF policy belongs to'
            $profiles = @(& $script:Read 'az-23-front-door-profiles')
            @($profiles | ForEach-Object { "$($_.Name)=$($_.Sku)" }) | Should -Be @('fd1=Premium_AzureFrontDoor', 'fd-small=Standard_AzureFrontDoor')
            $waf[2].RequestBodyCheck | Should -BeTrue -Because 'Front Door writes Enabled where Application Gateway writes true'
            Get-Content -Raw (Join-Path $script:Folder 'az-19-waf-policies.json') | Should -Not -Match 'old-challenge' -Because 'the rules are counted, not copied'
        }

        It 'judges the firewall and WAF policies that are in use, and names what each one lacks' {
            $profilePath = Join-Path $script:Root 'profile-net.json'
            '{ "version": 1, "azure": "workloads", "identityModel": "cloud", "licenses": ["E5", "P1", "P2"] }' | Set-Content -LiteralPath $profilePath
            $run = Invoke-PostureChecks -Evidence $script:Folder -Domain azure -ProfilePath $profilePath -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by['AZ-031'].status | Should -Be 'fail'
            @($by['AZ-031'].affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('fw-hub: threat intelligence: Alert, Prod (sub-1)') -Because 'the Standard policy denies, and intrusion detection on the Premium one does too'
            $by['AZ-032'].status | Should -Be 'fail'
            @($by['AZ-032'].affected.name) | Should -Be @('fw-hub') -Because 'TLS inspection is judged on Premium policies only'
            $by['AZ-033'].status | Should -Be 'fail'
            @($by['AZ-033'].affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('waf-shop: mode Detection, Prod (sub-1)') -Because 'a policy attached to nothing is judged by AZ-056'
            $by['AZ-056'].status | Should -Be 'fail'
            @($by['AZ-056'].affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('waf-unused: Application Gateway policy: the policy is off; mode Detection, Prod (sub-1)')
            @((& $script:Read 'az-19-waf-policies').AttachedForContainers) | Should -Be @(0, 0, 0)
            $by['AZ-034'].status | Should -Be 'fail'
            $by['AZ-034'].affected[0].detail | Should -Match '^mode Detection; no HTTP DDoS rule set; no JavaScript challenge rule,'
            $by['AZ-035'].status | Should -Be 'pass'
            $by['AZ-036'].status | Should -Be 'pass'
            $by['AZ-053'].status | Should -Be 'pass' -Because 'the Premium profile has fd-main in front of it, and the Standard one is not judged'
        }

        It 'counts the HTTP DDoS rules an override turns off, and says nothing when an override has no state' {
            InModuleScope TenantKeep.Posture {
                $script:PostureTestRules = @{
                    none = $null
                    off  = @([pscustomobject]@{ ruleGroupName = 'ExcessiveRequests'; rules = @([pscustomobject]@{ ruleId = '500100'; state = 'Disabled' }, [pscustomobject]@{ ruleId = '500110'; state = 'Enabled' }) })
                    both = @([pscustomobject]@{ ruleGroupName = 'ExcessiveRequests'; rules = @([pscustomobject]@{ ruleId = '500100'; state = 'Disabled' }, [pscustomobject]@{ ruleId = '500110'; state = 'Disabled' }) })
                    half = @([pscustomobject]@{ ruleGroupName = 'ExcessiveRequests'; rules = @([pscustomobject]@{ ruleId = '500100'; state = 'Disabled' }, [pscustomobject]@{ ruleId = '500110'; action = 'Log' }) })
                    odd  = @([pscustomobject]@{ ruleGroupName = 'ExcessiveRequests'; rules = @([pscustomobject]@{ ruleId = '500100'; action = 'Log' }) })
                    geo  = @([pscustomobject]@{ ruleGroupName = 'ExcessiveRequests'; rules = @([pscustomobject]@{ ruleId = '500310'; state = 'Disabled' }, [pscustomobject]@{ ruleId = '500320'; state = 'Disabled' }) })
                }
                Mock Invoke-PostureAzureQuery {
                    if ($Query -notmatch "applicationgatewaywebapplicationfirewallpolicies'") { return }
                    foreach ($name in 'none', 'odd', 'off', 'both', 'half', 'geo') {
                        [pscustomobject]@{ name = $name; subscriptionId = 'sub-1'; resourceGroup = 'rg'; attached = 1; state = 'Enabled'; mode = 'Prevention'; bodyCheck = 'true'; customRules = @(); ruleSets = @([pscustomobject]@{ ruleSetType = 'Microsoft_HTTPDDoSRuleSet'; ruleSetVersion = '1.0'; ruleGroupOverrides = $script:PostureTestRules[$name] }) }
                    }
                }
                Mock Invoke-PostureAzureRequest { }
                $folder = Join-Path $TestDrive 'ddos-overrides'
                New-Item -ItemType Directory -Path $folder | Out-Null
                $null = Invoke-PostureAzureCollection -Folder $folder -WarningAction SilentlyContinue
                $rows = @(Get-Content -Raw (Join-Path $folder 'az-19-waf-policies.json') | ConvertFrom-Json -AsHashtable)
                $by = @{}; foreach ($r in $rows) { $by[$r.Name] = $r }
                $by.none.HttpDdosRulesOff | Should -Be 0
                $by.geo.HttpDdosRulesOff | Should -Be 0 -Because 'the geo rules are in preview and are not counted'
                $by.off.HttpDdosRulesOff | Should -Be 1
                $by.both.HttpDdosRulesOff | Should -Be 2
                $by.half.HttpDdosRulesOff | Should -BeNullOrEmpty -Because 'the other rule may be off as well, which fails AZ-034'
                $by.odd.Contains('HttpDdosRulesOff') | Should -BeTrue
                $by.odd.HttpDdosRulesOff | Should -BeNullOrEmpty -Because 'an override that does not say whether its rule is on leaves the count unknown'
            }
        }

        It 'works out which public IPs have DDoS protection, their own or their network''s, and which it cannot place' {
            $ips = @(& $script:Read 'az-21-public-ip-ddos')
            @($ips | ForEach-Object { "$($_.Name)=$($_.Protected)" }) | Should -Be @('pip-web=False', 'pip-fw=True', 'pip-lb=True', 'pip-odd=') -Because 'an address attached to nothing is left out, and one that cannot be placed is unknown, not unprotected'
            ($ips | Where-Object Name -eq 'pip-lb').VirtualNetwork | Should -Be 'vnet-hub' -Because 'a load balancer is placed through the interface behind it'
            ($ips | Where-Object Name -eq 'pip-web').AttachedTo | Should -Be 'network interface'
        }

        It 'reads the diagnostic settings of firewalls, gateways, Front Door and protected addresses, and counts what it could not read' {
            $rows = @(& $script:Read 'az-20-network-diagnostics')
            @($rows | ForEach-Object { "$($_.Kind)/$($_.Name): $($_.Read) $($_.LogsToDestination) $($_.Destinations)".Trim() }) | Should -Be @(
                'Azure Firewall/fw1: True True Log Analytics'
                'Application Gateway/agw1: True False'
                'Front Door/fd1: True False'
                'Public IP with DDoS protection/pip-fw: True True Storage, Event Hub'
                'Public IP with DDoS protection/pip-lb: False False'
            ) -Because 'a setting with every category off sends nothing, and a refusal is not a missing setting'
            @($rows | ForEach-Object { "$($_.Name)|$($_.MissingLogs)|$($_.Metrics)" }) | Should -Be @('fw1||False', 'agw1||False', 'fd1|FrontDoorWebApplicationFirewallLog|False', 'pip-fw||True', 'pip-lb||') -Because 'the two DDoS logs may come from two settings, and what was not read is not known'
            $summary = & $script:Read 'az-20-network-diagnostics-summary'
            $summary.Resources | Should -Be 5
            $summary.NotRead | Should -Be 1
            $summary.BeyondLimit | Should -Be 0
        }

        It 'names every place a gateway policy can be attached to in its query' {
            InModuleScope TenantKeep.Posture {
                Mock Invoke-PostureAzureRequest { }
                Mock Invoke-PostureAzureQuery { }
                $folder = Join-Path $TestDrive 'gateway-query'
                New-Item -ItemType Directory -Path $folder | Out-Null
                $null = Invoke-PostureAzureCollection -Folder $folder -WarningAction SilentlyContinue
                foreach ($on in 'httpListeners', 'pathBasedRules', 'applicationGatewayForContainers') {
                    Should -Invoke Invoke-PostureAzureQuery -Times 1 -Exactly -ParameterFilter { $Query -match "applicationgatewaywebapplicationfirewallpolicies'" -and $Query.Contains("coalesce(array_length(properties.$on), 0)") } -Because $on
                }
            }
        }

        It 'counts a gateway policy on a listener or a path rule as attached, and one for containers apart' {
            InModuleScope TenantKeep.Posture {
                Mock Invoke-PostureAzureRequest { }
                Mock Invoke-PostureAzureQuery {
                    if ($Query -notmatch "applicationgatewaywebapplicationfirewallpolicies'") { return }
                    # Azure answers what was asked: a policy on one listener, one on one path rule, one on a whole
                    # gateway and one on an Application Gateway for Containers. A column not asked for is not there.
                    $attachedText = [regex]::Match($Query, ' attached = (.*?), (containers|state) = ').Groups[1].Value
                    foreach ($on in 'applicationGateways', 'httpListeners', 'pathBasedRules', 'applicationGatewayForContainers') {
                        $row = [ordered]@{ name = $on; subscriptionId = 'sub-1'; resourceGroup = 'rg'; attached = [int]($attachedText -match [regex]::Escape("array_length(properties.$on)")); state = 'Enabled'; mode = 'Prevention'; bodyCheck = 'true'; ruleSets = @(); customRules = @() }
                        if ($Query -match 'containers = coalesce\(array_length\(properties\.applicationGatewayForContainers\), 0\)') { $row.containers = [int]($on -eq 'applicationGatewayForContainers') }
                        [pscustomobject]$row
                    }
                }
                $folder = Join-Path $TestDrive 'gateway-places'
                New-Item -ItemType Directory -Path $folder | Out-Null
                $null = Invoke-PostureAzureCollection -Folder $folder -WarningAction SilentlyContinue
                @(Get-Content -Raw (Join-Path $folder 'az-19-waf-policies.json') | ConvertFrom-Json | ForEach-Object { "$($_.Name) $($_.Attached) $($_.AttachedForContainers)" }) | Should -Be @('applicationGateways 1 0', 'httpListeners 1 0', 'pathBasedRules 1 0', 'applicationGatewayForContainers 0 1')
            }
        }

        It 'asks for the firewall log only where a WAF policy is attached, takes all logs, and does not guess at another category group' {
            InModuleScope TenantKeep.Posture {
                $script:PostureTestLink = @([pscustomobject]@{ id = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Cdn/profiles/waf/securityPolicies/x' })
                Mock Invoke-PostureAzureQuery {
                    if ($Query -match "frontdoorwebapplicationfirewallpolicies'" -and $Query -match '^resources . where type =~ .microsoft.network/frontdoorwebapplicationfirewallpolicies. . project id,') { return [pscustomobject]@{ id = 'p'; securityPolicies = $script:PostureTestLink } }
                    if ($Query -match "microsoft.network/azurefirewalls', 'microsoft.network/applicationgateways', 'microsoft.cdn/profiles'") {
                        foreach ($n in 'waf', 'nowaf') { [pscustomobject]@{ id = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Cdn/profiles/$n"; name = $n; type = 'microsoft.cdn/profiles'; subscriptionId = 's'; resourceGroup = 'rg'; tier = ''; skuName = 'Premium_AzureFrontDoor' } }
                    }
                    if ($Query -match "microsoft.network/publicipaddresses' . project id = tolower") {
                        # Attached to nothing: one with protection of its own, whose settings are read, and one without.
                        [pscustomobject]@{ id = '/pip/own'; name = 'own'; subscriptionId = 's'; resourceGroup = 'rg'; mode = 'Enabled'; ipConfig = '' }
                        [pscustomobject]@{ id = '/pip/spare'; name = 'spare'; subscriptionId = 's'; resourceGroup = 'rg'; mode = 'VirtualNetworkInherited'; ipConfig = '' }
                    }
                }
                Mock Invoke-PostureAzureRequest { if ($Path -match 'diagnosticSettings' -and $Path -match '/profiles/|/pip/') { @{ name = 'd'; properties = @{ workspaceId = 'w'; logs = $script:PostureTestLogs } } } }
                $read = {
                    param([string] $Name, $Logs)
                    $script:PostureTestLogs = @($Logs)
                    $folder = Join-Path $TestDrive "diag-$Name"
                    New-Item -ItemType Directory -Path $folder | Out-Null
                    $null = Invoke-PostureAzureCollection -Folder $folder -WarningAction SilentlyContinue
                    @(Get-Content -Raw (Join-Path $folder 'az-21-public-ip-ddos.json') | ConvertFrom-Json).Count | Should -Be 0
                    $by = @{}; foreach ($r in @(Get-Content -Raw (Join-Path $folder 'az-20-network-diagnostics.json') | ConvertFrom-Json -AsHashtable)) { $by[$r.Name] = $r }
                    $by
                }
                $r = & $read 'access' @(@{ category = 'FrontDoorAccessLog'; enabled = $true })
                (Get-Content -Raw (Join-Path $TestDrive 'diag-access/az-20-network-diagnostics-summary.json') | ConvertFrom-Json).ProtectedUnattached | Should -Be 1
                @($r.get_Keys() | Sort-Object) | Should -Be @('nowaf', 'own', 'waf')
                $r['waf'].MissingLogs | Should -Be 'FrontDoorWebApplicationFirewallLog'
                $r['nowaf'].MissingLogs | Should -Be ''
                $r['own'].MissingLogs | Should -Be 'DDoSProtectionNotifications, DDoSMitigationFlowLogs'
                $r = & $read 'all' @(@{ categoryGroup = 'allLogs'; enabled = $true })
                foreach ($n in 'waf', 'own') { $r[$n].MissingLogs | Should -Be '' }
                $r = & $read 'audit' @(@{ categoryGroup = 'audit'; enabled = $true })
                foreach ($n in 'waf', 'own') { $r[$n].MissingLogs | Should -BeNullOrEmpty; $null -eq $r[$n].MissingLogs | Should -BeTrue }
                $script:PostureTestLink = @([pscustomobject]@{ name = 'no id' })
                $r = & $read 'unlinked' @(@{ category = 'FrontDoorAccessLog'; enabled = $true })
                foreach ($n in 'waf', 'nowaf') { $null -eq $r[$n].MissingLogs | Should -BeTrue -Because 'either profile could have the WAF policy' }
                Remove-Variable -Scope Script -Name PostureTestLogs, PostureTestLink
            }
        }

        It 'judges logging and DDoS protection, and leaves out what it could not read or place' {
            $profilePath = Join-Path $script:Root 'profile-ddos.json'
            '{ "version": 1, "azure": "workloads", "identityModel": "cloud", "licenses": ["E5", "P1", "P2"] }' | Set-Content -LiteralPath $profilePath
            $run = Invoke-PostureChecks -Evidence $script:Folder -Domain azure -ProfilePath $profilePath -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by['AZ-037'].status | Should -Be 'fail'
            @($by['AZ-037'].affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @(
                'Application Gateway: agw1: no diagnostic setting, Prod (sub-1)'
                'Front Door: fd1: no log category sent to a workspace, storage account or event hub, Sandbox (sub-2)'
            )
            $by['AZ-038'].status | Should -Be 'fail'
            @($by['AZ-038'].affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('pip-web: inherits from vnet-prod, which has no DDoS protection plan, attached to a network interface, Prod (sub-1)')
            $by['AZ-038'].observed.publicIpsUnprotected | Should -Be 1
        }

        It 'judges policy compliance and the delegations that can change things' {
            $profilePath = Join-Path $script:Root 'profile-az.json'
            '{ "version": 1, "azure": "workloads", "identityModel": "cloud", "licenses": ["E5", "P1", "P2"] }' | Set-Content -LiteralPath $profilePath
            $run = Invoke-PostureChecks -Evidence $script:Folder -Domain azure -ProfilePath $profilePath -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by['AZ-029'].status | Should -Be 'fail' -Because '35 of 50 resources comply, 70%, under the 80 the catalog asks for'
            $by['AZ-029'].observed.policyCompliancePct | Should -Be 70
            @($by['AZ-029'].affected | ForEach-Object { "$($_.name): $($_.detail)" })[0] | Should -Be 'Microsoft cloud security benchmark: 11 resources not compliant' -Because 'the assignment is named as the portal names it'
            $by['AZ-030'].status | Should -Be 'fail'
            @($by['AZ-030'].affected | ForEach-Object { "$($_.name) | $($_.detail)" }) | Should -Be @(
                'Managed Azure, managed by Fabrikam Managed Services | subscription sub-1: Contributor'
                'Delegation, managed by a tenant that could not be read | subscription sub-2: roles could not be read'
            ) -Because 'the monitoring partner only reads, and is left alone'
        }

        It 'feeds the azure checks and the identity and operations checks that wait on Azure' {
            $profilePath = Join-Path $script:Root 'profile.json'
            '{ "version": 1, "azure": "workloads", "identityModel": "hybrid-connect", "licenses": ["E5", "P1", "P2"] }' | Set-Content -LiteralPath $profilePath
            $run = Invoke-PostureChecks -Evidence $script:Folder -Domain azure, identity, operations -ProfilePath $profilePath -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by['AZ-001'].status | Should -Be 'fail'
            $by['AZ-002'].status | Should -Be 'fail' -Because 'Sandbox sits outside the landing zones group'
            $by['AZ-003'].status | Should -Be 'fail'
            @($by['AZ-003'].affected | ForEach-Object { $_.name }) | Should -Be @('Prod (sub-1): StorageAccounts', 'Sandbox (sub-2): Arm')
            $by['AZ-004'].status | Should -Be 'fail' -Because 'Defender CSPM is on neither subscription, and both were read'
            $by['AZ-005'].status | Should -Be 'fail'
            $by['AZ-006'].status | Should -Be 'fail'
            $by['AZ-007'].status | Should -Be 'fail' -Because 'the Recovery Services vault has no lock'
            $by['AZ-009'].status | Should -Be 'fail' -Because '75% tagged'
            $by['AZ-010'].affectedCount | Should -Be 2
            $by['AZ-012'].status | Should -Be 'fail' -Because 'an Owner sits at the root'
            $by['AZ-014'].status | Should -Be 'fail'
            $by['AZ-015'].status | Should -Be 'fail'
            $by['AZ-016'].status | Should -Be 'fail'
            $by['AZ-017'].status | Should -Be 'fail'
            $by['AZ-018'].status | Should -Be 'pass'
            $by['AZ-019'].affectedCount | Should -Be 1
            $by['AZ-020'].affectedCount | Should -Be 1
            $by['AZ-021'].status | Should -Be 'notApplicable' -Because 'Resource Graph, read whole, lists no SQL server'
            $by['AZ-021'].reason | Should -Be 'No Azure SQL servers in the subscriptions.'
            $by['AZ-022'].status | Should -Be 'pass' -Because ('the sample has an all-apps MFA policy: ' + $by['AZ-022'].reason)
            $by['ID-014'].status | Should -Be 'pass' -Because 'sign-in and audit logs go to a workspace'
            $by['OP-007'].status | Should -Be 'pass'
        }
    }

    Context 'a managed identity refuses the read of its federated credentials' {
        BeforeAll {
            $env:TKP_AZ_CONNECTED = '1'; $env:TKP_AZ_MI_REFUSE = '1'
            $script:MiFolder = Join-Path $script:Root 'mi-refuse'
            try { $script:MiResult = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $script:MiFolder -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_AZ_MI_REFUSE -ErrorAction SilentlyContinue }
        }

        It 'reads the others, writes the file and the summary, and fails the step with the first refusal' {
            @(Get-Content -Raw (Join-Path $script:MiFolder 'az-25-managed-identity-federated-credentials.json') | ConvertFrom-Json -AsHashtable).Count | Should -Be 3
            $summary = Get-Content -Raw (Join-Path $script:MiFolder 'az-25-managed-identity-federated-credentials-summary.json') | ConvertFrom-Json -AsHashtable
            "$($summary['CredentialsNotRead']) $($summary['Gone'])" | Should -Be '1 0'
            $logged = @($script:MiResult.Errors | Where-Object { $_ -like 'Managed identity federated credentials ::*' })
            $logged.Count | Should -Be 1 -Because 'Run Health says why, and a resume reads the step again'
            $logged[0] | Should -Match '1 of 3 user-assigned managed identities could not be read\. The first: id-closed: .*AuthorizationFailed'
        }

        It 'keeps the fail of an identity that was read, saying the file was read in part' {
            $folder = Join-Path $script:Root 'mi-refuse'
            $profilePath = Join-Path $folder 'mi-profile.json'
            '{ "version": 1, "azure": "workloads", "licenses": ["E5", "P1", "P2"] }' | Set-Content -LiteralPath $profilePath
            ConvertTo-Json -InputObject @(@{ Id = 'o1'; AppId = 'a1'; DisplayName = 'Deploy'; CredentialId = 'f1'; CredentialName = 'gh'; Issuer = 'https://token.actions.githubusercontent.com'; Subject = 'repo:owner@1/repo@2:ref:refs/heads/main' }) | Set-Content -LiteralPath (Join-Path $folder '10-app-federated-credentials.json')
            ConvertTo-Json -InputObject @{ Applications = 1; ApplicationsWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 } | Set-Content -LiteralPath (Join-Path $folder '10-app-federated-credentials-summary.json')
            $id088 = @((Invoke-PostureChecks -Evidence $folder -Domain identity -ProfilePath $profilePath -OutputPath (Join-Path $folder 'out-mi') -PassThru).results | Where-Object { $_.id -eq 'ID-088' })[0]
            $id088.status | Should -Be 'fail' -Because 'id-deploy trusts a repository by its path, which stands on part of the data'
            "$($id088.judgedOnPart)" | Should -Match 'read in part'
        }
    }

    Context 'a managed identity answers 404 for a reason other than being gone' {
        It 'counts an InvalidResourceType answer as not read, not gone, and fails the step' {
            $env:TKP_AZ_CONNECTED = '1'; $env:TKP_AZ_MI_REFUSE = 'type'
            $folder = Join-Path $script:Root 'mi-type'
            try { $r = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_AZ_MI_REFUSE -ErrorAction SilentlyContinue }
            $summary = Get-Content -Raw (Join-Path $folder 'az-25-managed-identity-federated-credentials-summary.json') | ConvertFrom-Json -AsHashtable
            "$($summary['CredentialsNotRead']) $($summary['Gone'])" | Should -Be '1 0' -Because 'a type or version Azure does not know is not a deleted identity'
            @($r.Errors | Where-Object { $_ -like 'Managed identity federated credentials ::*InvalidResourceType*' }).Count | Should -Be 1
        }
    }

    Context 'Microsoft 365 Backup when Graph will not give the service status' {
        # The status is behind BackupRestore-Control.Read.All, which the module does not ask for. A live run met the
        # refusal and lost the whole step; the policies are read with the permission the module does hold.
        It 'keeps the policies, records the status as not read, and does not fail the step' {
            Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest -ParameterFilter { $Uri -eq 'solutions/backupRestore' } { throw 'Response status code does not indicate success: Forbidden (Forbidden). [GET https://graph.microsoft.com/v1.0/solutions/backupRestore]' }
            $folder = Join-Path $script:Root 'backup-status-refused'
            $r = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            @($r.Errors | Where-Object { $_ -like 'Microsoft 365 Backup*' }) | Should -BeNullOrEmpty
            $b = Get-Content -Raw (Join-Path $folder 'az-11-m365-backup.json') | ConvertFrom-Json -AsHashtable
            $b.ServiceStatusRead | Should -BeFalse
            $b.ServiceStatus | Should -BeNullOrEmpty
            $b.SharePointPolicies | Should -Be 1
            $b.ExchangePolicies | Should -Be 0
        }

        It 'still fails the step when the refusal is something else' {
            Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest -ParameterFilter { $Uri -eq 'solutions/backupRestore' } { throw 'Response status code does not indicate success: InternalServerError (Internal Server Error).' }
            $r = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder (Join-Path $script:Root 'backup-status-broken') -PassThru -WarningAction SilentlyContinue
            @($r.Errors | Where-Object { $_ -like 'Microsoft 365 Backup :: *InternalServerError*' }).Count | Should -Be 1
        }
    }

    Context 'Microsoft 365 Backup when Graph refuses the policies as well' {
        # Seen on a live run: a Global Administrator with the permission consented, in a tenant without Microsoft 365
        # Backup, is refused. Run Health told the admin to grant a role they held and to collect again.
        BeforeAll {
            Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest -ParameterFilter { $Uri -like 'solutions/backupRestore/*' } { throw "Response status code does not indicate success: Forbidden (Forbidden). [GET https://graph.microsoft.com/v1.0/$Uri]" }
        }

        It 'says there is nothing to grant when the sign-in carries the permission, and OP-008 says the same' {
            Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Group.Read.All', 'BackupRestore-Configuration.Read.All') } }
            $folder = Join-Path $script:Root 'backup-refused-with-permission'
            $r = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            $line = @($r.Errors | Where-Object { $_ -like 'Microsoft 365 Backup :: *' })
            $line.Count | Should -Be 1
            $line[0] | Should -Match ' :: Not readable with this sign-in: Microsoft 365 Backup refused the read of its protection policies although the sign-in carries BackupRestore-Configuration\.Read\.All'
            Join-Path $folder 'az-11-m365-backup.json' | Should -Not -Exist
            InModuleScope TenantKeep.Posture -Parameters @{ folder = $folder } {
                param($folder)
                $failure = @(Read-PostureRunFailure -Folder $folder | Where-Object { [string]$_['step'] -eq 'Microsoft 365 Backup' })[0]
                $failure['cause'] | Should -Be 'notReadable'
                Get-PostureFailureAdvice -Failure $failure | Should -Match 'Nothing to grant'
                Clear-PostureEvidenceCache
                (Get-PostureOperationsFact -Evidence $folder).notEvaluated['OP-008'] | Should -Match 'could not be read with this sign-in'
            }
        }

        It 'is an ordinary refusal when the sign-in does not carry the permission' {
            $r = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder (Join-Path $script:Root 'backup-refused-without-permission') -PassThru -WarningAction SilentlyContinue
            $line = @($r.Errors | Where-Object { $_ -like 'Microsoft 365 Backup :: *' })
            $line.Count | Should -Be 1
            $line[0] | Should -Not -Match 'Not readable with this sign-in'
            $line[0] | Should -Match 'Forbidden'
        }
    }

    Context 'Microsoft 365 Backup where no subscription pays for it' {
        # Backup is paid for through an Azure subscription and no other way. A tenant without it was left with an
        # error row for a read Microsoft refuses, and a check with no answer.
        It 'goes by the bill, does not ask Graph, and fails OP-008 saying what the verdict rests on' {
            Mock -ModuleName TenantKeep.Posture Invoke-PostureCostQuery { @() }
            $folder = Join-Path $script:Root 'backup-not-billed'
            $r = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            @($r.Errors | Where-Object { $_ -like 'Microsoft 365 Backup*' }) | Should -BeNullOrEmpty
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest -Times 0 -Scope It -ParameterFilter { $Uri -like 'solutions/backupRestore*' }
            $b = Get-Content -Raw (Join-Path $folder 'az-11-m365-backup.json') | ConvertFrom-Json -AsHashtable
            $b.Billed | Should -BeFalse
            $b.SubscriptionsRead | Should -BeGreaterThan 0
            $b.SharePointPolicies | Should -BeNullOrEmpty -Because 'the policies were not read, and nothing says they were'
            InModuleScope TenantKeep.Posture -Parameters @{ folder = $folder } {
                param($folder)
                Clear-PostureEvidenceCache
                $f = Get-PostureOperationsFact -Evidence $folder
                $f.facts.m365BackupEnabled | Should -BeFalse
                $f.partial['OP-008'].note | Should -Match 'was billed for Microsoft 365 Backup in the last 30 days.*A subscription the account cannot see is not counted'
            }
        }

        It 'still asks Graph when the spend of a subscription could not be read' {
            Mock -ModuleName TenantKeep.Posture Invoke-PostureCostQuery { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
            $folder = Join-Path $script:Root 'backup-bill-unknown'
            $null = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest -Scope It -ParameterFilter { $Uri -like 'solutions/backupRestore*' }
            (Get-Content -Raw (Join-Path $folder 'az-11-m365-backup.json') | ConvertFrom-Json -AsHashtable).Billed | Should -BeNullOrEmpty -Because 'the bill is not known'
        }
    }

    Context 'every subscription read in detail' {
        It 'marks each enabled subscription as read once the per-subscription reads are done' {
            $subs = @(& $script:Read 'az-01-subscriptions')
            @($subs | Where-Object { $_.State -eq 'Enabled' -and $_.DetailRead -ne $true }).Count | Should -Be 0
            @($subs | Where-Object { $_.DetailError }).Count | Should -Be 0
        }
    }

    Context 'one subscription refuses one read' {
        BeforeAll {
            $env:TKP_AZ_CONNECTED = '1'; $env:TKP_AZ_REFUSE = 'sub-2'
            $script:Refused = Join-Path $script:Root 'refused'
            try { $script:RefusedResult = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $script:Refused -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_AZ_REFUSE -ErrorAction SilentlyContinue }
            $script:ReadRefused = { param([string] $n) Get-Content -Raw (Join-Path $script:Refused "$n.json") | ConvertFrom-Json -AsHashtable }
        }

        It 'costs that subscription its rows and nothing else' {
            @(& $script:ReadRefused 'az-02-security-contacts' | ForEach-Object { $_.SubscriptionId } | Sort-Object -Unique) | Should -Be @('sub-1') -Because 'the contacts of the subscription that answered are written'
            @(& $script:ReadRefused 'az-02-defender-pricings' | ForEach-Object { $_.SubscriptionId } | Sort-Object -Unique) | Should -Be @('sub-1', 'sub-2') -Because 'the other reads of the same subscription went through'
            @(& $script:ReadRefused 'az-13-budgets').Count | Should -Be 2
        }

        It 'says in the subscription list which one was not read whole, and why' {
            $subs = @(& $script:ReadRefused 'az-01-subscriptions')
            @($subs | Where-Object { $_.SubscriptionId -eq 'sub-1' })[0].DetailRead | Should -BeTrue
            $two = @($subs | Where-Object { $_.SubscriptionId -eq 'sub-2' })[0]
            $two.DetailRead | Should -BeFalse
            $two.DetailError | Should -Match '^Defender for Cloud security contacts: GET .* returned 403'
        }

        It 'logs the step once, with how many subscriptions refused' {
            @($script:RefusedResult.Errors | Where-Object { $_ -like 'Defender for Cloud security contacts :: Defender for Cloud security contacts could not be read for 1 of 2 subscriptions. The first: sub-2: *' }).Count | Should -Be 1
            @($script:RefusedResult.Errors).Count | Should -Be 1
        }

        It 'judges the checks on the subscription that was read, and says so' {
            $pf = Join-Path $script:Root 'refused-profile.json'
            @{ version = 1; azure = 'workloads' } | ConvertTo-Json | Set-Content -LiteralPath $pf
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $script:Refused -Domain azure -ProfilePath $pf -PassThru).results) { $by[$x.id] = $x }
            $by['AZ-005'].status | Should -Be 'notEvaluated' -Because 'the one subscription that was read has a contact, and the other is unknown, not a gap'
            $by['AZ-005'].reason | Should -Match 'among the 1 subscriptions that were read; the other 1 were not read \(errors\.txt says why\)'
        }
    }

    Context 'classic administrators when a subscription refuses the read' {
        BeforeAll {
            $env:TKP_AZ_CONNECTED = '1'
            $script:Classic = @{}
            foreach ($case in 'refuse', 'retired') {
                $env:TKP_AZ_CLASSIC = $case
                $folder = Join-Path $script:Root "classic-$case"
                try { $result = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue }
                finally { Remove-Item Env:TKP_AZ_CLASSIC -ErrorAction SilentlyContinue }
                $script:Classic[$case] = @{ Folder = $folder; Result = $result }
            }
        }

        It 'records a 403 as a refusal, though the words of the refusal hold the digits 404' {
            $refused = $script:Classic['refuse']
            @($refused.Result.Errors | Where-Object { $_ -like 'Classic administrators :: Classic administrators could not be read for 1 of 2 subscriptions. The first: sub-1: GET * returned 403*' }).Count | Should -Be 1
            $one = @(Get-Content -Raw (Join-Path $refused.Folder 'az-01-subscriptions.json') | ConvertFrom-Json -AsHashtable | Where-Object { $_.SubscriptionId -eq 'sub-1' })[0]
            $one.DetailRead | Should -BeFalse -Because 'a refusal is not "no classic administrators"'
        }

        It 'takes 404 InvalidResourceType for "none left", with no error' {
            $retired = $script:Classic['retired']
            @($retired.Result.Errors | Where-Object { $_ -like 'Classic administrators*' }).Count | Should -Be 0
            @(Get-Content -Raw (Join-Path $retired.Folder 'az-05-classic-administrators.json') | ConvertFrom-Json -AsHashtable).Count | Should -Be 0
        }
    }

    Context 'no Sentinel workspace is listed' {
        It 'asks each log workspace whether Sentinel is on, and counts a refusal as not read' {
            $env:TKP_AZ_CONNECTED = '1'; $env:TKP_AZ_NO_SENTINEL = '1'
            $folder = Join-Path $script:Root 'sentinel-none'
            try { $result = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_AZ_NO_SENTINEL -ErrorAction SilentlyContinue }
            @(Get-Content -Raw (Join-Path $folder 'az-15-sentinel.json') | ConvertFrom-Json).Count | Should -Be 0
            $s = Get-Content -Raw (Join-Path $folder 'az-15-sentinel-summary.json') | ConvertFrom-Json -AsHashtable
            "$($s.Total), $($s.LogWorkspaces), $($s.DefaultWorkspaces), $($s.OnboardedWorkspaces), $($s.OnboardingNotRead)" | Should -Be '0, 3, 1, 1, 1' -Because 'a 404 is the answer that Sentinel is off; a 403 is no answer'
            @($result.Errors | Where-Object { $_ -like 'Microsoft Sentinel ::*' }).Count | Should -Be 0
        }
    }

    Context 'Microsoft Sentinel health and audit logging' {
        BeforeAll {
            $env:TKP_AZ_CONNECTED = '1'
            $script:Health = @{}
            foreach ($case in 'workspace', 'some', 'categories', 'refused') {
                $env:TKP_AZ_SENTINEL_HEALTH = $case
                $folder = Join-Path $script:Root "sentinel-health-$case"
                try { Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $folder -WarningAction SilentlyContinue | Out-Null }
                finally { Remove-Item Env:TKP_AZ_SENTINEL_HEALTH -ErrorAction SilentlyContinue }
                $script:Health[$case] = Get-Content -Raw (Join-Path $folder 'az-22-sentinel-settings.json') | ConvertFrom-Json -AsHashtable
            }
        }

        It 'reads the setting on Sentinel''s own resource, not one on the workspace' {
            $script:Health['workspace'].HealthLogs | Should -Be 'off' -Because 'a diagnostic setting of the workspace sends the workspace''s logs, not Sentinel''s health and audit events'
        }

        It 'asks for every category, all logs or the three by name' {
            $script:Health['some'].HealthLogs | Should -Be 'off' -Because 'automation events alone leave out connectors and analytics rules'
            $script:Health['categories'].HealthLogs | Should -Be 'on'
        }

        It 'leaves the answer empty when the read is refused, and says so' {
            $script:Health['refused'].HealthLogs | Should -BeNullOrEmpty
            $script:Health['refused'].NotRead | Should -Match 'health and audit logging'
        }
    }

    Context 'not connected' {
        It 'refuses when Azure was asked for by name' {
            $env:TKP_AZ_CONNECTED = '0'
            { Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder (Join-Path $script:Root 'run2') } | Should -Throw '*Connect-AzAccount*'
        }
    }
}

Describe 'Invoke-PostureCostQuery' {
    It 'refuses any path but a Cost Management query' {
        InModuleScope TenantKeep.Posture {
            { Invoke-PostureCostQuery -Path '/subscriptions/sub-1/providers/Microsoft.Consumption/budgets/x?api-version=2023-05-01' -Query @{} } | Should -Throw '*does not match*'
            { Invoke-PostureCostQuery -Path '/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.CostManagement/query?api-version=2023-11-01' -Query @{} } | Should -Throw '*does not match*'
        }
    }
}
