# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    $script:Script = Join-Path $PSScriptRoot '..' 'deploy' 'setup' 'New-PostureClientApp.ps1'
    $script:ShippedManifest = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'app.json'
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-clientapp-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:AppJson = Join-Path $script:Root 'app.json'
    Copy-Item -LiteralPath $script:ShippedManifest -Destination $script:AppJson
    $env:TKP_CLIENTAPP_LOG = Join-Path $script:Root 'requests.jsonl'
    $env:TKP_CLIENTAPP_JSON = $script:AppJson
    $script:ReadRequests = { @(Get-Content -LiteralPath $env:TKP_CLIENTAPP_LOG -ErrorAction SilentlyContinue | ForEach-Object { $_ | ConvertFrom-Json -Depth 10 }) }
    # Every key of the table of scopes Invoke-PostureCollection warns about ($optional), read with the parser so that
    # no key is skipped for its spelling. A key that is not written out as text stops the test.
    $script:CollectionWarningScope = {
        $path = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Public' 'Invoke-PostureCollection.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        $tables = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$optional' }, $true) |
                ForEach-Object { $_.Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true) | Select-Object -First 1 })
        if ($tables.Count -ne 1) { throw "Invoke-PostureCollection.ps1 has $($tables.Count) `$optional tables; the test reads exactly one." }
        foreach ($pair in $tables[0].KeyValuePairs) {
            if ($pair.Item1 -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) { throw "Invoke-PostureCollection.ps1 line $($pair.Item1.Extent.StartLineNumber): the key $($pair.Item1.Extent.Text) of `$optional is not written out as text." }
            [string]$pair.Item1.Value
        }
    }
    function global:Start-Sleep { param($Seconds) $env:TKP_CLIENTAPP_SLEPT = [int]$env:TKP_CLIENTAPP_SLEPT + [int]$Seconds }
    function global:Get-MgContext { [pscustomobject]@{ TenantId = '11111111-1111-1111-1111-111111111111'; Account = 'admin@kainor.example'; Scopes = @('Application.ReadWrite.All') } }
    function global:Invoke-MgGraphRequest {
        param([string] $Method = 'GET', [string] $Uri, $Body, [string] $ContentType, [string] $OutputType)
        Add-Content -WhatIf:$false -LiteralPath $env:TKP_CLIENTAPP_LOG -Value (ConvertTo-Json -InputObject @{ Method = $Method; Uri = $Uri; Body = $(if ($Body) { $Body | ConvertFrom-Json -AsHashtable -Depth 10 }) } -Depth 10 -Compress)
        $u = [uri]::UnescapeDataString($Uri)
        if ($u -match "servicePrincipals\?\`$filter=appId eq '([0-9a-f-]+)'") {
            $appId = $Matches[1]
            # Every resource exposes every scope the manifest asks for, except one deliberately missing value, so the test sees the warning path.
            $manifest = Get-Content -LiteralPath $env:TKP_CLIENTAPP_JSON -Raw | ConvertFrom-Json -AsHashtable
            # The product's own scopes and the ones a product sharing the app asks for.
            $all = @($manifest['resources']) + @($(if ($manifest.ContainsKey('sharedWith')) { $manifest['sharedWith'] | ForEach-Object { $_['resources'] } }))
            $resource = @($all | Where-Object { $_['appId'] -eq $appId })[0]
            $scopes = @($all | Where-Object { $_['appId'] -eq $appId } | ForEach-Object { $_['scopes'] } | Select-Object -Unique | Where-Object { $_ -ne 'NetworkAccess.Read.All' } | ForEach-Object { @{ id = "id-$_"; value = $_ } })
            return @{ value = @(@{ id = "sp-$appId"; displayName = $resource['label']; oauth2PermissionScopes = $scopes }) }
        }
        if ($u -match "applications\?\`$filter=appId eq '([0-9a-f-]+)'") {
            # Found by its client id only in the tenant that owns it.
            if ($env:TKP_CLIENTAPP_OWNS -eq $Matches[1]) { return @{ value = @(@{ id = 'obj-1'; appId = $Matches[1]; publisherDomain = 'kainor.com'; verifiedPublisher = @{ verifiedPublisherId = $null } }) } }
            return @{ value = @() }
        }
        if ($u -match "applications\?\`$filter=displayName eq 'TenantKeep Posture for Azure, Teams and Power Platform'") { return @{ value = @() } }
        if ($u -match "applications\?\`$filter=displayName eq 'TenantKeep'") {
            if ($env:TKP_CLIENTAPP_EXISTS -eq '1') { return @{ value = @(@{ id = 'obj-1'; appId = 'aaaaaaaa-0000-0000-0000-000000000001'; publisherDomain = 'kainor.example'; verifiedPublisher = @{ verifiedPublisherId = $null } }) } }
            return @{ value = @() }
        }
        if ($u -match 'applications$' -and $Method -eq 'POST') {
            if ($Body -match 'publisherDomain') { throw "POST https://graph.microsoft.com/v1.0/applications HTTP/1.1 400 Bad Request: Property 'publisherDomain' is read-only and cannot be set." }
            return @{ id = 'obj-1'; appId = 'aaaaaaaa-0000-0000-0000-000000000001'; publisherDomain = 'kainor.onmicrosoft.com' }
        }
        if ($u -match 'applications/obj-1$' -and $Method -eq 'PATCH') { return $null }
        if ($u -match 'setVerifiedPublisher$' -and $Method -eq 'POST') {
            if ([int]$env:TKP_CLIENTAPP_VERIFY_404 -gt 0) { $env:TKP_CLIENTAPP_VERIFY_404 = [int]$env:TKP_CLIENTAPP_VERIFY_404 - 1; throw "POST $u HTTP/1.1 404 Not Found: The target application (obj-1) cannot be found." }
            return $null
        }
        throw "Stub has no answer for $Method $u"
    }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item Function:\Get-MgContext, Function:\Invoke-MgGraphRequest, Function:\Start-Sleep -ErrorAction SilentlyContinue
    Remove-Item Env:TKP_CLIENTAPP_LOG, Env:TKP_CLIENTAPP_EXISTS, Env:TKP_CLIENTAPP_OWNS, Env:TKP_CLIENTAPP_JSON, Env:TKP_CLIENTAPP_VERIFY_404, Env:TKP_CLIENTAPP_SLEPT -ErrorAction SilentlyContinue
}

Describe 'TenantKeep.Posture/app.json' {
    BeforeAll {
        $script:Manifest = Get-Content -LiteralPath $script:ShippedManifest -Raw | ConvertFrom-Json -AsHashtable
        # Planned for a collector: the Graph reads approved on 2026-11-29 (decision D5) before the collector steps that
        # use them. Each is on the consent screen now, so a tenant approves the app once for all of them, and no step
        # in requirements.json names it yet. The feature batch that adds the read adds its step to requirements.json
        # and takes the name off this list; the test below fails while a name is on both.
        $script:PlannedForCollector = [ordered]@{
            'DirectoryRecommendations.Read.All'      = 'Directory recommendations'
            'TeamworkAppSettings.Read.All'           = 'Teams app settings'
            'CustomSecAttributeAssignment.Read.All'  = 'Custom security attributes'
        }
    }

    It 'names the app, the loopback redirect and the consent page' {
        $script:Manifest['displayName'] | Should -Be 'TenantKeep' -Because 'the registration is shared with TenantKeep On-Call, so it carries the family name'
        $script:Manifest['redirectUri'] | Should -Be 'http://localhost'
        $script:Manifest['consentRedirectUri'] | Should -Match '^https://tenantkeep\.app/'
    }

    It 'asks Graph for exactly the scopes the collection warns about, plus sign-in, refresh and the roles the grant script lists' {
        $graphScopes = @(@($script:Manifest['resources'] | Where-Object { $_['name'] -eq 'graph' })[0]['scopes'])
        $warned = @(& $script:CollectionWarningScope)
        $warned.Count | Should -BeGreaterThan 30 -Because 'the table names every optional scope the collection reads with'
        foreach ($scope in $warned) {
            $graphScopes | Should -Contain $scope
        }
        foreach ($scope in 'openid', 'profile', 'offline_access', 'User.Read', 'Policy.Read.All', 'Directory.Read.All', 'Application.Read.All') {
            $graphScopes | Should -Contain $scope
        }
    }

    It 'no longer asks for Group.Read.All or Organization.Read.All, and keeps Application.Read.All for the read that takes nothing else' {
        # Retired 2026-11-24. Directory.Read.All reads the groups, their members and the organisation as Posture reads
        # them, and company branding is read with User.Read and a reader role (verify). Application.Read.All stays:
        # a blueprint's federated credentials, applications/{id}/federatedIdentityCredentials, take no broader read
        # such as Directory.Read.All in its place (verify).
        $graphScopes = @(@($script:Manifest['resources'] | Where-Object { $_['name'] -eq 'graph' })[0]['scopes'])
        $graphScopes | Should -Not -Contain 'Group.Read.All'
        $graphScopes | Should -Not -Contain 'Organization.Read.All'
        $graphScopes | Should -Contain 'Application.Read.All'
        $entry = @($script:Manifest['retired'] | Where-Object { $_['date'] -eq '2026-11-24' -and $_['appId'] -eq '00000003-0000-0000-c000-000000000000' })
        $entry.Count | Should -Be 1
        @($entry[0]['scopes'] | Sort-Object) | Should -Be @('Group.Read.All', 'Organization.Read.All')
        $requirements = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'requirements.json') | ConvertFrom-Json -AsHashtable -Depth 10
        @($requirements['steps'] | Where-Object { $_.Contains('note') -and [string]$_['note'] -match 'federatedIdentityCredentials' -and [string]$_['note'] -match 'Application\.Read\.All' }).Count | Should -Be 1 -Because 'requirements.json says which read keeps Application.Read.All on the app'
        Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
        InModuleScope TenantKeep.Posture {
            foreach ($label in 'Company branding', 'Company branding logos') {
                $need = Resolve-PostureStepRequirement -Collector Entra -Label $label
                @($need.scopes) | Should -Be @('User.Read') -Because "Run Health names what $label reads with"
                @($need.roles) | Should -Contain 'Global Reader'
            }
            @((Resolve-PostureStepRequirement -Collector Entra -Label 'Role holders').scopes) | Should -Contain 'Directory.Read.All'
            @((Resolve-PostureStepRequirement -Collector Entra -Label 'Entra collector').scopes) | Should -Be @('Policy.Read.All', 'Directory.Read.All')
        }
    }

    It 'lists under retired only what neither product asks for, each name with its API, the date and the reason' {
        # deploy/setup/Remove-PostureStaleGrant.ps1 removes these names and nothing else, in every tenant it is run
        # in. A retired name that Posture or the product sharing the app still asked for would be taken from them,
        # so a name that comes back to the app comes off the list the same day.
        $retired = @($script:Manifest['retired'])
        $retired.Count | Should -BeGreaterThan 0
        $asked = @{}
        foreach ($resource in @($script:Manifest['resources']) + @($script:Manifest['sharedWith'] | ForEach-Object { $_['resources'] })) {
            $key = ([string]$resource['appId']).ToLowerInvariant()
            if (-not $asked.ContainsKey($key)) { $asked[$key] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase) }
            foreach ($scope in @($resource['scopes'])) { $null = $asked[$key].Add([string]$scope) }
        }
        foreach ($entry in $retired) {
            [string]$entry['date'] | Should -Match '^2026-\d{2}-\d{2}$'
            [string]$entry['appId'] | Should -Match '^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$'
            [string]$entry['label'] | Should -Not -BeNullOrEmpty
            [string]$entry['reason'] | Should -Not -BeNullOrEmpty
            @($entry['scopes']).Count | Should -BeGreaterThan 0
            foreach ($scope in @($entry['scopes'])) {
                $scope | Should -Not -BeIn @('openid', 'profile', 'offline_access', 'email', 'User.Read') -Because 'signing in needs it'
                $key = ([string]$entry['appId']).ToLowerInvariant()
                ($asked.ContainsKey($key) -and $asked[$key].Contains([string]$scope)) | Should -BeFalse -Because "$scope on $($entry['label']) is retired, so neither Posture nor the product sharing the app asks for it"
            }
        }
        # Every name ever taken off what Posture asks for is on it, so the cleanup still removes what it removed
        # before it was limited to the list.
        $listed = @($retired | ForEach-Object { $e = $_; @($e['scopes']) | ForEach-Object { "$($e['appId']) $_" } })
        foreach ($name in '00000002-0000-0ff1-ce00-000000000000 Exchange.Manage', '00000003-0000-0ff1-ce00-000000000000 AllSites.FullControl', '00000003-0000-0000-c000-000000000000 Sites.Read.All', '797f4846-ba00-4fd7-ba43-dac1f8f63013 user_impersonation', '48ac35b8-9aa8-4d74-927d-1f4a14a0b239 user_impersonation', '475226c6-020e-4fb2-8a90-7a972cbfc1d4 User', '00000003-0000-0000-c000-000000000000 Group.Read.All', '00000003-0000-0000-c000-000000000000 Organization.Read.All', '00000003-0000-0000-c000-000000000000 Reports.Read.All', '00000003-0000-0000-c000-000000000000 ReportSettings.Read.All') {
            $listed | Should -Contain $name
        }
        # Reports.Read.All was retired on 2026-11-21 with Sites.Read.All, came back on 2026-11-29 for usage reports and
        # report settings, and was retired again with ReportSettings.Read.All on 2026-11-30: nothing reads either. Each
        # name is on the list once, under the date it last left, and the older entry says what became of the other.
        $listed.Count | Should -Be @($listed | Sort-Object -Unique).Count
        $reports = @($retired | Where-Object { $_['date'] -eq '2026-11-30' -and $_['appId'] -eq '00000003-0000-0000-c000-000000000000' })
        $reports.Count | Should -Be 1
        @($reports[0]['scopes']) | Should -Be @('ReportSettings.Read.All', 'Reports.Read.All')
        [string]$reports[0]['reason'] | Should -Match '2026-11-29'
        $sites = @($retired | Where-Object { $_['date'] -eq '2026-11-21' -and $_['appId'] -eq '00000003-0000-0000-c000-000000000000' })
        $sites.Count | Should -Be 1
        @($sites[0]['scopes']) | Should -Be @('Sites.Read.All')
        [string]$sites[0]['reason'] | Should -Match 'Reports\.Read\.All.*2026-11-29'
    }

    It 'lets a sign-in holding what app.json asks for past the scope check of every command that has one' {
        # A tenant approves the consent link, which names resources and nothing else. A command that required a
        # scope off that list would refuse every tenant that approved it.
        $graphScopes = @(@($script:Manifest['resources'] | Where-Object { $_['name'] -eq 'graph' })[0]['scopes'])
        Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
        InModuleScope TenantKeep.Posture -Parameters @{ Scopes = $graphScopes } {
            param($Scopes)
            $script:TkpApprovedScopes = $Scopes
            try {
                Mock Get-MgContext { [pscustomobject]@{ TenantId = '33333333-3333-3333-3333-333333333333'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = $script:TkpApprovedScopes } }
                Mock Invoke-MgGraphRequest { throw 'nothing is read in this test' }
                # What each command does first after its scope check, made to stop there.
                Mock New-PostureEvidenceFolder { throw 'past the scope check' }
                Mock Import-PostureProfile { throw 'past the scope check' }
                Mock Connect-PostureSession { @{ tenantId = '33333333-3333-3333-3333-333333333333'; tenantDisplayName = 'Contoso'; account = 'reader@contoso.example' } }
                Mock Resolve-PostureClientPath { throw 'past the scope check' }
                Mock Write-Host { }
                { Export-PostureCaSnapshot -OutRoot ([System.IO.Path]::GetTempPath()) } | Should -Throw 'past the scope check'
                { Invoke-PostureCollection -ProfilePath 'profile.json' } | Should -Throw 'past the scope check'
                { Start-PostureRun -Client 'contoso' -Confirm:$false } | Should -Throw 'past the scope check'
            }
            finally { Remove-Variable -Name TkpApprovedScopes -Scope Script -ErrorAction SilentlyContinue }
        }
    }

    It 'carries no Graph scope that no collector or step uses, and names no scope the consent does not carry' {
        # requirements.json says which step needs which scope (Run Health quotes it). A scope on the consent screen
        # that nothing there names is a permission asked for and never used; a scope named there that the consent
        # does not carry is advice nobody can follow.
        $graphScopes = @(@($script:Manifest['resources'] | Where-Object { $_['name'] -eq 'graph' })[0]['scopes'])
        $requirements = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'requirements.json') | ConvertFrom-Json -AsHashtable -Depth 10
        $used = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in @($requirements['collectors'].Values) + @($requirements['steps'])) {
            if ($entry.Contains('scopes') -and $entry['scopes']) { foreach ($scope in @($entry['scopes'])) { $null = $used.Add([string]$scope) } }
        }
        foreach ($scope in @($graphScopes | Where-Object { $_ -notin 'openid', 'profile', 'offline_access', 'User.Read' })) {
            ($used.Contains($scope) -or $script:PlannedForCollector.Contains($scope)) | Should -BeTrue -Because "$scope is on the consent screen, so a collector or a step in requirements.json must need it, or it is planned for one"
        }
        foreach ($scope in $script:PlannedForCollector.Keys) {
            $graphScopes | Should -Contain $scope -Because "$scope ($($script:PlannedForCollector[$scope])) was approved for the app on 2026-11-29"
            $used.Contains($scope) | Should -BeFalse -Because "a step in requirements.json now names $scope, so it is no longer only planned: take it off the list"
        }
        foreach ($scope in $used) { $graphScopes | Should -Contain $scope -Because "requirements.json tells admins the app needs $scope" }
        $graphScopes | Should -Not -Contain 'Sites.Read.All' -Because 'no collector reads site content'
    }

    It 'holds every Graph role the scheduled run''s identity is granted, but for the two an application alone needs' {
        # A person and the identity read with permissions of the same name, so a role the grant script gives on Graph is
        # a scope on the app. The exceptions, each for one read Microsoft lets a person make with a scope the app holds
        # and an application only with a role of its own, which requirements.json names under applicationScopes:
        #   OrganizationalBranding.Read.All: company branding, which a person reads with User.Read.
        #   Policy.Read.DeviceConfiguration: the device registration policy, which a person reads with Policy.Read.All
        #   (verify on a live run). Accepted for the identity on 2026-11-30, and not added to the app.
        $applicationOnly = @('OrganizationalBranding.Read.All', 'Policy.Read.DeviceConfiguration')
        $grantPath = Join-Path $PSScriptRoot '..' 'deploy' 'automation' 'Grant-ManagedIdentityGraphRole.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($grantPath, [ref]$null, [ref]$null)
        # The lists assigned to $roles and $postureGraphRoles, without -IncludeMailSend's += 'Mail.Send', which is no read.
        $granted = @(foreach ($a in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Operator -eq 'Equals' -and $n.Left.Extent.Text -in '$roles', '$postureGraphRoles' }, $true)) {
                $a.Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value }
            }) | Select-Object -Unique
        @($granted).Count | Should -BeGreaterThan 30
        $graphScopes = @(@($script:Manifest['resources'] | Where-Object { $_['name'] -eq 'graph' })[0]['scopes'])
        @($granted | Where-Object { $_ -notin $graphScopes } | Sort-Object) | Should -Be $applicationOnly
        $requirements = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'requirements.json') | ConvertFrom-Json -AsHashtable -Depth 10
        $forApps = @($requirements['steps'] | Where-Object { $_.Contains('applicationScopes') } | ForEach-Object { $_['applicationScopes'] } | Sort-Object -Unique)
        foreach ($role in $forApps) { $granted | Should -Contain $role -Because "requirements.json says an application reads with $role" }
        foreach ($role in $applicationOnly) {
            $role | Should -Match '\.Read\.' -Because 'every role on the identity is read-only by its name'
            $forApps | Should -Contain $role -Because "$role is granted only where requirements.json says an application needs it"
        }
        $step = @($requirements['steps'] | Where-Object { $_.Contains('applicationScopes') -and $_['applicationScopes'] -contains 'Policy.Read.DeviceConfiguration' })
        $step.Count | Should -Be 1
        $step[0]['scopes'] | Should -Be @('Policy.Read.All')
        $step[0]['note'] | Should -Match '\(verify\)' -Because 'neither read of the policy has been seen live'
        $step[0]['note'] | Should -Match 'Grant-ManagedIdentityGraphRole\.ps1 -IncludePosture again' -Because 'an identity set up earlier does not hold the role'
    }

    It 'holds read permissions only, on every API, in what Posture asks for and in what a product sharing the app asks for' {
        # The shared read app cannot write: every scope is a sign-in basic or reads, by its name, with no exception
        # for any API. A refresh token for a registration can be redeemed for any API a tenant granted it, so one
        # broader permission anywhere would make "read permissions only" untrue in every tenant that approved it.
        # The three APIs that offer no read-only scope (Azure Service Management, the Teams admin API, the PowerApps
        # Service) are on the second app, app-services.json, and must never come back here (decided 2026-11-23).
        $basics = 'openid', 'profile', 'offline_access', 'User.Read'
        # The shape a scope on the shared app must have, stricter than the rule: an API, a read, and All, Directory or AzureADGroup.
        $reads = '^[A-Za-z-]+\.(Read|ReadBasic)\.(All|Directory|AzureADGroup)$'
        # And read-only by its name, by the module's one definition, the same one every sign-in holds its tokens to
        # (Test-PostureReadOnlyScope: no word Microsoft uses for a permission that changes something, after the first dot).
        $module = Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force -PassThru
        $readOnly = { param([string] $Scope) & $module { param($s) Test-PostureReadOnlyScope -Scope $s } $Scope }
        $shared = @($script:Manifest['sharedWith'])
        $shared.Count | Should -Be 1
        $shared[0]['product'] | Should -Be 'TenantKeep On-Call'
        @($script:Manifest['resources'].name) | Should -Be @('graph', 'powerbi') -Because 'Microsoft Graph and Power BI are the APIs Posture reads that have read-only permissions'
        @($script:Manifest['resources'].appId) | Should -Not -Contain '797f4846-ba00-4fd7-ba43-dac1f8f63013' -Because 'Azure Service Management has no read-only permission'
        @($script:Manifest['resources'].appId) | Should -Not -Contain '48ac35b8-9aa8-4d74-927d-1f4a14a0b239' -Because 'the Teams admin API has no read-only permission'
        @($script:Manifest['resources'].appId) | Should -Not -Contain '475226c6-020e-4fb2-8a90-7a972cbfc1d4' -Because 'the PowerApps Service has no read-only permission'
        foreach ($resource in @($script:Manifest['resources'])) {
            foreach ($scope in @($resource['scopes'])) {
                if ($scope -in $basics) { $resource['name'] | Should -Be 'graph'; continue }
                $scope | Should -Match $reads -Because "$scope on $($resource['label']) is on the read app"
                & $readOnly $scope | Should -BeTrue -Because "$scope on $($resource['label']) must be read-only by its name"
            }
        }
        @(@($script:Manifest['resources'] | Where-Object { $_['name'] -eq 'powerbi' })[0]['scopes']) | Should -Be @('Tenant.Read.All')
        foreach ($product in $shared) {
            foreach ($resource in @($product['resources'])) {
                $resource['appId'] | Should -Be '00000003-0000-0000-c000-000000000000' -Because "$($product['product']) reads through Microsoft Graph only"
                foreach ($scope in @($resource['scopes'])) {
                    if ($scope -in $basics) { continue }
                    $scope | Should -Match $reads -Because "$scope is on the read app for $($product['product'])"
                    & $readOnly $scope | Should -BeTrue -Because "$scope is on the read app for $($product['product'])"
                }
            }
            foreach ($uri in @($product['redirectUris'])) { $uri | Should -Match '^msauth\.com\.kainor\.[a-z.]+://auth$' }
        }
        $script:Manifest.ContainsKey('api') | Should -BeFalse -Because 'the read app exposes no permission of its own'
    }

    It 'gives customers a consent link that names what Posture reads and nothing of the product sharing the app' {
        Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
        InModuleScope TenantKeep.Posture -Parameters @{ Planned = @($script:PlannedForCollector.Keys) } {
            param($Planned)
            $link = Get-PostureConsentLink -TenantId '33333333-3333-3333-3333-333333333333'
            $link | Should -Match '^https://login\.microsoftonline\.com/33333333-3333-3333-3333-333333333333/v2\.0/adminconsent\?client_id=e5b148e7-9689-40b2-9b09-9d0bef133049&scope='
            $scopes = [uri]::UnescapeDataString(([regex]::Match($link, 'scope=([^&]+)')).Groups[1].Value) -split ' '
            $scopes | Should -Contain 'https://graph.microsoft.com/Policy.Read.All'
            $scopes | Should -Contain 'openid'
            foreach ($name in $Planned) { $scopes | Should -Contain "https://graph.microsoft.com/$name" -Because 'a tenant approves the reads planned for a collector on the same link' }
            @($scopes | Where-Object { $_ -notmatch '^(openid|profile|offline_access|https://graph\.microsoft\.com/[A-Za-z.-]+)$' }).Count | Should -Be 0 -Because 'the first link names Microsoft Graph reads and nothing else'
            @($scopes | Where-Object { $_ -match 'user_impersonation' }).Count | Should -Be 0 -Because 'Azure and Teams are approved on the second app'
            $scopes | Should -Not -Contain 'https://graph.microsoft.com/DeviceLocalCredential.Read.All' -Because 'a customer who wants a report is not asked to approve a LAPS password read'
            $scopes | Should -Not -Contain 'https://graph.microsoft.com/BitlockerKey.Read.All'
            @($scopes | Where-Object { $_ -match '\.default$' }).Count | Should -Be 0 -Because '.default would ask for everything registered on the shared app'
            $link | Should -Match 'redirect_uri=https%3A%2F%2Ftenantkeep\.app%2Fconsent%2F&state=posture$'
            Get-PostureConsentLink | Should -Match 'microsoftonline\.com/organizations/v2\.0/adminconsent'
            { Get-PostureConsentLink -Resource teams } | Should -Throw "*app.json names no permission for 'teams'*"
            # Power BI is approved from a link of its own, by a customer who wants those checks.
            @($scopes | Where-Object { $_ -match 'powerbi|powerapps' }).Count | Should -Be 0 -Because 'a tenant that approved the first link is not asked again'
            $second = Get-PostureConsentLink -TenantId '33333333-3333-3333-3333-333333333333' -Optional
            $second | Should -Match '^https://login\.microsoftonline\.com/33333333-3333-3333-3333-333333333333/v2\.0/adminconsent\?client_id=e5b148e7-9689-40b2-9b09-9d0bef133049&scope='
            ([uri]::UnescapeDataString(([regex]::Match($second, 'scope=([^&]+)')).Groups[1].Value) -split ' ') | Should -Be @('https://analysis.windows.net/powerbi/api/Tenant.Read.All') -Because 'the optional link of the read app names Power BI and nothing else'
        }
    }
}

Describe 'TenantKeep.Posture/app-services.json' {
    BeforeAll {
        $script:ServicesManifest = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'app-services.json'
        $script:Services = Get-Content -LiteralPath $script:ServicesManifest -Raw | ConvertFrom-Json -AsHashtable
    }

    It 'is the one place the three APIs without a read-only permission are named, and holds nothing else' {
        $script:Services['displayName'] | Should -Be 'TenantKeep Posture for Azure, Teams and Power Platform'
        $script:Services['redirectUri'] | Should -Be 'http://localhost'
        $script:Services['consentRedirectUri'] | Should -Match '^https://tenantkeep\.app/'
        $script:Services['clientId'] | Should -Match '^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?$' -Because 'empty until the registration is created, then its id'
        $script:Services['clientId'] | Should -Not -Be 'e5b148e7-9689-40b2-9b09-9d0bef133049' -Because 'it is a registration of its own'
        $script:Services.ContainsKey('sharedWith') | Should -BeFalse -Because 'only Posture signs in to it; TenantKeep On-Call never does'
        $script:Services.ContainsKey('api') | Should -BeFalse
        $by = @{}; foreach ($resource in @($script:Services['resources'])) { $by[[string]$resource['name']] = $resource }
        @($script:Services['resources'].name) | Should -Be @('graph', 'teams', 'azure', 'powerplatform')
        @($by['graph']['scopes']) | Should -Be @('openid', 'profile', 'offline_access', 'User.Read') -Because 'Graph only for the sign-in itself: every Graph read stays on the read app'
        $by['graph']['signIn'] | Should -BeTrue
        $by['teams']['appId'] | Should -Be '48ac35b8-9aa8-4d74-927d-1f4a14a0b239'
        @($by['teams']['scopes']) | Should -Be @('user_impersonation')
        $by['azure']['appId'] | Should -Be '797f4846-ba00-4fd7-ba43-dac1f8f63013'
        $by['azure']['audience'] | Should -Be 'https://management.core.windows.net/'
        @($by['azure']['scopes']) | Should -Be @('user_impersonation')
        $by['powerplatform']['appId'] | Should -Be '475226c6-020e-4fb2-8a90-7a972cbfc1d4'
        @($by['powerplatform']['scopes']) | Should -Be @('User')
        $by['powerplatform']['optional'] | Should -BeTrue -Because 'a customer approves the Power Platform read separately, knowing what it is'
        $by['teams'].ContainsKey('optional') | Should -BeFalse
        $by['azure'].ContainsKey('optional') | Should -BeFalse
    }

    It 'shares no API with the read app but the sign-in, and the module knows which sign-in each token comes from' {
        $main = Get-Content -LiteralPath $script:ShippedManifest -Raw | ConvertFrom-Json -AsHashtable
        $both = @($script:Services['resources'].appId | Where-Object { $_ -in @($main['resources'].appId) })
        $both | Should -Be @('00000003-0000-0000-c000-000000000000')
        Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
        InModuleScope TenantKeep.Posture {
            Get-PostureResourceApp -Resource graph | Should -Be 'main' -Because 'the second app names Graph only so that a person can sign in to it'
            Get-PostureResourceApp -Resource powerbi | Should -Be 'main'
            foreach ($api in 'azure', 'teams', 'powerplatform') { Get-PostureResourceApp -Resource $api | Should -Be 'services' }
            Get-PostureResourceApp -Resource sharepoint | Should -Be 'sharepoint'
            Get-PostureResourceScope -Resource azure | Should -Be 'https://management.core.windows.net//.default'
            Get-PostureResourceScope -Resource teams | Should -Be '48ac35b8-9aa8-4d74-927d-1f4a14a0b239/.default'
            Get-PostureResourceScope -Resource powerplatform | Should -Be 'https://service.powerapps.com//.default'
            Get-PostureResourceScope -Resource powerbi | Should -Be 'https://analysis.windows.net/powerbi/api/.default'
        }
    }

    It 'gives customers links that each name what signing in needs and the APIs chosen, and no Graph read' {
        Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
        InModuleScope TenantKeep.Posture {
            # The shipped second app's id: a consent link is made for the app the manifest names and no other (an
            # organisation's own registration is approved in its own admin center, Get-PostureOwnConsentStep).
            $id = [string](Get-PostureAppManifest -Name services)['clientId']
            $scopeOf = { param($link) [uri]::UnescapeDataString(([regex]::Match($link, 'scope=([^&]+)')).Groups[1].Value) -split ' ' }
            $link = Get-PostureConsentLink -App services -ClientId $id -TenantId '33333333-3333-3333-3333-333333333333'
            $link | Should -Match ('^https://login\.microsoftonline\.com/33333333-3333-3333-3333-333333333333/v2\.0/adminconsent\?client_id=' + [regex]::Escape($id) + '&scope=')
            $link | Should -Match 'redirect_uri=https%3A%2F%2Ftenantkeep\.app%2Fconsent%2F&state=posture$'
            & $scopeOf $link | Should -Be @('openid', 'profile', 'offline_access', 'https://graph.microsoft.com/User.Read', '48ac35b8-9aa8-4d74-927d-1f4a14a0b239/user_impersonation', 'https://management.core.windows.net//user_impersonation') -Because 'Azure writes its address with the slash, and Power Platform is approved separately'
            & $scopeOf (Get-PostureConsentLink -App services -ClientId $id -Optional) | Should -Be @('openid', 'profile', 'offline_access', 'https://graph.microsoft.com/User.Read', 'https://service.powerapps.com//User') -Because 'the link is enough alone for a customer who wants Power Platform and neither of the others'
            & $scopeOf (Get-PostureConsentLink -App services -ClientId $id -Resource azure) | Should -Be @('openid', 'profile', 'offline_access', 'https://graph.microsoft.com/User.Read', 'https://management.core.windows.net//user_impersonation')
            { Get-PostureConsentLink -App services -ClientId $id -Resource powerbi } | Should -Throw "*app-services.json names no permission for 'powerbi'*"
            $empty = Get-PostureAppManifest -Name services; $empty['clientId'] = ''
            { Get-PostureConsentLink -Manifest $empty } | Should -Throw '*app-services.json carries no client id yet*' -Because 'a link with no app in it would look real and approve nothing'
        }
    }
}

Describe 'Graph permission names' {
    It 'spells every Graph permission the manifests, requirements.json, the collection and the grant script name exactly as Microsoft''s permissions reference does' {
        # Comparisons of permission names in the module are made without regard to case, but a consumer of app.json
        # (TenantKeep On-Call), an upkeep diff or an admin reading the consent screen beside Microsoft's page may not
        # be. So every name the repository writes is held to the reference's spelling, letter for letter, wherever
        # the vendored excerpt lists it (decided 2026-12-05, after app.json wrote BitLockerKey where Microsoft writes
        # BitlockerKey). A name the excerpt does not list is not judged here; the upkeep task checks it is still there.
        $root = Join-Path $PSScriptRoot '..'
        $reference = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'Fixtures' 'upkeep' 'permissions-reference.md')
        $listed = @{}
        foreach ($m in [regex]::Matches($reference, '(?m)^### (\S+)\s*$')) { $listed[$m.Groups[1].Value.ToLowerInvariant()] = $m.Groups[1].Value }
        $listed['bitlockerkey.readbasic.all'] | Should -BeExactly 'BitlockerKey.ReadBasic.All' -Because 'the excerpt is Microsoft''s page as published'

        $graphAppId = '00000003-0000-0000-c000-000000000000'
        $named = [System.Collections.Generic.List[object]]::new()
        $add = { param([string] $File, $Names) foreach ($n in @($Names)) { if ($n) { $named.Add([pscustomobject]@{ File = $File; Name = [string]$n }) } } }
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $root 'TenantKeep.Posture') -Filter 'app*.json') {
            $manifest = Get-Content -Raw -LiteralPath $file.FullName | ConvertFrom-Json -AsHashtable -Depth 10
            $entries = @($manifest['resources']) + @($(if ($manifest.ContainsKey('sharedWith')) { $manifest['sharedWith'] | ForEach-Object { $_['resources'] } })) + @($(if ($manifest.ContainsKey('retired')) { $manifest['retired'] }))
            foreach ($entry in $entries | Where-Object { $_ -and [string]$_['appId'] -eq $graphAppId }) { & $add $file.Name $entry['scopes'] }
        }
        $requirements = Get-Content -Raw -LiteralPath (Join-Path $root 'TenantKeep.Posture' 'requirements.json') | ConvertFrom-Json -AsHashtable -Depth 10
        foreach ($entry in @($requirements['collectors'].get_Values()) + @($requirements['steps'])) {
            foreach ($k in 'scopes', 'applicationScopes') { if ($entry.Contains($k)) { & $add 'requirements.json' $entry[$k] } }
        }
        # The scopes Invoke-PostureCollection warns about: every key of its table, as the test of app.json above reads them.
        & $add 'Invoke-PostureCollection.ps1' @(& $script:CollectionWarningScope)
        $grantPath = Join-Path $root 'deploy' 'automation' 'Grant-ManagedIdentityGraphRole.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($grantPath, [ref]$null, [ref]$null)
        foreach ($a in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -in '$roles', '$postureGraphRoles' }, $true)) {
            & $add 'Grant-ManagedIdentityGraphRole.ps1' @($a.Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value })
        }

        $judged = @($named | Where-Object { $listed.ContainsKey($_.Name.ToLowerInvariant()) })
        $judged.Count | Should -BeGreaterThan 100 -Because 'every source above names dozens of permissions the excerpt lists'
        foreach ($file in 'app.json', 'requirements.json', 'Invoke-PostureCollection.ps1', 'Grant-ManagedIdentityGraphRole.ps1') {
            @($judged | Where-Object File -eq $file).Count | Should -BeGreaterThan 0 -Because "$file names permissions the reference lists"
        }
        $drift = @($judged | Where-Object { $_.Name -cne $listed[$_.Name.ToLowerInvariant()] } | ForEach-Object { "$($_.File): $($_.Name), Microsoft writes $($listed[$_.Name.ToLowerInvariant()])" } | Sort-Object -Unique)
        $drift | Should -BeNullOrEmpty
    }
}

Describe 'New-PostureClientApp.ps1' {
    BeforeEach {
        Remove-Item -LiteralPath $env:TKP_CLIENTAPP_LOG -ErrorAction SilentlyContinue
        Copy-Item -LiteralPath $script:ShippedManifest -Destination $script:AppJson -Force
        # The shipped manifest carries the real client id; the tests start from an unregistered one.
        (Get-Content -LiteralPath $script:AppJson -Raw) -replace '"clientId":\s*"[^"]*"', '"clientId": ""' | Set-Content -LiteralPath $script:AppJson -NoNewline
        $env:TKP_CLIENTAPP_VERIFY_404 = '0'; $env:TKP_CLIENTAPP_SLEPT = '0'
    }

    It 'creates a multi-tenant public client with delegated scopes only, verifies the publisher and writes the client id back' {
        $env:TKP_CLIENTAPP_EXISTS = '0'
        $out = & $script:Script -AppJsonPath $script:AppJson -TenantId '11111111-1111-1111-1111-111111111111' -PartnerId 1234567 -WarningVariable warnings -WarningAction SilentlyContinue 6>&1
        $requests = & $script:ReadRequests
        $create = @($requests | Where-Object { $_.Method -eq 'POST' -and $_.Uri -match 'applications$' })
        $create.Count | Should -Be 1
        $create[0].Body.signInAudience | Should -Be 'AzureADMultipleOrgs'
        $create[0].Body.isFallbackPublicClient | Should -BeTrue
        $create[0].Body.publicClient.redirectUris | Should -Be @('http://localhost', 'msauth.com.kainor.lapslock://auth', 'msauth.com.kainor.tenantkeep.menubar://auth', 'msauth.com.kainor.tenantkeep.oncall://auth') -Because 'the phone and Mac app sign in to the same registration'
        $create[0].Body.PSObject.Properties.Name | Should -Not -Contain 'publisherDomain'
        $domain = @($requests | Where-Object { $_.Method -eq 'PATCH' -and $_.Uri -match 'applications/obj-1$' -and $_.Body.PSObject.Properties.Name -contains 'publisherDomain' })
        $domain.Count | Should -Be 1
        $domain[0].Body.publisherDomain | Should -Be 'kainor.com'
        $create[0].Body.PSObject.Properties.Name | Should -Not -Contain 'passwordCredentials'
        $create[0].Body.PSObject.Properties.Name | Should -Not -Contain 'keyCredentials'
        @($create[0].Body.requiredResourceAccess).resourceAppId | Should -Be @('00000003-0000-0000-c000-000000000000', '00000009-0000-0000-c000-000000000000') -Because 'Graph, and Power BI so that a customer can approve it; Azure, Teams and Power Platform are on the second app, Exchange signs in through its own module, and SharePoint full control lives only in the separate SharePoint app'
        @($create[0].Body.requiredResourceAccess).resourceAppId | Should -Not -Contain '00000007-0000-0ff1-ce00-000000000000'
        foreach ($r in @($create[0].Body.requiredResourceAccess)) { foreach ($a in @($r.resourceAccess)) { $a.type | Should -Be 'Scope' } }
        $graphAccess = @($create[0].Body.requiredResourceAccess | Where-Object { $_.resourceAppId -eq '00000003-0000-0000-c000-000000000000' })[0]
        @($graphAccess.resourceAccess).id | Should -Contain 'id-Policy.Read.All'
        @($graphAccess.resourceAccess).id | Should -Contain 'id-DeviceLocalCredential.Read.All' -Because 'what On-Call asks for is registered too, so an administrator can approve it for the organisation'
        @(@($graphAccess.resourceAccess).id | Group-Object | Where-Object Count -gt 1).Count | Should -Be 0 -Because 'a scope both products ask for is registered once'
        @($graphAccess.resourceAccess).id | Should -Not -Contain 'id-NetworkAccess.Read.All'
        @($warnings | Where-Object { $_ -match "no delegated scope 'NetworkAccess.Read.All'.*it exposes: .*Policy\.Read\.All" }).Count | Should -Be 1
        $verify = @($requests | Where-Object { $_.Uri -match 'setVerifiedPublisher$' })
        $verify.Count | Should -Be 1
        $verify[0].Body.verifiedPublisherId | Should -Be '1234567'
        (Get-Content -LiteralPath $script:AppJson -Raw | ConvertFrom-Json).clientId | Should -Be 'aaaaaaaa-0000-0000-0000-000000000001'
        $text = $out -join "`n"
        $text | Should -Match 'v2\.0/adminconsent\?client_id=aaaaaaaa-0000-0000-0000-000000000001&scope='
        $printed = [uri]::UnescapeDataString(([regex]::Match($text, 'scope=([^&\s]+)')).Groups[1].Value)
        $printed | Should -Match 'https://graph\.microsoft\.com/Policy\.Read\.All'
        $printed | Should -Not -Match 'DeviceLocalCredential|\.default' -Because 'the link names what Posture asks for, not everything registered'
        $text | Should -Match 'also carries what TenantKeep On-Call asks for'
    }

    It 'registers the second app from app-services.json: the three APIs, no credentials, and links that carry the sign-in' {
        $env:TKP_CLIENTAPP_EXISTS = '0'
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'app-services.json') -Destination $script:AppJson -Force
        (Get-Content -LiteralPath $script:AppJson -Raw) -replace '"clientId":\s*"[^"]*"', '"clientId": ""' | Set-Content -LiteralPath $script:AppJson -NoNewline
        $out = & $script:Script -AppJsonPath $script:AppJson -TenantId '11111111-1111-1111-1111-111111111111' -WarningAction SilentlyContinue 6>&1
        $requests = & $script:ReadRequests
        $create = @($requests | Where-Object { $_.Method -eq 'POST' -and $_.Uri -match 'applications$' })
        $create.Count | Should -Be 1
        $create[0].Body.displayName | Should -Be 'TenantKeep Posture for Azure, Teams and Power Platform'
        $create[0].Body.signInAudience | Should -Be 'AzureADMultipleOrgs'
        $create[0].Body.isFallbackPublicClient | Should -BeTrue
        $create[0].Body.publicClient.redirectUris | Should -Be @('http://localhost') -Because 'no phone or Mac app signs in to this one'
        $create[0].Body.PSObject.Properties.Name | Should -Not -Contain 'passwordCredentials'
        $create[0].Body.PSObject.Properties.Name | Should -Not -Contain 'keyCredentials'
        @($create[0].Body.requiredResourceAccess).resourceAppId | Should -Be @('00000003-0000-0000-c000-000000000000', '48ac35b8-9aa8-4d74-927d-1f4a14a0b239', '797f4846-ba00-4fd7-ba43-dac1f8f63013', '475226c6-020e-4fb2-8a90-7a972cbfc1d4')
        foreach ($r in @($create[0].Body.requiredResourceAccess)) { foreach ($a in @($r.resourceAccess)) { $a.type | Should -Be 'Scope' } }
        $graphAccess = @($create[0].Body.requiredResourceAccess | Where-Object { $_.resourceAppId -eq '00000003-0000-0000-c000-000000000000' })[0]
        @($graphAccess.resourceAccess).id | Should -Be @('id-openid', 'id-profile', 'id-offline_access', 'id-User.Read') -Because 'no Graph read is registered on the second app'
        (Get-Content -LiteralPath $script:AppJson -Raw | ConvertFrom-Json).clientId | Should -Be 'aaaaaaaa-0000-0000-0000-000000000001'
        $text = $out -join "`n"
        $links = @([regex]::Matches($text, 'scope=([^&\s]+)') | ForEach-Object { [uri]::UnescapeDataString($_.Groups[1].Value) })
        $links.Count | Should -Be 2
        $links[0] | Should -Be 'openid profile offline_access https://graph.microsoft.com/User.Read 48ac35b8-9aa8-4d74-927d-1f4a14a0b239/user_impersonation https://management.core.windows.net//user_impersonation'
        $links[1] | Should -Be 'openid profile offline_access https://graph.microsoft.com/User.Read https://service.powerapps.com//User'
        $text | Should -Match 'Customers approve TenantKeep Posture for Azure, Teams and Power Platform \(Skype and Teams Tenant Admin API, Azure Service Management\) once'
        $text | Should -Not -Match 'also carries what'
    }

    It 'writes the client id before verifying, and waits for a new registration to replicate before setVerifiedPublisher' {
        $env:TKP_CLIENTAPP_EXISTS = '0'; $env:TKP_CLIENTAPP_VERIFY_404 = '2'
        $null = & $script:Script -AppJsonPath $script:AppJson -TenantId '11111111-1111-1111-1111-111111111111' -PartnerId 1234567 -WarningAction SilentlyContinue 6>&1
        $requests = & $script:ReadRequests
        @($requests | Where-Object { $_.Uri -match 'setVerifiedPublisher$' }).Count | Should -Be 3
        [int]$env:TKP_CLIENTAPP_SLEPT | Should -Be 20
        (Get-Content -LiteralPath $script:AppJson -Raw | ConvertFrom-Json).clientId | Should -Be 'aaaaaaaa-0000-0000-0000-000000000001'
    }

    It 'keeps the client id and warns when verification keeps failing' {
        $env:TKP_CLIENTAPP_EXISTS = '0'; $env:TKP_CLIENTAPP_VERIFY_404 = '9'
        $null = & $script:Script -AppJsonPath $script:AppJson -TenantId '11111111-1111-1111-1111-111111111111' -PartnerId 1234567 -WarningVariable warnings -WarningAction SilentlyContinue 6>&1
        @($warnings | Where-Object { $_ -match 'Publisher verification failed' }).Count | Should -Be 1
        (Get-Content -LiteralPath $script:AppJson -Raw | ConvertFrom-Json).clientId | Should -Be 'aaaaaaaa-0000-0000-0000-000000000001'
    }

    It 'updates an existing registration in place instead of creating a second one' {
        $env:TKP_CLIENTAPP_EXISTS = '1'
        $null = & $script:Script -AppJsonPath $script:AppJson -TenantId '11111111-1111-1111-1111-111111111111' -WarningAction SilentlyContinue 6>&1
        $requests = & $script:ReadRequests
        @($requests | Where-Object { $_.Method -eq 'POST' -and $_.Uri -match 'applications$' }).Count | Should -Be 0
        @($requests | Where-Object { $_.Method -eq 'PATCH' -and $_.Uri -match 'applications/obj-1$' -and $_.Body.PSObject.Properties.Name -contains 'displayName' }).Count | Should -Be 1
        @($requests | Where-Object { $_.Method -eq 'PATCH' -and $_.Uri -match 'applications/obj-1$' -and $_.Body.PSObject.Properties.Name -contains 'publisherDomain' }).Count | Should -Be 1
        @($requests | Where-Object { $_.Uri -match 'setVerifiedPublisher$' }).Count | Should -Be 0
    }

    It 'finds the registration by the client id app.json records, so a new name renames it' {
        $env:TKP_CLIENTAPP_EXISTS = '0'; $env:TKP_CLIENTAPP_OWNS = 'e5b148e7-9689-40b2-9b09-9d0bef133049'
        try {
            Copy-Item -LiteralPath $script:ShippedManifest -Destination $script:AppJson -Force
            $null = & $script:Script -AppJsonPath $script:AppJson -TenantId '11111111-1111-1111-1111-111111111111' -WarningAction SilentlyContinue 6>&1
            $requests = & $script:ReadRequests
            @($requests | Where-Object { $_.Method -eq 'POST' -and $_.Uri -match 'applications$' }).Count | Should -Be 0 -Because 'the name in the tenant is still the old one, and a second registration would split every customer''s consent'
            $patch = @($requests | Where-Object { $_.Method -eq 'PATCH' -and $_.Uri -match 'applications/obj-1$' -and $_.Body.PSObject.Properties.Name -contains 'displayName' })
            $patch.Count | Should -Be 1
            $patch[0].Body.displayName | Should -Be 'TenantKeep'
            (Get-Content -LiteralPath $script:AppJson -Raw | ConvertFrom-Json).clientId | Should -Be 'e5b148e7-9689-40b2-9b09-9d0bef133049'
        }
        finally { Remove-Item Env:TKP_CLIENTAPP_OWNS -ErrorAction SilentlyContinue }
    }

    It 'ships every manifest with a note Entra accepts: 1 to 1,024 characters' {
        # Entra answered 400 to the whole update when app.json carried a note of 1,090 characters (2026-11-23).
        foreach ($file in 'app.json', 'app-services.json', 'app-sharepoint.json') {
            $notes = [string](Get-Content -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' $file) -Raw | ConvertFrom-Json -AsHashtable)['notes']
            $notes.Length | Should -BeGreaterThan 0 -Because "$file says what the registration is for"
            $notes.Length | Should -BeLessOrEqual 1024 -Because "Entra refuses a longer note on a registration, and $file is at $($notes.Length)"
        }
    }

    It 'refuses a note Entra would refuse before it asks Graph for anything' {
        $env:TKP_CLIENTAPP_EXISTS = '1'
        $long = Get-Content -LiteralPath $script:AppJson -Raw | ConvertFrom-Json -AsHashtable -Depth 10
        $long['notes'] = 'x' * 1025
        $long | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $script:AppJson
        { & $script:Script -AppJsonPath $script:AppJson -TenantId '11111111-1111-1111-1111-111111111111' } | Should -Throw '*1025 characters long; Entra accepts 1 to 1,024*Nothing was changed.'
        $long['notes'] = ''
        $long | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $script:AppJson
        { & $script:Script -AppJsonPath $script:AppJson -TenantId '11111111-1111-1111-1111-111111111111' } | Should -Throw '*0 characters long*'
        @(& $script:ReadRequests).Count | Should -Be 0 -Because 'a registration is updated whole or not at all, and the answer is known before the first request'
    }

    It 'refuses a session in another tenant and writes nothing under -WhatIf' {
        $env:TKP_CLIENTAPP_EXISTS = '0'
        { & $script:Script -AppJsonPath $script:AppJson -TenantId '22222222-2222-2222-2222-222222222222' } | Should -Throw '*only runs in 22222222*'
        $null = & $script:Script -AppJsonPath $script:AppJson -TenantId '11111111-1111-1111-1111-111111111111' -PartnerId 1234567 -WhatIf -WarningAction SilentlyContinue 6>&1
        $requests = & $script:ReadRequests
        @($requests | Where-Object { $_.Method -ne 'GET' }).Count | Should -Be 0
        (Get-Content -LiteralPath $script:AppJson -Raw | ConvertFrom-Json).clientId | Should -Be ''
    }
}
