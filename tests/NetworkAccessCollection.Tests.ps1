# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The Global Secure Access part of the Entra collection, against a stand-in for Microsoft Graph: what is asked for,
# what is saved, and what is left out.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-gsa-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Read = { param([string] $Name) Get-Content -Raw -LiteralPath (Join-Path $script:Root "$Name.json") | ConvertFrom-Json -Depth 10 }
    InModuleScope TenantKeep.Posture -Parameters @{ Folder = $script:Root } {
        param($Folder)
        $script:Asked = [System.Collections.Generic.List[hashtable]]::new(); $script:Batched = [System.Collections.Generic.List[string]]::new()
        $script:Folder = $Folder
        $script:Now = [datetime]::new(2026, 11, 23, 12, 0, 0, [System.DateTimeKind]::Utc)
        Mock Invoke-PostureGraphRequest {
            $script:Asked.Add(@{ Uri = $Uri; ApiVersion = $ApiVersion; Single = [bool]$Single })
            # A list read a page at a time: its rows are handed over, and nothing comes back.
            $pages = { param($Rows) & $OnPage $Rows }
            $link = { param([string] $Type, [string] $State, [string] $Id) @{ '@odata.type' = "#microsoft.graph.networkaccess.$Type"; state = $State; priority = 100; policy = @{ id = $Id; name = "policy $Id"; action = 'block' } } }
            switch -Regex ($Uri) {
                '^networkAccess/forwardingProfiles\?\$expand=servicePrincipal' { return @(@{ name = 'Microsoft traffic'; trafficForwardingType = 'm365'; state = 'enabled'; servicePrincipal = @{ id = 'sp-m365'; appId = 'app-m365' } }, @{ name = 'Internet'; trafficForwardingType = 'internet'; state = 'disabled' }) }
                '^servicePrincipals/sp-m365\?' { return @{ id = 'sp-m365'; appRoleAssignmentRequired = $true } }
                '^servicePrincipals/sp-m365/appRoleAssignedTo' { & $pages @(@{ id = 'assignment-1'; principalId = 'user-77'; principalType = 'User' }, @{ id = 'assignment-2'; principalId = 'grp-nested'; principalType = 'Group' }, @{ id = 'assignment-3'; principalId = 'grp-flat'; principalType = 'Group' }); return }
                '^networkAccess/filteringProfiles\?\$expand=policies$' { return @(@{ name = 'Baseline'; state = 'enabled'; priority = 65000; policies = @(@{}, @{}, @{}) }) }
                '^networkAccess/filteringProfiles\?\$expand=policies\(' {
                    return @(
                        @{ id = 'prof-base'; name = 'Baseline'; state = 'enabled'; priority = 65000; conditionalAccessPolicies = @(); policies = @((& $link 'filteringPolicyLink' 'enabled' 'wf-1'), (& $link 'threatIntelligencePolicyLink' 'enabled' 'ti-1'), (& $link 'tlsInspectionPolicyLink' 'disabled' 'tls-1')) }
                        @{ name = 'Developers'; state = 'enabled'; priority = 100; conditionalAccessPolicies = @(@{ id = 'ca-1' }); policies = @((& $link 'filePolicyLink' 'enabled' 'f-1'), (& $link 'somethingNewPolicyLink' 'enabled' 'x-1')) }
                        @{ id = 'prof-bare'; name = 'No links sent'; state = 'enabled'; priority = 200 })
                }
                '^identity/conditionalAccess/policies\?' {
                    return @(
                        @{ id = 'ca-1'; displayName = 'Developer web rules'; state = 'enabled'; sessionControls = @{ signInFrequency = $null; globalSecureAccessFilteringProfile = @{ profileId = 'prof-dev'; isEnabled = $true }; continuousAccessEvaluation = @{ mode = 'disabled' } } }
                        @{ id = 'ca-2'; displayName = 'No session control'; state = 'enabled'; sessionControls = $null }
                        @{ id = 'ca-3'; displayName = 'Another session control'; state = 'disabled'; sessionControls = @{ signInFrequency = @{ value = 4 }; globalSecureAccessFilteringProfile = $null; continuousAccessEvaluation = $null } }
                        @{ id = 'ca-4'; displayName = 'Control not sent'; state = 'enabled'; sessionControls = @{ signInFrequency = @{ value = 4 } } }
                        @{ id = 'ca-5'; displayName = 'Session controls not sent'; state = 'enabled' })
                }
                '^networkAccess/cloudFirewallPolicies$' { return @(@{ id = 'fw-1'; name = 'Branches' }, @{ id = 'fw-2'; name = 'Refused' }, @{ id = 'fw-3'; name = 'Silent' }, @{ id = 'fw-4'; name = 'Empty' }) }
                '^networkAccess/cloudFirewallPolicies/fw-1/policyRules' { return @(@{ name = 'secret-rule'; settings = @{ status = 'enabled' }; matchingConditions = @{ destinations = @{ addresses = @(@{ values = @('198.51.100.77') }) } } }, @{ settings = @{ status = 'disabled' } }) }
                '^networkAccess/cloudFirewallPolicies/fw-2/policyRules' { throw 'Graph answered 403 Forbidden' }
                '^networkAccess/cloudFirewallPolicies/fw-3/policyRules' { return @(@{ name = 'no status sent' }) }
                '^networkAccess/cloudFirewallPolicies/fw-4/policyRules' { return @() }
                '^networkAccess/filteringPolicies\?' { return @(@{ id = 'wf-1'; name = 'Block bad sites'; action = 'block'; policyRules = @(@{ ruleType = 'webCategory'; destinations = @(@{ name = 'Hacking' }, @{ name = 'CriminalActivity' }) }, @{ ruleType = 'fqdn'; destinations = @(@{ value = 'internal-secret-host.contoso.example' }) }) }) }
                '^networkAccess/tlsInspectionPolicies\?' { return @(@{ id = 'tls-1'; name = 'Inspect'; lastModifiedDateTime = '2026-06-01T08:00:00Z'; settings = @{ defaultAction = 'inspect' }; policyRules = @(@{ action = 'bypass'; priority = 100 }, @{ action = 'bypass'; priority = 65000 }, @{ action = 'inspect'; priority = 200 }) }) }
                '^networkAccess/tls/externalCertificateAuthorityCertificates' { return @(@{ name = 'ca-2026'; status = 'active'; validity = @{ endDateTime = '2027-03-01T00:00:00Z' }; certificate = 'MIIB-not-to-be-saved' }) }
                '^servicePrincipals\?\$filter=tags/any\(c:c eq ''NetworkAccessQuickAccessApplication' {
                    return @(@{ id = 'pa-1'; appId = 'app-qa'; displayName = 'Quick Access' }, @{ id = 'pa-3'; appId = 'app-flat'; displayName = 'Flat'; tags = @('NetworkAccessQuickAccessApplication') }, @{ id = 'pa-4'; appId = 'app-ref'; displayName = 'Refused group'; tags = @() }, @{ id = 'pa-5'; appId = 'app-uns'; displayName = 'Unsaid'; tags = @() })
                }
                '^servicePrincipals\?\$filter=tags/any\(c:c eq ''IsAccessible' { return @(@{ id = 'pa-1'; appId = 'app-qa'; displayName = 'Quick Access'; accountEnabled = $true; appRoleAssignmentRequired = $true; tags = @('IsAccessibleViaZTNAClient', 'NetworkAccessQuickAccessApplication') }, @{ id = 'pa-2'; appId = 'app-pay'; displayName = 'Payroll'; appRoleAssignmentRequired = $true; tags = @('IsAccessibleViaZTNAClient') }) }
                '^servicePrincipals/pa-1/appRoleAssignedTo' { & $pages @(); return }
                '^servicePrincipals/pa-3/appRoleAssignedTo' { & $pages @(@{ id = 'assignment-4'; principalId = 'grp-flat'; principalType = 'Group' }, @{ id = 'assignment-5'; principalId = 'grp-gone'; principalType = 'Group' }); return }
                '^servicePrincipals/pa-4/appRoleAssignedTo' { & $pages @(@{ id = 'assignment-6'; principalId = 'grp-refused'; principalType = 'Group' }); return }
                '^servicePrincipals/pa-5/appRoleAssignedTo' { & $pages @(@{ id = 'assignment-7'; principalId = 'unsaid' }); return }
                '^\$batch$' {
                    $responses = foreach ($request in $Body.requests) {
                        $script:Batched.Add([string]$request.url)
                        switch -Regex ([string]$request.url) {
                            'grp-nested' { @{ id = $request.id; status = 200; body = @{ value = @(@{ id = 'inner-group' }) } }; break }
                            'grp-flat' { @{ id = $request.id; status = 200; body = @{ value = @() } }; break }
                            'grp-gone' { @{ id = $request.id; status = 404; body = @{ error = @{ message = 'gone' } } }; break }
                            default { @{ id = $request.id; status = 403; body = @{ error = @{ message = 'refused' } } } }
                        }
                    }
                    return @{ responses = @($responses) }
                }
                '^servicePrincipals/pa-2/appRoleAssignedTo' { throw 'Graph answered 403 Forbidden' }
                '^networkAccess/connectivity/remoteNetworks' { return @(@{ name = 'Branch 1' }) }
                '^networkAccess/settings/conditionalAccess' { return @{ signalingStatus = 'enabled' } }
                '^networkAccess/settings/crossTenantAccess' { return @{ networkPacketTaggingStatus = 'enabled' } }
                '^networkAccess/privateNetworks' { throw 'Graph answered 404 Not Found' }
                '^networkAccess/deployments' { return @(@{ deploymentEndDateTime = '2026-11-20T10:00:00Z'; status = @{ deploymentStage = 'succeeded' } }, @{ lastModifiedDateTime = '2026-11-21T10:00:00Z'; status = @{ deploymentStage = 'failed' } }, @{ deploymentEndDateTime = '2026-08-01T10:00:00Z'; status = @{ deploymentStage = 'failed' } }) }
                '^networkAccess/reports/getDeviceUsageSummary\(' { return @{ totalDeviceCount = 12; activeDeviceCount = 9 } }
                '^identity/conditionalAccess/namedLocations\?\$filter=isof' { return @(@{ id = 'loc-compliant'; displayName = 'All Compliant Network locations' }) }
                default { throw "The stand-in has no answer for $Uri" }
            }
        }
        $script:Result = Invoke-PostureNetworkAccessCollection -Folder $Folder -Licensed 'internetAccess', 'privateAccess' -AsOf $script:Now
    }
}

AfterAll { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'The Global Secure Access collection' {
    It 'asks Graph beta for settings only, at addresses it names, and writes the nine files and the summary of the private applications' {
        InModuleScope TenantKeep.Posture {
            @($script:Asked | Where-Object { $_.ApiVersion -ne 'beta' }).Count | Should -Be 0 -Because 'the API version is pinned on every call'
            $known = '^(\$batch$|networkAccess/(forwardingProfiles|filteringProfiles|filteringPolicies|cloudFirewallPolicies|tlsInspectionPolicies|tls/externalCertificateAuthorityCertificates|connectivity/remoteNetworks|settings/conditionalAccess|settings/crossTenantAccess|privateNetworks|deployments|reports/getDeviceUsageSummary\()|servicePrincipals(\?|/[a-z0-9-]+(\?|/appRoleAssignedTo\?))|identity/conditionalAccess/(namedLocations|policies)\?)'
            foreach ($call in $script:Asked) { $call.Uri | Should -Match $known }
            @($script:Asked | Where-Object { $_.Uri -match 'onPremisesPublishingProfiles' }).Count | Should -Be 0 -Because 'connectors are listed only with a write permission, which this sign-in does not hold'
            @($script:Asked | Where-Object { $_.Uri -match 'appRoleAssignedTo' -and $_.Uri -notmatch '\?\$select=id,principalId,principalType&\$top=999$' }).Count | Should -Be 0 -Because 'an assignment is read for its kind and its group, never for a name'
            $script:Batched.Count | Should -BeGreaterThan 0
            foreach ($url in $script:Batched) { $url | Should -Match '^/groups/grp-[a-z]+/members/microsoft\.graph\.group\?\$select=id&\$top=999$' -Because 'of a group only the groups in it are read, never the people' }
            @($script:Result['files'] | ForEach-Object { Split-Path $_ -Leaf } | Sort-Object) | Should -Be @('gsa-01-forwarding-profiles.json', 'gsa-02-filtering-profiles.json', 'gsa-03-settings.json', 'gsa-04-security-profiles.json', 'gsa-05-filtering-policies.json', 'gsa-06-tls-inspection.json', 'gsa-07-private-apps-summary.json', 'gsa-07-private-apps.json', 'gsa-08-conditional-access.json', 'gsa-09-cloud-firewall.json')
            Join-Path $script:Folder 'gsa-07-private-apps.csv' | Should -Exist -Because 'the application list is also written as a table'
        }
    }

    It 'saves who a forwarding profile reaches as two answers, and leaves them empty where there is no service principal' {
        $fp = @(& $script:Read 'gsa-01-forwarding-profiles')
        $fp[0].Name | Should -Be 'Microsoft traffic'
        $fp[0].AssignmentRequired | Should -BeTrue
        $fp[0].Assigned | Should -BeTrue
        $fp[1].AssignmentRequired | Should -BeNullOrEmpty
        $fp[1].Assigned | Should -BeNullOrEmpty
    }

    It 'saves each security profile with its links by kind, and which profile is the baseline' {
        $profiles = @(& $script:Read 'gsa-04-security-profiles')
        $profiles[0].Baseline | Should -BeTrue
        $profiles[1].Baseline | Should -BeFalse
        $profiles[1].ConditionalAccessPolicies | Should -Be 1
        @($profiles[0].Links | ForEach-Object { "$($_.Kind)=$($_.State)" }) | Should -Be @('webFiltering=enabled', 'threatIntelligence=enabled', 'tlsInspection=disabled')
        @($profiles[1].Links.Kind) | Should -Be @('file', 'other') -Because 'a kind of link this version does not know is kept as other, not guessed'
        $profiles[0].Links[0].PolicyId | Should -Be 'wf-1'
        $profiles[0].Id | Should -Be 'prof-base'
        $raw = @(Get-Content -Raw -LiteralPath (Join-Path $script:Root 'gsa-04-security-profiles.json') | ConvertFrom-Json -AsHashtable)
        $raw[1].Contains('Id') | Should -BeFalse -Because 'Graph did not send it'
        $raw[2].Contains('Links') | Should -BeFalse -Because 'links Graph did not send are not an empty list of them'
        , $raw[0]['Links'] | Should -BeOfType [array]
    }

    It 'saves which Conditional Access policies hand out a security profile, and nothing else of them' {
        $rows = @(Get-Content -Raw -LiteralPath (Join-Path $script:Root 'gsa-08-conditional-access.json') | ConvertFrom-Json -AsHashtable)
        $rows.Count | Should -Be 5
        $rows[0]['HasSecurityProfile'] | Should -BeTrue
        $rows[0]['SecurityProfileId'] | Should -Be 'prof-dev'
        $rows[0]['SecurityProfileOn'] | Should -BeTrue
        $rows[0]['State'] | Should -Be 'enabled'
        foreach ($n in 1, 2) { $rows[$n]['HasSecurityProfile'] | Should -BeFalse -Because 'Graph says there is none' }
        foreach ($n in 3, 4) { $rows[$n].Contains('HasSecurityProfile') | Should -BeFalse -Because 'Graph did not say' }
        Get-Content -Raw -LiteralPath (Join-Path $script:Root 'gsa-08-conditional-access.json') | Should -Not -Match 'signInFrequency'
    }

    It 'saves the continuous access evaluation mode of each policy, null for none and left out where Graph did not say' {
        $rows = @(Get-Content -Raw -LiteralPath (Join-Path $script:Root 'gsa-08-conditional-access.json') | ConvertFrom-Json -AsHashtable)
        $rows[0]['ContinuousAccessEvaluation'] | Should -Be 'disabled'
        foreach ($n in 1, 2) { $rows[$n].Contains('ContinuousAccessEvaluation') | Should -BeTrue -Because 'Graph says there is no such control'; $rows[$n]['ContinuousAccessEvaluation'] | Should -Be $null }
        foreach ($n in 3, 4) { $rows[$n].Contains('ContinuousAccessEvaluation') | Should -BeFalse -Because 'Graph did not say' }
    }

    It 'fails the Conditional Access step alone when its read is refused' {
        $folder = Join-Path $script:Root 'refused'
        New-Item -ItemType Directory -Path $folder | Out-Null
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = $folder } {
            param($Folder)
            $script:PostureCurrentCollector = 'Entra'
            Mock Invoke-PostureGraphRequest -ParameterFilter { $Uri -match '^identity/conditionalAccess/policies' } { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
            try { $script:RefusedFiles = @((Invoke-PostureNetworkAccessCollection -Folder $Folder -Licensed 'internetAccess', 'privateAccess' -AsOf $script:Now -WarningAction SilentlyContinue)['files'] | ForEach-Object { Split-Path $_ -Leaf }) }
            finally { $script:PostureCurrentCollector = $null }
            $script:RefusedFiles | Should -Not -Contain 'gsa-08-conditional-access.json'
            foreach ($name in 'gsa-01-forwarding-profiles', 'gsa-04-security-profiles', 'gsa-05-filtering-policies', 'gsa-06-tls-inspection', 'gsa-03-settings', 'gsa-09-cloud-firewall') { $script:RefusedFiles | Should -Contain "$name.json" }
            Join-Path $Folder 'gsa-08-conditional-access.json' | Should -Not -Exist
            $failures = @(Read-PostureRunFailure -Folder $Folder)
            @($failures | ForEach-Object { $_['step'] }) | Should -Be @('Security profiles in Conditional Access')
            $failures[0]['cause'] | Should -Be 'permission'
        }
    }

    It 'saves each cloud firewall policy with how many of its rules are on, empty where that is not known' {
        $rows = @(& $script:Read 'gsa-09-cloud-firewall')
        @($rows | ForEach-Object { "$($_.Id)=$($_.Rules)/$($_.RulesOn)" }) | Should -Be @('fw-1=2/1', 'fw-2=/', 'fw-3=1/', 'fw-4=0/0')
        Get-Content -Raw -LiteralPath (Join-Path $script:Root 'gsa-09-cloud-firewall.json') | Should -Not -Match '198\.51\.100\.77|secret-rule' -Because 'what a rule matches is not saved'
    }

    It 'saves the categories a filtering policy names and counts its host rules without saving a host name' {
        $policy = @(& $script:Read 'gsa-05-filtering-policies')[0]
        $policy.Action | Should -Be 'block'
        @($policy.WebCategories) | Should -Be @('CriminalActivity', 'Hacking')
        @($policy.RuleTypes) | Should -Be @('fqdn', 'webCategory')
        $policy.HostRules | Should -Be 1
        $everything = (Get-ChildItem -LiteralPath $script:Root -File | ForEach-Object { Get-Content -Raw -LiteralPath $_.FullName }) -join "`n"
        $everything | Should -Not -Match 'internal-secret-host' -Because 'the host names in a rule are the organisation''s own business'
        $everything | Should -Not -Match 'user-77|assignment-1' -Because 'who is assigned is not saved'
        $everything | Should -Not -Match 'MIIB-not-to-be-saved' -Because 'a certificate is never saved, only its name, status and expiry'
    }

    It 'saves TLS inspection as policies with their own bypass rules counted, and certificates by name, status and expiry' {
        $tls = & $script:Read 'gsa-06-tls-inspection'
        $tls.Policies[0].DefaultAction | Should -Be 'inspect'
        $tls.Policies[0].Rules | Should -Be 3
        $tls.Policies[0].BypassRules | Should -Be 1 -Because 'the system bypass rule at priority 65000 is Microsoft''s, not a choice of the organisation'
        # Read as text: ConvertFrom-Json turns a date string into a date, and the file's own wording is what matters.
        $text = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'gsa-06-tls-inspection.json')
        $text | Should -Match '"LastModifiedUtc": "2026-06-01T08:00:00Z"' -Because 'dates in evidence are ISO 8601 in UTC'
        $text | Should -Match '"ExpiresUtc": "2027-03-01T00:00:00Z"'
        $tls.CertificatesRead | Should -BeTrue
        $tls.Certificates[0].Name | Should -Be 'ca-2026'
    }

    It 'says how many of the assigned groups hold another group, and nothing where that is not known' {
        @(& $script:Read 'gsa-01-forwarding-profiles' | ForEach-Object { "$($_.Name)=$($_.NestedGroups)" }) | Should -Be @('Microsoft traffic=1', 'Internet=')
        $apps = @(& $script:Read 'gsa-07-private-apps' | ForEach-Object { "$($_.Name)=$($_.NestedGroups)" })
        $apps | Should -Be @('Quick Access=0', 'Payroll=', 'Flat=0', 'Refused group=', 'Unsaid=') -Because 'a group that is gone holds none; a refused read, and an assignment that does not say its kind, are not known'
        @(& $script:Read 'gsa-07-private-apps')[2].QuickAccess | Should -BeTrue -Because 'Quick Access is found by its own tag too'
        $everything = (Get-ChildItem -LiteralPath $script:Root -File | ForEach-Object { Get-Content -Raw -LiteralPath $_.FullName }) -join "`n"
        $everything | Should -Not -Match 'grp-|inner-group' -Because 'which groups are assigned is not saved'
    }

    It 'says whether anyone is assigned to each private application, and leaves it empty where that was refused' {
        $apps = @(& $script:Read 'gsa-07-private-apps')
        $apps[0].QuickAccess | Should -BeTrue
        $apps[0].Assigned | Should -BeFalse -Because 'the read worked and found nobody'
        $apps[1].Name | Should -Be 'Payroll'
        $apps[1].Assigned | Should -BeNullOrEmpty -Because 'a read that was refused is not an answer'
    }

    It 'leaves out of a row what Graph did not return' {
        # Payroll came without accountEnabled: its row does not say it, rather than say null.
        $apps = @(Get-Content -Raw -LiteralPath (Join-Path $script:Root 'gsa-07-private-apps.json') | ConvertFrom-Json -AsHashtable)
        $apps[1]['Name'] | Should -Be 'Payroll'
        $apps[1].Contains('Enabled') | Should -BeFalse
        $apps[0]['Enabled'] | Should -BeTrue
        $apps[1]['AssignmentRequired'] | Should -BeTrue
    }

    It 'saves the settings one by one: a setting that could not be read is empty, and the others are there' {
        $settings = & $script:Read 'gsa-03-settings'
        $settings.SignalingStatus | Should -Be 'enabled'
        $settings.RemoteNetworks | Should -Be 1
        $settings.TenantRestrictionsTagging | Should -Be 'enabled'
        $settings.PrivateNetworks | Should -BeNullOrEmpty -Because 'Graph answered 404 for it'
        $settings.DeploymentsRecent | Should -Be 2 -Because 'one deployment is older than 30 days'
        $settings.DeploymentsFailed | Should -Be 1
        $settings.DevicesSeen | Should -Be 12
        @($settings.CompliantNetworkLocations) | Should -Be @('loc-compliant')
        @($settings.Licensed) | Should -Be @('internetAccess', 'privateAccess')
    }
}
