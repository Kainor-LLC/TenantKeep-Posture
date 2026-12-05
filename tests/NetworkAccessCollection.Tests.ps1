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
                            "appId='(app-(?:qa|flat|ref|uns))'" { @{ id = $request.id; status = 200; body = @{ id = "obj-$($Matches[1])"; appId = $Matches[1] } }; break }
                            'grp-nested' { @{ id = $request.id; status = 200; body = @{ value = @(@{ id = 'inner-group' }) } }; break }
                            'grp-flat' { @{ id = $request.id; status = 200; body = @{ value = @() } }; break }
                            'grp-gone' { @{ id = $request.id; status = 404; body = @{ error = @{ message = 'gone' } } }; break }
                            default { @{ id = $request.id; status = 403; body = @{ error = @{ message = 'refused' } } } }
                        }
                    }
                    return @{ responses = @($responses) }
                }
                '^applications/obj-app-qa/onPremisesPublishing' {
                    return @(
                        @{ destinationType = 'fqdn'; destinationHost = 'dc-secret-1.corp.example'; ports = @('88-88', '388-390'); protocol = 'tcp,udp' }
                        @{ destinationType = 'fqdn'; destinationHost = 'app-secret-2.corp.example'; ports = @('1-1024'); protocol = 'tcp' }
                        @{ destinationType = 'fqdn'; destinationHost = '*.corp.example'; ports = @('443-443'); protocol = 'tcp' }
                        @{ destinationType = 'dnsSuffix'; destinationHost = 'corp'; ports = @(); protocol = '0' }
                        @{ destinationType = 'servicePrincipalName'; destinationHost = 'cifs/*' })
                }
                '^applications/obj-app-flat/onPremisesPublishing' { return @(foreach ($name in 'DC-secret-1', 'app-secret-2') { @{ destinationType = 'fqdn'; destinationHost = "$name.corp.example"; ports = @('3389-3389'); protocol = 'tcp' } }) }
                '^applications/obj-app-ref/onPremisesPublishing' { throw 'Graph answered 403 Forbidden' }
                '^applications/obj-app-uns/onPremisesPublishing' { return @() }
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
    It 'asks Graph for settings only, at addresses it names, and writes the ten files and the summaries of the private applications and what they publish' {
        InModuleScope TenantKeep.Posture {
            @($script:Asked | Where-Object { $_.ApiVersion -notin 'v1.0', 'beta' }).Count | Should -Be 0 -Because 'the API version is pinned on every call'
            $known = '^(\$batch$|networkAccess/(forwardingProfiles|filteringProfiles|filteringPolicies|cloudFirewallPolicies|tlsInspectionPolicies|tls/externalCertificateAuthorityCertificates|connectivity/remoteNetworks|settings/conditionalAccess|settings/crossTenantAccess|privateNetworks|deployments|reports/getDeviceUsageSummary\()|servicePrincipals(\?|/[a-z0-9-]+(\?|/appRoleAssignedTo\?))|applications/[a-z-]+/onPremisesPublishing/segmentsConfiguration/microsoft\.graph\.ipSegmentConfiguration/applicationSegments$|identity/conditionalAccess/(namedLocations|policies)\?)'
            foreach ($call in $script:Asked) { $call.Uri | Should -Match $known }
            @($script:Asked | Where-Object { $_.Uri -match 'onPremisesPublishingProfiles' }).Count | Should -Be 0 -Because 'connectors are listed only with a write permission, which this sign-in does not hold'
            @($script:Asked | Where-Object { $_.Uri -match 'appRoleAssignedTo' -and $_.Uri -notmatch '\?\$select=id,principalId,principalType&\$top=999$' }).Count | Should -Be 0 -Because 'an assignment is read for its kind and its group, never for a name'
            $script:Batched.Count | Should -BeGreaterThan 0
            foreach ($url in @($script:Batched | Where-Object { $_ -like '/applications*' })) { $url | Should -Match "^/applications\(appId='app-[a-z]+'\)\?\`$select=id,appId$" }
            foreach ($url in @($script:Batched | Where-Object { $_ -notlike '/applications*' })) { $url | Should -Match '^/groups/grp-[a-z]+/members/microsoft\.graph\.group\?\$select=id&\$top=999$' -Because 'of a group only the groups in it are read, never the people' }
            @($script:Result['files'] | ForEach-Object { Split-Path $_ -Leaf } | Sort-Object) | Should -Be @('gsa-01-forwarding-profiles.json', 'gsa-02-filtering-profiles.json', 'gsa-03-settings.json', 'gsa-04-security-profiles.json', 'gsa-05-filtering-policies.json', 'gsa-06-tls-inspection.json', 'gsa-07-private-apps-summary.json', 'gsa-07-private-apps.json', 'gsa-08-conditional-access.json', 'gsa-09-cloud-firewall.json', 'gsa-10-private-app-segments-summary.json', 'gsa-10-private-app-segments.json')
            Join-Path $script:Folder 'gsa-07-private-apps.csv' | Should -Exist -Because 'the application list is also written as a table'
        }
    }

    It 'reads the directory objects from Graph v1.0, which has every property they select, and the rest from beta' {
        InModuleScope TenantKeep.Posture {
            # The service principals, who is assigned to them, the groups those hold and an application's object id, in
            # the $batch requests too; v1.0 has each with what is selected. What Global Secure Access itself answers, the
            # session controls of a Conditional Access policy and what an application publishes are on beta only.
            $directory = '^(\$batch$|servicePrincipals(\?|/))'
            $v1 = @($script:Asked | Where-Object { $_.Uri -match $directory })
            $v1.Count | Should -BeGreaterThan 0
            foreach ($call in $v1) { $call.ApiVersion | Should -Be 'v1.0' -Because "$($call.Uri) is in Graph v1.0" }
            foreach ($call in @($script:Asked | Where-Object { $_.Uri -notmatch $directory })) { $call.ApiVersion | Should -Be 'beta' -Because "$($call.Uri) is on Graph beta only" }
            @($script:Asked | Where-Object { $_.Uri -match '^applications/' -and $_.ApiVersion -eq 'beta' }).Count | Should -BeGreaterThan 0 -Because 'what an application publishes is read from beta'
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

    It 'saves what each private application publishes as counts, and no host name' {
        $rows = @{}; foreach ($r in @(Get-Content -Raw -LiteralPath (Join-Path $script:Root 'gsa-10-private-app-segments.json') | ConvertFrom-Json -AsHashtable)) { $rows[$r['AppId']] = $r }
        $rows['app-qa'].Segments | Should -Be 5
        $rows['app-qa'].BroadSegments | Should -Be 2 -Because 'a wildcard and a top-level suffix; a service principal name is not an address'
        $rows['app-qa'].BroadKinds | Should -Be '1 x wildcard name, 1 x DNS suffix that is a whole top-level domain'
        $rows['app-qa'].DomainControllerRdp | Should -Be 0 -Because 'it publishes no Remote Desktop'
        $rows['app-flat'].DomainControllerRdp | Should -Be 1 -Because 'another application publishes Kerberos and LDAP to the host, in runs of at most three ports'
        $rows['app-flat'].MaybeDomainControllerRdp | Should -Be 1 -Because 'the other host is published on a run that holds both, and what it is cannot be told'
        foreach ($id in 'app-ref', 'app-pay') { foreach ($field in 'Segments', 'BroadSegments', 'WideSegments', 'DomainControllerRdp') { $rows[$id][$field] | Should -BeNullOrEmpty -Because "$id could not be read" } }
        $rows['app-uns'].Segments | Should -Be 0
        $rows['app-uns'].BroadSegments | Should -Be 0
        foreach ($ext in 'json', 'csv') { Get-Content -Raw -LiteralPath (Join-Path $script:Root "gsa-10-private-app-segments.$ext") | Should -Not -Match 'secret' }
        (& $script:Read 'gsa-10-private-app-segments-summary').Read | Should -Be 5
        $said = @(Get-ChildItem -LiteralPath $script:Root -Recurse -Filter 'errors.txt' | ForEach-Object { Get-Content -LiteralPath $_.FullName } | Where-Object { $_ -match '^Global Secure Access application segments ::' })
        $said.Count | Should -Be 1 -Because 'a read that was refused is named'
        $said[0] | Should -Match 'What 2 of 5 Private Access application\(s\) publish could not be read: .*403 Forbidden|What 2 of 5 Private Access application\(s\) publish could not be read: the application object: 403'
    }

    It 'names a refused assignment lookup in errors.txt' {
        $said = @(Get-ChildItem -LiteralPath $script:Root -Filter 'errors.txt' -Recurse | Where-Object { $_.FullName -notmatch 'refused' } | ForEach-Object { Get-Content -LiteralPath $_.FullName } | Where-Object { $_ -match '^Global Secure Access application assignments ::' })
        $said.Count | Should -Be 1
        $said[0] | Should -Match 'Who is assigned to 1 of 5 Private Access application\(s\) could not be read: Graph answered 403 Forbidden'
    }

    It 'names an assigned group whose members were refused in errors.txt, and no group that is gone' {
        $said = @(Get-ChildItem -LiteralPath $script:Root -Filter 'errors.txt' -Recurse | Where-Object { $_.FullName -notmatch 'refused' } | ForEach-Object { Get-Content -LiteralPath $_.FullName } | Where-Object { $_ -match '^Global Secure Access (assigned groups|forwarding profile assignments) ::' })
        $said.Count | Should -Be 1 -Because 'no lookup of a forwarding profile was refused here'
        $said[0] | Should -Match 'Whether 1 of 4 assigned group\(s\) hold another group could not be read: 403 refused'
        $said[0] | Should -Not -Match 'grp-'
    }

    It 'names a refused <What> in errors.txt, and keeps the list of profiles and every other check''s file whole' -ForEach @(
        @{ What = 'lookup of who a forwarding profile is assigned to'; Uri = '^servicePrincipals/sp-m365/appRoleAssignedTo'; Step = 'Global Secure Access forwarding profile assignments'; Says = 'Who 1 of 2 traffic forwarding profile\(s\) reach could not be read: Response status code does not indicate success: Forbidden'; Assigned = $null; Required = $true }
        @{ What = 'lookup of a forwarding profile''s assignment switch'; Uri = '^servicePrincipals/sp-m365\?'; Step = 'Global Secure Access forwarding profile assignments'; Says = 'Who 1 of 2 traffic forwarding profile\(s\) reach could not be read: Response status code does not indicate success: Forbidden'; Assigned = $true; Required = $null }
        @{ What = 'read of the forwarding profiles'' service principals'; Uri = '^networkAccess/forwardingProfiles\?\$expand'; Step = 'Global Secure Access forwarding profile assignments'; Says = 'Who 2 of 2 traffic forwarding profile\(s\) reach could not be read: Response status code does not indicate success: Forbidden'; Assigned = $null; Required = $null }
        @{ What = 'read of every assigned group'; Uri = '^\$batch$'; Step = 'Global Secure Access assigned groups'; Says = 'Whether 4 of 4 assigned group\(s\) hold another group could not be read: Response status code does not indicate success: Forbidden'; Assigned = $true; Required = $true }
    ) {
        $folder = Join-Path $script:Root "refused-$([guid]::NewGuid().ToString('n').Substring(0, 8))"
        New-Item -ItemType Directory -Path $folder | Out-Null
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = $folder; Case = $_ } {
            param($Folder, $Case)
            $script:PostureCurrentCollector = 'Entra'; $script:PostureJournalFolder = $Folder; $script:RefusedUri = $Case.Uri
            Mock Invoke-PostureGraphRequest -ParameterFilter { $Uri -match '^networkAccess/forwardingProfiles$' } { @(@{ name = 'Microsoft traffic'; trafficForwardingType = 'm365'; state = 'enabled' }, @{ name = 'Internet'; trafficForwardingType = 'internet'; state = 'disabled' }) }
            Mock Invoke-PostureGraphRequest -ParameterFilter { $Uri -match $script:RefusedUri -and ($Uri -ne '$batch' -or $Body.requests[0].url -match '^/groups/') } { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
            try { $null = Invoke-PostureNetworkAccessCollection -Folder $Folder -Licensed 'internetAccess', 'privateAccess' -AsOf $script:Now -WarningAction SilentlyContinue }
            finally { $script:PostureCurrentCollector = $null; $script:PostureJournalFolder = $null }
            $failure = @(Read-PostureRunFailure -Folder $Folder | Where-Object { $_['step'] -eq $Case.Step })
            $failure.Count | Should -Be 1
            $failure[0]['message'] | Should -Match $Case.Says
            $failure[0]['cause'] | Should -Be 'permission'
            @($failure[0]['scopes']) | Should -Contain 'Directory.Read.All' -Because 'a directory read is what was refused'
            $row = @(Get-Content -Raw -LiteralPath (Join-Path $Folder 'gsa-01-forwarding-profiles.json') | ConvertFrom-Json)[0]
            $row.State | Should -Be 'enabled'
            $row.Assigned | Should -Be $Case.Assigned
            $row.AssignmentRequired | Should -Be $Case.Required
            $row.NestedGroups | Should -Be $(if ($Case.Uri -match 'sp-m365\\\?') { 1 }) -Because 'what was not read is not known'
            $partial = @(Get-PosturePartialEvidence -Folder $Folder | ForEach-Object { [string]$_.name })
            foreach ($name in 'gsa-01-forwarding-profiles', 'gsa-07-private-apps') { $partial | Should -Not -Contain $name -Because 'the file is whole without the lookup' }
        }
    }

    It 'takes 88 and 389 as published on purpose <What>' -ForEach @(
        @{ What = 'each alone'; Ports = @('88', '389-389'); Narrow = 1; Run = 1 }
        @{ What = 'in a run of three ports'; Ports = @('87-89', '388-390'); Narrow = 1; Run = 1 }
        @{ What = 'and not in a run of four'; Ports = @('87-90', '389'); Narrow = 0; Run = 1 }
        @{ What = 'and not in one run that holds both'; Ports = @('1-65535'); Narrow = 0; Run = 1 }
        @{ What = 'and not where one is missing'; Ports = @('88', '3389'); Narrow = 0; Run = 0 }
    ) {
        $m = InModuleScope TenantKeep.Posture -Parameters @{ Ports = $Ports } { param($Ports) Measure-PosturePrivateSegment -Segment @(@{ destinationType = 'fqdn'; destinationHost = 'a.corp.example'; ports = $Ports; protocol = 'tcp' }) }
        @($m.kerberos | Where-Object { $m.ldap.Contains($_) }).Count | Should -Be $Narrow
        @($m.kerberosRun | Where-Object { $m.ldapRun.Contains($_) }).Count | Should -Be $Run
    }

    It 'a segment is <What>' -ForEach @(
        @{ What = 'narrow'; Seg = @{ destinationType = 'ipAddress'; destinationHost = '10.1.1.1'; ports = @('443-443'); protocol = 'tcp' }; Broad = 0; Wide = 0 }
        @{ What = 'narrow at /24'; Seg = @{ destinationType = 'ipRangeCidr'; destinationHost = '10.1.1.0/24'; ports = @('443'); protocol = 'tcp' }; Broad = 0; Wide = 0 }
        @{ What = 'wide at /23'; Seg = @{ destinationType = 'ipRangeCidr'; destinationHost = '10.1.0.0/23'; ports = @('443-443'); protocol = 'tcp' }; Broad = 0; Wide = 1 }
        @{ What = 'wide and not broad at /16'; Seg = @{ destinationType = 'ipRangeCidr'; destinationHost = '10.1.0.0/16'; ports = @('443-443'); protocol = 'tcp' }; Broad = 0; Wide = 1 }
        @{ What = 'broad at /15'; Seg = @{ destinationType = 'ipRangeCidr'; destinationHost = '10.0.0.0/15'; ports = @('443-443'); protocol = 'tcp' }; Broad = 1; Wide = 1 }
        @{ What = 'wide over 257 addresses'; Seg = @{ destinationType = 'ipRange'; destinationHost = '10.1.0.0-10.1.1.0'; ports = @('443-443'); protocol = 'tcp' }; Broad = 0; Wide = 1 }
        @{ What = 'narrow over 256 addresses'; Seg = @{ destinationType = 'ipRange'; destinationHost = '10.1.0.0-10.1.0.255'; ports = @('443-443'); protocol = 'tcp' }; Broad = 0; Wide = 0 }
        @{ What = 'broad with no domain'; Seg = @{ destinationType = 'fqdn'; destinationHost = 'fileserver'; ports = @('445-445'); protocol = 'tcp' }; Broad = 1; Wide = 0 }
        @{ What = 'wide over eleven ports'; Seg = @{ destinationType = 'fqdn'; destinationHost = 'a.corp.example'; ports = @('8000-8010'); protocol = 'tcp' }; Broad = 0; Wide = 1 }
        @{ What = 'narrow over ten ports'; Seg = @{ destinationType = 'fqdn'; destinationHost = 'a.corp.example'; ports = @('8000-8009'); protocol = 'tcp' }; Broad = 0; Wide = 0 }
        @{ What = 'wide over the dynamic ports of a host that is no domain controller'; Seg = @{ destinationType = 'fqdn'; destinationHost = 'a.corp.example'; ports = @('49152-65535'); protocol = 'tcp' }; Broad = 0; Wide = 1 }
        @{ What = 'narrow over the dynamic ports of a domain controller'; Seg = @{ destinationType = 'fqdn'; destinationHost = 'a.corp.example'; ports = @('88-88', '389-389', '49152-65535'); protocol = 'tcp,udp' }; Broad = 0; Wide = 0 }
        @{ What = 'wide over the dynamic ports where 88 and 389 are only in a run of ports'; Seg = @{ destinationType = 'fqdn'; destinationHost = 'a.corp.example'; ports = @('80-400', '49152-65535'); protocol = 'tcp' }; Broad = 0; Wide = 1 }
        @{ What = 'a scoped suffix, neither'; Seg = @{ destinationType = 'dnsSuffix'; destinationHost = 'corp.example'; ports = @() }; Broad = 0; Wide = 0 }
        @{ What = 'not known with no host'; Seg = @{ destinationType = 'fqdn'; ports = @('443') }; Broad = $null; Wide = $null }
        @{ What = 'not known with no type'; Seg = @{ destinationHost = 'a.corp.example'; ports = @('443') }; Broad = $null; Wide = $null }
        @{ What = 'not wide, for all that is known, with no ports'; Seg = @{ destinationType = 'fqdn'; destinationHost = 'a.corp.example' }; Broad = 0; Wide = $null }
        @{ What = 'not known where a range cannot be read'; Seg = @{ destinationType = 'ipRange'; destinationHost = 'ten to twenty'; ports = @('443') }; Broad = $null; Wide = $null }
    ) {
        $m = InModuleScope TenantKeep.Posture -Parameters @{ Seg = $Seg } { param($Seg) Measure-PosturePrivateSegment -Segment @($Seg) }
        $m.broad | Should -Be $Broad
        $m.wide | Should -Be $Wide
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
            $script:PostureCurrentCollector = 'Entra'; $script:PostureJournalFolder = $Folder
            Mock Invoke-PostureGraphRequest -ParameterFilter { $Uri -match '^identity/conditionalAccess/policies' } { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
            try { $script:RefusedFiles = @((Invoke-PostureNetworkAccessCollection -Folder $Folder -Licensed 'internetAccess', 'privateAccess' -AsOf $script:Now -WarningAction SilentlyContinue)['files'] | ForEach-Object { Split-Path $_ -Leaf }) }
            finally { $script:PostureCurrentCollector = $null; $script:PostureJournalFolder = $null }
            $script:RefusedFiles | Should -Not -Contain 'gsa-08-conditional-access.json'
            foreach ($name in 'gsa-01-forwarding-profiles', 'gsa-04-security-profiles', 'gsa-05-filtering-policies', 'gsa-06-tls-inspection', 'gsa-03-settings', 'gsa-09-cloud-firewall') { $script:RefusedFiles | Should -Contain "$name.json" }
            Join-Path $Folder 'gsa-08-conditional-access.json' | Should -Not -Exist
            $failures = @(Read-PostureRunFailure -Folder $Folder)
            # The stand-in refuses one application's assignments, one assigned group and what two applications publish, in every run.
            @($failures | ForEach-Object { $_['step'] }) | Should -Be @('Security profiles in Conditional Access', 'Global Secure Access application assignments', 'Global Secure Access assigned groups', 'Global Secure Access application segments')
            foreach ($n in 1, 2, 3) { $failures[$n]['cause'] | Should -Be 'permission' }
            $partial = @(Get-PosturePartialEvidence -Folder $Folder | ForEach-Object { [string]$_.name })
            $partial | Should -Not -Contain 'gsa-07-private-apps' -Because 'the list is whole without the assignments'
            $partial | Should -Contain 'gsa-10-private-app-segments'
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
        $apps | Should -Be @('Quick Access=0', 'Flat=0', 'Payroll=', 'Refused group=', 'Unsaid=') -Because 'a group that is gone holds none; a refused read, and an assignment that does not say its kind, are not known'
        @(& $script:Read 'gsa-07-private-apps')[1].QuickAccess | Should -BeTrue -Because 'Quick Access is found by its own tag too'
        $everything = (Get-ChildItem -LiteralPath $script:Root -File | ForEach-Object { Get-Content -Raw -LiteralPath $_.FullName }) -join "`n"
        $everything | Should -Not -Match 'grp-|inner-group' -Because 'which groups are assigned is not saved'
    }

    It 'says whether anyone is assigned to each private application, and leaves it empty where that was refused' {
        $apps = @(& $script:Read 'gsa-07-private-apps')
        $apps[0].QuickAccess | Should -BeTrue
        $apps[0].Assigned | Should -BeFalse -Because 'the read worked and found nobody'
        $apps[2].Name | Should -Be 'Payroll'
        $apps[2].Assigned | Should -BeNullOrEmpty -Because 'a read that was refused is not an answer'
    }

    It 'leaves out of a row what Graph did not return' {
        # Payroll came without accountEnabled: its row does not say it, rather than say null.
        $apps = @(Get-Content -Raw -LiteralPath (Join-Path $script:Root 'gsa-07-private-apps.json') | ConvertFrom-Json -AsHashtable)
        $apps[2]['Name'] | Should -Be 'Payroll'
        $apps[2].Contains('Enabled') | Should -BeFalse
        $apps[0]['Enabled'] | Should -BeTrue
        $apps[2]['AssignmentRequired'] | Should -BeTrue
    }

    It 'saves the settings one by one: a setting that could not be read is empty, and the others are there' {
        $settings = & $script:Read 'gsa-03-settings'
        $settings.SignalingStatus | Should -Be 'enabled'
        $settings.RemoteNetworks | Should -Be 1
        $settings.TenantRestrictionsTagging | Should -Be 'enabled'
        $settings.PrivateNetworks | Should -BeNullOrEmpty -Because 'Graph answered 404 for it'
        # Why it is empty is kept, for NET-022 to say: the read is missing from Microsoft's published schema.
        $settings.NotRead.PrivateNetworks | Should -Match '404'
        $settings.NotRead.PSObject.Properties.Name | Should -Be @('PrivateNetworks') -Because 'only the setting that failed has a reason'
        $settings.DeploymentsRecent | Should -Be 2 -Because 'one deployment is older than 30 days'
        $settings.DeploymentsFailed | Should -Be 1
        $settings.DevicesSeen | Should -Be 12
        @($settings.CompliantNetworkLocations) | Should -Be @('loc-compliant')
        @($settings.Licensed) | Should -Be @('internetAccess', 'privateAccess')
    }
}
