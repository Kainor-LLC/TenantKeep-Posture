# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-collect-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $env:TKP_TEST_PIM = 'ok'

    Mock -ModuleName TenantKeep.Posture Get-MgContext {
        [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Group.Read.All', 'User.Read.All', 'AuditLog.Read.All', 'SharePointTenantSettings.Read.All', 'UserAuthenticationMethod.Read.All', 'RoleManagement.Read.Directory', 'IdentityRiskEvent.Read.All', 'ThreatHunting.Read.All', 'SecurityIncident.Read.All', 'SecurityEvents.Read.All') }
    }
    Mock -ModuleName TenantKeep.Posture Start-Transcript { }
    Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
    Mock -ModuleName TenantKeep.Posture Test-PostureAzureSession { $false }

    # Synthetic tenant, routed by path (tests/Fixtures/GraphFixture.ps1 sets $script:GraphRoute).
    . (Join-Path $PSScriptRoot 'Fixtures' 'GraphFixture.ps1')
    # The body by its bound parameter: a GET binds none, and under strict mode (another test file may leave it on)
    # reading $Body itself would throw.
    # Every request is noted, so a test can say what a collection asked for and what it did not.
    $script:GraphAsked = [System.Collections.Generic.List[string]]::new()
    Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest { $script:GraphAsked.Add([string]$Uri); & $script:GraphRoute $Uri $PesterBoundParameters['Body'] }
}

AfterAll {
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
    Remove-Item Env:TKP_TEST_PIM -ErrorAction SilentlyContinue
}

Describe 'Invoke-PostureCollection' {
    Context 'full run' {
        BeforeAll {
            $script:R = Invoke-PostureCollection -OutRoot $script:Root -PassThru -WarningAction SilentlyContinue -WarningVariable script:W
            $script:Read = { param($n) Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder "$n.json") | ConvertFrom-Json }
        }

        It 'creates a bare-stamp run folder and writes the A.1 files plus the CA snapshot' {
            Split-Path $script:R.Folder -Leaf | Should -Match '^\d{8}-\d{4}$'
            foreach ($f in '01-organization', '01-subscribed-skus', '02-authorization-policy', '02-authentication-strengths', '04-role-assignments-active', '04-role-assignments-pim-eligible', '04-pim-role-policies', '05-auth-registration', '05-auth-registration-summary', '05-per-user-mfa', '05-per-user-mfa-summary', '06-users', '06-users-summary', '07-groups', '08-entra-devices', '08-entra-devices-by-join-os', '08-entra-devices-stale', '10-app-registrations', '10-service-principals', '10-graph-app-permissions', '10-oauth2-delegated-grants', '11-risk-detections-30d', 'policies', 'resolved-names', 'metadata', 'collection') {
                Join-Path $script:R.Folder "$f.json" | Should -Exist
            }
            foreach ($f in '01-subscribed-skus', '04-role-assignments-active', '05-auth-registration', '06-users', '07-groups', '10-app-registrations', '10-service-principals') {
                Join-Path $script:R.Folder "$f.csv" | Should -Exist
            }
            $script:R.Collectors | Should -Be @('ConditionalAccess', 'Entra', 'SignIns', 'Intune', 'Defender')
            foreach ($f in '09-intune-managed-devices', '09-intune-summary-compliance', '09-intune-summary-windows-builds', '09-autopilot-devices', '09-intune-compliance-policies', '09-intune-config-profiles-templates', '09-intune-config-profiles-settings-catalog', '09-intune-apps', '09-apple-push-cert', '09-apple-vpp-tokens', '09-intune-enrollment-restrictions', '09-intune-mde-connector', '09-intune-device-cleanup', '08-bitlocker-keys-by-device', '08-bitlocker-keys-summary') {
                Join-Path $script:R.Folder "$f.json" | Should -Exist
            }
        }

        It 'collects Intune devices, policies by template family, restrictions, the connector and BitLocker key presence' {
            $m = & $script:Read '09-intune-managed-devices'
            $m.Count | Should -Be 3
            ($m | Where-Object DeviceName -eq 'LAPTOP-1').AutopilotEnrolled | Should -BeTrue
            (& $script:Read '09-intune-summary-compliance' | Where-Object Name -eq 'Windows, noncompliant').Count | Should -Be 1
            $sc = & $script:Read '09-intune-config-profiles-settings-catalog'
            ($sc | Where-Object Name -eq 'LAPS').TemplateFamily | Should -Be 'endpointSecurityAccountProtection'
            ($sc | Where-Object Name -eq 'Firewall draft').Assignments | Should -Be 0
            (& $script:Read '09-intune-enrollment-restrictions')[0].windowsPersonalBlocked | Should -BeTrue
            (& $script:Read '09-intune-mde-connector')[0].PartnerState | Should -Be 'available'
            (& $script:Read '09-intune-device-cleanup').Enabled | Should -BeTrue
            (& $script:Read '09-intune-device-cleanup').DeviceInactivityBeforeRetirementInDays | Should -Be 90
            (& $script:Read '08-bitlocker-keys-summary').DevicesWithKeys | Should -Be 1
            (& $script:Read '08-bitlocker-keys-by-device')[0].Keys | Should -Be 2
            ($m | Where-Object DeviceName -eq 'OLD-PC').IntuneWorkloads | Should -Be 'compliancePolicy;deviceConfiguration;resourceAccess' -Because 'a co-managed device records which workloads Intune holds'
            ($m | Where-Object DeviceName -eq 'LAPTOP-1').IntuneWorkloads | Should -BeNullOrEmpty
            $co = & $script:Read '09-intune-comanagement'
            $co.CoManagedDevices | Should -Be 1
            ($co.Workloads | Where-Object Name -eq 'compliancePolicy').OnIntune | Should -Be 1
            ($co.Workloads | Where-Object Name -eq 'endpointProtection').OnIntune | Should -Be 0
            $partner = @(& $script:Read '09-intune-compliance-partners')[0]
            $partner.DisplayName | Should -Be 'Jamf'
            $partner.MacOsOnboarded | Should -BeTrue
            $partner.MacOsAssignments | Should -Be 1
        }

        It 'flattens settings catalog values through choice children and group collections, and the policy scalars' {
            $settings = @(& $script:Read '09-intune-policy-settings')
            @($settings | Where-Object { $_.PolicyId -eq 'sc4' }).Count | Should -Be 0 -Because 'unassigned policies are not read'
            $xts = @($settings | Where-Object { $_.SettingDefinitionId -like '*encryptionmethodwithxtsosdropdown_name' })
            $xts.Count | Should -Be 1
            $xts[0].Value | Should -Match '_7$'
            @($settings | Where-Object { $_.SettingDefinitionId -like '*osrequireactivedirectorybackup_name' }).Count | Should -Be 1 -Because 'group collections are recursed'
            @($settings | Where-Object { $_.SettingDefinitionId -like '*passwordagedays' })[0].Value | Should -Be 30
            @($settings | Where-Object { $_.SettingDefinitionId -like '*attacksurfacereductiononlyexclusions' })[0].Value | Should -Be 'C:\Tools\legacy.exe|C:\Build'
            $cfg = @(& $script:Read '09-intune-config-profile-settings')
            @($cfg | Where-Object { $_.Setting -eq 'deadlineForQualityUpdatesInDays' })[0].Value | Should -Be 3
            @($cfg | Where-Object { $_.PolicyId -eq 'dc1' }).Count | Should -Be 0
            $comp = @(& $script:Read '09-intune-compliance-policy-settings')
            @($comp | Where-Object { $_.Setting -eq 'securityBlockJailbrokenDevices' })[0].Type | Should -Be 'iosCompliancePolicy'
            @($comp | Where-Object { $_.Setting -eq 'scheduledActionsForRule' }).Count | Should -Be 0
            (& $script:Read '09-intune-windows-hello').State | Should -Be 'enabled'
            @(& $script:Read '09-intune-app-protection-policies' | Where-Object { $_.IsAssigned }).Count | Should -Be 1
            @(& $script:Read '09-intune-feature-update-profiles')[0].Assignments | Should -Be 1
        }

        It 'feeds the endpoint checks from the same folder' {
            $profilePath = Join-Path $script:Root 'endpoint-profile.json'
            '{ "version": 1, "identityModel": "cloud-only", "platforms": ["windows", "macOS", "iOS"], "byod": "mam", "licenses": ["BusinessPremium", "Intune", "MDEBusiness", "MDE2", "E5"] }' | Set-Content -LiteralPath $profilePath
            $run = Invoke-PostureChecks -Evidence $script:R.Folder -Domain endpoint -ProfilePath $profilePath -OutputPath (Join-Path $script:Root 'endpoint-checks') -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by['EP-002'].status | Should -Be 'fail' -Because $by['EP-002'].reason
            @($by['EP-002'].affected | ForEach-Object { $_.name }) | Should -Be @('silent enablement', 'TPM required at startup')
            $by['EP-004'].status | Should -Be 'pass'
            $by['EP-005'].status | Should -Be 'fail' -Because 'scheduled scan day 8 is never'
            $by['EP-008'].status | Should -Be 'fail'
            $by['EP-008'].affectedCount | Should -Be 18 -Because 'one rule blocks, one audits, seventeen are not configured'
            $by['EP-009'].affectedCount | Should -Be 2
            $by['EP-012'].status | Should -Be 'pass'
            $by['EP-013'].status | Should -Be 'notApplicable' -Because 'the fixture profile is cloud-only'
            $by['EP-014'].status | Should -Be 'pass'
            $by['EP-015'].status | Should -Be 'fail' -Because 'macOS is in scope and no FileVault policy exists'
            $by['EP-019'].status | Should -Be 'fail' -Because 'MAC-1 has no onboarded Defender record'
            $by['EP-020'].status | Should -Be 'fail' -Because 'OLD-PC sensor is inactive'
            $by['EP-021'].status | Should -Be 'fail' -Because 'OLD-PC is in passive mode'
            $by['EP-022'].status | Should -Be 'fail' -Because 'the ASR rule is at 50%'
            $by['EP-023'].status | Should -Be 'pass'
            $by['EP-024'].status | Should -Be 'fail'
            $by['EP-025'].status | Should -Be 'fail'
            $by['EP-018'].status | Should -Be 'pass' -Because 'iOS has an assigned app protection policy and jailbreak detection; Android is out of scope'
        }

        It 'writes everyone who holds a role: directly, as eligible, as a member of a group that does, and as someone who can join it' {
            $h = @(& $script:Read '04-role-holders')
            $how = @($h | ForEach-Object { "$($_.UserPrincipalName)|$($_.Role)|$($_.Held)|$($_.Membership)|$($_.GroupName)" })
            $how | Should -Be @(
                'admin1@contoso.example|Global Administrator|Direct||'
                'admin2@contoso.example|Global Administrator|Direct||'
                'admin3@contoso.example|Global Administrator|Direct||'
                'user1@contoso.example|Security Administrator|Group|Member|Tier 0 Admins'
                'admin1@contoso.example|Security Administrator|EligibleGroup|EligibleMember|Tier 0 Admins'
                'admin3@contoso.example|Security Administrator|Eligible||'
            )
            ($h | Where-Object { $_.Held -eq 'Direct' -and $_.UserPrincipalName -eq 'admin3@contoso.example' }).AssignmentType | Should -Be 'Activated'
            $s = & $script:Read '04-role-holders-summary'
            $s.Holders | Should -Be 4
            $s.Direct | Should -Be 3
            $s.ThroughGroup | Should -Be 1
            $s.EligibleOnly | Should -Be 0
            $s.GroupsHoldingRoles | Should -Be 1
            $s.GroupsRead | Should -Be 1
            @($s.GroupsNotRead).Count | Should -Be 0
        }

        It 'counts the person who holds a role through a group among the administrators' {
            @(& $script:Read '05-auth-registration-admins' | ForEach-Object { $_.UserPrincipalName }) | Should -Be @('admin1@contoso.example', 'admin2@contoso.example', 'user1@contoso.example') -Because 'User One is in the group that holds Security Administrator'
        }

        It 'asks Identity Protection for the users at risk now, not for everyone who ever was' {
            @($script:R.Errors | Where-Object { $_ -like "Risky users ::*riskyUsers*riskState eq 'atRisk'*" }).Count | Should -Be 1 -Because 'the synthetic tenant refuses the read, and the refusal names the request'
        }

        It 'reads PIM for Groups for every role-assignable group in one batch' {
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 1 -Exactly -Scope Context -ParameterFilter { $Uri -eq 'https://graph.microsoft.com/v1.0/$batch' -and $Method -eq 'POST' -and ([string]$Body -match 'eligibilitySchedules') }
            (& $script:Read 'gov-04-pim-groups-summary').GroupsRead | Should -Be (& $script:Read 'gov-04-pim-groups-summary').RoleAssignableGroups
        }

        It 'collects the governance reads: reviews with their scope queries, packages, workflows, PIM groups, administrative units' {
            $ar = @(& $script:Read 'gov-01-access-reviews')
            $ar.Count | Should -Be 3
            @($ar | Where-Object { $_.Id -eq 'ar2' })[0].ScopeQuery | Should -Match "userType eq 'Guest'"
            @($ar | Where-Object { $_.Id -eq 'ar2' })[0].ScopeQuery | Should -Match '/groups/g1'
            @($ar | Where-Object { $_.Id -eq 'ar3' })[0].Recurring | Should -BeFalse
            (& $script:Read 'gov-02-access-packages-summary').Packages | Should -Be 1
            @(& $script:Read 'gov-03-lifecycle-workflows' | Where-Object { $_.IsEnabled }).Category | Should -Be 'leaver'
            (& $script:Read 'gov-04-pim-groups-summary').Groups | Should -Be 1
            @(& $script:Read 'gov-05-administrative-units').Count | Should -Be 0
            @(& $script:Read '10-service-principals')[0].PSObject.Properties['OwnerCount'] | Should -Not -BeNullOrEmpty
        }

        It 'feeds the governance checks from the same folder' {
            $run = Invoke-PostureChecks -Evidence $script:R.Folder -Domain governance -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by['GV-002'].status | Should -Be 'pass' -Because 'a recurring review targets role assignments'
            $by['GV-003'].status | Should -Be 'pass'
            $by['GV-004'].status | Should -Be 'pass'
            $by['GV-005'].status | Should -Be 'fail' -Because 'the joiner workflow is disabled'
            $by['GV-009'].status | Should -Be 'pass' -Because 'under the scale threshold'
            $by['GV-010'].status | Should -Be 'fail' -Because 'the listed enterprise app has no owners'
            $by['GV-010'].affectedCount | Should -Be 1
        }

        It 'reads the subscriptions with their state, and when each application last signed in' {
            $subs = @(& $script:Read '01-subscriptions')
            @($subs | ForEach-Object { "$($_.SkuPartNumber) $($_.Status) trial=$($_.IsTrial)" }) | Should -Be @('SPB Enabled trial=False', 'TEAMS_PREMIUM Warning trial=True')
            $subs[1].TotalLicenses | Should -Be 25
            $activity = @(Import-Csv (Join-Path $script:R.Folder '10-app-signin-activity.csv'))
            $activity.Count | Should -Be 2
            ($activity | Where-Object AppId -eq 'app-1').LastSignIn | Should -Match '^2026-10-12T08:00:00' -Because 'the latest of the kinds of sign-in is the last sign-in'
            ($activity | Where-Object AppId -eq 'app-2').LastSignIn | Should -BeNullOrEmpty
            @($script:GraphAsked | Where-Object { $_ -match '/beta/reports/servicePrincipalSignInActivities' }).Count | Should -BeGreaterOrEqual 1 -Because 'the report is beta only'
            @($script:GraphAsked | Where-Object { $_ -match '/v1\.0/directory/subscriptions' }).Count | Should -BeGreaterOrEqual 1
        }

        It 'reads which roles Entra marks privileged from beta, a row per role definition, with what Graph did not send left out' {
            $defs = @(& $script:Read '04-role-privilege')
            @($defs | ForEach-Object { "$($_.DisplayName)=$(if ($_.PSObject.Properties['IsPrivileged']) { $_.IsPrivileged } else { 'not sent' })" }) | Should -Be @('Global Administrator=True', 'Security Administrator=True', 'Exchange Administrator=False', 'Custom Reader=not sent')
            @($defs | Where-Object DisplayName -eq 'Custom Reader')[0].PSObject.Properties.Name | Should -Not -Contain 'IsPrivileged' -Because 'a definition Graph sent without the flag is a role whose classification is unknown, not one that is not privileged'
            Join-Path $script:R.Folder '04-role-privilege.csv' | Should -Exist
            @($script:GraphAsked | Where-Object { [uri]::UnescapeDataString($_) -match '/beta/roleManagement/directory/roleDefinitions\?\$select=id,displayName,isBuiltIn,isPrivileged' }).Count | Should -Be 1 -Because 'isPrivileged is read from beta'
        }

        It 'reads the Apple enrollment tokens and the certificate connectors, with how long each had been silent at the read' {
            $ade = @(& $script:Read '09-apple-ade-tokens')
            $ade[0].TokenName | Should -Be 'Apple Business Manager'
            ([datetime]$ade[0].TokenExpirationDateTime).ToUniversalTime().ToString('yyyy-MM-dd') | Should -Be '2027-03-01'
            $connectors = @(& $script:Read '09-certificate-connectors')
            @($connectors | ForEach-Object { "$($_.MachineName) $($_.State) $($_.DaysSinceLastConnection)" }) | Should -Be @('PKI01 active 0', 'PKI02 inactive 12', 'PKI03 none ')
            @($script:GraphAsked | Where-Object { $_ -match '/beta/deviceManagement/(depOnboardingSettings|ndesConnectors)' }).Count | Should -BeGreaterOrEqual 2
        }

        It 'reads the Android Enterprise binding, the branding profiles, the MDM authority and the Mac enrollment profiles, and writes no secret' {
            $android = & $script:Read '09-android-enterprise'
            "$($android.BindStatus) $($android.LastAppSyncStatus) $($android.DaysSinceLastAppSync)" | Should -Be 'boundAndValidated success 1' -Because 'the days since the last app sync are counted at the read'
            @($android.PSObject.Properties.Name | Where-Object { $_ -match 'companyCodes|enrollmentToken|qrCode|owner' }) | Should -BeNullOrEmpty -Because 'the enrolment tokens, the QR codes and the owner are never written'
            $branding = @(& $script:Read '09-intune-branding')
            @($branding | ForEach-Object { "$($_.ProfileName) default=$($_.IsDefault) name=$($_.HasDisplayName) privacy=$($_.HasPrivacyUrl)" }) | Should -Be @('Default default=True name=True privacy=False', 'Sales default=False name=False privacy=True')
            (& $script:Read '09-intune-mdm-authority').MobileDeviceManagementAuthority | Should -Be 'intune'
            $profiles = @(& $script:Read '09-apple-ade-profiles')
            $field = { param($o, [string] $n) if ($o.PSObject.Properties[$n]) { $o.$n } else { '-' } }
            @($profiles | ForEach-Object { "$($_.TokenName) $($_.DisplayName) $($_.Type) admin=$(& $field $_ 'HasAdminAccount') rotation=$(& $field $_ 'HasPasswordRotation') days=$(& $field $_ 'AutoRotationPeriodInDays') retrieval=$(& $field $_ 'RotateOnRetrieval')" }) | Should -Be @('Apple Business Manager Macs depMacOSEnrollmentProfile admin=True rotation=True days=30 retrieval=True', 'Apple Business Manager Lab Macs depMacOSEnrollmentProfile admin=True rotation=False days=- retrieval=-', 'Apple Business Manager iPhones depIOSEnrollmentProfile admin=- rotation=- days=- retrieval=-') -Because 'what a profile does not have is left out of its row'
            $text = (Get-ChildItem -LiteralPath $script:R.Folder -Recurse -File | Where-Object { $_.Name -match '^09-(android-enterprise|intune-branding|apple-ade-profiles)' } | ForEach-Object { Get-Content -Raw -LiteralPath $_.FullName }) -join "`n"
            foreach ($secret in 'FIXTURE-ADE-PASSWORD', 'fixture-admin', 'FIXTURE-ENROLLMENT-TOKEN', 'FIXTURE-QR', 'owner@contoso.example', 'FIXTURE-LOGO') { $text | Should -Not -Match ([regex]::Escape($secret)) -Because "$secret must not reach evidence" }
            @($script:GraphAsked | Where-Object { $_ -match '/beta/deviceManagement/(androidManagedStoreAccountEnterpriseSettings|intuneBrandingProfiles|depOnboardingSettings/dep1/enrollmentProfiles)' }).Count | Should -BeGreaterOrEqual 3 -Because 'Microsoft documents the three on beta only'
            @($script:GraphAsked | Where-Object { [uri]::UnescapeDataString($_) -match '/v1\.0/organization/tenant-guid\?\$select=mobileDeviceManagementAuthority' }).Count | Should -Be 1 -Because 'Intune documents the MDM authority on v1.0, and the collection passes the tenant id it was given'
        }

        It 'reads Intune''s own role assignments with their scope, the scope tags and the approval policies' {
            $roles = @(& $script:Read '09-intune-role-assignments')
            @($roles | ForEach-Object { "$($_.DisplayName): $($_.RoleName), $($_.ScopeType), $($_.MemberGroups) member group(s), $($_.ScopeGroups) scope group(s)" }) | Should -Be @('Help desk: Help Desk Operator, allDevicesAndLicensedUsers, 2 member group(s), 0 scope group(s)', 'Mac team: Policy and Profile manager, resourceScope, 1 member group(s), 1 scope group(s)')
            @(& $script:Read '09-intune-scope-tags').Count | Should -Be 2
            @(& $script:Read '09-intune-approval-policies')[0].PolicyType | Should -Be 'deviceWipe'
            @($script:GraphAsked | Where-Object { $_ -match '/beta/deviceManagement/(roleAssignments|roleScopeTags|operationApprovalPolicies)' }).Count | Should -BeGreaterOrEqual 3
        }

        It 'reads what Microsoft has open and the Message Center posts with a date still ahead, and counts the rest' {
            $health = @(& $script:Read '12-service-health')
            @($health.Id) | Should -Be @('EX1', 'TM2') -Because 'an issue Microsoft has resolved is not open'
            $posts = @(& $script:Read '12-message-center')
            @($posts.Id) | Should -Be @('MC1') -Because 'a post with no date, or a date long past, is not kept'
            $posts[0].Services | Should -Be 'Microsoft Entra;Microsoft Teams'
            $summary = & $script:Read '12-message-center-summary'
            $summary.Posts | Should -Be 3
            $summary.MajorChanges | Should -Be 2
        }

        It 'asks nothing about federation or Defender for Identity of a tenant with no federated domain that does not sync' {
            @(& $script:Read '01-federation-settings').Count | Should -Be 0 -Because 'the list is written, empty: the domains were read and none is federated'
            @($script:GraphAsked | Where-Object { $_ -match 'federationConfiguration|security/identities/healthIssues' }) | Should -BeNullOrEmpty
            Join-Path $script:R.Folder '13-mdi-health-issues.json' | Should -Not -Exist
        }

        It 'keeps a day-by-day history of Secure Score beside the latest score' {
            $history = @(& $script:Read 'def-06-secure-score-history')
            $history.Count | Should -Be 1 -Because 'the synthetic tenant has one day'
            $history[0].CurrentScore | Should -Be 412.5
            $history[0].MaxScore | Should -Be 900
            @($script:GraphAsked | Where-Object { $_ -match 'security/secureScores\?\$top=90' }).Count | Should -BeGreaterOrEqual 1
        }

        It 'collects Defender effective state: sharded hunting answers, incidents and Secure Score' {
            $script:Result = $script:R
            $d = @(& $script:Read 'def-01-devices')
            $d.Count | Should -Be 2
            (& $script:Read 'def-01-devices-summary').Onboarded | Should -Be 2
            (& $script:Read 'def-01-devices-summary').RowsExpected | Should -Be 2
            (& $script:Read 'def-01-devices-summary').Truncated | Should -BeFalse -Because 'every shard returned as many rows as it said it has'
            (& $script:Read 'def-02-av-state-summary').Truncated | Should -BeFalse
            (& $script:Read 'def-02-av-state-summary').SignatureOutOfDate | Should -Be 1
            @(& $script:Read 'def-03-secure-config' | Where-Object { $_.ConfigurationId -eq 'scid-1' })[0].CompliantPct | Should -Be 50
            (& $script:Read 'def-04-vulnerabilities-summary').CriticalCvesOver30d | Should -Be 1
            (& $script:Read 'def-05-incidents-summary').OpenOver7DaysUnassigned | Should -Be 1
            $wk = & $script:Read 'def-05-incidents-weekly'
            $wk.Incidents | Should -Be 2
            [int](@($wk.Weeks | ForEach-Object { $_.Medium }) | Measure-Object -Sum).Sum | Should -Be 1
            [int](@($wk.Weeks | ForEach-Object { $_.High }) | Measure-Object -Sum).Sum | Should -Be 1
            @($wk.Weeks | Where-Object { ([datetime]$_.WeekStart).DayOfWeek -ne 'Monday' }).Count | Should -Be 0 -Because 'weeks start on Monday'
            $ss = & $script:Read 'def-06-secure-score'
            $ss.CurrentScore | Should -Be 412.5
            $ss.ByCategory.Identity | Should -Be 212.5
            @(& $script:Read 'def-06-secure-score-controls').Count | Should -Be 1 -Because 'deprecated profiles are left out'
            @(& $script:Read 'def-06-secure-score-controls')[0].State | Should -Be 'ThirdParty' -Because 'the latest state update wins'
            @(& $script:Read 'def-06-secure-score-controls')[0].Service | Should -Be 'AzureAD' -Because 'the report lists the open actions by Microsoft''s product'
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 34 -Exactly -Scope Context -ParameterFilter { $Uri -like '*runHuntingQuery' -and $Method -eq 'POST' -and ([string]$Body -match 'DeviceInfo|DeviceTvmInfoGathering') } -Because 'two device tables, each one count by shard and then sixteen shards'
        }

        It 'records the verified domains with their authentication type' {
            @(& $script:Read '01-domains')[0].AuthenticationType | Should -Be 'Managed'
        }

        It 'records the group expiration policy and the ownerless Microsoft 365 groups' {
            (& $script:Read '02-group-lifecycle-policy').ManagedGroupTypes | Should -Be 'All'
            $o = @(& $script:Read '07-groups-ownerless')
            $o.Count | Should -Be 1
            $o[0].DisplayName | Should -Be 'Orphaned Project'
            (& $script:Read '07-groups-ownerless-summary').UnifiedGroups | Should -Be 2
        }

        It 'flattens roles with names and counts permanent Global Administrators' {
            $a = & $script:Read '04-role-assignments-active'
            $a.Count | Should -Be 5 -Because 'three people, a group and a service principal hold a role directly'
            ($a | Where-Object PrincipalType -eq 'group').PrincipalName | Should -Be 'Tier 0 Admins'
            # By id: the group's row has no sign-in name, since Graph returns none for a group.
            ($a | Where-Object PrincipalId -eq 'u2').Role | Should -Be 'Global Administrator'
            ($a | Where-Object PrincipalId -eq 'u2').PrincipalSynced | Should -BeTrue
            @($a | Where-Object PrincipalType -eq 'group')[0].PSObject.Properties.Name | Should -Not -Contain 'PrincipalUpn'
            # A service principal has neither a sign-in name nor onPremisesSyncEnabled in Graph's answer.
            @(@($a | Where-Object PrincipalType -eq 'servicePrincipal')[0].PSObject.Properties.Name | Where-Object { $_ -in 'PrincipalUpn', 'PrincipalSynced' }) | Should -BeNullOrEmpty
            # ID-003 is still judged: a service principal is never synced from AD, so its row lacking the flag is not unknown.
            $profilePath = Join-Path $script:Root 'id003-profile.json'
            '{ "version": 1, "identityModel": "hybrid-connect" }' | Set-Content -LiteralPath $profilePath
            $id003 = @((Invoke-PostureChecks -Evidence $script:R.Folder -Domain identity -ProfilePath $profilePath -OutputPath (Join-Path $script:Root 'id003') -PassThru).results | Where-Object { $_.id -eq 'ID-003' })[0]
            $id003.reason | Should -Not -Match 'whose rows say whether they are synced|row\(s\) do not say' -Because $id003.reason
            $id003.status | Should -BeIn 'pass', 'fail'
            $e = & $script:Read '04-role-assignments-pim-eligible'
            $e[0].AssignmentType | Should -Be 'Eligible'
            $s = & $script:Read '04-role-assignments-summary'
            $s.source | Should -Be 'pim'
            $s.permanentGlobalAdmins | Should -Be 2
        }

        It 'flattens PIM role policies with hours, MFA, justification and approval' {
            $pim = & $script:Read '04-pim-role-policies'
            $pim.Count | Should -Be 2
            $ga = $pim | Where-Object Role -eq 'Global Administrator'
            $ga.MaxActivationHours | Should -Be 8
            $ga.ActivationMfaRequired | Should -BeTrue
            $ga.ApprovalRequired | Should -BeFalse
            $sec = $pim | Where-Object Role -eq 'Security Administrator'
            $sec.MaxActivationHours | Should -Be 24
            $sec.ActivationMfaRequired | Should -BeFalse
        }

        It 'saves who each role alert goes to as a flag and a count, never an address' {
            $pim = & $script:Read '04-pim-role-policies'
            $ga = $pim | Where-Object Role -eq 'Global Administrator'
            $ga.EligibleAlertToAdmins | Should -BeTrue
            $ga.EligibleAlertOtherRecipients | Should -Be 0
            $ga.ActiveAlertToAdmins | Should -BeFalse
            $ga.ActiveAlertOtherRecipients | Should -Be 1
            $ga.ActivationAlertToAdmins | Should -BeFalse
            $ga.ActivationAlertOtherRecipients | Should -Be 0
            $sec = $pim | Where-Object Role -eq 'Security Administrator'
            $sec.ActivationAlertToAdmins | Should -BeNullOrEmpty -Because 'a rule Graph did not return is unknown, not off'
            Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder '04-pim-role-policies.json') | Should -Not -Match 'soc@'
        }

        It 'reads the tenant app management policy' {
            (& $script:Read '02-app-management-policy').id | Should -Be 'defaultAppManagementPolicy'
        }

        It 'reads per-user MFA state through batched requests and summarises it' {
            $s = & $script:Read '05-per-user-mfa-summary'
            $s.Users | Should -Be 3
            $s.Enforced | Should -Be 1
            $s.Disabled | Should -Be 2
            (& $script:Read '05-per-user-mfa' | Where-Object UserPrincipalName -eq 'admin2@contoso.example').PerUserMfaState | Should -Be 'enforced'
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 1 -Exactly -Scope Context -ParameterFilter { $Uri -eq 'https://graph.microsoft.com/beta/$batch' -and $Method -eq 'POST' -and ([string]$Body -match 'authentication/requirements') } -Because 'authentication/requirements exists only in beta'
        }

        It 'collects Entra devices with join type and staleness' {
            $d = & $script:Read '08-entra-devices'
            $d.Count | Should -Be 3
            ($d | Where-Object DisplayName -eq 'LAPTOP-1').JoinType | Should -Be 'EntraJoined'
            ($d | Where-Object DisplayName -eq 'OLD-PC').JoinType | Should -Be 'HybridJoined'
            ($d | Where-Object DisplayName -eq 'OLD-PC').Stale | Should -BeTrue
            ($d | Where-Object DisplayName -eq 'MAC-1').Stale | Should -BeTrue -Because 'never signed in'
            (& $script:Read '08-entra-devices-stale').Count | Should -BeGreaterOrEqual 2
        }

        It 'leaves out of an Entra row what Graph did not return, and keeps null for what it returned empty' {
            # The evidence contract one level down: the file must tell "Microsoft did not send it" from "Microsoft sent
            # it empty". The stand-in leaves properties out of some answers, as Graph does for one it has no value
            # for; a row written from it may not carry them as null.
            $rows = { param([string] $Name) @(Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder "$Name.json") | ConvertFrom-Json -AsHashtable) }
            $byKey = { param($List, [string] $Key, [string] $Value) @($List | Where-Object { [string]$_[$Key] -eq $Value })[0] }
            # Entra, a list built whole: TEAMS_PREMIUM came without createdDateTime.
            $sub = & $byKey (& $rows '01-subscriptions') 'SkuPartNumber' 'TEAMS_PREMIUM'
            $sub.Contains('CreatedDateTime') | Should -BeFalse
            $sub['NextLifecycleDateTime'] | Should -Not -BeNullOrEmpty
            (& $byKey (& $rows '01-subscriptions') 'SkuPartNumber' 'SPB').Contains('CreatedDateTime') | Should -BeTrue
            # Entra, lists written a row at a time: Admin One came without mail or givenName, MAC-1 without a version
            # or a sign-in date, and with isCompliant null, which stays null.
            $u1 = & $byKey (& $rows '06-users') 'Id' 'u1'
            $u1.Contains('Mail') | Should -BeFalse
            $u1.Contains('GivenName') | Should -BeFalse
            $u1['UserPrincipalName'] | Should -Be 'admin1@contoso.example'
            $mac = & $byKey (& $rows '08-entra-devices') 'Id' 'd3'
            $mac.Contains('OperatingSystemVersion') | Should -BeFalse
            $mac.Contains('ApproximateLastSignInDateTime') | Should -BeFalse
            $mac.Contains('IsCompliant') | Should -BeTrue
            $mac['IsCompliant'] | Should -BeNullOrEmpty
            (& $byKey (& $rows '06-users-guests') 'Id' 'g1').Contains('CreatedDateTime') | Should -BeFalse -Because 'the guest list carries what the user list had'
            (& $byKey (& $rows '06-users-admins') 'Id' 'u1').Contains('Mail') | Should -BeFalse -Because 'the admin list is written from the same rows'
            # The CSV keeps every column on every row; a property not returned is an empty cell there.
            $csv = @(Import-Csv -LiteralPath (Join-Path $script:R.Folder '06-users.csv'))
            @($csv[0].PSObject.Properties.Name) | Should -Contain 'Mail'
            ($csv | Where-Object Id -eq 'u1').Mail | Should -Be ''
        }

        It 'reads the Intune compliance defaults from the deviceManagement object itself, on v1.0' {
            @($script:GraphAsked | Where-Object { $_ -match '/deviceManagement(\?|$)' }) | Should -Be @('https://graph.microsoft.com/v1.0/deviceManagement')
            $s = Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder '09-intune-settings.json') | ConvertFrom-Json -AsHashtable
            $s['SecureByDefault'] | Should -BeFalse
            $s.Contains('SecureByDefault') | Should -BeTrue
            $s['ComplianceCheckinThresholdDays'] | Should -Be 30
            $s['IsScheduledActionEnabled'] | Should -BeTrue
        }

        It 'reads the compliance policies and the template profiles on beta, where Microsoft lists the fully managed Android and Wi-Fi kinds' {
            foreach ($list in 'deviceCompliancePolicies', 'deviceConfigurations') {
                @($script:GraphAsked | Where-Object { $_ -match "/beta/deviceManagement/$list\?" }).Count | Should -BeGreaterOrEqual 1
                @($script:GraphAsked | Where-Object { $_ -match "/v1\.0/deviceManagement/$list" }) | Should -BeNullOrEmpty
            }
            @(& $script:Read '09-intune-compliance-policies' | Where-Object { $_.Type -eq 'androidDeviceOwnerCompliancePolicy' }).Count | Should -Be 1 -Because 'the synthetic tenant answers beta with a kind v1.0 does not document'
            @(& $script:Read '09-intune-config-profiles-templates' | Where-Object { $_.Type -eq 'iosEnterpriseWiFiConfiguration' }).Count | Should -Be 1
            @(& $script:Read '09-intune-config-profile-settings' | Where-Object { $_.PolicyId -eq 'dc3' -and $_.Setting -eq 'wiFiSecurityType' })[0].Value | Should -Be 'wpa2Enterprise'
            foreach ($summary in '09-intune-compliance-policies-summary', '09-intune-config-profiles-templates-summary') { (& $script:Read $summary).ApiVersion | Should -Be 'beta' }
            (& $script:Read '09-intune-compliance-policies-summary').Rows | Should -Be 3
            (& $script:Read '09-intune-config-profiles-templates-summary').Rows | Should -Be 8
        }

        It 'never writes a secret a profile carries: a Wi-Fi pre-shared key, a kiosk exit code, a shared secret' {
            foreach ($name in '09-intune-config-profile-settings', '09-intune-compliance-policy-settings') {
                foreach ($ext in 'json', 'csv') {
                    $text = Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder "$name.$ext")
                    # A name as a whole word: preSharedKeyIsSet and isKioskModeExitCodeSet, flags, stay. welcomeMessage is a
                    # neutral name whose value is 65 characters, one past the limit, so it is left out by its length alone.
                    foreach ($word in 'FIXTURE-PSK-123', 'FIXTURE-EXIT-4321', 'FIXTURE-SECRET-777', 'preSharedKey', 'kioskModeExitCode', 'vpnSharedSecret', 'passwordRequiredType', 'RklYVFVSRS1QQVlMT0FELTk5OQ==', 'RklYVFVSRS1FQVAtWE1M', 'FIXTURE-CUSTOM-XML', 'FIXTURE-LICENCE-FILE-CONTENT', 'FIXTURE-ONBOARDING-BLOB', 'FIXTURE-OFFBOARD', 'FIXTURE-MULTI', 'FIXTURE-TRAILING', 'trailingNote', 'payload', 'eapXml', 'customXml', 'license', 'advancedThreatProtectionOnboardingBlob', 'onboardingNote', 'FIXTURE-LONG-VALUE-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ', 'FIXTURE-PASSCODE-55', 'FIXTURE-TOKEN-66', 'FIXTURE-CERT-77', 'unlockPasscode', 'enrollmentToken', 'rootCertificate') { $text | Should -Not -Match "(?<![A-Za-z])$([regex]::Escape($word))(?![A-Za-z])" -Because "$name.$ext holds no secret, by name or by value" }
                }
            }
            $rows = @(& $script:Read '09-intune-config-profile-settings')
            @($rows | Where-Object { $_.PolicyId -eq 'dc4' -and $_.Setting -eq 'passwordMinimumLength' })[0].Value | Should -Be 8 -Because 'a number says how a setting is set, not what the secret is'
            @($rows | Where-Object { $_.PolicyId -eq 'dc3' -and $_.Setting -eq 'preSharedKeyIsSet' })[0].Value | Should -BeTrue
            @($rows | Where-Object { $_.PolicyId -eq 'dc7' -and $_.Setting -eq 'targetEdition' })[0].Value | Should -Be 'windows10Enterprise' -Because 'a short setting value is written'
            @($rows | Where-Object { $_.PolicyId -eq 'dc3' -and $_.Setting -eq 'wiFiSecurityType' })[0].Value | Should -Be 'wpa2Enterprise'
        }

        It 'writes a secret settings catalog setting with no value, in both of Microsoft''s value states' {
            foreach ($ext in 'json', 'csv') {
                $text = Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder "09-intune-policy-settings.$ext")
                foreach ($word in 'FIXTURE-PLAIN-SECRET', 'FIXTURE-TOKEN-0xAB12') { $text | Should -Not -Match ([regex]::Escape($word)) -Because "09-intune-policy-settings.$ext holds neither the plaintext nor the token" }
            }
            $settings = @(& $script:Read '09-intune-policy-settings')
            foreach ($id in 'vendor_msft_fixture_secret_plain', 'vendor_msft_fixture_secret_token') {
                $row = @($settings | Where-Object { $_.SettingDefinitionId -eq $id })
                $row.Count | Should -Be 1 -Because 'the setting is there, so a check can see it is set'
                $row[0].Secret | Should -BeTrue
                $row[0].Value | Should -BeNullOrEmpty
            }
            @($settings | Where-Object { $_.SettingDefinitionId -like '*passwordagedays' })[0].Secret | Should -BeFalse
        }

        It 'leaves out of an Intune row what Graph did not return' {
            $rows = { param([string] $Name) @(Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder "$Name.json") | ConvertFrom-Json -AsHashtable) }
            $byKey = { param($List, [string] $Key, [string] $Value) @($List | Where-Object { [string]$_[$Key] -eq $Value })[0] }
            # LAPTOP-1 came without skuFamily, a serial number or isSupervised; PKI02 without a connector version.
            $laptop = & $byKey (& $rows '09-intune-managed-devices') 'Id' 'm1'
            $laptop.Contains('SkuFamily') | Should -BeFalse
            $laptop.Contains('SerialNumber') | Should -BeFalse
            $laptop['AutopilotEnrolled'] | Should -BeTrue
            $laptop.Contains('IsSupervised') | Should -BeFalse -Because 'a flag that was not returned is not written as false'
            (& $byKey (& $rows '09-certificate-connectors') 'MachineName' 'PKI02').Contains('ConnectorVersion') | Should -BeFalse
            (& $byKey (& $rows '09-autopilot-devices') 'SerialNumber' 'SN1').Contains('GroupTag') | Should -BeFalse
        }

        It 'leaves out of a Defender row what Graph did not return, and keeps null for what it returned empty' {
            $rows = { param([string] $Name) @(Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder "$Name.json") | ConvertFrom-Json -AsHashtable) }
            $byKey = { param($List, [string] $Key, [string] $Value) @($List | Where-Object { [string]$_[$Key] -eq $Value })[0] }
            # Incident i1 was returned with no one assigned (null) and without a classification.
            $i1 = & $byKey (& $rows 'def-05-incidents') 'Id' 'i1'
            $i1.Contains('AssignedTo') | Should -BeTrue
            $i1['AssignedTo'] | Should -BeNullOrEmpty
            $i1.Contains('Classification') | Should -BeFalse
            # Advanced hunting is the exception: the query names its columns, so a cell left out of the answer is a
            # null in the table, and is written as null.
            $pc = & $byKey (& $rows 'def-01-devices') 'DeviceId' 'a1'
            $pc.Contains('OSVersionInfo') | Should -BeTrue
            $pc['OSVersionInfo'] | Should -BeNullOrEmpty
        }

        It 'computes the registration summary' {
            $s = & $script:Read '05-auth-registration-summary'
            $s.TotalMembers | Should -Be 3
            $s.MfaRegisteredPct | Should -Be 66.7
            $s.Admins | Should -Be 2
            $s.AdminsNoMfa | Should -Be 1
            $s.AdminsNotPasswordless | Should -Be 1
            $s.UsersWithSms | Should -Be 1
            $s.UsersWithPasskeyOrFido | Should -Be 1
        }

        It 'falls back to users without sign-in activity and says so in the summary' {
            $s = & $script:Read '06-users-summary'
            $s.Total | Should -Be 4
            $s.Members | Should -Be 3
            $s.Guests | Should -Be 1
            $s.Synced | Should -Be 1
            $s.DisabledWithLicenses | Should -Be 1
            $s.PendingGuestInvites | Should -Be 1
            $s.SignInActivityAvailable | Should -BeFalse
            $ds = @(& $script:Read '02-directory-settings')[0]
            $ds.Values.BannedPasswordCount | Should -Be 3
            (& $script:Read '02-auth-system-preferred').State | Should -Be 'enabled' -Because 'the beta policy is read whole, without the $select Graph refused'
            (& $script:Read '02-auth-system-preferred').ReportSuspiciousActivityState | Should -Be 'enabled' -Because 'AU-010 reads Report suspicious activity from the same answer'
            (& $script:Read '02-auth-system-preferred').ReportSuspiciousActivityTarget | Should -Be 'all_users'
            ($ds | ConvertTo-Json -Depth 5) | Should -Not -Match 'seattle' -Because 'the banned words are the organisation''s own names; only the count is kept'
            $lp = & $script:Read '06-users-license-plans'
            $lp.LicensedEnabledUsers | Should -Be 1 -Because 'the disabled user does not count'
            $lp.UsersByServicePlan.AAD_PREMIUM | Should -Be 1
            $lp.UsersByServicePlan.PSObject.Properties.Name | Should -Not -Contain 'INTUNE_A' -Because 'Intune is switched off on that licence'
            $s.EnabledNeverSignedIn | Should -Be 2 -Because 'without sign-in data every enabled member looks never signed in'
        }

        It 'classifies groups and flags expired app credentials' {
            $g = & $script:Read '07-groups'
            @($g | ForEach-Object { $_.Kind }) | Should -Be @('M365', 'DynamicSecurity', 'Security', 'Security', 'Security')
            ($g | Where-Object DisplayName -eq 'Dyn').Dynamic | Should -BeTrue
            @($g | ForEach-Object { $_.Source }) | Should -Be @('Cloud', 'Cloud', 'Cloud', 'ActiveDirectory', 'EntraFromAD') -Because 'sync on is AD; sync empty with an AD identifier is a group whose source of authority moved to Entra'
            ($g | Where-Object DisplayName -eq 'Synced Staff').Licensed | Should -BeTrue
            $apps = & $script:Read '10-app-registrations'
            $apps[0].Secrets | Should -Be 2
            $apps[0].ExpiredCredentials | Should -Be 1
            ([datetime]$apps[0].EarliestExpiry).ToUniversalTime().ToString('yyyy-MM-dd') | Should -Be '2024-01-01'
            $sps = & $script:Read '10-service-principals'
            $sps[0].HomeTenantApp | Should -BeTrue
            ([datetime]$sps[0].SamlCertExpiry).ToUniversalTime().ToString('yyyy-MM-dd') | Should -Be '2027-05-05'
            # A certificate an application signs in with is marked Verify too: one with no signing key beside it is a
            # credential on the service principal. A SAML application's token signing set is not.
            "$($sps[0].Secrets) $($sps[0].Certs) $($sps[0].SigningCredentials)" | Should -Be '0 1 0'
            $saml = @($sps | Where-Object { $_.DisplayName -eq 'Payroll SAML' })[0]
            "$($saml.Secrets) $($saml.Certs) $($saml.SigningCredentials)" | Should -Be '0 0 3' -Because 'the Sign key, its Verify key and the password of the key belong to the token signing certificate'
            (& $script:Read '10-graph-app-permissions')[0].Permission | Should -Be 'Directory.Read.All'
        }

        It 'logs a denied step to errors.txt and keeps going' {
            $script:R.Errors | Should -HaveCount 1
            $script:R.Errors[0] | Should -Match '^Risky users :: '
            Join-Path $script:R.Folder '11-risky-users.json' | Should -Not -Exist
            (& $script:Read '11-risk-detections-30d')[0].Country | Should -Be 'US'
        }

        It 'writes collection.json with tenant, scopes, api versions and the file list, and keeps the CA metadata separate' {
            $m = & $script:Read 'collection'
            $m.tenantId | Should -Be 'tenant-guid'
            $m.collectors | Should -Be @('ConditionalAccess', 'Entra', 'SignIns', 'Intune', 'Defender')
            $m.graphApiVersions | Should -Be @('beta', 'v1.0') -Because 'the per-user MFA batch and the Intune compliance policy and template profile lists are read on beta'
            $m.files | Should -Contain '06-users.csv'
            $m.errorCount | Should -Be 1
            $m.powerShell | Should -Be $PSVersionTable.PSVersion.ToString()
            $m.os | Should -Not -BeNullOrEmpty
            @($m.modules.PSObject.Properties.Name) | Should -Contain 'Microsoft.Graph.Authentication' -Because 'the run records every service module version, null when not installed'
            @($m.modules.PSObject.Properties.Name) | Should -Contain 'ExchangeOnlineManagement'
            $meta = & $script:Read 'metadata'
            $meta.snapshotType | Should -Be 'conditional-access'
            @($meta.modules.PSObject.Properties.Name) | Should -Contain 'Microsoft.Graph.Authentication'
        }

        It 'warns about optional scopes that are missing' {
            @($script:W | Where-Object { $_ -like '*IdentityRiskyUser.Read.All*' }).Count | Should -Be 1
        }

        It 'feeds the CA and devices checks from the same folder' {
            $r = Invoke-PostureChecks -Evidence $script:R.Folder -Domain ca, devices -PassThru
            $r.results.Count | Should -Be 75
            $d = @{}; foreach ($x in $r.results) { $d[$x.id] = $x }
            $d['DEV-005'].status | Should -Be 'fail' -Because 'OLD-PC has no BitLocker key'
            $d['DEV-007'].status | Should -Be 'fail' -Because 'OLD-PC is Windows 10'
            $d['DEV-009'].status | Should -Be 'pass'
            $d['DEV-010'].status | Should -Be 'fail' -Because 'firewall is unassigned and ASR and EDR are missing'
            $d['DEV-010'].affected.name | Should -Be @('firewall', 'attackSurfaceReduction', 'endpointDetectionAndResponse')
            $d['DEV-011'].status | Should -Be 'pass'
            $d['DEV-012'].status | Should -Be 'pass'
            $d['DEV-013'].status | Should -Be 'pass'
            $d['DEV-015'].status | Should -Be 'fail' -Because 'the iOS policy does not ask Defender for a risk level'
            $d['DEV-015'].affected.name | Should -Be @('iOS')
            $d['DEV-017'].status | Should -Be 'fail' -Because 'secureByDefault is off: a device with no policy reports compliant'
            $d['DEV-002'].status | Should -Be 'pass' -Because 'stale devices exist but the cleanup rule is on'
            $d['DEV-008'].status | Should -Be 'fail' -Because 'the push certificate expires within 60 days of the run'
            $rep = New-PostureReport -Evidence $script:R.Folder -OutputPath (Join-Path $script:Root 'rep') -Format Markdown -PassThru
            $rep.Report.headline.intuneCompliancePct | Should -Be 66.7 -Because 'two of three devices with a known state are compliant'
        }
    }

    Context 'without PIM' {
        It 'falls back to plain role assignments' {
            $env:TKP_TEST_PIM = 'no'
            try {
                $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'nopim') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue
                Join-Path $r.Folder '05-per-user-mfa-summary.json' | Should -Not -Exist
                $s = Get-Content -Raw (Join-Path $r.Folder '04-role-assignments-summary.json') | ConvertFrom-Json
                $s.source | Should -Be 'roleAssignments'
                $s.active | Should -Be 1
                $s.eligible | Should -Be 0
                $r.Collectors | Should -Be @('Entra')
                Join-Path $r.Folder 'policies.json' | Should -Not -Exist
            }
            finally { $env:TKP_TEST_PIM = 'ok' }
        }
    }

    Context 'the role read fails for a reason that is not a refusal or a licence' {
        It 'fails the step with its cause, and does not fall back to a list without the eligible assignments' {
            # An error is not "this tenant has no PIM": falling back would write the roles without the eligible ones
            # and every check on them would read a tenant with none.
            $env:TKP_TEST_PIM = 'broken'
            try {
                $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'pimbroken') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue
                @($r.Errors | Where-Object { $_ -like 'Role assignments :: Request_BadRequest*' }).Count | Should -Be 1
                Join-Path $r.Folder '04-role-assignments-active.json' | Should -Not -Exist
                Join-Path $r.Folder '04-role-assignments-summary.json' | Should -Not -Exist
                Join-Path $r.Folder '04-role-holders.json' | Should -Not -Exist -Because 'there are no assignments to open'
                # Who the administrators are is not known, so nothing claims it: Graph's own flag misses an
                # administrator who is eligible or holds the role through a group.
                Join-Path $r.Folder '05-auth-registration-admins.json' | Should -Not -Exist -Because 'a list of administrators from the flag alone would claim to know them'
                Join-Path $r.Folder '06-users-admins.json' | Should -Not -Exist
                $summary = Get-Content -Raw (Join-Path $r.Folder '05-auth-registration-summary.json') | ConvertFrom-Json -AsHashtable
                $summary.Tally.Contains('PhishableAdmins') | Should -BeTrue
                $summary.Tally.PhishableAdmins | Should -BeNullOrEmpty -Because 'how many administrators are phishable is unknown, not zero'
                $summary.Tally.Phishable | Should -BeGreaterThan 0
                InModuleScope TenantKeep.Posture -Parameters @{ F = $r.Folder } { param($F) Clear-PostureEvidenceCache -Confirm:$false; (Get-PostureRegistrationTally -Folder $F).PhishableAdmins } | Should -BeNullOrEmpty
            }
            finally { $env:TKP_TEST_PIM = 'ok' }
        }
    }

    Context 'the MDM authority without a tenant id' {
        It 'does not guess the organisation: the step writes nothing, sends no organisation request and says why' {
            $folder = Join-Path $script:Root 'mdm-no-tenant'
            New-Item -ItemType Directory -Path $folder | Out-Null
            $script:GraphAsked.Clear()
            InModuleScope TenantKeep.Posture -Parameters @{ F = $folder } {
                param($F)
                $script:PostureJournalFolder = $F; $script:PostureCurrentCollector = 'Intune'
                try { $null = Invoke-PostureIntuneCollection -Folder $F 6>$null 3>$null } finally { $script:PostureJournalFolder = $null; $script:PostureCurrentCollector = $null }
            }
            Join-Path $folder '09-intune-mdm-authority.json' | Should -Not -Exist -Because 'DEV-039 then has no answer, never one read from another organisation'
            @($script:GraphAsked | Where-Object { $_ -match '/organization' }) | Should -BeNullOrEmpty
            @(Get-Content -LiteralPath (Join-Path $folder 'errors.txt') | Where-Object { $_ -match 'MDM authority' -and $_ -match 'no tenant id' }).Count | Should -Be 1 -Because 'the step says why it has no answer'
            Join-Path $folder '09-android-enterprise.json' | Should -Exist -Because 'the other steps run as before'
        }
    }

    Context 'Android Enterprise not set up, or refused' {
        It 'records NotFound when Intune answers 404, and fails the step on another status whose text says NotFound' {
            $env:TKP_TEST_ANDROID = 'missing'
            try {
                $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'noandroid') -Collector Intune -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null
                (Get-Content -Raw (Join-Path $r.Folder '09-android-enterprise.json') | ConvertFrom-Json).NotFound | Should -BeTrue -Because 'a 404 is a tenant with no managed Google Play account'
                @($r.Errors | Where-Object { $_ -like 'Android Enterprise*' }).Count | Should -Be 0
                $env:TKP_TEST_ANDROID = 'denied'
                $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'androiddenied') -Collector Intune -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null
                Join-Path $r.Folder '09-android-enterprise.json' | Should -Not -Exist -Because 'a refusal is decided by its status, 403, not by the words in its message'
                @(Get-Content -LiteralPath (Join-Path $r.Folder 'errors.txt') | Where-Object { $_ -match 'Android Enterprise' }).Count | Should -Be 1
            }
            finally { Remove-Item Env:TKP_TEST_ANDROID -ErrorAction SilentlyContinue }
        }
    }

    Context 'an enrollment profile that does not say its kind' {
        It 'leaves Type out of the row, so DEV-040 has no answer rather than reading it as not a Mac profile' {
            $env:TKP_TEST_ADE = 'untyped'
            try {
                $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'ade-untyped') -Collector Intune -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null
                $rows = @(Get-Content -Raw (Join-Path $r.Folder '09-apple-ade-profiles.json') | ConvertFrom-Json)
                $rows.Count | Should -Be 1
                $rows[0].PSObject.Properties.Name | Should -Not -Contain 'Type' -Because 'a kind Graph did not send is not written as an empty one'
                $pf = Join-Path $script:Root 'ade-untyped-profile.json'
                @{ version = 1; identityModel = 'cloud-only'; platforms = @('macOS'); byod = 'mam'; licenses = @('Intune', 'P1') } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $pf
                $dev040 = @((Invoke-PostureChecks -Evidence $r.Folder -Domain devices -ProfilePath $pf -PassThru).results | Where-Object { $_.id -eq 'DEV-040' })[0]
                $dev040.status | Should -Be 'notEvaluated' -Because $dev040.reason
            }
            finally { Remove-Item Env:TKP_TEST_ADE -ErrorAction SilentlyContinue }
        }
    }

    Context 'Apple certificate absent' {
        It 'records Present = false instead of failing the step' {
            $env:TKP_TEST_APNS = 'missing'
            try {
                $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'noapns') -Collector Intune -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue
                (Get-Content -Raw (Join-Path $r.Folder '09-apple-push-cert.json') | ConvertFrom-Json).Present | Should -BeFalse
                @($r.Errors | Where-Object { $_ -like 'Apple push*' }).Count | Should -Be 0
            }
            finally { Remove-Item Env:TKP_TEST_APNS -ErrorAction SilentlyContinue }
        }
    }

    Context 'Defender returns fewer rows than it has' {
        It 'records the short read in the summaries, and the checks on those lists have no answer' {
            # The count by shard says nine devices; the shards return two.
            $env:TKP_DEF_SHORT = '1'
            try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'defshort') -Collector Intune, Defender -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_DEF_SHORT -ErrorAction SilentlyContinue }
            $summary = Get-Content -Raw (Join-Path $r.Folder 'def-01-devices-summary.json') | ConvertFrom-Json
            $summary.Truncated | Should -BeTrue
            $summary.RowsExpected | Should -Be 9
            $summary.RowsRead | Should -Be 2
            (Get-Content -Raw (Join-Path $r.Folder 'def-02-av-state-summary.json') | ConvertFrom-Json).Truncated | Should -BeTrue

            $profilePath = Join-Path $script:Root 'defshort-profile.json'
            '{ "version": 1, "identityModel": "cloud-only", "platforms": ["windows", "macOS", "iOS"], "byod": "mam", "licenses": ["BusinessPremium", "Intune", "MDEBusiness", "MDE2", "E5"] }' | Set-Content -LiteralPath $profilePath
            $run = Invoke-PostureChecks -Evidence $r.Folder -Domain endpoint -ProfilePath $profilePath -OutputPath (Join-Path $script:Root 'defshort-checks') -PassThru
            $by = @{}; foreach ($x in $run.results) { $by[$x.id] = $x }
            foreach ($id in 'EP-019', 'EP-020', 'EP-021') {
                $by[$id].status | Should -Be 'notEvaluated' -Because "$id would count devices over a list that is cut short"
                $by[$id].reason | Should -Match 'Defender returned 2 of 9 device rows'
            }
        }
    }

    Context 'a group that holds a role cannot be opened' {
        It 'keeps everyone it could read, names the group in the summary, and logs the step as failed' {
            $env:TKP_TEST_ROLEGROUP = 'denied'
            try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'rolegroup') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_TEST_ROLEGROUP -ErrorAction SilentlyContinue }
            $s = Get-Content -Raw (Join-Path $r.Folder '04-role-holders-summary.json') | ConvertFrom-Json
            @($s.GroupsNotRead) | Should -Be @('Tier 0 Admins')
            $s.GroupsRead | Should -Be 0
            @(Get-Content -Raw (Join-Path $r.Folder '04-role-holders.json') | ConvertFrom-Json).Count | Should -Be 4 -Because 'the people the assignments name are still written'
            @($r.Errors | Where-Object { $_ -like 'Role holders ::*members of 1 group(s) that hold a role could not be read*' }).Count | Should -Be 1

            # The checks that count administrators say what they could not see.
            $run = Invoke-PostureChecks -Evidence $r.Folder -Domain auth, identity -PassThru
            $by = @{}; foreach ($x in $run.results) { $by[$x.id] = $x }
            $by['AU-008'].status | Should -Be 'fail' -Because 'Admin Two has nothing registered, whatever the group holds'
            $by['AU-008'].reason | Should -Match 'the members of 1 group\(s\) that hold a role were not read \(Tier 0 Admins\)'
            $by['ID-003'].status | Should -Be 'fail' -Because 'Admin Two is synced'
            $by['ID-003'].reason | Should -Match 'Judged on the role holders that were read'
            $by['ID-001'].status | Should -Be 'pass' -Because 'the group holds Security Administrator, not Global Administrator: the count is whole'
            # The synthetic tenant answers the methods policy without its methods: that is no answer, not "every method off".
            $by['AU-001'].status | Should -Be 'notEvaluated'
            $by['AU-001'].reason | Should -Match 'lists no authentication methods'
        }
    }

    Context 'outbound mail from onmicrosoft.com (EM-044)' {
        It 'asks advanced hunting only of a tenant with Defender for Office 365 Plan 2' {
            $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'mdo-none') -Collector Entra, Defender -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue
            Join-Path $r.Folder 'def-07-onmicrosoft-outbound.json' | Should -Not -Exist -Because 'without Plan 2 the mailboxes are read instead, as Maester reads them'
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 0 -Exactly -Scope It -ParameterFilter { $Uri -like '*runHuntingQuery' -and [string]$Body -match 'EmailEvents' }
        }

        It 'counts the days in 14 on which a domain ending onmicrosoft.com sent 100 messages or more' {
            $env:TKP_SKU_MDO2 = '1'
            try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'mdo-p2') -Collector Entra, Defender -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_SKU_MDO2 -ErrorAction SilentlyContinue }
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 1 -Exactly -Scope It -ParameterFilter { $Uri -like '*runHuntingQuery' -and $Method -eq 'POST' -and [string](ConvertFrom-Json $Body).Query -match "^EmailEvents \| where Timestamp > ago\(14d\) \| where EmailDirection == 'Outbound' \| where SenderMailFromDomain endswith '\.onmicrosoft\.com'.*count_ >= 100" }
            $out = Get-Content -Raw (Join-Path $r.Folder 'def-07-onmicrosoft-outbound.json') | ConvertFrom-Json
            $out.Days | Should -Be 14
            $out.Threshold | Should -Be 100
            @($out.Rows).Count | Should -Be 1
            $out.Rows[0].SenderMailFromDomain | Should -Be 'contoso.onmicrosoft.com'
            $out.Rows[0].Count | Should -Be 140
        }
    }

    Context 'a Defender shard at the row cap' {
        It 'reads the shard again in sixteen parts and has the whole list' {
            # The count says five devices under a; one query for a returns two (the cap); a1 and a2 return three and two.
            $env:TKP_DEF_SPLIT = '1'
            try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'defsplit') -Collector Defender -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_DEF_SPLIT -ErrorAction SilentlyContinue }
            $summary = Get-Content -Raw (Join-Path $r.Folder 'def-01-devices-summary.json') | ConvertFrom-Json
            $summary.Truncated | Should -BeFalse -Because 'the sixteen parts returned every row the shard has'
            $summary.RowsExpected | Should -Be 5
            $summary.RowsRead | Should -Be 5
            $summary.Devices | Should -Be 5
            @(Import-Csv -LiteralPath (Join-Path $r.Folder 'def-01-devices.csv') | ForEach-Object { $_.DeviceId }) | Should -Be @('a11', 'a12', 'a13', 'a21', 'a22')
            (Get-Content -Raw (Join-Path $r.Folder 'def-02-av-state-summary.json') | ConvertFrom-Json).Truncated | Should -BeFalse
        }
    }

    Context 'collected again into the same folder' {
        BeforeAll {
            $env:TKP_TEST_PIM = 'ok'
            $script:Again = Join-Path $script:Root 'again'
            $script:Collect = { $script:GraphAsked.Clear(); Invoke-PostureCollection -Collector Entra, Intune -SkipCaSnapshot -OutputFolder $script:Again -PassThru -WarningAction SilentlyContinue 6>$null }
            $script:Long = '/users\?\$select|userRegistrationDetails|/groups\?\$select|/devices\?\$select|deviceManagement/managedDevices\?'
            $script:First = & $script:Collect
            $script:FirstAsked = @($script:GraphAsked)
            $script:Hashes = @{}; foreach ($n in '06-users', '05-auth-registration', '07-groups', '08-entra-devices', '09-intune-managed-devices', '05-per-user-mfa') { $script:Hashes[$n] = (Get-FileHash (Join-Path $script:Again "$n.json")).Hash }
            $script:Second = & $script:Collect
            $script:SecondAsked = @($script:GraphAsked)
        }

        It 'reads the long lists once: the second collection keeps them and asks only for the rest' {
            @($script:FirstAsked | Where-Object { $_ -match $script:Long }).Count | Should -BeGreaterOrEqual 5
            @($script:SecondAsked | Where-Object { $_ -match $script:Long }) | Should -BeNullOrEmpty -Because 'users, registration, groups and both device lists finished in this run'
            @($script:SecondAsked | Where-Object { $_ -match '/organization\?' }).Count | Should -Be 1 -Because 'the short steps run again; the MDM authority is read under the tenant id the collection was given, not looked up'
            foreach ($n in $script:Hashes.get_Keys()) { (Get-FileHash (Join-Path $script:Again "$n.json")).Hash | Should -Be $script:Hashes[$n] -Because "$n is the file the first collection wrote" }
            @($script:Second.Files | Where-Object { $_ -match '06-users\.json$' }).Count | Should -Be 1 -Because 'a kept list is still one of the files the collection reports'
        }

        It 'says in the journal which steps were kept, and still counts them as done' {
            $kept = @(Get-Content (Join-Path $script:Again 'journal.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.kind -eq 'step' -and $_.state -eq 'kept' } | ForEach-Object { $_.step })
            foreach ($step in 'Auth method registration', 'Users', 'Per-user MFA state', 'Groups', 'Entra devices', 'Intune managed devices') { $kept | Should -Contain $step }
            InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Again } {
                param($F)
                $state = Get-PostureJournalState -Folder $F
                $state.steps['Entra|Users'].state | Should -Be 'done'
                @(Get-PostureStaleEvidence -Folder $F) | Should -BeNullOrEmpty -Because 'a kept file is this run''s evidence'
            }
        }

        It 'returns the device count of a kept Intune list, and reads PIM for Groups from the kept group list' {
            InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Again } {
                param($F)
                $script:PostureJournalFolder = $F; $script:PostureCurrentCollector = 'Intune'
                try { $r = Invoke-PostureIntuneCollection -Folder $F -TenantId tenant-guid 6>$null 3>$null } finally { $script:PostureJournalFolder = $null; $script:PostureCurrentCollector = $null }
                $r.managedDevices | Should -Be @(Get-Content -Raw (Join-Path $F '09-intune-managed-devices.json') | ConvertFrom-Json).Count
                $r.managedDevices | Should -BeGreaterThan 0
            }
            (Get-Content -Raw (Join-Path $script:Again 'gov-04-pim-groups-summary.json') | ConvertFrom-Json).RoleAssignableGroups | Should -Be (Get-Content -Raw (Join-Path $script:Again '07-groups-summary.json') | ConvertFrom-Json).RoleAssignable
        }

        It 'reads the users and the registration again when the people who hold a role are not the same' {
            # Without PIM the role read falls back to plain assignments: fewer holders, so another key.
            $env:TKP_TEST_PIM = 'none'
            try { $null = & $script:Collect } finally { $env:TKP_TEST_PIM = 'ok' }
            $asked = @($script:GraphAsked)
            @($asked | Where-Object { $_ -match '/users\?\$select' }).Count | Should -BeGreaterOrEqual 1 -Because 'the admin files written with the user list depend on who holds a role'
            @($asked | Where-Object { $_ -match 'userRegistrationDetails' }).Count | Should -Be 1
            @($asked | Where-Object { $_ -match '/groups\?\$select|/devices\?\$select|deviceManagement/managedDevices\?' }) | Should -BeNullOrEmpty -Because 'the group and device lists do not depend on it'
        }
    }

    Context 'the user list stops part way' {
        BeforeAll {
            $env:TKP_TEST_PIM = 'ok'
            $script:Part = Join-Path $script:Root 'part'
            # Fifteen users, one to a page; signInActivity is refused, as in the rest of this file, so the read is the
            # one without it. The page in failAt answers that the sign-in has ended.
            $script:UsersPaged = @{ failAt = 0; asked = [System.Collections.Generic.List[string]]::new() }
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/v1\.0/users\?' } {
                $script:UsersPaged.asked.Add([string]$Uri)
                if ($Uri -match 'signInActivity') { throw 'Authorization_RequestDenied: Insufficient privileges' }
                $n = $(if ($Uri -match 'skiptoken=u(\d+)') { [int]$Matches[1] } else { 1 })
                if ($script:UsersPaged.failAt -eq $n) { throw 'InvalidAuthenticationToken: Lifetime validation failed, the token is expired.' }
                $page = @{ value = @(@{ id = "u$n"; userPrincipalName = $(if ($n -eq 1) { 'admin1@contoso.example' } else { "user$n@contoso.example" }); displayName = "User $n"; accountEnabled = $true; userType = $(if ($n % 4 -eq 0) { 'Guest' } else { 'Member' }); assignedLicenses = @(@{ skuId = 's1'; disabledPlans = @('p-intune') }); createdDateTime = '2025-01-01T00:00:00Z' }) }
                if ($n -lt 15) { $page['@odata.nextLink'] = "https://graph.microsoft.com/v1.0/users?`$top=999&`$skiptoken=u$($n + 1)" }
                $page
            }
            $script:CollectPart = { param([int] $FailAt) $script:UsersPaged.failAt = $FailAt; $script:UsersPaged.asked.Clear(); $script:GraphAsked.Clear(); Invoke-PostureCollection -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -OutputFolder $script:Part -PassThru -WarningAction SilentlyContinue 6>$null }
            $script:Stopped = & $script:CollectPart 12
            $script:StoppedFiles = @(Get-ChildItem $script:Part -Name)
            $script:Carried = & $script:CollectPart 0
            $script:CarriedAsked = @($script:UsersPaged.asked)
        }

        It 'fails the step with its cause and keeps what it read, with a cursor, where no reader takes it for the list' {
            @($script:Stopped.Errors) -join ' ' | Should -Match 'Users :: .*token is expired'
            $script:StoppedFiles | Should -Contain '06-users.json.part'
            $script:StoppedFiles | Should -Contain '06-users.csv.part'
            $script:StoppedFiles | Should -Contain 'cursor-06-users.json'
            $script:StoppedFiles | Should -Not -Contain '06-users.json'
            $script:StoppedFiles | Should -Not -Contain '06-users-summary.json' -Because 'a summary of the part that was read would be read as the tenant'
        }

        It 'carries on from the page after the cursor, with the request it was making, and has every user once' {
            $script:CarriedAsked[0] | Should -Match 'skiptoken=u11$' -Because 'ten pages were read and saved before it stopped'
            @($script:CarriedAsked | Where-Object { $_ -match 'signInActivity' }) | Should -BeNullOrEmpty -Because 'the request that was refused the first time is not tried again part way through'
            $script:CarriedAsked.Count | Should -Be 5
            $users = @(Get-Content -Raw (Join-Path $script:Part '06-users.json') | ConvertFrom-Json)
            @($users.Id) | Should -Be @(1..15 | ForEach-Object { "u$_" })
            @(Import-Csv (Join-Path $script:Part '06-users.csv')).Count | Should -Be 15
            @(Get-Content -Raw (Join-Path $script:Part '06-users-guests.json') | ConvertFrom-Json).Count | Should -Be 3
            Get-ChildItem $script:Part -Name | Should -Not -Contain 'cursor-06-users.json'
            @(Get-ChildItem $script:Part -Filter '*.part').Count | Should -Be 0
        }

        It 'counts the whole list in the summaries, not only the pages read after it carried on' {
            $s = Get-Content -Raw (Join-Path $script:Part '06-users-summary.json') | ConvertFrom-Json
            $s.Total | Should -Be 15
            $s.Guests | Should -Be 3
            $s.Members | Should -Be 12
            $lp = Get-Content -Raw (Join-Path $script:Part '06-users-license-plans.json') | ConvertFrom-Json
            $lp.LicensedEnabledUsers | Should -Be 15
            $lp.UsersByServicePlan.AAD_PREMIUM | Should -Be 15
            # The administrator was on the first page, read before the cursor: the row came back from it.
            $admins = @(Get-Content -Raw (Join-Path $script:Part '06-users-admins.json') | ConvertFrom-Json)
            @($admins.UserPrincipalName) | Should -Be @('admin1@contoso.example')
            $admins[0].CreatedDateTime | Should -Not -BeNullOrEmpty
        }

        It 'keeps the lists that finished the first time, and clears the failure' {
            @($script:GraphAsked | Where-Object { $_ -match 'userRegistrationDetails|/groups\?\$select|/devices\?\$select' }) | Should -BeNullOrEmpty
            $steps = @(Get-Content (Join-Path $script:Part 'journal.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.kind -eq 'list' })
            @($steps | Where-Object { $_.state -eq 'resumed' -and $_.list -eq '06-users' }).Count | Should -Be 1
            InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Part } { param($F) (Get-PostureJournalState -Folder $F).steps['Entra|Users'].state | Should -Be 'done' }
        }
    }

    Context 'the long lists a later step reads from the folder' {
        It 'fails the step, and writes no summary of zero, when the list was never collected' {
            InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root } {
                param($Root)
                $f = Join-Path $Root 'no-lists'; New-Item -ItemType Directory -Path $f | Out-Null
                Mock Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/v1\.0/(users|groups)\?\$select' } { throw 'Authorization_RequestDenied: Insufficient privileges' }
                $null = Invoke-PostureEntraCollection -Folder $f 6>$null 3>$null
                $errors = Get-Content (Join-Path $f 'errors.txt')
                $errors -join "`n" | Should -Match 'Per-user MFA state :: The user list \(06-users\) was not collected'
                $errors -join "`n" | Should -Match 'PIM for Groups :: The group list \(07-groups\) was not collected'
                Join-Path $f '05-per-user-mfa-summary.json' | Should -Not -Exist -Because 'no members read is not the same as no members with per-user MFA'
                Join-Path $f 'gov-04-pim-groups-summary.json' | Should -Not -Exist -Because 'no groups read is not the same as no role-assignable groups'
            }
        }
    }

    Context 'a tenant that federates a domain and syncs from Active Directory' {
        BeforeAll {
            # A signing certificate made here: only its public part goes into the answer, as Graph gives it.
            $rsa = [System.Security.Cryptography.RSA]::Create(2048)
            $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=sts.contoso.example', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $made = $request.CreateSelfSigned([datetimeoffset]::new(2026, 1, 1, 0, 0, 0, [timespan]::Zero), [datetimeoffset]::new(2026, 12, 15, 0, 0, 0, [timespan]::Zero))
            $script:FedCert = [System.Convert]::ToBase64String($made.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
            $script:FedThumbprint = $made.Thumbprint
            $made.Dispose(); $rsa.Dispose()
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/v1\.0/domains\?' } { $script:GraphAsked.Add([string]$Uri); @{ value = @(@{ id = 'contoso.example'; isDefault = $true; isVerified = $true; authenticationType = 'Federated' }, @{ id = 'broken.example'; isVerified = $true; authenticationType = 'Federated' }, @{ id = 'contoso.onmicrosoft.com'; isInitial = $true; isVerified = $true; authenticationType = 'Managed' }) } }
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/domains/[^/]+/federationConfiguration' } {
                $script:GraphAsked.Add([string]$Uri)
                if ($Uri -match 'broken\.example') { return @{ value = @(@{ id = 'f2'; displayName = 'Old STS'; issuerUri = 'http://old.example/trust'; signingCertificate = 'not a certificate' }) } }
                @{ value = @(@{ id = 'f1'; displayName = 'Contoso STS'; issuerUri = 'http://sts.contoso.example/adfs/services/trust'; signingCertificate = $script:FedCert; nextSigningCertificate = $null; federatedIdpMfaBehavior = 'acceptIfMfaDoneByFederatedIdp'; signingCertificateUpdateStatus = @{ certificateUpdateResult = 'Success'; lastRunDateTime = '2026-10-01T00:00:00Z' } }) }
            }
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/v1\.0/organization\?' } { $script:GraphAsked.Add([string]$Uri); @{ value = @(@{ id = 'tenant-guid'; displayName = 'Contoso'; onPremisesSyncEnabled = $true; verifiedDomains = @(@{ name = 'contoso.example'; isDefault = $true }) }) } }
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/security/identities/healthIssues' } { $script:GraphAsked.Add([string]$Uri); @{ value = @(@{ id = 'h1'; displayName = 'Sensor stopped communicating'; healthIssueType = 'sensor'; severity = 'high'; status = 'open'; createdDateTime = '2026-10-10T00:00:00Z'; sensorDNSNames = @('DC01.contoso.example', 'DC02.contoso.example'); domainNames = @('contoso.example') }) } }
            $script:GraphAsked.Clear()
            $script:Fed = Invoke-PostureCollection -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -OutputFolder (Join-Path $script:Root 'federated') -PassThru -WarningAction SilentlyContinue 6>$null
            $script:FedRead = { param($n) Get-Content -Raw -LiteralPath (Join-Path $script:Fed.Folder "$n.json") | ConvertFrom-Json }
        }

        It 'keeps when each federated domain''s signing certificate runs out, and its thumbprint, never the certificate' {
            $rows = @(& $script:FedRead '01-federation-settings')
            $rows.Count | Should -Be 2
            $ok = $rows | Where-Object Domain -eq 'contoso.example'
            ([datetime]$ok.SigningCertificateExpiry).ToUniversalTime().ToString('yyyy-MM-dd') | Should -Be '2026-12-15'
            $ok.SigningCertificateThumbprint | Should -Be $script:FedThumbprint
            $ok.SigningCertificateRead | Should -BeTrue
            $ok.FederatedIdpMfaBehavior | Should -Be 'acceptIfMfaDoneByFederatedIdp'
            $ok.LastCertificateUpdateResult | Should -Be 'Success'
            Get-Content -Raw (Join-Path $script:Fed.Folder '01-federation-settings.json') | Should -Not -Match ([regex]::Escape($script:FedCert.Substring(0, 40))) -Because 'the dates are the evidence; the certificate itself is not kept'
            @($script:GraphAsked | Where-Object { $_ -match 'federationConfiguration' }).Count | Should -Be 2 -Because 'one request for each federated domain, none for the managed one'
        }

        It 'says a certificate could not be read, with no date in its place' {
            $bad = @(& $script:FedRead '01-federation-settings') | Where-Object Domain -eq 'broken.example'
            $bad.SigningCertificateRead | Should -BeFalse
            $bad.SigningCertificateExpiry | Should -BeNullOrEmpty
        }

        It 'reads the open Defender for Identity health issues of a tenant that syncs' {
            $issues = @(& $script:FedRead '13-mdi-health-issues')
            $issues.Count | Should -Be 1
            $issues[0].Severity | Should -Be 'high'
            $issues[0].Sensors | Should -Be 'DC01.contoso.example;DC02.contoso.example'
        }
    }

    Context 'tenant guard' {
        It 'refuses a profile that belongs to another tenant before reading anything' {
            $p = Join-Path $script:Root 'other-tenant-profile.json'
            '{ "version": 1, "tenantId": "99999999-9999-9999-9999-999999999999" }' | Set-Content -LiteralPath $p
            { Invoke-PostureCollection -Collector Entra -SkipCaSnapshot -ProfilePath $p -OutputFolder (Join-Path $script:Root 'guard') } | Should -Throw '*belongs to tenant 99999999-9999-9999-9999-999999999999*'
            Join-Path $script:Root 'guard' 'collection.json' | Should -Not -Exist
        }

        It 'accepts the matching tenant' {
            $p = Join-Path $script:Root 'same-tenant-profile.json'
            '{ "version": 1, "tenantId": "tenant-guid" }' | Set-Content -LiteralPath $p
            { Invoke-PostureCollection -Collector Entra -SkipCaSnapshot -ProfilePath $p -OutputFolder (Join-Path $script:Root 'guard-ok') -WarningAction SilentlyContinue -ErrorAction SilentlyContinue } | Should -Not -Throw
        }
    }

    Context 'what a collection warns about when the run is several collections' {
        # The scheduled run collects in several calls into one folder. Its job output read "collect (Exchange)", then
        # eight warnings about Intune and Entra scopes and "7 step(s) failed": none of it was Exchange's.
        It 'warns about a missing scope only when a collector in this call reads with it' {
            # The test sign-in lacks the Intune scopes and some of Entra's (service health, risky users).
            $null = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'scopes-intune') -Collector Intune -SkipCaSnapshot -WarningVariable intune -WarningAction SilentlyContinue 6>$null
            $text = @($intune | ForEach-Object { [string]$_ }) -join "`n"
            $text | Should -Match 'Scope DeviceManagementRBAC\.Read\.All not granted'
            $text | Should -Not -Match 'Scope (ServiceHealth|ServiceMessage|IdentityRiskyUser|LifecycleWorkflows|BackupRestore-Configuration)\.' -Because 'the Entra and Azure collectors read with those, and this call runs neither'

            $null = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'scopes-entra') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -WarningVariable entra -WarningAction SilentlyContinue 6>$null
            $text = @($entra | ForEach-Object { [string]$_ }) -join "`n"
            $text | Should -Match 'Scope ServiceHealth\.Read\.All not granted'
            $text | Should -Match 'Scope IdentityRiskyUser\.Read\.All not granted'
            $text | Should -Not -Match 'Scope DeviceManagement' -Because 'this call does not run the Intune collector'
        }

        It 'hands a person who signed in through the TenantKeep app the link to approve it again, once' {
            # A tenant that approved an earlier list of permissions: each missing one is named, and the link that
            # adds them is given once. A session opened with Connect-MgGraph, or a scheduled run, gets no link.
            $null = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'scopes-nolink') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -WarningVariable plain -WarningAction SilentlyContinue 6>$null
            @($plain | Where-Object { [string]$_ -match 'adminconsent' }).Count | Should -Be 0 -Because 'this session is not the module''s own sign-in'
            InModuleScope TenantKeep.Posture { $script:PostureSession = @{ tenantId = 'tenant-guid'; account = 'admin@contoso.example'; tokens = @{} } }
            try {
                $null = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'scopes-link') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -WarningVariable own -WarningAction SilentlyContinue 6>$null
                $links = @($own | Where-Object { [string]$_ -match 'adminconsent' })
                $links.Count | Should -Be 1
                [string]$links[0] | Should -Match '^This tenant approved the TenantKeep app before those \d+ permissions were added\. A Global Administrator approves the app again here, and the next run reads the rest: https://login\.microsoftonline\.com/[^/]+/v2\.0/adminconsent\?client_id=e5b148e7-9689-40b2-9b09-9d0bef133049&scope='
            }
            finally { InModuleScope TenantKeep.Posture { $script:PostureSession = $null } }
        }

        It 'counts the steps that failed since this collection began, and says nothing when none did' {
            $env:TKP_TEST_PIM = 'broken'
            try {
                $folder = Join-Path $script:Root 'failed-since'
                $null = Invoke-PostureCollection -OutputFolder $folder -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -WarningVariable first -WarningAction SilentlyContinue 6>$null
                $said = @($first | ForEach-Object { [string]$_ } | Where-Object { $_ -match 'step\(s\) failed' })
                $said.Count | Should -Be 1
                $said[0] | Should -Match '^\d+ step\(s\) failed; see '
                $before = @(Get-Content -LiteralPath (Join-Path $folder 'errors.txt')).Count

                $null = Invoke-PostureCollection -OutputFolder $folder -Collector Intune -SkipCaSnapshot -WarningVariable second -WarningAction SilentlyContinue 6>$null
                @(Get-Content -LiteralPath (Join-Path $folder 'errors.txt')).Count | Should -Be $before -Because 'the Intune collection has no failure of its own here'
                @($second | ForEach-Object { [string]$_ } | Where-Object { $_ -match 'step\(s\) failed' }) | Should -BeNullOrEmpty -Because 'the failures in errors.txt are the earlier collection''s'

                $null = Invoke-PostureCollection -OutputFolder $folder -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -WarningVariable third -WarningAction SilentlyContinue 6>$null
                $after = @(Get-Content -LiteralPath (Join-Path $folder 'errors.txt')).Count
                $said = @($third | ForEach-Object { [string]$_ } | Where-Object { $_ -match 'step\(s\) failed' })
                $said.Count | Should -Be 1
                $said[0] | Should -Match "^$($after - $before) more step\(s\) failed since this collection began \($after in the run\); see "
            }
            finally { $env:TKP_TEST_PIM = 'ok' }
        }
    }

    Context 'the organisation''s logo for the report' {
        # The fixture's branding has a banner logo and no square logo or icon.
        It 'asks only for what the branding has, and keeps a picture with its kind' {
            Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphStream { , ([byte[]](0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4)) }
            $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'logos') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue 6>$null
            @($r.Errors | Where-Object { $_ -like 'Company branding logos*' }) | Should -BeNullOrEmpty
            $doc = Get-Content -Raw (Join-Path $r.Folder '01-company-branding-logos.json') | ConvertFrom-Json -AsHashtable
            @($doc.get_Keys()) | Should -Be @('BannerLogo')
            $doc['BannerLogo'].ContentType | Should -Be 'image/png'
            $doc['BannerLogo'].Bytes | Should -Be 12
            $doc['BannerLogo'].Base64 | Should -Be ([System.Convert]::ToBase64String([byte[]](0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4)))
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureGraphStream -Times 1 -Exactly -Scope It -ParameterFilter { $Uri -like 'organization/*/branding/localizations/default/bannerLogo' -and $ApiVersion -eq 'v1.0' }
        }

        It 'keeps nothing that does not begin as a picture does' {
            # What comes back is the tenant's to choose: markup with a script in it is not kept, whatever it is called.
            Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphStream { , ([System.Text.Encoding]::UTF8.GetBytes('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>')) }
            $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'logos-not-a-picture') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue 6>$null
            (Get-Content -Raw (Join-Path $r.Folder '01-company-branding-logos.json') | ConvertFrom-Json -AsHashtable).get_Count() | Should -Be 0
        }
    }

    Context 'scope check' {
        It 'refuses without the core scopes' {
            Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'a'; AuthType = 'Delegated'; Scopes = @('User.Read') } }
            { Invoke-PostureCollection -OutRoot $script:Root } | Should -Throw '*missing scope(s)*'
        }
    }
}

Describe 'Azure optional' {
    It 'skips the Azure collector when the profile says azure: none and no collector list was given' {
        $src = Get-Content -Raw (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Public' 'Invoke-PostureCollection.ps1')
        $src | Should -Match ([regex]::Escape("eq 'none' -and 'Azure' -in `$Collector"))
        $src | Should -Match ([regex]::Escape("ContainsKey('Collector')")) -Because 'a named collector list always wins'
        $rb = Get-Content -Raw (Join-Path $PSScriptRoot '..' 'deploy' 'schedules' 'posture-runbook.ps1')
        $rb | Should -Match "azure: none" -Because 'the runbook honours the same profile value'
    }
}
