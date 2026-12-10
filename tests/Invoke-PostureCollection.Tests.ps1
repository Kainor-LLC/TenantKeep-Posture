# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-collect-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $env:TKP_TEST_PIM = 'ok'

    Mock -ModuleName TenantKeep.Posture Get-MgContext {
        [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Group.Read.All', 'User.Read.All', 'AuditLog.Read.All', 'SharePointTenantSettings.Read.All', 'UserAuthenticationMethod.Read.All', 'RoleManagement.Read.Directory', 'IdentityRiskEvent.Read.All', 'ThreatHunting.Read.All', 'SecurityIncident.Read.All', 'SecurityAlert.Read.All', 'SecurityEvents.Read.All') }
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
            $env:TKP_SKU_WORKLOADID = 'AAD_WRKLDID_P2'
            try { $script:R = Invoke-PostureCollection -OutRoot $script:Root -PassThru -WarningAction SilentlyContinue -WarningVariable script:W }
            finally { Remove-Item Env:TKP_SKU_WORKLOADID -ErrorAction SilentlyContinue }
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
            $single = @(& $script:Read '09-intune-enrollment-restrictions' | Where-Object Type -eq 'deviceEnrollmentPlatformRestrictionConfiguration')[0]
            $single.iosPersonalBlocked | Should -BeTrue
            @($single.Targets) | Should -Be @('allUsers', 'group+filter') -Because 'whom it reaches, by kind'
            "$($single | ConvertTo-Json -Depth 5)" | Should -Not -Match 'FIXTURE-GROUP' -Because 'which group is not needed'
            (& $script:Read '09-intune-windows-hello').ReadAs | Should -Be 'deviceEnrollmentWindowsHelloForBusinessConfiguration'
            @($single.PSObject.Properties.Name | Where-Object { $_ -like '*Blocked' }) | Should -Be @('iosPlatformBlocked', 'iosPersonalBlocked') -Because 'a restriction for one platform says nothing about another'
            (& $script:Read '09-intune-mde-connector')[0].PartnerState | Should -Be 'enabled'
            (& $script:Read '09-intune-mde-connector')[0].DaysSinceLastHeartbeat | Should -BeOfType [long]
            (& $script:Read '09-apple-vpp-tokens')[0].DaysSinceLastSync | Should -BeOfType [long]
            @(& $script:Read '09-intune-compliance-policies' | Where-Object Type -eq 'androidDeviceOwnerCompliancePolicy')[0].AdvancedThreatProtectionRequiredSecurityLevel | Should -Be 'low'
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

        It 'saves a long text setting whole, as an App Control for Business policy''s XML is' {
            $row = @(@(& $script:Read '09-intune-policy-settings') | Where-Object { $_.SettingDefinitionId -like '*applicationcontrol_policies_{policyguid}_xml' })
            $row.Count | Should -Be 1
            $row[0].Value.Length | Should -Be $script:LongXmlValue.Length
            $row[0].Value | Should -BeExactly $script:LongXmlValue -Because 'EP-036 reads the mode from the whole XML'
            $row[0].Secret | Should -BeFalse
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
            $by['EP-037'].status | Should -Be 'pass' -Because $by['EP-037'].reason
            $by['EP-038'].status | Should -Be 'fail' -Because 'one high-severity mail alert is two days old and new'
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

        It 'writes the service principals in a group that holds a role to files of their own, in a step of its own' {
            $sp = @(& $script:Read '04-role-holders-service-principals')
            @($sp | ForEach-Object { "$($_.ServicePrincipalId)|$($_.DisplayName)|$($_.Role)|$($_.Held)|$($_.GroupName)" }) | Should -Be @('sp-deploy|Deploy Pipeline|Security Administrator|Group|Tier 0 Admins')
            @(& $script:Read '04-role-holders' | Where-Object { $_.UserId -eq 'sp-deploy' }).Count | Should -Be 0 -Because 'the people files stay people'
            $s = & $script:Read '04-role-holders-service-principals-summary'
            $s.GroupsHoldingRoles | Should -Be 1
            $s.GroupsRead | Should -Be 1
            @($s.ServicePrincipalGroupsNotRead).Count | Should -Be 0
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
            # The fixture's subscriptions are Business Premium, which carries no Entra ID P2: without a profile, the
            # checks that need it are not applicable (since 2026-12-01). A profile that lists the licences judges them.
            $bare = @{}; foreach ($r in (Invoke-PostureChecks -Evidence $script:R.Folder -Domain governance -PassThru).results) { $bare[$r.id] = $r }
            $bare['GV-002'].status | Should -Be 'notApplicable'
            $bare['GV-002'].reason | Should -Match '^Requires '
            $pf = Join-Path $TestDrive 'governance-profile.json'
            '{ "version": 1, "licenses": ["E5", "P1", "P2", "Governance"] }' | Set-Content -LiteralPath $pf
            $run = Invoke-PostureChecks -Evidence $script:R.Folder -Domain governance -ProfilePath $pf -OutputPath (Join-Path $TestDrive 'governance-out') -PassThru
            $by = @{}; foreach ($r in $run.results) { $by[$r.id] = $r }
            $by['GV-002'].status | Should -Be 'pass' -Because 'a recurring review targets role assignments'
            $by['GV-003'].status | Should -Be 'pass'
            $by['GV-004'].status | Should -Be 'pass'
            $by['GV-005'].status | Should -Be 'fail' -Because 'the joiner workflow is disabled'
            $by['GV-009'].status | Should -Be 'pass' -Because 'under the scale threshold'
            $by['GV-010'].status | Should -Be 'fail' -Because 'one listed enterprise app has no owner and the other has one'
            $by['GV-010'].affectedCount | Should -Be 2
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

        It 'reads whether each Mac profile with an administrator has a device, and the access settings of the app protection policies' {
            @(& $script:Read '09-apple-ade-profile-devices' | ForEach-Object { "$($_.TokenName) $($_.ProfileId) $($_.DisplayName) $($_.HasDevices)" }) | Should -Be @('Apple Business Manager ep1 Macs True', 'Apple Business Manager ep2 Lab Macs False') -Because 'only profiles that create an administrator are asked about'
            $access = @(& $script:Read '09-intune-app-protection-access')
            @($access | ForEach-Object { "$($_.Platform) $($_.DisplayName) $($_.IsAssigned) $($_.PinRequired) $($_.OrganizationalCredentialsRequired) $($_.PeriodOnlineBeforeAccessCheck)" }) | Should -Be @('ios iOS MAM True True False PT30M', 'android Android MAM draft False True False PT12H')
            $access[0].AppActionIfUnableToAuthenticateUser | Should -Be 'block'
            $access[1].PSObject.Properties.Name | Should -Not -Contain 'AppActionIfUnableToAuthenticateUser' -Because 'a setting Graph did not send is left out'
            $text = (Get-ChildItem -LiteralPath $script:R.Folder -Recurse -File | Where-Object { $_.Name -match '^09-(apple-ade-profile-devices|intune-app-protection-access)' } | ForEach-Object { Get-Content -Raw -LiteralPath $_.FullName }) -join "`n"
            foreach ($private in 'FIXTURE-SERIAL', 'FIXTURE-BROWSER', 'fixture-admin') { $text | Should -Not -Match $private }
            @($script:GraphAsked | Where-Object { [uri]::UnescapeDataString($_) -match "/beta/deviceManagement/depOnboardingSettings/dep1/importedAppleDeviceIdentities\?\`$top=1&\`$filter=discoverySource eq 'deviceEnrollmentProgram' and requestedEnrollmentProfileId eq 'ep[12]'" }).Count | Should -Be 2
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
            $approval = @(& $script:Read '09-intune-approval-policies')[0]
            $approval.PolicyType | Should -Be 'deviceWipe'
            $approval.ApproverGroupCount | Should -Be 1 -Because 'the approver groups come from a read of each policy, which the list can leave out'
            $text = (Get-ChildItem -LiteralPath $script:R.Folder -Recurse -File | Where-Object { $_.Name -match '^09-intune-(approval-policies|config-profiles-settings-catalog)' } | ForEach-Object { Get-Content -Raw -LiteralPath $_.FullName }) -join "`n"
            foreach ($group in 'FIXTURE-GROUP', 'g-approvers') { $text | Should -Not -Match $group }
            @($script:GraphAsked | Where-Object { $_ -match '/beta/deviceManagement/(roleAssignments|roleScopeTags|operationApprovalPolicies)' }).Count | Should -BeGreaterOrEqual 3
        }

        It 'writes whom each settings catalog policy reaches, and of an unassigned one the two settings judged and nothing else' {
            $catalog = @(& $script:Read '09-intune-config-profiles-settings-catalog')
            @($catalog | Where-Object Id -eq 'sc1')[0].Targets | Should -Be @('group', 'groupExcluded')
            @($catalog | Where-Object Id -eq 'sc2')[0].Targets | Should -Be @('allDevices+filter')
            @($catalog | Where-Object Id -eq 'sc2')[0].Assignments | Should -Be 1 -Because 'a filter narrows whom an assignment reaches and does not take it away, as Maester 3.0.0 counts it'
            @($catalog | Where-Object Id -eq 'sc3')[0].Targets | Should -Be @('group', 'unknown') -Because 'a target that does not say its kind is unknown'
            @($catalog | Where-Object Id -eq 'sc3')[0].Assignments | Should -Be 1 -Because 'the assignment with no target is not counted, and the group settles that sc3 reaches somebody'
            $draft = @($catalog | Where-Object Id -eq 'sc4')[0]
            $draft.PSObject.Properties.Name | Should -Contain 'Targets'
            @($draft.Targets).Count | Should -Be 0
            $rows = @(& $script:Read '09-intune-unassigned-policy-settings')
            @($rows | ForEach-Object { "$($_.PolicyId) $($_.SettingDefinitionId) $($_.Secret)" }) | Should -Be @('sc4 device_vendor_msft_defender_configuration_disablelocaladminmerge False', 'sc4 device_vendor_msft_defender_configuration_devicecontrol_policygroups_{groupid}_secret True', 'sc4 device_vendor_msft_policy_config_storage_removablediskdenywriteaccess False')
            $rows[0].Value | Should -Be 'device_vendor_msft_defender_configuration_disablelocaladminmerge_1'
            @($rows | Select-Object -Skip 1 | Where-Object { $null -ne $_.Value }) | Should -BeNullOrEmpty -Because 'of an unassigned policy only Disable Local Admin Merge keeps its value'
            Get-Content -Raw (Join-Path $script:R.Folder '09-intune-unassigned-policy-settings.csv') | Should -Not -Match 'FIXTURE-DRAFT'
            $text = (Get-ChildItem -LiteralPath $script:R.Folder -Recurse -File | Where-Object { $_.Name -match '^09-intune-(unassigned-policy-settings|policy-settings|branding)' } | ForEach-Object { Get-Content -Raw -LiteralPath $_.FullName }) -join "`n"
            foreach ($private in 'FIXTURE-DRAFT-SECRET', 'FIXTURE-DRAFT-SCRIPT', 'FIXTURE-DRAFT-PLAIN', 'FIXTURE-PHONE') { $text | Should -Not -Match $private -Because "$private must not reach evidence" }
            $access = @(& $script:Read '09-intune-app-protection-device-conditions')
            @($access[0].PSObject.Properties.Name) | Should -Not -Contain 'PinRequired'
            "$($access[0].DeviceComplianceRequired) $($access[0].AppActionIfDeviceComplianceRequired)" | Should -Be 'True wipe'
            $access[1].RequiredAndroidSafetyNetDeviceAttestationType | Should -Be 'none'
            $access[1].PSObject.Properties.Name | Should -Not -Contain 'AppActionIfAndroidSafetyNetDeviceAttestationFailed' -Because 'a setting Graph did not send is left out'
            @($script:GraphAsked | Where-Object { $_ -match 'iosManagedAppProtections' -and $_ -match 'SafetyNet' }) | Should -BeNullOrEmpty -Because 'iOS has no such property, and asking for it is refused'
            $brand = @(& $script:Read '09-intune-branding')
            "$($brand[0].HasSupportPhone) $($brand[0].HasSupportEmail)" | Should -Be 'True False'
            $brand[1].PSObject.Properties.Name | Should -Not -Contain 'HasSupportPhone'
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
            @($script:GraphAsked | Where-Object { $_ -match 'federationConfiguration|security/identities/|krbtgt' }) | Should -BeNullOrEmpty
            Join-Path $script:R.Folder '01-krbtgt-azuread-synced.json' | Should -Not -Exist
            Join-Path $script:R.Folder '13-mdi-health-issues.json' | Should -Not -Exist
            Join-Path $script:R.Folder '13-mdi-sensors.json' | Should -Not -Exist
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
            (& $script:Read 'def-04-vulnerabilities-summary').DevicesAssessed | Should -Be 3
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
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 35 -Exactly -Scope Context -ParameterFilter { $Uri -like '*runHuntingQuery' -and $Method -eq 'POST' -and ([string]$Body -match 'DeviceInfo|DeviceTvmInfoGathering') } -Because 'two device tables, each one count by shard and then sixteen shards, and one count of the devices by kind'
        }

        It 'records the verified domains with their authentication type' {
            @(& $script:Read '01-domains')[0].AuthenticationType | Should -Be 'Managed'
            @(& $script:Read '01-domains')[0].IsRoot | Should -BeTrue
            @(@(& $script:Read '01-domains')[0].SupportedServices) | Should -Be @('Email')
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
            $id003.reason | Should -Not -Match 'whose rows say whether they are synced|rows? do(es)? not say' -Because $id003.reason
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
            $sec.ActivationAuthContext | Should -Be 'c1' -Because 'the role asks for an authentication context in place of plain MFA'
            $ga.ActivationAuthContext | Should -Be '' -Because 'a rule that is off asks for nothing'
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
            "$($ga.ActivationNoticeToRequestor)/$($ga.ActivationNoticeOtherRecipients)" | Should -Be 'False/1'
            "$($ga.ActivationNoticeToApprovers)/$($ga.ActivationApproverOtherRecipients)" | Should -Be '/0' -Because 'the rule does not say whether the default recipients get it'
            $ga.EligibleNoticeToAssignee | Should -BeNullOrEmpty -Because 'a rule Graph did not return is unknown'
            $ga.ApproverCount | Should -Be 2 -Because 'the approvers named in the approval''s stages, counted'
            $sec.ApproverCount | Should -BeNullOrEmpty -Because 'the approval rule did not come back'
            Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder '04-pim-role-policies.json') | Should -Not -Match 'soc@'
        }

        It 'reads the tenant app management policy' {
            (& $script:Read '02-app-management-policy').id | Should -Be 'defaultAppManagementPolicy'
        }

        It 'reads the device registration policy on v1.0, where Microsoft documents it, whole as Graph sends it' {
            $p = & $script:Read '02-device-registration-policy'
            $p.multiFactorAuthConfiguration | Should -Be 'notRequired'
            $p.azureADJoin.allowedToJoin.'@odata.type' | Should -Be '#microsoft.graph.allDeviceRegistrationMembership'
            $p.azureADJoin.localAdmins.enableGlobalAdmins | Should -BeTrue
            $p.azureADJoin.localAdmins.registeringUsers.'@odata.type' | Should -Be '#microsoft.graph.allDeviceRegistrationMembership'
            @($script:GraphAsked | Where-Object { $_ -match '/v1\.0/policies/deviceRegistrationPolicy$' }).Count | Should -Be 1
            @($script:GraphAsked | Where-Object { $_ -match '/beta/policies/deviceRegistrationPolicy' }).Count | Should -Be 0
        }

        It 'reads the guest sign-up and automatic enrolment settings, each at the version Microsoft documents' {
            (& $script:Read '02-authentication-flows-policy').selfServiceSignUp.isEnabled | Should -BeFalse
            $mdm = @(& $script:Read '02-mdm-policies')
            "$($mdm[0].DisplayName) $($mdm[0].AppliesTo)" | Should -Be 'Microsoft Intune selected'
            $mdm[1].PSObject.Properties['AppliesTo'] | Should -BeNullOrEmpty -Because 'a scope Graph did not send is not a scope of nobody'
        }

        It 'reads the pre-authentication of each Application Proxy application by itself, and nothing else of its settings' {
            $proxy = @(& $script:Read '10-app-proxy')
            @($proxy | ForEach-Object { $_.DisplayName }) | Should -Be @('Expenses', 'Old portal', 'Wiki')
            @($proxy[0, 1] | ForEach-Object { $_.ExternalAuthenticationType }) | Should -Be @('aadPreAuthentication', 'passthru')
            $proxy[2].PSObject.Properties['ExternalAuthenticationType'] | Should -BeNullOrEmpty -Because 'an application sent without settings does not say'
            Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder '10-app-proxy.json') | Should -Not -Match 'corp\.contoso'
        }

        It 'reads the access package policies without the people they name' {
            $rows = @(& $script:Read 'gov-02-assignment-policies'); $by = @{}; foreach ($x in $rows) { $by[$x.Id] = $x }
            "$($by['ap1'].AccessPackageName) $($by['ap1'].AllowedTargetScope) $($by['ap1'].RequestsAllowed) $($by['ap1'].ExpirationType)" | Should -Be 'Vendor access allExternalUsers True noExpiration'
            foreach ($column in 'ReviewEnabled', 'ReviewRecurrence') { $by['ap1'].PSObject.Properties.Name | Should -Contain $column; $by['ap1'].$column | Should -BeNullOrEmpty -Because 'Microsoft sent no reviews (null), which the row keeps' }
            $by['ap2'].RequestsAllowed | Should -BeFalse
            $by['ap2'].PSObject.Properties.Name | Should -Contain 'ExpirationType'
            "$($by['ap3'].ReviewEnabled) $($by['ap3'].ReviewRecurrence)" | Should -Be 'True absoluteMonthly'
            "$($by['ap1'].AddRequestsAllowed) $($by['ap1'].AddApprovalRequired) $($by['ap1'].Automatic)" | Should -Be 'True True True'
            "$($by['ap2'].AddRequestsAllowed) $($by['ap2'].AddApprovalRequired) $($by['ap2'].Automatic)" | Should -Be 'False False False' -Because 'null approval settings are no approval, and Microsoft sends no automatic settings for a policy people ask through'
            foreach ($column in 'AddRequestsAllowed', 'AddApprovalRequired', 'RequestsAllowed', 'ExpirationType', 'ReviewEnabled', 'ReviewRecurrence') { $by['ap4'].PSObject.Properties[$column] | Should -BeNullOrEmpty -Because "a part Microsoft did not send is left out ($column)" }
            Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder 'gov-02-assignment-policies.json') | Should -Not -Match 'secret-user'
        }

        It 'counts the sponsors of each guest, never who they are, and leaves the count out when Graph sent none' {
            $rows = @(& $script:Read '06-guest-sponsors')
            @($rows | ForEach-Object { $_.Id }) | Should -Be @('g1', 'g2', 'g3')
            @($rows[0, 1] | ForEach-Object { $_.SponsorCount }) | Should -Be @(1, 0)
            $rows[2].PSObject.Properties['SponsorCount'] | Should -BeNullOrEmpty -Because 'a guest sent without sponsors does not say'
            Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder '06-guest-sponsors.json') | Should -Not -Match 'secret-sponsor'
        }

        It 'reads the applications Entra ID Protection flags' {
            $rows = @(& $script:Read '11-risky-workload-identities')
            "$($rows[0].DisplayName) $($rows[0].IsEnabled) $($rows[0].RiskLevel) $($rows[0].RiskState)" | Should -Be 'Old App True medium atRisk'
            foreach ($column in 'IsEnabled', 'RiskState', 'RiskLastUpdatedDateTime') { $rows[1].PSObject.Properties[$column] | Should -BeNullOrEmpty }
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
            $s.MfaRegisteredPct | Should -Be 66.6 -Because 'two of three is rounded down, so that a share never reads higher than it is'
            $s.MfaRegistered | Should -Be 2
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
            $s.EntraManagedFromAd | Should -Be 1 -Because 'a member with an AD identifier and no sync left AD for Entra; the count was kept and never written'
            $s.DisabledWithLicenses | Should -Be 1
            $s.PendingGuestInvites | Should -Be 1
            $s.SignInActivityAvailable | Should -BeFalse
            $ds = @(& $script:Read '02-directory-settings')[0]
            $ds.Values.BannedPasswordCount | Should -Be 3
            (& $script:Read '02-auth-system-preferred').State | Should -Be 'enabled' -Because 'the beta policy is read whole, without the $select Graph refused'
            (& $script:Read '02-auth-system-preferred').ReportSuspiciousActivityState | Should -Be 'enabled' -Because 'AU-010 reads Report suspicious activity from the same answer'
            (& $script:Read '02-auth-system-preferred').ReportSuspiciousActivityTarget | Should -Be 'all_users'
            $targets = @((& $script:Read '02-auth-system-preferred').MethodTargets)
            $targets.Count | Should -Be 4 -Because 'AU-017 reads each include target of each method in the beta policy, as Maester''s MT.1067 does'
            @($targets[0..2] | ForEach-Object { "$($_.Method)/$($_.Id)" }) | Should -Be @('Fido2/all_users', 'Fido2/6f1c3a52-0000-4000-8000-000000000001', 'QRCodePin/6f1c3a52-0000-4000-8000-000000000002')
            @($targets[2].PSObject.Properties.Name) | Should -Not -Contain 'TargetType' -Because 'a field Graph did not send is left out, not written empty'
            $targets[3].Method | Should -Be 'QRCodePin'
            @($targets[3].PSObject.Properties.Name) | Should -Not -Contain 'Id' -Because 'a target Graph sent without an id must not read as one that names no group'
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
            @(& $script:Read '07-groups-memberof' | ForEach-Object { "$($_.Id)=$($_.DynamicMembershipPriority)" }) | Should -Be @('grp2=High')
            @($g | ForEach-Object { $_.Source }) | Should -Be @('Cloud', 'Cloud', 'Cloud', 'ActiveDirectory', 'EntraFromAD') -Because 'sync on is AD; sync empty with an AD identifier is a group whose source of authority moved to Entra'
            ($g | Where-Object DisplayName -eq 'Synced Staff').Licensed | Should -BeTrue
            $apps = & $script:Read '10-app-registrations'
            $apps[0].Secrets | Should -Be 2
            $apps[0].ExpiredCredentials | Should -Be 1
            ([datetime]$apps[0].EarliestExpiry).ToUniversalTime().ToString('yyyy-MM-dd') | Should -Be '2024-01-01'
            ([datetime]$apps[0].NextExpiry).ToUniversalTime().ToString('yyyy-MM-dd') | Should -Be '2030-01-01' -Because 'the next end still ahead, past the secret that lapsed'
            ([datetime]$apps[0].LatestExpiry).ToUniversalTime().ToString('yyyy-MM-dd') | Should -Be '2030-01-01'
            # Every credential by the day it ends, counted from the same pages, for the report's calendar.
            $appTally = & $script:Read '10-app-registrations-summary'
            "$($appTally.Applications) $($appTally.Expired)" | Should -Be "$(@($apps).Count) 1"
            $appTally.CredentialsNotRead | Should -Be 0
            $appTally.Later | Should -BeGreaterOrEqual 1 -Because 'the one that ends in 2030 is beyond the days the calendar shows'
            @($appTally.DueByDay.PSObject.Properties | ForEach-Object { $_.Name }) | Should -Not -Contain '2030-01-01'
            $appTally.Credentials | Should -Be ([int](@($apps | ForEach-Object { $_.Secrets + $_.Certs }) | Measure-Object -Sum).Sum)
            $appTally.Undated + $appTally.Expired + $appTally.Later + [int](@($appTally.DueByDay.PSObject.Properties | ForEach-Object { $_.Value }) | Measure-Object -Sum).Sum | Should -Be $appTally.Credentials -Because 'each is counted once'
            $apps[0].PropertyLockEnabled | Should -BeFalse -Because 'a lock sent as null is none'
            $apps[1].PropertyLockEnabled | Should -BeTrue
            $apps[2].PSObject.Properties['PropertyLockEnabled'] | Should -BeNullOrEmpty -Because 'a lock Graph did not send is not known'
            $apps[0].PSObject.Properties['OwnerCount'] | Should -BeNullOrEmpty -Because 'the owners are read in a step of their own, so a refusal leaves the registrations read'
            # The owners in a read of their own, by plain $expand=owners at exactly this address (the nested $select form
            # is one Microsoft documents as unsupported).
            @($script:GraphAsked | Where-Object { [uri]::UnescapeDataString($_) -match '/applications\?.*expand=owners' } | ForEach-Object { [uri]::UnescapeDataString($_) } | Sort-Object -Unique) | Should -Be @('https://graph.microsoft.com/v1.0/applications?$select=id,appId,displayName&$expand=owners&$top=999')
            $owners = @(& $script:Read '10-app-registration-owners')
            $owners.Count | Should -Be 4
            $by = @{}; foreach ($o in $owners) { $by[$o.AppId] = $o }
            "$($by['app-1'].OwnerCount) $($by['app-1'].UserOwnerCount) $($by['app-1'].OwnersCapped)" | Should -Be '2 1 False' -Because 'a service principal owner is counted, and only a user owner is a user (ID-070, ID-071)'
            $by['app-1'].OwnerUpns | Should -Be 'admin1@contoso.example'
            $by['app-1'].OwnerIds | Should -Be 'u1;sp7' -Because 'every owner by id, to find the guests among them (ID-076)'
            "$($by['app-1'].OwnerIdsComplete) $($by['app-3'].OwnerIdsComplete)" | Should -Be 'True False' -Because 'of 20 owners there may be more'
            $spRow = @(& $script:Read '10-service-principals')[0]
            "$($spRow.OwnerIds)|$($spRow.OwnerIdsComplete)" | Should -Be '|True'
            foreach ($column in 'OwnerCount', 'UserOwnerCount', 'OwnerUpns', 'OwnersCapped', 'OwnerIds', 'OwnerIdsComplete') { $by['app-2'].PSObject.Properties[$column] | Should -BeNullOrEmpty -Because "a registration Graph sent without owners has not had them read ($column)" }
            "$($by['app-3'].OwnerCount) $($by['app-3'].OwnersCapped)" | Should -Be '20 True' -Because 'Graph sends at most 20 owners in an expanded list, so there may be more'
            $by['app-4'].UserOwnerCount | Should -Be 2
            @(([string]$by['app-4'].OwnerUpns).Split(';') | Where-Object { $_ }).Count | Should -Be 1 -Because 'a user owner sent without a sign-in name is counted as a user, with no name to look up'
            $sps = & $script:Read '10-service-principals'
            $sps[0].HomeTenantApp | Should -BeTrue
            ([datetime]$sps[0].SamlCertExpiry).ToUniversalTime().ToString('yyyy-MM-dd') | Should -Be '2027-05-05'
            # A certificate an application signs in with is marked Verify too: one with no signing key beside it is a
            # credential on the service principal. A SAML application's token signing set is not.
            "$($sps[0].Secrets) $($sps[0].Certs) $($sps[0].SigningCredentials)" | Should -Be '0 1 0'
            $saml = @($sps | Where-Object { $_.DisplayName -eq 'Payroll SAML' })[0]
            "$($saml.Secrets) $($saml.Certs) $($saml.SigningCredentials)" | Should -Be '0 0 4' -Because 'the Sign key, its Verify key and the password of the key belong to the token signing certificate, and nobody signs in with the key tokens are encrypted for'
            $provisioning = @(& $script:Read '10-app-provisioning')
            "$($provisioning.Count) $($provisioning[0].Id) $($provisioning[0].Jobs) $($provisioning[0].UnscopedJobs)" | Should -Be '1 sp2 2 1' -Because 'only the application with single sign-on and no assignment is asked about'
            Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder '10-app-provisioning.json') | Should -Not -Match 'MAPPING-NOT-SAVED|templateId|job\.1'
            $registered = @{}; foreach ($x in @(& $script:Read '10-app-registrations')) { $registered[[string]$x.AppId] = $x }
            "$($registered['app-2'].WildcardRedirects) $($registered['app-2'].HttpRedirects) $($registered['app-2'].ShortenerRedirects)" | Should -Be '1 1 1' -Because 'the App Service address is none of them'
            $registered['app-1'].PSObject.Properties['WildcardRedirects'] | Should -BeNullOrEmpty -Because 'Graph sent no redirect addresses for it'
            Get-Content -Raw -LiteralPath (Join-Path $script:R.Folder '10-app-registrations.json') | Should -Not -Match 'portal\.azurewebsites|bit\.ly'
            $samlTally = & $script:Read '10-service-principals-summary'
            "$($samlTally.ServicePrincipals) $($samlTally.SamlCertificates)" | Should -Be "$(@($sps).Count) 1" -Because 'the three parts of a signing certificate are one, and a credential marked Verify is none'
            $samlTally.SamlUndated + $samlTally.SamlExpired + $samlTally.SamlLater + [int](@($samlTally.SamlDueByDay.PSObject.Properties | ForEach-Object { $_.Value }) | Measure-Object -Sum).Sum | Should -Be 1
            (& $script:Read '10-graph-app-permissions')[0].Permission | Should -Be 'Directory.Read.All'
            $other = @(& $script:Read '10-exchange-sharepoint-app-permissions')
            "$($other.Count) $($other[0].Resource) $($other[0].Permission)" | Should -Be '1 Office 365 Exchange Online full_access_as_app' -Because 'a default access assignment grants nothing, and a tenant without SharePoint has nothing to read'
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
            $r.results.Count | Should -Be 90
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
            $d['DEV-002'].status | Should -Be 'fail' -Because 'stale devices exist, and an Intune cleanup rule removes nothing from Entra'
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
        It 'asks a direct call for the tenant id' {
            InModuleScope TenantKeep.Posture {
                @((Get-Command Invoke-PostureIntuneCollection).Parameters['TenantId'].Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] })[0].Mandatory | Should -BeTrue
            }
        }

        It 'does not guess the organisation: the step writes nothing, sends no organisation request and says why' {
            $folder = Join-Path $script:Root 'mdm-no-tenant'
            New-Item -ItemType Directory -Path $folder | Out-Null
            $script:GraphAsked.Clear()
            InModuleScope TenantKeep.Posture -Parameters @{ F = $folder } {
                param($F)
                $script:PostureJournalFolder = $F; $script:PostureCurrentCollector = 'Intune'
                try { $null = Invoke-PostureIntuneCollection -Folder $F -TenantId '' 6>$null 3>$null } finally { $script:PostureJournalFolder = $null; $script:PostureCurrentCollector = $null }
            }
            Join-Path $folder '09-intune-mdm-authority.json' | Should -Not -Exist -Because 'DEV-039 then has no answer, never one read from another organisation'
            @($script:GraphAsked | Where-Object { $_ -match '/organization' }) | Should -BeNullOrEmpty
            @(Get-Content -LiteralPath (Join-Path $folder 'errors.txt') | Where-Object { $_ -match 'MDM authority' -and $_ -match 'no tenant id' }).Count | Should -Be 1 -Because 'the step says why it has no answer'
            Join-Path $folder '09-android-enterprise.json' | Should -Exist -Because 'the other steps run as before'
        }
    }

    Context 'the provisioning of an application refused' {
        It 'fails its step, keeps what was read, and GV-018 never passes on the rest (<Mode>)' -ForEach @(@{ Mode = 'denied'; Jobs = $null }, @{ Mode = 'noSchema'; Jobs = 2 }) {
            $env:TKP_TEST_PROVISIONING = $Mode
            try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root "provisioning-$Mode") -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue 6>$null }
            finally { Remove-Item Env:TKP_TEST_PROVISIONING -ErrorAction SilentlyContinue }
            @(Get-Content -LiteralPath (Join-Path $r.Folder 'errors.txt') | Where-Object { $_ -match '^Application provisioning :: ' }).Count | Should -Be 1
            $row = @(Get-Content -Raw (Join-Path $r.Folder '10-app-provisioning.json') | ConvertFrom-Json)[0]
            $row.PSObject.Properties['UnscopedJobs'] | Should -BeNullOrEmpty
            $(if ($row.PSObject.Properties['Jobs']) { $row.Jobs }) | Should -Be $Jobs
            @((Invoke-PostureChecks -Evidence $r.Folder -Domain governance -PassThru).results | Where-Object id -eq 'GV-018')[0].status | Should -Be 'notEvaluated'
        }
    }

    Context 'an Application Proxy application refused' {
        It 'fails its step, keeps what was read, and ID-077 does not pass on the rest' {
            $env:TKP_TEST_APPPROXY = 'denied'
            try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'proxy-denied') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue 6>$null }
            finally { Remove-Item Env:TKP_TEST_APPPROXY -ErrorAction SilentlyContinue }
            @(Get-Content -LiteralPath (Join-Path $r.Folder 'errors.txt') | Where-Object { $_ -match '^Application Proxy applications :: .*1 of 3' }).Count | Should -Be 1
            $rows = @(Get-Content -Raw (Join-Path $r.Folder '10-app-proxy.json') | ConvertFrom-Json)
            $rows.Count | Should -Be 3
            $rows[1].PSObject.Properties['ExternalAuthenticationType'] | Should -BeNullOrEmpty
            @((Invoke-PostureChecks -Evidence $r.Folder -Domain identity -PassThru).results | Where-Object id -eq 'ID-077')[0].status | Should -Be 'notEvaluated'
        }
    }

    Context 'a list read answered with an error body and status 200' {
        It 'fails its step with the address and writes no list for ID-015 to read' {
            # Graph sent an object without 'value' where the list of risky users belongs. Read as no rows, it closed
            # 11-risky-users as a complete, empty list, and ID-015 passed on "no risky user".
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/identityProtection/riskyUsers' } { @{ error = @{ code = 'InternalServerError'; message = 'Something went wrong.' } } }
            $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'risky-error-body') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue 6>$null
            @(Get-Content -LiteralPath (Join-Path $r.Folder 'errors.txt') | Where-Object { $_ -match "^Risky users :: .*identityProtection/riskyUsers.*no 'value'" }).Count | Should -Be 1
            Join-Path $r.Folder '11-risky-users.csv' | Should -Not -Exist
            Join-Path $r.Folder '11-risky-users.json' | Should -Not -Exist
            # With the file not written, the engine leaves ID-015 not evaluated, naming it, in a tenant it applies to
            # (this made-up tenant holds no Entra ID P2, so here it does not apply). Never a pass on an empty list.
            @((Invoke-PostureChecks -Evidence $r.Folder -Domain identity -PassThru).results | Where-Object id -eq 'ID-015')[0].status | Should -Not -Be 'pass'
        }
    }

    Context 'a user list with the last successful sign-in' {
        BeforeAll {
            $script:GuestRun = {
                param([string] $Name)
                Invoke-PostureCollection -OutputFolder (Join-Path $script:Root $Name) -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue 6>$null
            }
        }

        BeforeEach {
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/v1\.0/users\?\$(select|top)' } {
                $ago = { param([int] $Days) [datetime]::UtcNow.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ') }
                $guest = { param([string] $Id, $Activity, [int] $Made = 400) $g = @{ id = $Id; userPrincipalName = "$Id#EXT#@contoso.example"; accountEnabled = $true; userType = 'Guest'; createdDateTime = (& $ago $Made) }; if ($Activity) { $g.signInActivity = $Activity }; $g }
                $member = { param([string] $Id, $Activity, [int] $Made = 400, [bool] $On = $true) $m = @{ id = $Id; userPrincipalName = "$Id@contoso.example"; accountEnabled = $On; userType = 'Member'; createdDateTime = (& $ago $Made) }; if ($Activity) { $m.signInActivity = $Activity }; $m }
                @{ value = @(
                        (& $guest 'good' @{ lastSignInDateTime = (& $ago 2); lastSuccessfulSignInDateTime = (& $ago 3) })
                        (& $guest 'oldSuccess' @{ lastSignInDateTime = (& $ago 2); lastSuccessfulSignInDateTime = '2025-01-01T00:00:00Z' })
                        (& $guest 'null' @{ lastSignInDateTime = (& $ago 2); lastSuccessfulSignInDateTime = $null })
                        (& $guest 'empty' @{ lastSignInDateTime = (& $ago 2); lastSuccessfulSignInDateTime = '' })
                        (& $guest 'absent' @{ lastSignInDateTime = (& $ago 2) })
                        (& $guest 'absentNew' @{ lastSignInDateTime = (& $ago 2) } 10)
                        (& $guest 'never' $null)
                        (& $guest 'neverNew' $null 10)
                        # Members, for GV-001: in use, in use by its apps alone, unused, never signed in, too new to tell, and off;
                        # then those somebody tries to sign in to: none succeeded lately, none ever, and none yet on a new account.
                        (& $member 'm-used' @{ lastSignInDateTime = (& $ago 2); lastSuccessfulSignInDateTime = (& $ago 3) })
                        (& $member 'm-apps' @{ lastSignInDateTime = (& $ago 300); lastNonInteractiveSignInDateTime = (& $ago 2); lastSuccessfulSignInDateTime = (& $ago 2) })
                        (& $member 'm-old' @{ lastSignInDateTime = (& $ago 300); lastNonInteractiveSignInDateTime = (& $ago 200) })
                        (& $member 'm-never' $null)
                        (& $member 'm-new' $null 10)
                        (& $member 'm-off' $null 400 $false)
                        (& $member 'm-failed' @{ lastSignInDateTime = (& $ago 2); lastNonInteractiveSignInDateTime = (& $ago 2); lastSuccessfulSignInDateTime = (& $ago 300) })
                        (& $member 'm-sprayed' @{ lastSignInDateTime = (& $ago 2) })
                        (& $member 'm-newFailed' @{ lastSignInDateTime = (& $ago 2) } 10))
                }
            }
        }

        It 'keeps the success, and writes none as null whether Graph sent null, empty or nothing' {
            $r = & $script:GuestRun 'last-success'
            foreach ($list in '06-users', '06-users-guests') {
                $by = @{}; foreach ($x in @(Get-Content -Raw (Join-Path $r.Folder "$list.json") | ConvertFrom-Json)) { $by[$x.Id] = $x }
                ([datetime]$by['oldSuccess'].LastSuccessfulSignIn).ToUniversalTime().ToString('yyyy-MM-dd') | Should -Be '2025-01-01'
                foreach ($id in 'null', 'empty', 'absent', 'absentNew', 'never') {
                    $by[$id].PSObject.Properties.Name | Should -Contain 'LastSuccessfulSignIn' -Because "$id in $list"
                    $by[$id].LastSuccessfulSignIn | Should -Be $null -Because "$id in $list"
                }
            }
        }

        It 'counts the enabled members nobody has used since the window began, for GV-001' {
            $r = & $script:GuestRun 'unused-members'
            $sum = Get-Content -Raw (Join-Path $r.Folder '06-users-summary.json') | ConvertFrom-Json
            "$($sum.EnabledMembers) $($sum.EnabledMembersUnused) $($sum.EnabledMembersUndated)" | Should -Be '8 4 0' -Because 'm-old and m-never are unused, and so are m-failed and m-sprayed, whose attempts do not succeed; m-apps is in use, m-new and m-newFailed are too new to tell, and m-off is not enabled'
        }

        It 'takes an attempt for use where no success is on record for anyone, as the list cannot tell them apart' {
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/v1\.0/users\?\$(select|top)' } {
                $ago = { param([int] $Days) [datetime]::UtcNow.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ') }
                @{ value = @(
                        @{ id = 'm1'; userPrincipalName = 'm1@contoso.example'; accountEnabled = $true; userType = 'Member'; createdDateTime = (& $ago 400); signInActivity = @{ lastSignInDateTime = (& $ago 2) } }
                        @{ id = 'm2'; userPrincipalName = 'm2@contoso.example'; accountEnabled = $true; userType = 'Member'; createdDateTime = (& $ago 400); signInActivity = @{ lastSignInDateTime = (& $ago 300) } })
                }
            }
            $sum = Get-Content -Raw (Join-Path (& $script:GuestRun 'unused-no-success').Folder '06-users-summary.json') | ConvertFrom-Json
            "$($sum.EnabledMembers) $($sum.EnabledMembersUnused) $($sum.EnabledMembersUndated)" | Should -Be '2 1 0'
        }

        It 'cannot tell a member with attempts alone that does not say when it was made' {
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/v1\.0/users\?\$(select|top)' } {
                $ago = { param([int] $Days) [datetime]::UtcNow.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ') }
                @{ value = @(
                        @{ id = 'm1'; userPrincipalName = 'm1@contoso.example'; accountEnabled = $true; userType = 'Member'; createdDateTime = (& $ago 400); signInActivity = @{ lastSuccessfulSignInDateTime = (& $ago 2) } }
                        @{ id = 'm2'; userPrincipalName = 'm2@contoso.example'; accountEnabled = $true; userType = 'Member'; signInActivity = @{ lastSignInDateTime = (& $ago 2) } })
                }
            }
            $sum = Get-Content -Raw (Join-Path (& $script:GuestRun 'unused-undated').Folder '06-users-summary.json') | ConvertFrom-Json
            "$($sum.EnabledMembers) $($sum.EnabledMembersUnused) $($sum.EnabledMembersUndated)" | Should -Be '2 0 1'
        }

        It 'counts the inactive guests in the summary as ID-012 does' {
            $r = & $script:GuestRun 'last-success-count'
            $pf = Join-Path $script:Root 'last-success-count-profile.json'
            '{ "version": 1, "licenses": ["P1"] }' | Set-Content -LiteralPath $pf
            $check = @((Invoke-PostureChecks -Evidence $r.Folder -Domain identity -ProfilePath $pf -PassThru).results | Where-Object id -eq 'ID-012')[0]
            $check.status | Should -Be 'fail' -Because $check.reason
            @($check.affected.name | ForEach-Object { ([string]$_).Split('#')[0] } | Sort-Object) | Should -Be @('absent', 'empty', 'never', 'null', 'oldSuccess')
            (Get-Content -Raw (Join-Path $r.Folder '06-users-summary.json') | ConvertFrom-Json).InactiveGuests | Should -Be 5
        }

        It 'reads a list an earlier version finished again, since it lacks the column' {
            $folder = (& $script:GuestRun 'last-success-old').Folder
            $journal = Join-Path $folder 'journal.jsonl'
            $null = & $script:GuestRun 'last-success-old'
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 1 -Exactly -Scope It -ParameterFilter { $Uri -match '/v1\.0/users\?\$(select|top)' } -Because 'the second collection keeps the list'
            $lines = @(Get-Content -LiteralPath $journal)
            @($lines | Where-Object { $_ -match ', last success' }).Count | Should -BeGreaterThan 0
            Set-Content -LiteralPath $journal -Value @($lines | ForEach-Object { $_.Replace(', last success', '') })
            $null = & $script:GuestRun 'last-success-old'
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 2 -Exactly -Scope It -ParameterFilter { $Uri -match '/v1\.0/users\?\$(select|top)' } -Because 'the list under the older key has no last success'
        }
    }

    Context 'the device registration policy refused' {
        It 'fails its own step only, and the other tenant policies are still read' {
            $env:TKP_TEST_DEVREG = 'denied'
            try {
                $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'devreg-denied') -Collector Entra -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null
                Join-Path $r.Folder '02-device-registration-policy.json' | Should -Not -Exist
                @(Get-Content -LiteralPath (Join-Path $r.Folder 'errors.txt') | Where-Object { $_ -match '^Device registration policy' }).Count | Should -Be 1
                foreach ($f in '02-authorization-policy', '02-app-management-policy', '02-cross-tenant-access-defaults') { Join-Path $r.Folder "$f.json" | Should -Exist -Because 'a refusal of the device registration policy fails that step alone' }
            }
            finally { Remove-Item Env:TKP_TEST_DEVREG -ErrorAction SilentlyContinue }
        }
    }

    Context 'the beta authentication methods policy without its methods' {
        It 'saves no method targets when the methods are <_>, so AU-017 does not pass on them' -ForEach @('null', 'empty') {
            $env:TKP_TEST_AUTHMETHODS = $_
            try {
                $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root "authmethods-$_") -Collector Entra -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null
                $saved = Get-Content -Raw -LiteralPath (Join-Path $r.Folder '02-auth-system-preferred.json') | ConvertFrom-Json
                $saved.State | Should -Be 'enabled' -Because 'the rest of the answer is still saved'
                @($saved.PSObject.Properties.Name) | Should -Not -Contain 'MethodTargets' -Because 'a policy with no methods does not say that no method names a group'
                $au017 = @((Invoke-PostureChecks -Evidence $r.Folder -Domain auth -PassThru).results | Where-Object { $_.id -eq 'AU-017' })[0]
                $au017.status | Should -Be 'notEvaluated' -Because $au017.reason
            }
            finally { Remove-Item Env:TKP_TEST_AUTHMETHODS -ErrorAction SilentlyContinue }
        }
    }

    Context 'a method in the beta authentication methods policy without its targets' {
        BeforeAll {
            $script:CollectTargets = {
                param([string] $Case)
                $env:TKP_TEST_AUTHMETHODS = $Case
                try {
                    $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root "authmethods-$Case") -Collector Entra -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null
                    @{
                        Rows   = @((Get-Content -Raw -LiteralPath (Join-Path $r.Folder '02-auth-system-preferred.json') | ConvertFrom-Json).MethodTargets)
                        Result = @((Invoke-PostureChecks -Evidence $r.Folder -Domain auth -PassThru).results | Where-Object { $_.id -eq 'AU-017' })[0]
                    }
                }
                finally { Remove-Item Env:TKP_TEST_AUTHMETHODS -ErrorAction SilentlyContinue }
            }
        }

        It 'saves the method alone when its targets are <_>, and AU-017 has no answer' -ForEach @('no-targets', 'null-targets') {
            $got = & $script:CollectTargets $_
            $got.Result.status | Should -Be 'notEvaluated' -Because 'a method whose targets were not sent could name a deleted group'
            $got.Result.reason | Should -Match 'A method in the authentication methods policy, or one of its targets, does not say which group it names'
            $got.Rows.Count | Should -Be 2
            "$($got.Rows[0].Method)/$($got.Rows[0].Id)" | Should -Be 'Fido2/all_users'
            $got.Rows[1].Method | Should -Be 'QRCodePin'
            @($got.Rows[1].PSObject.Properties.Name) | Should -Be @('Method') -Because 'no target was sent, so there is no id and no type to write'
        }

        It 'saves the method alone for a null in its list of targets, and AU-017 has no answer' {
            $got = & $script:CollectTargets 'null-in-targets'
            $got.Result.status | Should -Be 'notEvaluated' -Because 'a target that is null could be a deleted group'
            $got.Result.reason | Should -Match 'A method in the authentication methods policy, or one of its targets, does not say which group it names'
            $got.Rows.Count | Should -Be 2
            $got.Rows[1].Method | Should -Be 'QRCodePin'
            @($got.Rows[1].PSObject.Properties.Name) | Should -Be @('Method') -Because 'a null target says neither an id nor a type'
        }

        It 'saves a row that says nothing for a null beside the real methods, and AU-017 has no answer' {
            $got = & $script:CollectTargets 'null-in-methods'
            $got.Result.status | Should -Be 'notEvaluated' -Because 'a method that is null could name a deleted group'
            $got.Result.reason | Should -Match 'A method in the authentication methods policy, or one of its targets, does not say which group it names'
            $got.Rows.Count | Should -Be 2
            "$($got.Rows[0].Method)/$($got.Rows[0].Id)" | Should -Be 'Fido2/all_users'
            @($got.Rows[1].PSObject.Properties).Count | Should -Be 0 -Because 'a null method says neither its name nor its targets'
        }

        It 'saves no row for a method that names nobody, and AU-017 passes on the rest' {
            $got = & $script:CollectTargets 'empty-targets'
            @($got.Rows | ForEach-Object { "$($_.Method)/$($_.Id)" }) | Should -Be @('Fido2/all_users') -Because 'an empty list is an answer: the method names no group'
            $got.Result.status | Should -Be 'pass' -Because $got.Result.reason
        }
    }

    Context 'The settings catalog policy list' {
        It 'asks Graph for every platform name, newer ones included, rather than unknownFutureValue' {
            $script:PolicyListHeaders = $null
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/deviceManagement/configurationPolicies\?' } { $script:GraphAsked.Add([string]$Uri); $script:PolicyListHeaders = $Headers; & $script:GraphRoute $Uri $PesterBoundParameters['Body'] }
            $null = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'platform-names') -Collector Intune -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null
            $script:PolicyListHeaders | Should -Not -BeNullOrEmpty -Because 'the list of settings catalog policies was read with headers'
            $script:PolicyListHeaders['Prefer'] | Should -Be 'include-unknown-enum-members'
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

    Context 'an unassigned policy, an approval policy or the attestation properties refused' {
        It 'writes what was read, fails the step, and leaves the checks with no answer' {
            $env:TKP_TEST_DRAFT = 'refused'; $env:TKP_TEST_APPROVAL = 'refused'; $env:TKP_TEST_CONDITIONS = 'refused'
            try {
                $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'reach-refused') -Collector Intune -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null
                @(Get-Content -Raw (Join-Path $r.Folder '09-intune-unassigned-policy-settings.json') | ConvertFrom-Json).Count | Should -Be 0
                @(Get-Content -Raw (Join-Path $r.Folder '09-intune-approval-policies.json') | ConvertFrom-Json)[0].PSObject.Properties.Name | Should -Not -Contain 'ApproverGroupCount' -Because 'a policy that could not be read is not one with no approver'
                @(Get-Content -Raw (Join-Path $r.Folder '09-intune-app-protection-access.json') | ConvertFrom-Json).Count | Should -Be 2 -Because 'what EP-039 and EP-040 read is asked for apart'
                Join-Path $r.Folder '09-intune-app-protection-device-conditions.json' | Should -Not -Exist
                $said = Get-Content -LiteralPath (Join-Path $r.Folder 'errors.txt')
                foreach ($step in 'Unassigned settings catalog policies', 'Multi-admin approval', 'App protection device conditions') { @($said | Where-Object { $_ -match $step }).Count | Should -Be 1 -Because $step }
                $pf = Join-Path $script:Root 'reach-refused-profile.json'
                @{ version = 1; identityModel = 'cloud-only'; platforms = @('windows', 'iOS'); licenses = @('Intune', 'P1') } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $pf
                $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $r.Folder -Domain devices, endpoint -ProfilePath $pf -PassThru).results) { $by[$x.id] = $x }
                foreach ($id in 'DEV-025', 'EP-048', 'EP-049', 'EP-051') { $by[$id].status | Should -Be 'notEvaluated' -Because "$id ($($by[$id].reason))" }
                foreach ($id in 'EP-039', 'EP-040') { $by[$id].status | Should -Be 'pass' -Because "$id ($($by[$id].reason))" }
            }
            finally { Remove-Item Env:TKP_TEST_DRAFT, Env:TKP_TEST_APPROVAL, Env:TKP_TEST_CONDITIONS -ErrorAction SilentlyContinue }
        }
    }

    Context 'a policy whose assignments exclude a group, or do not say whom they reach' {
        BeforeAll {
            # Collects Intune with the policies TKP_TEST_EXCLUDED names, and judges the devices and endpoint checks on it.
            $script:CollectExcluded = {
                param([string] $Kind)
                $env:TKP_TEST_EXCLUDED = $Kind
                try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root "excluded-$Kind") -Collector Intune -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null }
                finally { Remove-Item Env:TKP_TEST_EXCLUDED -ErrorAction SilentlyContinue }
                $pf = Join-Path $script:Root "excluded-$Kind-profile.json"
                @{ version = 1; identityModel = 'cloud-only'; platforms = @('windows', 'macOS', 'iOS'); byod = 'mam'; licenses = @('Intune', 'P1', 'MDE2') } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $pf
                $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $r.Folder -Domain devices, endpoint -ProfilePath $pf -PassThru).results) { $by[$x.id] = $x }
                $folder = $r.Folder
                $read = { param([string] $Name) @(Get-Content -Raw -LiteralPath (Join-Path $folder "$Name.json") | ConvertFrom-Json) }.GetNewClosure()
                @{ Folder = $r.Folder; By = $by; Read = $read }
            }
            $script:OnlyExcluded = & $script:CollectExcluded 'only'
            $script:AlsoIncluded = & $script:CollectExcluded 'mixed'
        }

        It 'counts no assignment for it, keeps the exclusion in Targets, and saves none of its settings' {
            $got = $script:OnlyExcluded
            $mac = @((& $got.Read '09-intune-compliance-policies') | Where-Object Id -EQ 'cp4')[0]
            $mac.Assignments | Should -Be 0 -Because 'an assignment that excludes a group reaches nobody'
            @($mac.Targets) | Should -Be @('groupExcluded') -Because 'the exclusion stays in the file for a later reader'
            @((& $got.Read '09-intune-config-profiles-settings-catalog') | Where-Object Id -EQ 'sc5')[0].Assignments | Should -Be 0
            @((& $got.Read '09-intune-compliance-policy-settings') | Where-Object { $_.PolicyId -in 'cp2', 'cp4' }).Count | Should -Be 0 -Because 'the settings of a policy that reaches nobody are not those of an assigned policy'
            @((& $got.Read '09-intune-policy-settings') | Where-Object PolicyId -EQ 'sc5').Count | Should -Be 0
        }

        It 'does not pass EP-016, EP-018 or DEV-027 on it' {
            $by = $script:OnlyExcluded.By
            foreach ($id in 'EP-016', 'EP-018', 'DEV-027') { $by[$id].status | Should -Be 'fail' -Because "$id ($($by[$id].reason))" }
            @($by['DEV-027'].affected | ForEach-Object { $_.name }) | Should -Contain 'macOS' -Because 'the only macOS compliance policy reaches nobody'
        }

        It 'counts it as assigned when it also names a group it includes' {
            $got = $script:AlsoIncluded
            $mac = @((& $got.Read '09-intune-compliance-policies') | Where-Object Id -EQ 'cp4')[0]
            $mac.Assignments | Should -Be 1 -Because 'one assignment includes a group and the other excludes one'
            @($mac.Targets) | Should -Be @('group', 'groupExcluded')
            foreach ($id in 'EP-016', 'EP-018') { $got.By[$id].status | Should -Be 'pass' -Because "$id ($($got.By[$id].reason))" }
            @($got.By['DEV-027'].affected | ForEach-Object { $_.name }) | Should -Not -Contain 'macOS'
        }

        # Maester 3.0.0 counts an assignment as reaching somebody when its target has a kind that does not start with
        # exclusion (Get-MtMacOSCompliancePolicy, Get-MtMobileCompliancePolicy, Get-MtMacOSGatekeeperEnforcement, which
        # also drops one with no id), so a target with no kind, or an assignment with no id, counts as nobody there.
        # Here it is not known whom it reaches, which leaves the policy's assignment with no answer unless another
        # assignment settles it.
        It 'leaves out the count of a policy whose only assignment <What>, and the checks on it have no answer' -ForEach @(
            @{ What = 'has a target that does not say its kind'; Kind = 'untyped'; Ids = @('EP-016', 'EP-018', 'DEV-027', 'DEV-050'); Targets = @('unknown') }
            @{ What = 'has no target'; Kind = 'no-target'; Ids = @('EP-016', 'EP-018', 'DEV-027', 'DEV-050'); Targets = @('unknown') }
            @{ What = 'that could reach somebody has no id, beside an excluded group'; Kind = 'no-id'; Ids = @('EP-016', 'EP-018', 'DEV-027', 'DEV-050'); Targets = @('groupExcluded', 'unknown') }
        ) {
            $got = & $script:CollectExcluded $Kind
            foreach ($policy in @((& $got.Read '09-intune-compliance-policies') | Where-Object Id -In 'cp2', 'cp4')) {
                $policy.PSObject.Properties.Name | Should -Not -Contain 'Assignments' -Because "whom $($policy.Id) reaches is not known, which is neither assigned nor unassigned"
                @($policy.Targets) | Should -Be $Targets
            }
            foreach ($id in $Ids) { $got.By[$id].status | Should -Be 'notEvaluated' -Because "$id ($($got.By[$id].reason))" }
            $got.By['EP-018'].reason | Should -Match 'does not say whom it is assigned to in 09-intune-compliance-policies\.json' -Because 'collecting again does not help; the policy''s assignments do'
        }

        It 'counts a policy as assigned when <What>, as Maester 3.0.0 does' -ForEach @(
            @{ What = 'a group it includes stands beside a target that does not say its kind'; Kind = 'untyped-mixed'; Targets = @('group', 'unknown') }
            @{ What = 'its only target is of a kind the collector does not know'; Kind = 'unknown'; Targets = @('unknown') }
        ) {
            $got = & $script:CollectExcluded $Kind
            $mac = @((& $got.Read '09-intune-compliance-policies') | Where-Object Id -EQ 'cp4')[0]
            $mac.Assignments | Should -Be 1
            @($mac.Targets) | Should -Be $Targets
            foreach ($id in 'EP-016', 'EP-018') { $got.By[$id].status | Should -Be 'pass' -Because "$id ($($got.By[$id].reason))" }
        }

        It 'counts no assignment for an exclusion whose kind is written without the leading #, as Maester 3.0.0 matches it' {
            $got = & $script:CollectExcluded 'bare-exclusion'
            $mac = @((& $got.Read '09-intune-compliance-policies') | Where-Object Id -EQ 'cp4')[0]
            $mac.Assignments | Should -Be 0
            @($mac.Targets) | Should -Be @('groupExcluded') -Because 'Targets reads the exclusion the way the count does'
            foreach ($id in 'EP-016', 'EP-018', 'DEV-027') { $got.By[$id].status | Should -Be 'fail' -Because "$id ($($got.By[$id].reason))" }
        }

        # A Configuration Manager collection: Maester 3.0.0's helpers count it as reaching somebody, Microsoft's Zero
        # Trust test 41051 does not. The file keeps Maester's count and the kind; a check that gives credit for an
        # assigned settings catalog policy reads the kind and gives it none.
        It 'keeps the count and the kind of a policy assigned only to a Configuration Manager collection, and EP-016 gives it no credit' {
            $got = & $script:CollectExcluded 'cm-only'
            $sc = @((& $got.Read '09-intune-config-profiles-settings-catalog') | Where-Object Id -EQ 'sc5')[0]
            $sc.Assignments | Should -Be 1 -Because 'Maester 3.0.0 counts the collection'
            @($sc.Targets) | Should -Be @('configurationManagerCollection')
            @((& $got.Read '09-intune-policy-settings') | Where-Object PolicyId -EQ 'sc5').Count | Should -BeGreaterThan 0 -Because 'its settings are saved with the assigned ones, for the checks that count a setting that turns something off'
            $got.By['EP-016'].status | Should -Be 'fail' -Because "Gatekeeper and the firewall are set only in a policy for a Configuration Manager collection ($($got.By['EP-016'].reason))"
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

    Context 'whether a group is protected, and the priority of a group with a memberOf rule' {
        BeforeAll {
            $script:GroupReads = {
                param([string] $Name)
                $f = Join-Path $script:Root $Name; New-Item -ItemType Directory -Path $f | Out-Null
                '[{ "id": "p1", "displayName": "MFA", "state": "enabled", "conditions": { "users": { "includeUsers": ["All"], "excludeGroups": ["g1", "grp3"] } } }]' | Set-Content -LiteralPath (Join-Path $f 'policies.json')
                Invoke-PostureCollection -OutputFolder $f -Collector Entra, Intune -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue
            }
            $script:RowsOf = { param($Run, [string] $Name) $p = Join-Path $Run.Folder "$Name.json"; if (Test-Path -LiteralPath $p) { @(Get-Content -Raw -LiteralPath $p | ConvertFrom-Json | ForEach-Object { $_ }) } else { @() } }
            $script:GroupSteps = 'Groups with a memberOf rule', 'Conditional Access groups', 'Intune role groups'
        }

        It 'reads all three lists' {
            $r = & $script:GroupReads 'groups-read'
            @(& $script:RowsOf $r '07-groups-memberof' | ForEach-Object { "$($_.Id)=$($_.DynamicMembershipPriority)" }) | Should -Be @('grp2=High')
            @(& $script:RowsOf $r '07-ca-groups' | ForEach-Object { "$($_.Id)=$($_.IsManagementRestricted)" }) | Should -Be @('g1=True', 'grp3=False')
            @(& $script:RowsOf $r '09-intune-role-groups' | ForEach-Object { "$($_.Id)=$($_.IsManagementRestricted)" }) | Should -Be @('g1=True', 'g2=False', 'g3=False')
            foreach ($step in $script:GroupSteps) { @($r.Errors | Where-Object { $_ -like "$step ::*" }) | Should -BeNullOrEmpty }
        }

        It 'fails each step and invents no answer when the reads are refused' {
            $env:TKP_TEST_GROUPREAD = 'refused'
            try { $r = & $script:GroupReads 'groups-refused' }
            finally { Remove-Item Env:TKP_TEST_GROUPREAD -ErrorAction SilentlyContinue }
            foreach ($step in $script:GroupSteps) { @($r.Errors | Where-Object { $_ -like "$step ::*Insufficient privileges*" }).Count | Should -Be 1 -Because $step }
            foreach ($row in @(& $script:RowsOf $r '07-groups-memberof')) { $row.PSObject.Properties['DynamicMembershipPriority'] | Should -BeNullOrEmpty }
            foreach ($name in '07-ca-groups', '09-intune-role-groups') { @(& $script:RowsOf $r $name) | Should -BeNullOrEmpty -Because $name }
            $run = Invoke-PostureChecks -Evidence $r.Folder -Domain governance, devices -OutputPath (Join-Path $r.Folder 'out') -PassThru
            foreach ($id in 'GV-014', 'DEV-047') { @($run.results | Where-Object { $_.id -eq $id })[0].status | Should -Be 'notEvaluated' -Because $id }
        }
    }

    Context 'the service principals in a group that holds a role cannot be read' {
        It 'logs the refusal against its own step, names the group, and leaves the people and the Role holders step alone' {
            $env:TKP_TEST_ROLEGROUP = 'spdenied'
            try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'rolegroup-sp') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_TEST_ROLEGROUP -ErrorAction SilentlyContinue }
            @($r.Errors | Where-Object { $_ -like 'Role group service principals ::*service principals among the members of 1 group that holds a role could not be read*' }).Count | Should -Be 1
            @($r.Errors | Where-Object { $_ -like 'Role holders ::*' }).Count | Should -Be 0 -Because 'the people were read'
            $s = Get-Content -Raw (Join-Path $r.Folder '04-role-holders-service-principals-summary.json') | ConvertFrom-Json
            @($s.ServicePrincipalGroupsNotRead) | Should -Be @('Tier 0 Admins')
            @((Get-Content -Raw (Join-Path $r.Folder '04-role-holders-summary.json') | ConvertFrom-Json).GroupsNotRead).Count | Should -Be 0
            @(Get-Content -Raw (Join-Path $r.Folder '04-role-holders.json') | ConvertFrom-Json).Count | Should -Be 6 -Because 'every person who holds a role is still written'
            $steps = @(Get-Content (Join-Path $r.Folder 'journal.jsonl') | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.kind -eq 'step' })
            @($steps | Where-Object { $_.step -eq 'Role group service principals' } | ForEach-Object { $_.state }) | Should -Contain 'failed'
            @($steps | Where-Object { $_.step -eq 'Role holders' } | ForEach-Object { $_.state }) | Should -Not -Contain 'failed'
            $partial = InModuleScope TenantKeep.Posture -Parameters @{ F = $r.Folder } { param($F) @(Get-PosturePartialEvidence -Folder $F | ForEach-Object { [string]$_.name }) }
            $partial | Should -Contain '04-role-holders-service-principals'
            $partial | Should -Not -Contain '04-role-holders' -Because 'only the new step''s files are read in part'
        }
    }

    Context 'service principals sent without their owners' {
        It 'leaves the owner count out of the row, rather than writing none' {
            $env:TKP_TEST_OWNERS = 'missing'
            try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'noowners') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_TEST_OWNERS -ErrorAction SilentlyContinue }
            $sps = @(Get-Content -Raw (Join-Path $r.Folder '10-service-principals.json') | ConvertFrom-Json)
            $sps.Count | Should -BeGreaterThan 0
            foreach ($sp in $sps) { $sp.PSObject.Properties['OwnerCount'] | Should -BeNullOrEmpty -Because "$($sp.DisplayName) came without owners, so how many it has is not known" }
        }
    }

    Context 'applications sent without their credentials' {
        It 'leaves out what Graph did not send, counts those applications, and answers no check from them' {
            $env:TKP_TEST_CREDENTIALS = 'missing'
            try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'credentials-missing') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_TEST_CREDENTIALS -ErrorAction SilentlyContinue }
            $read = { param($n) Get-Content -Raw (Join-Path $r.Folder "$n.json") | ConvertFrom-Json }
            $has = { param($Row, [string[]] $Names) @($Names | Where-Object { $Row.PSObject.Properties[$_] }) -join ' ' }
            $columns = 'Secrets', 'Certs', 'EarliestExpiry', 'NextExpiry', 'LatestExpiry', 'ExpiredCredentials', 'LongestCertDays'
            $apps = @(& $read '10-app-registrations')
            & $has $apps[0] $columns | Should -Be ($columns -join ' ')
            & $has $apps[1] $columns | Should -Be '' -Because 'neither list was sent, so nothing about its credentials is known'
            & $has $apps[2] $columns | Should -Be 'Secrets' -Because 'its certificates were not sent, and an expiry could be one of theirs'
            $apps[2].Secrets | Should -Be 0
            $tally = & $read '10-app-registrations-summary'
            "$($tally.Applications) $($tally.CredentialsNotRead) $($tally.Credentials)" | Should -Be '3 2 2'
            $columns = 'Secrets', 'Certs', 'SigningCredentials', 'HasExpiredCreds', 'SamlCertExpiry'
            $sps = @(& $read '10-service-principals')
            & $has $sps[0] $columns | Should -Be 'SamlCertExpiry' -Because 'its keys were sent and its secrets were not'
            & $has $sps[1] $columns | Should -Be ''
            (& $read '10-service-principals-summary').CredentialsNotRead | Should -Be 2
            @(Import-Csv -LiteralPath (Join-Path $r.Folder '10-app-registrations.csv'))[1].Secrets | Should -Be '' -Because 'an empty cell, never a zero'
            $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $r.Folder -Domain identity, operations -PassThru).results) { $by[$x.id] = $x }
            foreach ($id in 'ID-043', 'ID-044', 'ID-045', 'ID-046') { $by[$id].status | Should -Not -BeIn 'pass', 'fail' -Because $id }
        }
    }

    Context 'the licence for risky workload identities' {
        It '<What>' -ForEach @(
            @{ What = 'is asked for nothing where no subscription holds Workload ID'; Plan = ''; Asked = 0 }
            @{ What = 'reads with the first plan of it'; Plan = 'AAD_WRKLDID_P1'; Asked = 1 }
            @{ What = 'reads where a service plan has no name'; Plan = ' '; Asked = 1 }
        ) {
            $script:GraphAsked.Clear()
            if ($Plan) { $env:TKP_SKU_WORKLOADID = $Plan }
            try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root "workload-$([guid]::NewGuid().ToString('n').Substring(0, 8))") -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_SKU_WORKLOADID -ErrorAction SilentlyContinue }
            @($script:GraphAsked | Where-Object { $_ -match 'riskyServicePrincipals' }).Count | Should -Be $Asked
            Test-Path -LiteralPath (Join-Path $r.Folder '11-risky-workload-identities.json') | Should -Be ($Asked -eq 1)
            @($r.Errors | Where-Object { $_ -match 'workload' }).Count | Should -Be 0 -Because 'a tenant without the licence has nothing that failed'
        }

        It 'is not attempted where the subscriptions could not be read, and says why' {
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match 'subscribedSkus$' } { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
            $script:GraphAsked.Clear()
            $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'workload-no-skus') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue
            @($script:GraphAsked | Where-Object { $_ -match 'riskyServicePrincipals' }).Count | Should -Be 0
            $state = InModuleScope TenantKeep.Posture -Parameters @{ F = $r.Folder } { param($F) (Get-PostureJournalState -Folder $F).steps['Entra|Risky workload identities'] }
            "$($state.state) $($state.cause)" | Should -Be 'skipped dependency'
            $state.message | Should -Be 'Not attempted: the subscriptions were not read.'
        }

        It 'a feature is held, not held, or not known: <What>' -ForEach @(
            @{ What = 'held'; Sku = @(@{ capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_WRKLDID_P2' }) }); Held = $true }
            @{ What = 'held in a grace period'; Sku = @(@{ capabilityStatus = 'Warning'; servicePlans = @(@{ servicePlanName = 'AAD_WRKLDID_P1' }) }); Held = $true }
            @{ What = 'held beside a subscription that does not list its plans'; Sku = @(@{ capabilityStatus = 'Enabled' }, @{ capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_WRKLDID_P2' }) }); Held = $true }
            @{ What = 'not held'; Sku = @(@{ capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM' }) }); Held = $false }
            @{ What = 'not held when it is suspended'; Sku = @(@{ capabilityStatus = 'Suspended'; servicePlans = @(@{ servicePlanName = 'AAD_WRKLDID_P2' }) }); Held = $false }
            @{ What = 'not held, whatever a suspended one leaves out'; Sku = @(@{ capabilityStatus = 'Suspended' }, @{ capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM' }) }); Held = $false }
            @{ What = 'not known without the subscriptions'; Sku = @(); Held = $null }
            @{ What = 'not known without the plans'; Sku = @(@{ capabilityStatus = 'Enabled'; skuPartNumber = 'SPB' }); Held = $null }
            @{ What = 'not known when the plans are null'; Sku = @(@{ capabilityStatus = 'Enabled'; servicePlans = $null }); Held = $null }
            @{ What = 'not known where a plan has no name'; Sku = @(@{ capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM' }, @{ provisioningStatus = 'Success' }) }); Held = $null }
        ) {
            $answer = InModuleScope TenantKeep.Posture -Parameters @{ Sku = $Sku } { param($Sku) Test-PostureFeatureHeld -Sku $Sku -Feature 'workloadId' }
            $answer | Should -Be $Held
        }
    }

    Context 'an app registration sent without its owners comes first' {
        It 'keeps the four owner columns in the CSV and reads the rows after it' {
            $env:TKP_TEST_APP_OWNERS = 'unsentFirst'
            try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'appowners-first') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_TEST_APP_OWNERS -ErrorAction SilentlyContinue }
            $json = @(Get-Content -Raw (Join-Path $r.Folder '10-app-registration-owners.json') | ConvertFrom-Json)
            $json[0].AppId | Should -Be 'app-2' -Because 'the registration Graph sent without owners is the first row'
            foreach ($column in 'OwnerCount', 'UserOwnerCount', 'OwnerUpns', 'OwnersCapped', 'OwnerIds', 'OwnerIdsComplete') { $json[0].PSObject.Properties[$column] | Should -BeNullOrEmpty -Because "the JSON row still leaves out what was not read ($column)" }
            $csv = @(Import-Csv -LiteralPath (Join-Path $r.Folder '10-app-registration-owners.csv'))
            foreach ($column in 'OwnerCount', 'UserOwnerCount', 'OwnerUpns', 'OwnersCapped', 'OwnerIds', 'OwnerIdsComplete') { $csv[0].PSObject.Properties.Name | Should -Contain $column -Because "a CSV takes its columns from the first row, so $column would be lost for every row after it" }
            $csv[0].OwnerCount | Should -BeNullOrEmpty -Because 'an empty cell for owners that were not read'
            $first = @($csv | Where-Object AppId -eq 'app-1')[0]
            "$($first.OwnerCount) $($first.UserOwnerCount) $($first.OwnerUpns)" | Should -Be '2 1 admin1@contoso.example'
            # Old App holds a role through its service principal, which has no owner; its registration's two owners come
            # from a row after the one without owners.
            $run = Invoke-PostureChecks -Evidence $r.Folder -Domain identity -PassThru
            $id071 = @($run.results | Where-Object id -eq 'ID-071')[0]
            $id071.status | Should -Be 'fail' -Because ([string]$id071.reason)
            ($id071 | ConvertTo-Json -Depth 6) | Should -Match '\d+ owners? without its role; holds'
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
            @($r.Errors | Where-Object { $_ -like 'Role holders ::*members of 1 group that holds a role could not be read, so who holds the role through that group is unknown:*' }).Count | Should -Be 1

            # The checks that count administrators say what they could not see.
            $run = Invoke-PostureChecks -Evidence $r.Folder -Domain auth, identity -PassThru
            $by = @{}; foreach ($x in $run.results) { $by[$x.id] = $x }
            $by['AU-008'].status | Should -Be 'fail' -Because 'Admin Two has nothing registered, whatever the group holds'
            $by['AU-008'].reason | Should -Match 'the members of 1 group that holds a role were not read \(Tier 0 Admins\)'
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

        It 'leaves the vulnerability counts out when the query answers with no row' {
            $env:TKP_HUNT_EMPTY = '1'
            try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'hunt-empty') -Collector Defender -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue }
            finally { Remove-Item Env:TKP_HUNT_EMPTY -ErrorAction SilentlyContinue }
            $v = Get-Content -Raw (Join-Path $r.Folder 'def-04-vulnerabilities-summary.json') | ConvertFrom-Json -AsHashtable
            foreach ($k in 'CriticalCves', 'CriticalCvesOver30d', 'DevicesWithCriticalCves', 'DevicesWithCriticalCvesOver30d') { $v.Contains($k) | Should -BeFalse -Because 'no answer is not a count of 0' }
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
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/v1\.0/users\?\$(select|top)' } {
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

    Context 'Intune flags that are null or not a boolean' {
        BeforeAll {
            # No page Microsoft publishes for these flags says what a null means, so a null is not known, and so is a
            # value that is neither true nor false. The text "false" is false, never the [bool] of it.
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/beta/deviceManagement/managedDevices\?' } {
                $script:GraphAsked.Add([string]$Uri)
                @{ value = @(@{ id = 'm9'; deviceName = 'ODD-1'; operatingSystem = 'Windows'; complianceState = 'compliant'; managementAgent = 'mdm'; autopilotEnrolled = $null; isEncrypted = 'false'; isSupervised = 'yes' }) }
            }
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/beta/deviceManagement/deviceEnrollmentConfigurations' } {
                $script:GraphAsked.Add([string]$Uri)
                @{ value = @(
                        @{ id = 'er9'; displayName = 'All users and all devices'; '@odata.type' = '#microsoft.graph.deviceEnrollmentPlatformRestrictionsConfiguration'; priority = 0; windowsRestriction = @{ platformBlocked = $null; personalDeviceEnrollmentBlocked = 'False' }; assignments = @() }
                        @{ id = 'esp'; displayName = 'Default ESP'; '@odata.type' = '#microsoft.graph.windows10EnrollmentCompletionPageConfiguration'; priority = 0; showInstallationProgress = @{ on = $true }; allowDeviceUseOnInstallFailure = $null; assignments = @() }
                    )
                }
            }
            $script:OddIntune = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'odd-intune-flags') -Collector Intune -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null
            $script:OddRead = { param($n) @(Get-Content -Raw -LiteralPath (Join-Path $script:OddIntune.Folder "$n.json") | ConvertFrom-Json -AsHashtable -NoEnumerate | ForEach-Object { $_ }) }
        }

        It 'writes a null as unknown, the text false as false, and anything else as unknown' {
            $d = @(& $script:OddRead '09-intune-managed-devices')[0]
            $d.ContainsKey('AutopilotEnrolled') | Should -BeTrue
            $d['AutopilotEnrolled'] | Should -BeNullOrEmpty -Because 'Graph sent null, which no page gives a meaning'
            $d['IsEncrypted'] | Should -BeExactly $false
            $d['IsSupervised'] | Should -BeNullOrEmpty -Because '"yes" is neither true nor false'
            $by = @{}; foreach ($r in (& $script:OddRead '09-intune-enrollment-restrictions')) { $by[$r['Id']] = $r }
            $by['er9'].ContainsKey('windowsPlatformBlocked') | Should -BeTrue
            $by['er9']['windowsPlatformBlocked'] | Should -BeNullOrEmpty
            $by['er9']['windowsPersonalBlocked'] | Should -BeExactly $false
            $by['esp']['ShowInstallationProgress'] | Should -BeNullOrEmpty -Because 'an object is not a boolean'
            $by['esp']['AllowDeviceUseOnInstallFailure'] | Should -BeNullOrEmpty
        }
    }

    Context 'groups Graph sends with the two flags null' {
        BeforeAll {
            # Graph sends isAssignableToRole and onPremisesSyncEnabled as null on an ordinary cloud group (Microsoft's
            # List groups example shows it). One group here can be given a role; the others are sent with nulls.
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/v1\.0/groups\?\$select' } {
                $script:GraphAsked.Add([string]$Uri)
                @{ value = @(
                        @{ id = 'grp1'; displayName = 'All Staff'; groupTypes = @('Unified'); mailEnabled = $true; securityEnabled = $false; isAssignableToRole = $null; onPremisesSyncEnabled = $null }
                        @{ id = 'grp3'; displayName = 'Sec'; groupTypes = @(); mailEnabled = $false; securityEnabled = $true; isAssignableToRole = $true; onPremisesSyncEnabled = $null }
                        @{ id = 'grp7'; displayName = 'Plain'; groupTypes = @(); mailEnabled = $false; securityEnabled = $true; isAssignableToRole = $null; onPremisesSyncEnabled = $null }
                    )
                }
            }
            $script:NullFlags = Invoke-PostureCollection -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -OutputFolder (Join-Path $script:Root 'null-flags') -PassThru -WarningAction SilentlyContinue 6>$null
        }

        It 'writes a null from Graph as false for both, and GV-006 has an answer' {
            $rows = @(Get-Content -Raw -LiteralPath (Join-Path $script:NullFlags.Folder '07-groups.json') | ConvertFrom-Json)
            @($rows | ForEach-Object { "$($_.Id) $($_.IsAssignableToRole) $($_.OnPremisesSyncEnabled)" }) | Should -Be @('grp1 False False', 'grp3 True False', 'grp7 False False')
            $pf = Join-Path $TestDrive 'null-flags-profile.json'
            '{ "version": 1, "licenses": ["E5", "P1", "P2", "Governance"] }' | Set-Content -LiteralPath $pf
            $r = @((Invoke-PostureChecks -Evidence $script:NullFlags.Folder -Domain governance -ProfilePath $pf -PassThru).results | Where-Object { $_.id -eq 'GV-006' })[0]
            $r.status | Should -BeIn @('pass', 'fail', 'notApplicable') -Because "a group Graph sends with a null flag is not role-assignable, and the rest of the tenant was read ($($r.reason))"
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
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match '/security/identities/sensors' } { $script:GraphAsked.Add([string]$Uri); @{ value = @(@{ id = 's1'; displayName = 'DC01'; domainName = 'corp.contoso.example'; sensorType = 'domainControllerIntegrated'; version = '2.250'; deploymentStatus = 'upToDate'; serviceStatus = 'running'; healthStatus = 'healthy'; openHealthIssuesCount = 0; settings = @{ description = 'rack 4' } }, @{ id = 's2'; displayName = 'DC02'; sensorType = 'domainControllerIntegrated' }) } }
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -ParameterFilter { $Uri -match "users\?.*startsWith\(displayName,'krbtgt'\)" } { $script:GraphAsked.Add([string]$Uri); $script:KrbHeaders = $Headers; @{ value = @(@{ id = 'k1'; displayName = 'krbtgt_AzureAD'; userPrincipalName = 'krbtgt_AzureAD@contoso.example'; mailNickname = $null; onPremisesSamAccountName = 'krbtgt_AzureAD' }) } }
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

        It 'reads the synced users whose name starts with krbtgt, in one advanced query, with what Graph did not send left out' {
            $rows = @(Get-Content -Raw -LiteralPath (Join-Path $script:Fed.Folder '01-krbtgt-azuread-synced.json') | ConvertFrom-Json -AsHashtable)
            $rows.Count | Should -Be 1
            $rows[0]['OnPremisesSamAccountName'] | Should -Be 'krbtgt_AzureAD'
            $rows[0].ContainsKey('MailNickname') | Should -BeTrue -Because 'Graph sent it, empty'
            $rows[0].ContainsKey('OnPremisesDistinguishedName') | Should -BeFalse
            $asked = @($script:GraphAsked | Where-Object { $_ -match 'krbtgt' })
            $asked.Count | Should -Be 1
            $asked[0] | Should -Match 'onPremisesSyncEnabled eq true'
            $script:KrbHeaders['ConsistencyLevel'] | Should -Be 'eventual'
        }

        It 'reads the open Defender for Identity health issues of a tenant that syncs' {
            $issues = @(& $script:FedRead '13-mdi-health-issues')
            $issues.Count | Should -Be 1
            $issues[0].Severity | Should -Be 'high'
            $issues[0].Sensors | Should -Be 'DC01.contoso.example;DC02.contoso.example'
        }

        It 'reads the Defender for Identity sensors of a tenant that syncs, from v1.0, with what a sensor did not say left out' {
            @($script:GraphAsked | Where-Object { $_ -match '/v1\.0/security/identities/sensors' }).Count | Should -Be 1
            $sensors = @(& $script:FedRead '13-mdi-sensors')
            $sensors.Count | Should -Be 2
            $sensors[0].DeploymentStatus | Should -Be 'upToDate'
            $sensors[0].OpenHealthIssuesCount | Should -Be 0
            @($sensors[0].PSObject.Properties.Name) | Should -Not -Contain 'Settings'
            @($sensors[1].PSObject.Properties.Name) | Should -Not -Contain 'HealthStatus' -Because 'a property Graph did not send is not written'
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
                $said = @($first | ForEach-Object { [string]$_ } | Where-Object { $_ -match 'steps? failed' })
                $said.Count | Should -Be 1
                $said[0] | Should -Match '^\d+ steps? failed; see '
                $before = @(Get-Content -LiteralPath (Join-Path $folder 'errors.txt')).Count

                $null = Invoke-PostureCollection -OutputFolder $folder -Collector Intune -SkipCaSnapshot -WarningVariable second -WarningAction SilentlyContinue 6>$null
                @(Get-Content -LiteralPath (Join-Path $folder 'errors.txt')).Count | Should -Be $before -Because 'the Intune collection has no failure of its own here'
                @($second | ForEach-Object { [string]$_ } | Where-Object { $_ -match 'steps? failed' }) | Should -BeNullOrEmpty -Because 'the failures in errors.txt are the earlier collection''s'

                $null = Invoke-PostureCollection -OutputFolder $folder -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -WarningVariable third -WarningAction SilentlyContinue 6>$null
                $after = @(Get-Content -LiteralPath (Join-Path $folder 'errors.txt')).Count
                $said = @($third | ForEach-Object { [string]$_ } | Where-Object { $_ -match 'steps? failed' })
                $said.Count | Should -Be 1
                $said[0] | Should -Match "^$($after - $before) more steps? failed since this collection began \($after in the run\); see "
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
            { Invoke-PostureCollection -OutRoot $script:Root } | Should -Throw '*missing scope*'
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
