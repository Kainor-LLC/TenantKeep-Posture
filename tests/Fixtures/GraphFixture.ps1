# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The made-up tenant behind the Graph collection tests: the answer to every Graph request the Entra, Intune and
# Defender collectors and the Conditional Access snapshot make, routed by path. Dot-sourced in a BeforeAll, it sets
# $script:GraphRoute in the test file's scope; a mock of Invoke-MgGraphRequest calls it. Shared by
# tests/Invoke-PostureCollection.Tests.ps1 and tests/FailedReads.Tests.ps1.

# Synthetic tenant, routed by path. Every value is made up. The route is a script block of its own so a request
# inside a $batch is answered exactly as the same request sent alone.
# A long text setting value (about 350 KB), the size of a real App Control for Business policy's XML.
$script:LongXmlValue = '<SiPolicy PolicyType="Base Policy"><Rules>' + ('<Rule><Option>Enabled:UMCI</Option></Rule>' * 8000) + '</Rules></SiPolicy>'
# The assignments of a policy TKP_TEST_EXCLUDED names: only an excluded group (only), a group with another excluded
# (mixed, and any kind not listed), only a target that does not say its kind (untyped), only an assignment with no
# target at all (no-target), a group beside a target that does not say its kind (untyped-mixed), only a target of a
# kind the collector does not know (unknown, made up), only an exclusion whose kind is written without the leading
# '#' (bare-exclusion), a group it includes with no id beside an excluded group (no-id), or only a Configuration
# Manager collection (cm-only, which Maester 3.0.0 counts and Microsoft's Zero Trust test 41051 does not).
$script:FixtureAssignments = {
    param([string] $Kind)
    $excluded = @{ id = 'x'; target = @{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'; groupId = 'FIXTURE-EXCLUDED' } }
    $group = @{ id = 'g'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }
    $untyped = @{ id = 'u'; target = @{ groupId = 'FIXTURE-GROUP' } }
    switch ($Kind) {
        'only' { return , @($excluded) }
        'untyped' { return , @($untyped) }
        'no-target' { return , @(@{ id = 'n' }) }
        'untyped-mixed' { return , @($group, $untyped) }
        'unknown' { return , @(@{ id = 'k'; target = @{ '@odata.type' = '#microsoft.graph.fixtureFutureAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) }
        'no-id' { return , @(@{ target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }, $excluded) }
        'bare-exclusion' { return , @(@{ id = 'b'; target = @{ '@odata.type' = 'microsoft.graph.exclusionGroupAssignmentTarget'; groupId = 'FIXTURE-EXCLUDED' } }) }
        'cm-only' { return , @(@{ id = 'c'; target = @{ '@odata.type' = '#microsoft.graph.configurationManagerCollectionAssignmentTarget' } }) }
    }
    , @($group, $excluded)
}
$script:GraphRoute = {
    param([string] $Uri, $Body)
    $path = [uri]::UnescapeDataString(([uri]$Uri).PathAndQuery) -replace '^/(v1\.0|beta)/', ''
    $u = { param($items) @{ value = $items } }
    switch -Regex ($path) {
        '^admin/sharepoint/settings$' { @{ sharingCapability = 'externalUserSharingOnly'; isResharingByExternalUsersEnabled = $false }; break }
        '^auditLogs/signIns' { & $u @(@{ id = 's1'; createdDateTime = '2026-10-14T09:00:00Z'; userPrincipalName = 'user1@contoso.example'; clientAppUsed = 'IMAP4'; isInteractive = $true; conditionalAccessStatus = 'notApplied'; status = @{ errorCode = 0 }; location = @{ countryOrRegion = 'US' } }); break }
        '^organization\?' { & $u @(@{ id = 'tenant-guid'; displayName = 'Contoso'; onPremisesSyncEnabled = $false; verifiedDomains = @(@{ name = 'contoso.example'; isDefault = $true }) }); break }
        '^deviceManagement/groupPolicyMigrationReports' { & $u @(@{ displayName = 'Workstation baseline'; migrationReadiness = 'partial'; totalSettingsCount = 40; supportedSettingsCount = 30; supportedSettingsPercent = 75; targetedInActiveDirectory = $true }); break }
        # The deviceManagement singleton read whole carries its settings. Asked with $select=settings, a live tenant
        # (2026-11-29) sent none, so that answer is modelled too.
        '^deviceManagement$' { @{ id = 'dm'; settings = @{ secureByDefault = $false; deviceComplianceCheckinThresholdDays = 30; isScheduledActionEnabled = $true } }; break }
        '^deviceManagement\?' { @{ id = 'dm' }; break }
        '^groupSettings' { & $u @(@{ displayName = 'Password Rule Settings'; templateId = '5cf42378-d67d-4f36-ba46-e8b86229381d'; values = @(@{ name = 'EnableBannedPasswordCheck'; value = 'True' }, @{ name = 'BannedPasswordList'; value = "contoso`tcontosoltd`tseattle" }, @{ name = 'BannedPasswordCheckOnPremisesMode'; value = 'Audit' }) }); break }
        '^organization/[^/?]+/branding' { @{ backgroundImageRelativeUrl = 'bg.png'; bannerLogoRelativeUrl = 'logo.png'; signInPageText = 'Contoso staff only' }; break }
        '^deviceManagement/windowsAutopilotDeploymentProfiles' { & $u @(@{ id = 'ap1'; displayName = 'Standard'; '@odata.type' = '#microsoft.graph.azureADWindowsAutopilotDeploymentProfile'; deviceNameTemplate = 'CTS-%SERIAL%'; assignments = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) }); break }
        '^domains\?' { & $u @(@{ id = 'contoso.example'; isDefault = $true; isInitial = $false; isRoot = $true; supportedServices = @('Email'); isVerified = $true; authenticationType = 'Managed' }); break }
        '^subscribedSkus$' { & $u @(@{ skuPartNumber = 'SPB'; skuId = 's1'; capabilityStatus = 'Enabled'; consumedUnits = 10; prepaidUnits = @{ enabled = 12; suspended = 0; warning = 0 }; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; servicePlanId = 'p-aad'; provisioningStatus = 'Success' }, @{ servicePlanName = 'INTUNE_A'; servicePlanId = 'p-intune'; provisioningStatus = 'Success' }) + @($(if ($env:TKP_SKU_DEFENDER) { foreach ($plan in $env:TKP_SKU_DEFENDER -split ',') { @{ servicePlanName = $plan; servicePlanId = "p-$plan"; provisioningStatus = 'Success' } } })) + @($(if ($env:TKP_SKU_MDO2) { @{ servicePlanName = 'THREAT_INTELLIGENCE'; servicePlanId = '8e0c0a52-6a6c-4d40-8370-dd62790dcd70'; provisioningStatus = 'Success' } })) + @($(if ($env:TKP_SKU_WORKLOADID) { @{ servicePlanName = $env:TKP_SKU_WORKLOADID; servicePlanId = 'p-workload'; provisioningStatus = 'Success' } })) }); break }
        '^directory/onPremisesSynchronization$' { & $u @(); break }
        # One target says no type and one says no id. TKP_TEST_AUTHMETHODS=null or empty: the beta policy with its methods null, or none.
        # TKP_TEST_AUTHMETHODS=no-targets, null-targets or empty-targets: QR code with its includeTargets left out, null, or [].
        # TKP_TEST_AUTHMETHODS=null-in-targets: the list holds a null and nothing else. null-in-methods: a null beside the real methods.
        { $_ -eq 'policies/authenticationMethodsPolicy' -and $Uri -match '/beta/' } { @{ id = 'authenticationMethodsPolicy'; systemCredentialPreferences = @{ state = 'enabled' }; reportSuspiciousActivitySettings = @{ state = 'enabled'; includeTarget = @{ targetType = 'group'; id = 'all_users' } }; authenticationMethodConfigurations = $(if ($env:TKP_TEST_AUTHMETHODS -eq 'null') { $null } elseif ($env:TKP_TEST_AUTHMETHODS -eq 'empty') { , @() } elseif ($env:TKP_TEST_AUTHMETHODS -eq 'null-in-methods') { @(@{ id = 'Fido2'; state = 'enabled'; includeTargets = @(@{ targetType = 'group'; id = 'all_users' }) }, $null) } elseif ($env:TKP_TEST_AUTHMETHODS -like '*-targets') { $qr = @{ id = 'QRCodePin'; state = 'enabled' }; if ($env:TKP_TEST_AUTHMETHODS -eq 'null-targets') { $qr.includeTargets = $null } elseif ($env:TKP_TEST_AUTHMETHODS -eq 'empty-targets') { $qr.includeTargets = @() } elseif ($env:TKP_TEST_AUTHMETHODS -eq 'null-in-targets') { $qr.includeTargets = @($null) }; @(@{ id = 'Fido2'; state = 'enabled'; includeTargets = @(@{ targetType = 'group'; id = 'all_users' }) }, $qr) } else { @(@{ id = 'Fido2'; state = 'enabled'; includeTargets = @(@{ targetType = 'group'; id = 'all_users' }, @{ targetType = 'group'; id = '6f1c3a52-0000-4000-8000-000000000001' }) }, @{ id = 'QRCodePin'; state = 'enabled'; includeTargets = @(@{ id = '6f1c3a52-0000-4000-8000-000000000002' }, @{ targetType = 'group' }) }) }) }; break }
        '^policies/(authorizationPolicy|identitySecurityDefaultsEnforcementPolicy|authenticationMethodsPolicy|adminConsentRequestPolicy|defaultAppManagementPolicy|crossTenantAccessPolicy/default)$' { @{ id = ($path -split '/')[-1]; isEnabled = $false }; break }
        # Microsoft's defaults: anyone may join a device, and Global Administrators and the person who joins it are its local administrators.
        '^policies/authenticationFlowsPolicy$' { if ($Uri -notmatch '/v1\.0/') { throw 'The authentication flows policy is read on v1.0.' }; @{ id = 'authenticationFlowsPolicy'; displayName = 'Authentication flows policy'; selfServiceSignUp = @{ isEnabled = $false } }; break }
        # Documented on beta only. The second came without its scope, as Graph leaves out what it has no value for.
        '^policies/mobileDeviceManagementPolicies\?\$select=id,displayName,appliesTo$' { if ($Uri -notmatch '/beta/') { throw 'The mobility policies are read on beta.' }; & $u @(@{ id = 'mdm1'; displayName = 'Microsoft Intune'; appliesTo = 'selected' }, @{ id = 'mdm2'; displayName = 'Other MDM' }); break }
        '^policies/deviceRegistrationPolicy$' {
            if ($env:TKP_TEST_DEVREG -eq 'denied') { throw 'Response status code does not indicate success: Forbidden (Forbidden). {"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}' }
            @{ id = 'deviceRegistrationPolicy'; displayName = 'Device Registration Policy'; userDeviceQuota = 50; multiFactorAuthConfiguration = 'notRequired'; azureADRegistration = @{ isAdminConfigurable = $false; allowedToRegister = @{ '@odata.type' = '#microsoft.graph.allDeviceRegistrationMembership' } }; azureADJoin = @{ isAdminConfigurable = $true; allowedToJoin = @{ '@odata.type' = '#microsoft.graph.allDeviceRegistrationMembership' }; localAdmins = @{ enableGlobalAdmins = $true; registeringUsers = @{ '@odata.type' = '#microsoft.graph.allDeviceRegistrationMembership' } } }; localAdminPassword = @{ isEnabled = $false } }
            break
        }
        '^policies/authenticationStrengthPolicies$' { & $u @(@{ id = 's-phish'; displayName = 'Phishing-resistant MFA'; allowedCombinations = @('fido2') }); break }
        '^policies/crossTenantAccessPolicy/partners$' { & $u @(); break }
        # The flag Entra sets on a role with a sensitive permission comes back on beta; a definition may come back
        # without it (Microsoft: null is "the privileged classification is unavailable").
        '^roleManagement/directory/roleDefinitions' { & $u @(@{ id = 'r-ga'; displayName = 'Global Administrator'; isBuiltIn = $true; isPrivileged = $true; templateId = 'r-ga' }, @{ id = 'r-sec'; displayName = 'Security Administrator'; isBuiltIn = $true; isPrivileged = $true; templateId = 'r-sec' }, @{ id = 'r-exo'; displayName = 'Exchange Administrator'; isBuiltIn = $true; isPrivileged = $false; templateId = 'r-exo' }, @{ id = 'r-custom'; displayName = 'Custom Reader'; isBuiltIn = $false; templateId = 'r-custom' }); break }
        '^roleManagement/directory/roleAssignmentScheduleInstances' {
            if ($env:TKP_TEST_PIM -eq 'broken') { throw 'Request_BadRequest: Could not find a property named principal on type microsoft.graph.unifiedRoleAssignmentScheduleInstance.' }
            if ($env:TKP_TEST_PIM -ne 'ok') { throw 'Request_UnsupportedQuery: PIM is not licensed' }
            & $u @(
                @{ roleDefinitionId = 'r-ga'; assignmentType = 'Assigned'; memberType = 'Direct'; directoryScopeId = '/'; principalId = 'u1'; principal = @{ '@odata.type' = '#microsoft.graph.user'; displayName = 'Admin One'; userPrincipalName = 'admin1@contoso.example'; onPremisesSyncEnabled = $false } }
                @{ roleDefinitionId = 'r-ga'; assignmentType = 'Assigned'; memberType = 'Direct'; directoryScopeId = '/'; principalId = 'u2'; principal = @{ '@odata.type' = '#microsoft.graph.user'; displayName = 'Admin Two'; userPrincipalName = 'admin2@contoso.example'; onPremisesSyncEnabled = $true } }
                @{ roleDefinitionId = 'r-ga'; assignmentType = 'Activated'; memberType = 'Direct'; directoryScopeId = '/'; principalId = 'u3'; principal = @{ '@odata.type' = '#microsoft.graph.user'; displayName = 'Admin Three'; userPrincipalName = 'admin3@contoso.example'; onPremisesSyncEnabled = $null } }
                # A role assigned to a group: User One holds it as a member, Admin One can join through PIM for Groups.
                # The principals carry onPremisesSyncEnabled, null for one that never synced (verify that $expand
                # returns it on a live tenant: a principal without it leaves ID-003 judged on part of the admins).
                @{ roleDefinitionId = 'r-sec'; assignmentType = 'Assigned'; memberType = 'Direct'; directoryScopeId = '/'; principalId = 'grp-admins'; principal = @{ '@odata.type' = '#microsoft.graph.group'; displayName = 'Tier 0 Admins'; onPremisesSyncEnabled = $null } }
                # A role held by a service principal, which Graph sends with no sign-in name and no onPremisesSyncEnabled.
                @{ roleDefinitionId = 'r-sec'; assignmentType = 'Assigned'; memberType = 'Direct'; directoryScopeId = '/'; principalId = 'sp1'; principal = @{ '@odata.type' = '#microsoft.graph.servicePrincipal'; displayName = 'Old App' } }
            )
            break
        }
        '^roleManagement/directory/roleEligibilityScheduleInstances' { & $u @(@{ roleDefinitionId = 'r-sec'; memberType = 'Direct'; directoryScopeId = '/'; principalId = 'u3'; principal = @{ '@odata.type' = '#microsoft.graph.user'; displayName = 'Admin Three'; userPrincipalName = 'admin3@contoso.example'; onPremisesSyncEnabled = $null } }); break }
        '^roleManagement/directory/roleAssignments' { & $u @(@{ roleDefinitionId = 'r-ga'; directoryScopeId = '/'; principalId = 'u1'; principal = @{ '@odata.type' = '#microsoft.graph.user'; displayName = 'Admin One'; userPrincipalName = 'admin1@contoso.example' } }); break }
        '^policies/roleManagementPolicyAssignments' {
            $gaRules = @(
                @{ id = 'Expiration_EndUser_Assignment'; isExpirationRequired = $true; maximumDuration = 'PT8H' },
                @{ id = 'Enablement_EndUser_Assignment'; enabledRules = @('MultiFactorAuthentication', 'Justification') },
                @{ id = 'Approval_EndUser_Assignment'; setting = @{ isApprovalRequired = $false; approvalStages = @(@{ primaryApprovers = @(@{ userId = 'a1' }, @{ groupId = 'g1' }) }) } },
                @{ id = 'AuthenticationContext_EndUser_Assignment'; isEnabled = $false; claimValue = '' },
                @{ id = 'Notification_Admin_Admin_Eligibility'; isDefaultRecipientsEnabled = $true; notificationRecipients = @() },
                @{ id = 'Notification_Admin_Admin_Assignment'; isDefaultRecipientsEnabled = $false; notificationRecipients = @('soc@contoso.example') },
                @{ id = 'Notification_Admin_EndUser_Assignment'; isDefaultRecipientsEnabled = $false; notificationRecipients = @() },
                @{ id = 'Notification_Requestor_EndUser_Assignment'; isDefaultRecipientsEnabled = $false; notificationRecipients = @('soc@contoso.example') },
                @{ id = 'Notification_Approver_EndUser_Assignment'; notificationRecipients = @() }
            )
            $secRules = @(
                @{ id = 'Expiration_EndUser_Assignment'; isExpirationRequired = $true; maximumDuration = 'P1D' },
                @{ id = 'Enablement_EndUser_Assignment'; enabledRules = @('Justification') },
                @{ id = 'AuthenticationContext_EndUser_Assignment'; isEnabled = $true; claimValue = 'c1' },
                @{ id = 'Approval_EndUser_Assignment'; setting = @{ isApprovalRequired = $false } }
            )
            & $u @(
                @{ roleDefinitionId = 'r-ga'; policyId = 'pol-ga'; policy = @{ rules = $gaRules } },
                @{ roleDefinitionId = 'r-sec'; policyId = 'pol-sec'; policy = @{ rules = $secRules } }
            )
            break
        }
        '^\$batch$' {
            $reqs = ($Body | ConvertFrom-Json -AsHashtable).requests
            @{ responses = @($reqs | ForEach-Object {
                        $request = $_
                        if ($request.url -like '*/authentication/requirements') { @{ id = $request.id; status = 200; body = @{ perUserMfaState = $(if ($request.url -like '*/u2/*') { 'enforced' } else { 'disabled' }) } } }
                        else {
                            # Any other request in a batch gets the answer the same request gets alone; a refusal becomes its status.
                            try { @{ id = $request.id; status = 200; body = (& $script:GraphRoute "https://graph.microsoft.com/$($Uri -match "/beta/" ? "beta" : "v1.0")$($request.url)" $null) } }
                            catch { @{ id = $request.id; status = $(if ($_.Exception.Message -like 'TKP_TEST_STATUS=404*') { 404 } else { 403 }); body = @{ error = @{ message = $_.Exception.Message } } } }
                        }
                    })
            }; break
        }
        '^devices\?' {
            & $u @(
                @{ id = 'd1'; deviceId = 'dev-1'; displayName = 'LAPTOP-1'; operatingSystem = 'Windows'; operatingSystemVersion = '10.0.26100.1'; trustType = 'AzureAd'; approximateLastSignInDateTime = '2026-10-10T00:00:00Z'; isCompliant = $true; isManaged = $true; accountEnabled = $true }
                @{ id = 'd2'; deviceId = 'dev-2'; displayName = 'OLD-PC'; operatingSystem = 'Windows'; operatingSystemVersion = '10.0.19045.1'; trustType = 'ServerAd'; approximateLastSignInDateTime = '2025-01-01T00:00:00Z'; isCompliant = $false; isManaged = $false; accountEnabled = $true }
                @{ id = 'd3'; deviceId = 'dev-3'; displayName = 'MAC-1'; operatingSystem = 'MacMDM'; trustType = 'Workplace'; isCompliant = $null; isManaged = $false; accountEnabled = $true }
            ); break
        }
        '^reports/authenticationMethods/userRegistrationDetails' {
            & $u @(
                @{ userPrincipalName = 'admin1@contoso.example'; userDisplayName = 'Admin One'; userType = 'member'; isAdmin = $true; isMfaRegistered = $true; isMfaCapable = $true; isPasswordlessCapable = $true; isSsprRegistered = $true; methodsRegistered = @('passKeyDeviceBound', 'microsoftAuthenticatorPush') }
                @{ userPrincipalName = 'admin2@contoso.example'; userDisplayName = 'Admin Two'; userType = 'member'; isAdmin = $true; isMfaRegistered = $false; isMfaCapable = $false; isPasswordlessCapable = $false; isSsprRegistered = $false; methodsRegistered = @() }
                @{ userPrincipalName = 'user1@contoso.example'; userDisplayName = 'User One'; userType = 'member'; isAdmin = $false; isMfaRegistered = $true; isMfaCapable = $true; isPasswordlessCapable = $false; isSsprRegistered = $true; methodsRegistered = @('mobilePhone') }
                @{ userPrincipalName = 'guest_x#EXT#@contoso.example'; userDisplayName = 'Guest'; userType = 'guest'; isAdmin = $false; isMfaRegistered = $false; isMfaCapable = $false; isPasswordlessCapable = $false; isSsprRegistered = $false; methodsRegistered = @() }
            )
            break
        }
        '^users\?\$filter=userType eq ''Guest''&\$select=id,userPrincipalName&\$expand=sponsors\(\$select=id\)&\$top=999$' {
            & $u @(@{ id = 'g1'; userPrincipalName = 'guest_x#EXT#@contoso.example'; sponsors = @(@{ id = 'secret-sponsor' }) }, @{ id = 'g2'; userPrincipalName = 'guest_y#EXT#@contoso.example'; sponsors = @() }, @{ id = 'g3'; userPrincipalName = 'guest_z#EXT#@contoso.example' }); break
        }
        '^users\?.*signInActivity' { throw 'Authorization_RequestDenied: Insufficient privileges'; break }
        '^users\?' {
            & $u @(
                @{ id = 'u1'; userPrincipalName = 'admin1@contoso.example'; displayName = 'Admin One'; accountEnabled = $true; userType = 'Member'; onPremisesSyncEnabled = $false; assignedLicenses = @(@{ skuId = 's1'; disabledPlans = @('p-intune') }) }
                @{ id = 'u2'; userPrincipalName = 'admin2@contoso.example'; displayName = 'Admin Two'; accountEnabled = $true; userType = 'Member'; onPremisesSyncEnabled = $true; assignedLicenses = @() }
                @{ id = 'u4'; userPrincipalName = 'old@contoso.example'; displayName = 'Old'; accountEnabled = $false; userType = 'Member'; onPremisesSecurityIdentifier = 'S-1-5-21-1-1'; assignedLicenses = @(@{ skuId = 's1' }) }
                @{ id = 'g1'; userPrincipalName = 'guest_x#EXT#@contoso.example'; displayName = 'Guest'; accountEnabled = $true; userType = 'Guest'; externalUserState = 'PendingAcceptance'; assignedLicenses = @() }
            )
            break
        }
        '^identityGovernance/accessReviews/definitions' {
            & $u @(
                @{ id = 'ar1'; displayName = 'Quarterly admin review'; status = 'InProgress'; scope = @{ '@odata.type' = '#microsoft.graph.accessReviewQueryScope'; query = '/roleManagement/directory/roleAssignmentScheduleInstances?$filter=roleDefinitionId eq ''r-ga'''; queryType = 'MicrosoftGraph' }; settings = @{ recurrence = @{ pattern = @{ type = 'absoluteMonthly'; interval = 3 } } } },
                @{ id = 'ar2'; displayName = 'Guest review'; status = 'InProgress'; scope = @{ '@odata.type' = '#microsoft.graph.principalResourceMembershipsScope'; principalScopes = @(@{ query = '/users?$filter=(userType eq ''Guest'')' }); resourceScopes = @(@{ query = '/groups/g1' }) }; settings = @{ recurrence = @{ pattern = @{ type = 'weekly'; interval = 1 } } } },
                @{ id = 'ar3'; displayName = 'One-off'; status = 'Completed'; scope = @{ query = '/groups/g2/members' }; settings = @{ recurrence = @{ pattern = $null } } }
            )
            break
        }
        # What each package hands out, and what the catalog holds: a group that is there, one that is gone, and an application in
        # no package. TKP_TEST_PACKAGES=refused: neither can be read; =cut: the package's list carries a next link.
        '^identityGovernance/entitlementManagement/accessPackages/pk1\?\$expand=catalog\(\$select=id\),resourceRoleScopes\(\$expand=role,scope\)$' {
            if ($env:TKP_TEST_PACKAGES -eq 'refused') { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
            $package = @{ id = 'pk1'; displayName = 'Vendor access'; catalog = @{ id = 'cat1' }; resourceRoleScopes = @(@{ id = 's1'; role = @{ originId = 'Member_grp-there' }; scope = @{ originId = 'grp-there'; originSystem = 'AadGroup'; isRootScope = $true } }, @{ id = 's2'; scope = @{ originId = 'grp-gone'; originSystem = 'AadGroup' } }) }
            if ($env:TKP_TEST_PACKAGES -eq 'cut') { $package['resourceRoleScopes@odata.nextLink'] = 'https://graph.microsoft.com/v1.0/next' }
            $package
            break
        }
        '^identityGovernance/entitlementManagement/catalogs/cat1/resources$' {
            if ($env:TKP_TEST_PACKAGES -eq 'refused') { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
            & $u @(@{ id = 'r1'; displayName = 'Vendors'; originId = 'grp-there'; originSystem = 'AadGroup' }, @{ id = 'r2'; displayName = 'Old app'; originId = 'app-old'; originSystem = 'AadApplication' })
            break
        }
        '^groups/grp-gone\?|^users/person-gone\?' { throw 'TKP_TEST_STATUS=404 Request_ResourceNotFound' }
        '^groups/grp-nomembers\?' { @{ id = 'grp-nomembers' }; break }
        '^users/person-unsaid\?' { @{ id = 'person-unsaid' }; break }
        '^groups/grp-refused\?|^users/person-refused\?' { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
        '^groups/grp-(there|empty)\?\$select=id&\$expand=members\(\$select=id\)$' { $gid = ($path -split '[/?]')[1]; @{ id = $gid; members = @($(if ($gid -eq 'grp-there') { @{ id = 'secret-member' } })) }; break }
        '^users/person-(on|off)\?\$select=id,accountEnabled$' { $person = ($path -split '[/?]')[1]; @{ id = $person; accountEnabled = ($person -eq 'person-on') }; break }
        '^identityGovernance/roleManagementAlerts/alerts/DirectoryRole_[^/]+_RedundantAssignmentAlert\?\$expand=alertConfiguration$' {
            if ($Uri -notmatch '/beta/') { throw 'The PIM alerts are read on beta.' }
            @{ id = 'a'; isActive = ($env:TKP_TEST_PIMALERT -ne 'quiet'); lastScannedDateTime = '2026-11-29T00:00:00Z'; alertConfiguration = @{ isEnabled = $true } }
            break
        }
        '^identityGovernance/roleManagementAlerts/alerts/DirectoryRole_[^/]+_RedundantAssignmentAlert/alertIncidents$' {
            if ($env:TKP_TEST_PIMALERT -eq 'quiet') { throw 'The incidents of an alert that is not active are not read.' }
            & $u @(@{ id = 'i1'; assigneeId = 'u3'; assigneeDisplayName = 'Admin Three'; assigneeUserPrincipalName = 'admin3@contoso.example'; roleDisplayName = 'Security Administrator'; lastActivationDateTime = '2026-03-02T08:00:00Z' })
            break
        }
        '^identityGovernance/roleManagementAlerts/alerts/DirectoryRole_[^/]+_(StaleSignInAlert|RolesAssignedOutsidePimAlert)\?\$expand=alertConfiguration$' {
            if ($Uri -notmatch '/beta/') { throw 'The PIM alerts are read on beta.' }
            $config = @{ isEnabled = $true }; if ($path -match '_StaleSignInAlert') { $config.duration = 'P30D' }
            @{ id = 'a'; isActive = ($env:TKP_TEST_PIMALERT -ne 'quiet'); lastScannedDateTime = '2026-11-29T00:00:00Z'; alertConfiguration = $config }
            break
        }
        '^identityGovernance/roleManagementAlerts/alerts/DirectoryRole_[^/]+_(StaleSignInAlert|RolesAssignedOutsidePimAlert)/alertIncidents$' {
            if ($env:TKP_TEST_PIMALERT -eq 'quiet') { throw 'The incidents of an alert that is not active are not read.' }
            if ($env:TKP_TEST_PIMALERT -eq 'refused') { throw 'Response status code does not indicate success: Forbidden (Forbidden).' }
            & $u @(@{ id = 'i1'; assigneeId = 'u3'; assigneeDisplayName = 'Admin Three'; assigneeUserPrincipalName = 'admin3@contoso.example'; roleDisplayName = 'Security Administrator'; lastSignInDateTime = '2026-02-03T08:00:00Z'; assignmentCreatedDateTime = '2026-01-05T08:00:00Z' })
            break
        }
        '^identityGovernance/entitlementManagement/accessPackages' { & $u @(@{ id = 'pk1'; displayName = 'Vendor access'; isHidden = $false }); break }
        # Four policies: one open ended for guests, one nobody can ask through, one whose reviews repeat, and one Microsoft
        # sent without requestor settings, expiration or reviews.
        '^identityGovernance/entitlementManagement/assignmentPolicies\?\$expand=accessPackage$' {
            $no = @{ enableTargetsToSelfAddAccess = $false; enableTargetsToSelfRemoveAccess = $false; enableTargetsToSelfUpdateAccess = $false; enableOnBehalfRequestorsToAddAccess = $false; enableOnBehalfRequestorsToRemoveAccess = $false; enableOnBehalfRequestorsToUpdateAccess = $false }
            $yes = $no.Clone(); $yes.enableTargetsToSelfAddAccess = $true
            $pk = @{ id = 'pk1'; displayName = 'Vendor access' }
            # An approver who is there, one disabled, one gone, one with no id, a stage with none, and groups gone and empty.
            $single = { param([string] $Id) $a = @{ '@odata.type' = '#microsoft.graph.singleUser' }; if ($Id) { $a.userId = $Id }; $a }
            $members = { param([string] $Id) @{ '@odata.type' = '#microsoft.graph.groupMembers'; groupId = $Id } }
            $stages = @(
                @{ primaryApprovers = @((& $single 'person-on'), (& $single 'person-off'), @{ '@odata.type' = '#microsoft.graph.requestorManager'; managerLevel = 1 }); fallbackPrimaryApprovers = @((& $members 'grp-gone')) }
                @{ primaryApprovers = @() }
                @{ primaryApprovers = @((& $members 'grp-empty'), (& $single 'person-gone'), (& $single '')) }
            )
            # TKP_TEST_APPROVERS=refused: policies whose approvers cannot be read, one kind each, and one that can.
            if ($env:TKP_TEST_APPROVERS -eq 'refused') {
                $asks = { param([string] $Id, $Approver) @{ id = $Id; displayName = $Id; allowedTargetScope = 'allMemberUsers'; accessPackage = $pk; requestApprovalSettings = @{ isApprovalRequiredForAdd = $true; isApprovalRequiredForUpdate = $false; stages = @(@{ primaryApprovers = @($Approver) }) } } }
                & $u @((& $asks 'person-refused' (& $single 'person-refused')), (& $asks 'person-unsaid' (& $single 'person-unsaid')), (& $asks 'group-refused' (& $members 'grp-refused')), (& $asks 'group-unsaid' (& $members 'grp-nomembers')), (& $asks 'sound' (& $single 'person-on')))
                break
            }
            & $u @(
                @{ id = 'ap1'; displayName = 'Anyone outside'; automaticRequestSettings = @{ requestAccessForAllowedTargets = $true }; allowedTargetScope = 'allExternalUsers'; requestorSettings = $yes; expiration = @{ type = 'noExpiration' }; reviewSettings = $null; accessPackage = $pk; specificAllowedTargets = @(@{ userId = 'secret-user' }); requestApprovalSettings = @{ isApprovalRequiredForAdd = $true; isApprovalRequiredForUpdate = $false; stages = $stages } }
                @{ id = 'ap2'; displayName = 'Nobody asks'; allowedTargetScope = 'allExternalUsers'; requestorSettings = $no; expiration = $null; reviewSettings = @{ isEnabled = $false }; accessPackage = $pk; requestApprovalSettings = $null }
                @{ id = 'ap3'; displayName = 'Reviewed'; allowedTargetScope = 'allConfiguredConnectedOrganizationUsers'; requestorSettings = $yes; expiration = @{ type = 'noExpiration' }; reviewSettings = @{ isEnabled = $true; schedule = @{ recurrence = @{ pattern = @{ type = 'absoluteMonthly' } } } }; accessPackage = $pk; requestApprovalSettings = @{ isApprovalRequiredForAdd = $true; isApprovalRequiredForUpdate = $false; stages = @(@{ primaryApprovers = @(@{ '@odata.type' = '#microsoft.graph.groupMembers'; groupId = 'grp-there' }) }) } }
                @{ id = 'ap4'; displayName = 'Unsaid'; allowedTargetScope = 'allExternalUsers' }
            ); break
        }
        '^identityGovernance/entitlementManagement/catalogs' { & $u @(@{ id = 'cat1'; displayName = 'General'; state = 'published' }); break }
        '^identityGovernance/entitlementManagement/connectedOrganizations' { & $u @(); break }
        '^identityGovernance/lifecycleWorkflows/workflows' { & $u @(@{ id = 'wf1'; displayName = 'Leaver'; category = 'leaver'; isEnabled = $true; isSchedulingEnabled = $true }, @{ id = 'wf2'; displayName = 'Joiner draft'; category = 'joiner'; isEnabled = $false; isSchedulingEnabled = $false }); break }
        '^identityGovernance/privilegedAccess/group/eligibilitySchedules' { & $u @(@{ id = 'es1'; groupId = 'grp-admins'; accessId = 'member'; principalId = 'u1'; status = 'Provisioned'; memberType = 'Direct' }); break }
        '^directory/administrativeUnits' { & $u @(); break }
        '^security/runHuntingQuery$' {
            $q = [string](ConvertFrom-Json $Body).Query
            $hex = $(if ($q -match "startswith '([0-9a-f])'") { $Matches[1] } else { '' })
            # Each table is first asked how many rows every shard has: two devices in shard a, none elsewhere.
            if ($q -match 'summarize Count = count\(\) by Shard') { @{ results = @(@{ Shard = 'a'; Count = $(if ($env:TKP_DEF_SHORT) { 9 } elseif ($env:TKP_DEF_SPLIT) { 5 } else { 2 }) }) }; break }
            # A shard at the row cap, read again by the second character of the id: five devices under a1 and a2.
            if ($env:TKP_DEF_SPLIT -and $q -match "startswith '(a[0-9a-f])'") {
                $two = $Matches[1]; $n = $(if ($two -eq 'a1') { 3 } elseif ($two -eq 'a2') { 2 } else { 0 })
                @{ results = @(for ($k = 1; $k -le $n; $k++) { @{ DeviceId = "$two$k"; DeviceName = "PC-$two$k"; OSPlatform = 'Windows11'; OnboardingStatus = 'Onboarded'; SensorHealthState = 'Active'; ExposureLevel = 'Low'; AadDeviceId = "dev-$two$k"; AvMode = '0'; AvIsSignatureUpToDate = 'true' } }) }; break
            }
            switch -Regex ($q) {
                # The devices Defender knows, counted by kind (EP-055).
                '^DeviceInfo.*by OnboardingStatus' { @{ results = @(@{ OnboardingStatus = 'Onboarded'; OSPlatform = 'Windows11'; DeviceType = 'Workstation'; IsExcluded = $false; IsTransient = $false; Devices = 2 }) }; break }
                '^DeviceInfo' { if ($hex -eq 'a') { @{ results = @(@{ DeviceId = 'a1'; DeviceName = 'PC-1'; OSPlatform = 'Windows11'; OnboardingStatus = 'Onboarded'; SensorHealthState = 'Active'; ExposureLevel = 'Medium'; AadDeviceId = 'dev-1'; Timestamp = '2026-10-13T00:00:00Z' }, @{ DeviceId = 'a2'; DeviceName = 'OLD-PC'; OSPlatform = 'Windows10'; OnboardingStatus = 'Onboarded'; SensorHealthState = 'Inactive'; ExposureLevel = 'High'; AadDeviceId = 'dev-2'; Timestamp = '2026-10-01T00:00:00Z' }) } } else { @{ results = @() } }; break }
                '^DeviceTvmInfoGathering' { if ($hex -eq 'a') { @{ results = @(@{ DeviceId = 'a1'; DeviceName = 'PC-1'; OSPlatform = 'Windows11'; AvMode = '0'; AvIsSignatureUpToDate = 'true' }, @{ DeviceId = 'a2'; DeviceName = 'OLD-PC'; OSPlatform = 'Windows10'; AvMode = '1'; AvIsSignatureUpToDate = 'false' }) } } else { @{ results = @() } }; break }
                '^DeviceTvmSecureConfigurationAssessment' { @{ results = @(@{ ConfigurationId = 'scid-1'; ConfigurationName = 'Block executable content from email client and webmail'; ConfigurationCategory = 'Security controls'; ConfigurationSubcategory = 'Attack Surface Reduction'; ConfigurationImpact = 8; Devices = 2; Compliant = 1 }, @{ ConfigurationId = 'scid-2'; ConfigurationName = 'Turn on Tamper Protection'; ConfigurationCategory = 'Security controls'; ConfigurationSubcategory = 'Antivirus'; ConfigurationImpact = 9; Devices = 2; Compliant = 2 }) }; break }
                # The columns a query reads, asked of the table first: this tenant has every one asked for.
                '^\w+ \| getschema \| where ColumnName in \((?<names>[^)]*)\)' { @{ results = @([regex]::Matches($Matches['names'], "'([^']+)'") | ForEach-Object { @{ ColumnName = $_.Groups[1].Value } }) }; break }
                '^DeviceTvmSoftwareInventory' { @{ results = @(@{ Devices = 3 }) }; break }
                '^DeviceTvmSoftwareVulnerabilities.*summarize Devices = dcount\(DeviceId\), Cves' { @{ results = @(if (-not $env:TKP_HUNT_EMPTY) { @{ Devices = 1; Cves = 2; CvesOver30d = 1; DevicesOver30d = 1 } }) }; break }
                '^DeviceTvmSoftwareVulnerabilities' { @{ results = @(@{ CveId = 'CVE-2026-0001'; SoftwareName = 'Reader'; SoftwareVendor = 'Vendor'; CvssScore = 9.8; PublishedDate = '2026-08-01T00:00:00Z'; Devices = 1 }) }; break }
                # Exposure management and linked accounts (EP-041 to EP-043, ID-082).
                # The keys inside NodeProperties each exposure query reads, counted first: three nodes of each kind, every
                # one carrying them.
                '^ExposureGraphNodes\b.*\| summarize Nodes = count\(\)' { @{ results = @(@{ Nodes = 3; WithKey0 = 3; WithKey1 = 3 }) }; break }
                '^ExposureGraphNodes' { @{ results = @(@{ Classification = 'Domain Controller'; PendingApproval = 2 }) }; break }
                '^let epss_threshold' { @{ results = @(@{ DeviceName = 'PC-1'; MaxEpssScore = 0.4; MaxCvssScore = 9.8; CveList = @('CVE-2026-0001'); PublicOpenPortList = @(3389) }) }; break }
                '^let no_credguard_devices' { @{ results = @(@{ DeviceName = 'PC-1'; UserList = @('secret-admin'); UserCount = 1 }) }; break }
                '^let xspm_users' { @{ results = @(@{ DeviceName = 'JUMP-1'; CriticalUsers = 1; OtherUsers = 2 }) }; break }
                '^let no_tpm_devices' { @{ results = @(@{ DeviceName = 'PC-1'; TpmSupported = 'false'; TpmEnabled = 'false'; TpmActivated = 'false'; CriticalUsers = 1 }) }; break }
                '^let Accounts' { @{ results = @(@{ Upn = 'adm-old@contoso.example'; Name = 'Old Admin'; PrimaryUpn = 'old@contoso.example'; IdentityLinkType = 'Manual' }) }; break }
                # Outbound mail from onmicrosoft.com senders (EM-044): one domain over the limit on one day.
                '^EmailEvents' { @{ results = @(@{ SenderMailFromDomain = 'contoso.onmicrosoft.com'; Day = '2026-10-10T00:00:00Z'; count_ = 140 }) }; break }
                default { throw "No hunting answer for $q" }
            }
            break
        }
        '^security/incidents' { & $u @(@{ id = 'i1'; displayName = 'Suspicious sign-in'; severity = 'medium'; status = 'active'; assignedTo = $null; createdDateTime = [datetime]::UtcNow.AddDays(-20).ToString('yyyy-MM-ddTHH:mm:ssZ') }, @{ id = 'i2'; displayName = 'Malware'; severity = 'high'; status = 'active'; assignedTo = 'soc@contoso.example'; createdDateTime = [datetime]::UtcNow.AddDays(-40).ToString('yyyy-MM-ddTHH:mm:ssZ') }); break }
        '^security/alerts_v2' { & $u @(@{ severity = 'high'; status = 'new'; assignedTo = $null; classification = $null; serviceSource = 'microsoftDefenderForOffice365'; investigationState = $null; createdDateTime = [datetime]::UtcNow.AddDays(-2).ToString('yyyy-MM-ddTHH:mm:ssZ'); lastUpdateDateTime = [datetime]::UtcNow.AddDays(-2).ToString('yyyy-MM-ddTHH:mm:ssZ') }); break }
        '^security/secureScores' { & $u @(@{ id = 's1'; createdDateTime = '2026-10-13T00:00:00Z'; currentScore = 412.5; maxScore = 900; licensedUserCount = 12; activeUserCount = 10; averageComparativeScores = @(@{ basis = 'AllTenants'; averageScore = 390 }); controlScores = @(@{ controlCategory = 'Identity'; score = 200 }, @{ controlCategory = 'Device'; score = 100 }, @{ controlCategory = 'Identity'; score = 12.5 }) }); break }
        '^security/secureScoreControlProfiles' { & $u @(@{ id = 'MFARegistrationV2'; title = 'Ensure all users can complete MFA'; controlCategory = 'Identity'; service = 'AzureAD'; maxScore = 9; implementationCost = 'Low'; userImpact = 'Low'; actionType = 'Config'; tier = 'Core'; rank = 1; deprecated = $false; controlStateUpdates = @(@{ state = 'Default' }, @{ state = 'ThirdParty' }); remediation = 'Register everyone.' }, @{ id = 'Old'; title = 'Retired'; deprecated = $true; controlStateUpdates = @() }); break }
        '^groupLifecyclePolicies' { & $u @(@{ id = 'lc1'; groupLifetimeInDays = 180; managedGroupTypes = 'All'; alternateNotificationEmails = 'it@contoso.example' }); break }
        '^groups\?\$filter=groupTypes' { & $u @(@{ id = 'grp1'; displayName = 'All Staff'; createdDateTime = '2024-01-01T00:00:00Z'; visibility = 'Private'; owners = @(@{ id = 'u1' }) }, @{ id = 'grp9'; displayName = 'Orphaned Project'; createdDateTime = '2023-05-01T00:00:00Z'; visibility = 'Private'; owners = @() }); break }
        # Whether a group is protected, and the priority of one with a memberOf rule. TKP_TEST_GROUPREAD=refused: every
        # such read is refused.
        '^groups/[^/?]+\?\$select=id,displayName,isAssignableToRole,isManagementRestricted$' {
            if ($Uri -notmatch '/v1\.0/') { throw 'Group protection is read on v1.0.' }
            if ($env:TKP_TEST_GROUPREAD -eq 'refused') { throw 'Response status code does not indicate success: Forbidden (Forbidden). {"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}' }
            $gid = ($path -split '[/?]')[1]
            @{ id = $gid; displayName = "Group $gid"; isAssignableToRole = $null; isManagementRestricted = ($gid -eq 'g1') }
            break
        }
        '^groups/[^/?]+\?\$select=id,displayName,dynamicMembershipPriority$' {
            if ($Uri -notmatch '/beta/') { throw 'The priority is read on beta.' }
            if ($env:TKP_TEST_GROUPREAD -eq 'refused') { throw 'Response status code does not indicate success: Forbidden (Forbidden). {"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}' }
            @{ id = ($path -split '[/?]')[1]; displayName = 'Dyn'; dynamicMembershipPriority = 'High' }
            break
        }
        # The processing status of a dynamic group, which Graph returns only for a group read by itself, on beta.
        # TKP_TEST_GROUPREAD=refused refuses it with the other reads of one group.
        '^groups/[^/?]+\?\$select=id,displayName,membershipRuleProcessingState,membershipRuleProcessingStatus$' {
            if ($Uri -notmatch '/beta/') { throw 'The processing status is read on beta.' }
            if ($env:TKP_TEST_GROUPREAD -eq 'refused') { throw 'Response status code does not indicate success: Forbidden (Forbidden). {"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}' }
            @{ id = ($path -split '[/?]')[1]; displayName = 'Dyn'; membershipRuleProcessingState = 'On'; membershipRuleProcessingStatus = @{ status = 'Succeeded'; errorMessage = $null; lastMembershipUpdated = '2026-11-30T06:00:00Z' } }
            break
        }
        '^groups\?' { & $u @(@{ id = 'grp1'; displayName = 'All Staff'; groupTypes = @('Unified'); mailEnabled = $true; securityEnabled = $false }, @{ id = 'grp2'; displayName = 'Dyn'; groupTypes = @('DynamicMembership'); mailEnabled = $false; securityEnabled = $true; membershipRule = "user.memberOf -any (group.objectId -in ['grp3'])" }, @{ id = 'grp3'; displayName = 'Sec'; groupTypes = @(); mailEnabled = $false; securityEnabled = $true; isAssignableToRole = $true }, @{ id = 'grp4'; displayName = 'Synced Staff'; groupTypes = @(); mailEnabled = $false; securityEnabled = $true; onPremisesSyncEnabled = $true; onPremisesSecurityIdentifier = 'S-1-5-21-1-2-3-1101'; assignedLicenses = @(@{ skuId = 'x' }) }, @{ id = 'grp5'; displayName = 'Moved From AD'; groupTypes = @(); mailEnabled = $false; securityEnabled = $true; onPremisesSecurityIdentifier = 'S-1-5-21-1-2-3-1102' }); break }
        '^groups/grp-admins/transitiveMembers/microsoft\.graph\.user' {
            if ($env:TKP_TEST_ROLEGROUP -eq 'denied') { throw 'Authorization_RequestDenied: Insufficient privileges to complete the operation.' }
            & $u @(@{ id = 'u5'; userPrincipalName = 'user1@contoso.example'; displayName = 'User One'; accountEnabled = $true; onPremisesSyncEnabled = $false }); break
        }
        '^groups/grp-admins/transitiveMembers/microsoft\.graph\.servicePrincipal' {
            if ($env:TKP_TEST_ROLEGROUP -eq 'spdenied') { throw 'Request_UnsupportedQuery: the cast is not supported.' }
            & $u @(@{ id = 'sp-deploy'; appId = 'app-deploy'; displayName = 'Deploy Pipeline'; accountEnabled = $true }); break
        }
        '^directoryObjects/u1$' { @{ '@odata.type' = '#microsoft.graph.user'; id = 'u1'; displayName = 'Admin One'; userPrincipalName = 'admin1@contoso.example'; onPremisesSyncEnabled = $false }; break }
        '^groups/.*/transitiveMembers' { & $u @(); break }
        # The owners step: plain $expand=owners, which sends each owner whole with its type, at this address only: the nested
        # $select form falls through to the registrations route, which sends no owners. a2 comes without owners, a3 with
        # Graph's 20, a4 with a user owner Graph sent no sign-in name for. TKP_TEST_APP_OWNERS=unsentFirst sends a2 first.
        '^applications\?\$select=id,appId,displayName&\$expand=owners&\$top=999$' { $apps = @(@{ id = 'a1'; appId = 'app-1'; displayName = 'Old App'; owners = @(@{ '@odata.type' = '#microsoft.graph.user'; id = 'u1'; userPrincipalName = 'admin1@contoso.example'; displayName = 'Admin One' }, @{ '@odata.type' = '#microsoft.graph.servicePrincipal'; id = 'sp7'; appId = 'app-7'; displayName = 'Deployer' }) }; @{ id = 'a2'; appId = 'app-2'; displayName = 'No Owners Sent' }; @{ id = 'a3'; appId = 'app-3'; displayName = 'Big Team'; owners = @(1..20 | ForEach-Object { @{ '@odata.type' = '#microsoft.graph.user'; id = "u-$_"; userPrincipalName = "owner$_@contoso.example" } }) }; @{ id = 'a4'; appId = 'app-4'; displayName = 'Nameless Owner'; owners = @(@{ '@odata.type' = '#microsoft.graph.user'; id = 'u9' }, @{ '@odata.type' = '#microsoft.graph.user'; id = 'u1'; userPrincipalName = 'admin1@contoso.example' }) }); if ($env:TKP_TEST_APP_OWNERS -eq 'unsentFirst') { $apps = @($apps[1]) + @($apps | Where-Object { $_.id -ne 'a2' }) }; & $u $apps; break }
        # The list of Application Proxy applications answers names alone, and each is asked for its settings: the second is
        # refused when the test says so, the third comes without settings.
        '^applications\?\$filter=onPremisesPublishing/isOnPremPublishingEnabled eq true&\$select=id,appId,displayName&\$top=999$' { if ($Uri -notmatch '/beta/') { throw 'onPremisesPublishing is read on beta.' }; & $u @(@{ id = 'px1'; appId = 'app-px1'; displayName = 'Expenses' }, @{ id = 'px2'; appId = 'app-px2'; displayName = 'Old portal' }, @{ id = 'px3'; appId = 'app-px3'; displayName = 'Wiki' }); break }
        '^applications/px1\?' { @{ id = 'px1'; onPremisesPublishing = @{ externalAuthenticationType = 'aadPreAuthentication'; internalUrl = 'http://expenses.corp.contoso.example/' } }; break }
        '^applications/px2\?' { if ($env:TKP_TEST_APPPROXY -eq 'denied') { throw 'Authorization_RequestDenied: Insufficient privileges to complete the operation.' }; @{ id = 'px2'; onPremisesPublishing = @{ externalAuthenticationType = 'passthru'; internalUrl = 'http://portal.corp.contoso.example/' } }; break }
        '^applications/px3\?' { @{ id = 'px3'; onPremisesPublishing = $null }; break }
        # The federated identity credentials of every registration, expanded, on beta, the version that documents
        # claimsMatchingExpression. a1 trusts a GitHub repository by its path and a cluster's service account, a2 a GitHub
        # repository by its numeric ids, a3 has none, and a4 came without the list. TKP_TEST_FIC=refused: the read is refused.
        '^applications\?\$select=id,appId,displayName&\$expand=federatedIdentityCredentials$' {
            if ($Uri -notmatch '/beta/') { throw 'The federated identity credentials are read on beta.' }
            if ($env:TKP_TEST_FIC -eq 'refused') { throw 'Response status code does not indicate success: Forbidden (Forbidden). {"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}' }
            & $u @(
                @{ id = 'a1'; appId = 'app-1'; displayName = 'Old App'; federatedIdentityCredentials = @(@{ id = 'f1'; name = 'deploy-main'; issuer = 'https://token.actions.githubusercontent.com'; subject = 'repo:contoso/deploy:ref:refs/heads/main'; audiences = @('api://AzureADTokenExchange'); claimsMatchingExpression = $null }, @{ id = 'f2'; name = 'aks-workload'; issuer = 'https://westus.oic.prod-aks.azure.com/tenant-guid/cluster-1/'; subject = 'system:serviceaccount:apps:worker'; audiences = @('api://AzureADTokenExchange'); claimsMatchingExpression = $null }) }
                @{ id = 'a2'; appId = 'app-2'; displayName = 'Locked App'; federatedIdentityCredentials = @(@{ id = 'f3'; name = 'release'; issuer = 'https://token.actions.githubusercontent.com'; subject = 'repo:contoso@1234/release@5678:environment:production'; audiences = @('api://AzureADTokenExchange'); claimsMatchingExpression = $null }) }
                @{ id = 'a3'; appId = 'app-3'; displayName = 'Unsaid App'; federatedIdentityCredentials = @() }
                @{ id = 'a4'; appId = 'app-4'; displayName = 'Nameless Owner' }
            )
            break
        }
        # TKP_TEST_CREDENTIALS=missing: a2 comes without its credentials and a3 without its certificates; sp1 without its secrets and sp2 without its keys.
        '^applications\?' { $answer = & $u @(@{ id = 'a1'; appId = 'app-1'; displayName = 'Old App'; signInAudience = 'AzureADMyOrg'; servicePrincipalLockConfiguration = $null; passwordCredentials = @(@{ endDateTime = '2024-01-01T00:00:00Z' }, @{ endDateTime = '2030-01-01T00:00:00Z' }); keyCredentials = @() }, @{ id = 'a2'; appId = 'app-2'; displayName = 'Locked App'; web = @{ redirectUris = @('https://*.contoso.example/a', 'http://app.contoso.example/b', 'http://localhost/c', 'https://portal.azurewebsites.net/d', 'https://bit.ly/e', 'https://portal.contoso.example/f') }; spa = @{ redirectUris = @() }; publicClient = $null; signInAudience = 'AzureADMultipleOrgs'; servicePrincipalLockConfiguration = @{ isEnabled = $true; allProperties = $true }; passwordCredentials = @(); keyCredentials = @() }, @{ id = 'a3'; appId = 'app-3'; displayName = 'Unsaid App'; signInAudience = 'AzureADMultipleOrgs'; passwordCredentials = @(); keyCredentials = @() }); if ($env:TKP_TEST_CREDENTIALS -eq 'missing') { $answer.value[1].Remove('passwordCredentials'); $answer.value[1].Remove('keyCredentials'); $answer.value[2].Remove('keyCredentials') }; $answer; break }
        "^servicePrincipals\?.*appId eq '00000002-0000-0ff1-ce00-000000000000'" { & $u @(@{ id = 'sp-exo'; appRoles = @(@{ id = 'exo-1'; value = 'full_access_as_app' }) }); break }
        # A tenant with no SharePoint Online has no service principal for it.
        "^servicePrincipals\?.*appId eq '00000003-0000-0ff1-ce00-000000000000'" { & $u @(); break }
        '^servicePrincipals/sp-exo/appRoleAssignedTo' { & $u @(@{ principalDisplayName = 'Old App'; principalId = 'sp1'; principalType = 'ServicePrincipal'; appRoleId = 'exo-1'; createdDateTime = '2025-01-01T00:00:00Z' }, @{ principalDisplayName = 'Staff'; principalId = 'g1'; principalType = 'Group'; appRoleId = '00000000-0000-0000-0000-000000000000'; createdDateTime = '2025-01-01T00:00:00Z' }); break }
        "^servicePrincipals\?.*appId eq '00000003" { & $u @(@{ id = 'sp-graph'; appId = '00000003-0000-0000-c000-000000000000'; appRoles = @(@{ id = 'role-1'; value = 'Directory.Read.All' }) }); break }
        '^servicePrincipals\?.*appId in' { & $u @(); break }
        # sp1 holds a certificate of its own (usage Verify, with no signing key beside it); sp2 is a SAML application
        # with the token signing set Entra makes: a Sign key, its Verify key and the key's password, all three with
        # the certificate's thumbprint as customKeyIdentifier (verify on a tenant with SAML applications).
        # With TKP_TEST_OWNERS set to missing, the service principals come without their owners, as Graph may send them.
        '^servicePrincipals\?' { $answer = & $u @(@{ id = 'sp1'; appId = 'app-1'; displayName = 'Old App'; owners = @(); accountEnabled = $true; servicePrincipalType = 'Application'; appOwnerOrganizationId = 'tenant-guid'; tags = @('WindowsAzureActiveDirectoryIntegratedApp'); keyCredentials = @(@{ usage = 'Verify'; endDateTime = '2027-05-05T00:00:00Z' }); passwordCredentials = @() }, @{ id = 'sp2'; appId = 'app-2'; displayName = 'Payroll SAML'; accountEnabled = $true; servicePrincipalType = 'Application'; appOwnerOrganizationId = 'tenant-guid'; preferredSingleSignOnMode = 'saml'; appRoleAssignmentRequired = $false; tags = @('WindowsAzureActiveDirectoryIntegratedApp'); owners = @(@{ id = 'u1' }); keyCredentials = @(@{ usage = 'Sign'; type = 'AsymmetricX509Cert'; customKeyIdentifier = 'QUJDRA=='; endDateTime = '2028-01-01T00:00:00Z' }, @{ usage = 'Verify'; type = 'AsymmetricX509Cert'; customKeyIdentifier = 'QUJDRA=='; endDateTime = '2028-01-01T00:00:00Z' }, @{ usage = 'Encrypt'; type = 'AsymmetricX509Cert'; customKeyIdentifier = 'RU5D'; endDateTime = '2030-01-01T00:00:00Z' }); passwordCredentials = @(@{ customKeyIdentifier = 'QUJDRA=='; endDateTime = '2028-01-01T00:00:00Z' }) }); if ($env:TKP_TEST_OWNERS -eq 'missing') { foreach ($sp in $answer.value) { $sp.Remove('owners') } }; if ($env:TKP_TEST_CREDENTIALS -eq 'missing') { $answer.value[0].Remove('passwordCredentials'); $answer.value[1].Remove('keyCredentials') }; $answer; break }
        # sp2 asks for no assignment and has two provisioning jobs, the second with a mapping without a scope.
        # TKP_TEST_PROVISIONING=denied: the jobs are refused; noSchema: the second job's schema is.
        '^servicePrincipals/sp2/synchronization/jobs$' {
            if ($Uri -notmatch '/v1\.0/') { throw 'Provisioning is read on v1.0.' }
            if ($env:TKP_TEST_PROVISIONING -eq 'denied') { throw 'Response status code does not indicate success: Forbidden (Forbidden). {"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}' }
            & $u @(@{ id = 'job.1'; templateId = 't'; status = @{ code = 'Active' } }, @{ id = 'job.2'; templateId = 't' }); break
        }
        '^servicePrincipals/sp2/synchronization/jobs/job\.1/schema$' { @{ id = 'job.1'; synchronizationRules = @(@{ name = 'out'; objectMappings = @(@{ name = 'MAPPING-NOT-SAVED'; scope = @{ groups = @(@{ clauses = @() }) } }) }) }; break }
        '^servicePrincipals/sp2/synchronization/jobs/job\.2/schema$' {
            if ($env:TKP_TEST_PROVISIONING -eq 'noSchema') { throw 'Response status code does not indicate success: Forbidden (Forbidden). {"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges to complete the operation."}}' }
            @{ id = 'job.2'; synchronizationRules = @(@{ name = 'out'; objectMappings = @(@{ name = 'a'; scope = @{ groups = @() } }, @{ name = 'b'; scope = $null }) }) }; break
        }
        '^servicePrincipals/sp-graph/appRoleAssignedTo' { & $u @(@{ principalDisplayName = 'Old App'; principalId = 'sp1'; principalType = 'ServicePrincipal'; appRoleId = 'role-1'; createdDateTime = '2025-01-01T00:00:00Z' }); break }
        '^oauth2PermissionGrants' { & $u @(@{ clientId = 'sp1'; consentType = 'AllPrincipals'; resourceId = 'sp-graph'; scope = 'User.Read openid' }); break }
        '^identityProtection/riskyUsers' { throw 'Authorization_RequestDenied: Insufficient privileges to complete the operation.'; break }
        '^identityProtection/riskyServicePrincipals' { & $u @(@{ id = 'sp1'; appId = 'app-1'; displayName = 'Old App'; isEnabled = $true; riskLevel = 'medium'; riskState = 'atRisk'; riskDetail = 'none'; riskLastUpdatedDateTime = '2026-10-10T00:00:00Z' }, @{ id = 'sp2'; displayName = 'Unsaid' }); break }
        '^identityProtection/riskDetections' { & $u @(@{ userPrincipalName = 'user1@contoso.example'; riskEventType = 'anonymizedIPAddress'; riskLevel = 'medium'; riskState = 'atRisk'; activityDateTime = '2026-10-10T00:00:00Z'; ipAddress = '203.0.113.9'; location = @{ countryOrRegion = 'US' } }); break }
        '^deviceManagement/managedDevices' {
            & $u @(
                @{ id = 'm1'; deviceName = 'LAPTOP-1'; userPrincipalName = 'admin1@contoso.example'; operatingSystem = 'Windows'; osVersion = '10.0.26100.1'; complianceState = 'compliant'; managementAgent = 'mdm'; joinType = 'azureADJoined'; autopilotEnrolled = $true; isEncrypted = $true; azureADDeviceId = 'dev-1' },
                @{ id = 'm2'; deviceName = 'OLD-PC'; userPrincipalName = 'user1@contoso.example'; operatingSystem = 'Windows'; osVersion = '10.0.19045.1'; complianceState = 'noncompliant'; managementAgent = 'configurationManagerClientMdm'; configurationManagerClientEnabledFeatures = @{ compliancePolicy = $true; deviceConfiguration = $true; windowsUpdateForBusiness = $false; endpointProtection = $false; inventory = $false; modernApps = $false; officeApps = $false; resourceAccess = $true }; joinType = 'hybridAzureADJoined'; autopilotEnrolled = $false; isEncrypted = $false; azureADDeviceId = 'dev-2' },
                @{ id = 'm3'; deviceName = 'MAC-1'; userPrincipalName = 'user1@contoso.example'; operatingSystem = 'macOS'; osVersion = '15.1'; complianceState = 'compliant'; managementAgent = 'mdm'; joinType = 'azureADRegistered'; autopilotEnrolled = $false; isEncrypted = $true; azureADDeviceId = 'dev-3' }
            ); break
        }
        '^deviceManagement/windowsAutopilotDeviceIdentities' { & $u @(@{ serialNumber = 'SN1'; manufacturer = 'Dell'; model = 'Latitude'; enrollmentState = 'enrolled'; managedDeviceId = 'm1' }); break }
        # The compliance policies and the template profiles are read on beta, the one version that documents fully
        # managed Android compliance and the Wi-Fi kinds; a read of either on v1.0 is a request this tenant does not
        # expect. Each answer carries a kind only beta documents (cp3, dc3). dc3 and dc4 carry secrets (a Wi-Fi
        # pre-shared key, a kiosk exit code, a shared secret), and dc5 to dc8 content (a custom payload, VPN XML, an
        # edition upgrade licence, a Defender onboarding blob): the profile settings file must hold none of it.
        { $_ -match '^deviceManagement/(deviceCompliancePolicies|deviceConfigurations)' -and $Uri -notmatch '/beta/' } { throw "The Intune policy lists are read on beta: $path" }
        # The iOS policy leaves its passcode length unset, which Graph sends as null and the settings file keeps.
        # TKP_TEST_EXCLUDED: the iOS policy, and a macOS one that requires System Integrity Protection, carry the assignments
        # $script:FixtureAssignments gives for the kind named. =only: assigned only to an excluded group, which reaches
        # nobody; =mixed: each is assigned to a group and excludes another.
        '^deviceManagement/deviceCompliancePolicies' {
            $list = @(@{ id = 'cp1'; displayName = 'Windows compliance'; '@odata.type' = '#microsoft.graph.windows10CompliancePolicy'; bitLockerEnabled = $true; deviceThreatProtectionEnabled = $true; deviceThreatProtectionRequiredSecurityLevel = 'low'; assignments = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) }, @{ id = 'cp2'; displayName = 'iOS compliance'; '@odata.type' = '#microsoft.graph.iosCompliancePolicy'; securityBlockJailbrokenDevices = $true; advancedThreatProtectionRequiredSecurityLevel = 'notSet'; passcodeRequired = $true; passcodeMinimumLength = $null; osMinimumVersion = '18.0'; scheduledActionsForRule = @(@{ ruleName = 'x' }); assignments = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) }, @{ id = 'cp3'; displayName = 'Android fully managed'; '@odata.type' = '#microsoft.graph.androidDeviceOwnerCompliancePolicy'; roleScopeTagIds = @('0'); securityBlockJailbrokenDevices = $true; deviceThreatProtectionEnabled = $false; deviceThreatProtectionRequiredSecurityLevel = 'unavailable'; advancedThreatProtectionRequiredSecurityLevel = 'low'; assignments = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) })
            if ($env:TKP_TEST_EXCLUDED) {
                $reach = & $script:FixtureAssignments $env:TKP_TEST_EXCLUDED
                @($list | Where-Object { $_.id -eq 'cp2' })[0].assignments = $reach
                $list += @{ id = 'cp4'; displayName = 'macOS compliance'; '@odata.type' = '#microsoft.graph.macOSCompliancePolicy'; systemIntegrityProtectionEnabled = $true; assignments = $reach }
            }
            & $u $list; break
        }
        # The template intents (beta): an older Defender for Endpoint baseline assigned to a group, which blocks the one
        # rule the AV baseline policy (sc1) also blocks, so EP-008 counts as it did before intents were read.
        { $_ -match '^deviceManagement/(templates|intents)' -and $Uri -notmatch '/beta/' } { throw "The template intents are read on beta: $path" }
        '^deviceManagement/templates' { & $u @(@{ id = 'tpl-mde'; displayName = 'Microsoft Defender for Endpoint baseline'; templateType = 'advancedThreatProtectionSecurityBaseline'; templateSubtype = 'none'; platformType = 'windows10AndLater' }); break }
        '^deviceManagement/intents/in1/assignments' { & $u @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }); break }
        '^deviceManagement/intents/in1/settings' { & $u @(@{ '@odata.type' = '#microsoft.graph.deviceManagementStringSettingInstance'; id = 'is1'; definitionId = 'deviceConfiguration--windows10EndpointProtectionConfiguration_defenderEmailContentExecutionType'; valueJson = '"block"'; value = 'block' }, @{ '@odata.type' = '#microsoft.graph.deviceManagementStringSettingInstance'; id = 'is2'; definitionId = 'deviceConfiguration--windows10EndpointProtectionConfiguration_defenderScanType'; valueJson = '"quick"'; value = 'quick' }); break }
        '^deviceManagement/intents' { & $u @(@{ id = 'in1'; displayName = 'MDE baseline (template)'; templateId = 'tpl-mde'; isAssigned = $true; lastModifiedDateTime = '2026-06-01T00:00:00Z' }); break }
        '^deviceManagement/deviceConfigurations' { & $u @(@{ id = 'dc1'; displayName = 'Wi-Fi'; '@odata.type' = '#microsoft.graph.windowsWifiConfiguration'; assignments = @() }, @{ id = 'dc2'; displayName = 'Update ring'; '@odata.type' = '#microsoft.graph.windowsUpdateForBusinessConfiguration'; deadlineForQualityUpdatesInDays = 3; deadlineForFeatureUpdatesInDays = 7; deadlineGracePeriodInDays = 2; qualityUpdatesDeferralPeriodInDays = 0; assignments = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) }, @{ id = 'dc3'; displayName = 'Corporate Wi-Fi'; '@odata.type' = '#microsoft.graph.iosEnterpriseWiFiConfiguration'; roleScopeTagIds = @('0'); supportsScopeTags = $true; ssid = 'CORP'; wiFiSecurityType = 'wpa2Enterprise'; eapType = 'eapTls'; preSharedKey = 'FIXTURE-PSK-123'; preSharedKeyIsSet = $true; assignments = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) }, @{ id = 'dc4'; displayName = 'Kiosk phones'; '@odata.type' = '#microsoft.graph.androidDeviceOwnerGeneralDeviceConfiguration'; kioskModeExitCode = 'FIXTURE-EXIT-4321'; isKioskModeExitCodeSet = $true; passwordMinimumLength = 8; passwordRequiredType = 'numericComplex'; vpnSharedSecret = 'FIXTURE-SECRET-777'; welcomeMessage = 'FIXTURE-LONG-VALUE-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ'; unlockPasscode = 'FIXTURE-PASSCODE-55'; enrollmentToken = 'FIXTURE-TOKEN-66'; rootCertificate = 'FIXTURE-CERT-77'; assignments = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) }, @{ id = 'dc5'; displayName = 'Custom iOS'; '@odata.type' = '#microsoft.graph.iosCustomConfiguration'; payloadName = 'Mail'; payloadFileName = 'mail.mobileconfig'; payload = 'RklYVFVSRS1QQVlMT0FELTk5OQ=='; assignments = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) }, @{ id = 'dc6'; displayName = 'VPN'; '@odata.type' = '#microsoft.graph.windows10VpnConfiguration'; connectionName = 'Corp VPN'; eapXml = 'RklYVFVSRS1FQVAtWE1M'; customXml = '<VPNProfile>FIXTURE-CUSTOM-XML</VPNProfile>'; assignments = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) }, @{ id = 'dc7'; displayName = 'Edition upgrade'; '@odata.type' = '#microsoft.graph.editionUpgradeConfiguration'; licenseType = 'productKey'; license = 'FIXTURE-LICENCE-FILE-CONTENT'; targetEdition = 'windows10Enterprise'; assignments = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) }, @{ id = 'dc8'; displayName = 'Defender onboarding'; '@odata.type' = '#microsoft.graph.windowsDefenderAdvancedThreatProtectionConfiguration'; allowSampleSharing = $true; advancedThreatProtectionOnboardingBlob = 'FIXTURE-ONBOARDING-BLOB'; advancedThreatProtectionOffboardingBlob = 'FIXTURE-OFFBOARD'; onboardingNote = "FIXTURE-MULTI`nLINE"; trailingNote = "FIXTURE-TRAILING`n"; assignments = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) }); break }
        '^deviceManagement/configurationPolicies/sc1/settings' {
            $ch = { param([string] $Def, [string] $Val, $Children = @()) @{ settingInstance = @{ settingDefinitionId = $Def; choiceSettingValue = @{ value = $Val; children = $Children } } } }
            & $u @(
                (& $ch 'device_vendor_msft_policy_config_defender_allowrealtimemonitoring' 'device_vendor_msft_policy_config_defender_allowrealtimemonitoring_1'),
                (& $ch 'device_vendor_msft_policy_config_defender_allowcloudprotection' 'device_vendor_msft_policy_config_defender_allowcloudprotection_1'),
                (& $ch 'device_vendor_msft_policy_config_defender_puaprotection' 'device_vendor_msft_policy_config_defender_puaprotection_1'),
                (& $ch 'device_vendor_msft_policy_config_defender_submitsamplesconsent' 'device_vendor_msft_policy_config_defender_submitsamplesconsent_1'),
                (& $ch 'device_vendor_msft_policy_config_defender_schedulescanday' 'device_vendor_msft_policy_config_defender_schedulescanday_8'),
                (& $ch 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_blockexecutablecontentfromemailclientandwebmail' 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_blockexecutablecontentfromemailclientandwebmail_block'),
                (& $ch 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_blockwin32apicallsfromofficemacros' 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_blockwin32apicallsfromofficemacros_audit'),
                @{ settingInstance = @{ settingDefinitionId = 'device_vendor_msft_policy_config_defender_attacksurfacereductiononlyexclusions'; simpleSettingCollectionValue = @(@{ value = 'C:\Tools\legacy.exe' }, @{ value = 'C:\Build' }) } }
            ); break
        }
        '^deviceManagement/configurationPolicies/sc2/settings' {
            & $u @(
                @{ settingInstance = @{ settingDefinitionId = 'device_vendor_msft_bitlocker_requiredeviceencryption'; choiceSettingValue = @{ value = 'device_vendor_msft_bitlocker_requiredeviceencryption_1'; children = @() } } },
                @{ settingInstance = @{ settingDefinitionId = 'device_vendor_msft_bitlocker_encryptionmethodbydrivetype'; choiceSettingValue = @{ value = 'device_vendor_msft_bitlocker_encryptionmethodbydrivetype_1'; children = @(@{ settingDefinitionId = 'device_vendor_msft_bitlocker_encryptionmethodbydrivetype_encryptionmethodwithxtsosdropdown_name'; choiceSettingValue = @{ value = 'device_vendor_msft_bitlocker_encryptionmethodbydrivetype_encryptionmethodwithxtsosdropdown_name_7'; children = @() } }) } } },
                @{ settingInstance = @{ settingDefinitionId = 'device_vendor_msft_bitlocker_systemdrivesrecoveryoptions'; groupSettingCollectionValue = @(@{ children = @(@{ settingDefinitionId = 'device_vendor_msft_bitlocker_systemdrivesrecoveryoptions_osrequireactivedirectorybackup_name'; choiceSettingValue = @{ value = 'device_vendor_msft_bitlocker_systemdrivesrecoveryoptions_osrequireactivedirectorybackup_name_1'; children = @() } }) }) } },
                @{ settingInstance = @{ settingDefinitionId = 'device_vendor_msft_laps_policies_passwordagedays'; simpleSettingValue = @{ value = 30 } } },
                # A long text value, as an App Control for Business policy's XML is: it is saved whole.
                @{ settingInstance = @{ settingDefinitionId = 'device_vendor_msft_policy_config_applicationcontrol_policies_{policyguid}_xml'; simpleSettingValue = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationStringSettingValue'; value = $script:LongXmlValue } } }
            ); break
        }
        '^deviceManagement/configurationPolicies/sc3/settings' {
            & $u @(
                @{ settingInstance = @{ settingDefinitionId = 'device_vendor_msft_laps_policies_backupdirectory'; choiceSettingValue = @{ value = 'device_vendor_msft_laps_policies_backupdirectory_1'; children = @() } } },
                @{ settingInstance = @{ settingDefinitionId = 'device_vendor_msft_laps_policies_postauthenticationactions'; choiceSettingValue = @{ value = 'device_vendor_msft_laps_policies_postauthenticationactions_3'; children = @() } } },
                # Secret settings in both of Microsoft's value states: the plaintext and the token never reach evidence.
                @{ settingInstance = @{ settingDefinitionId = 'vendor_msft_fixture_secret_plain'; simpleSettingValue = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSecretSettingValue'; value = 'FIXTURE-PLAIN-SECRET'; valueState = 'notEncrypted' } } },
                @{ settingInstance = @{ settingDefinitionId = 'vendor_msft_fixture_secret_token'; simpleSettingCollectionValue = @(@{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationStringSettingValue'; value = 'fixture-visible' }, @{ value = 'FIXTURE-TOKEN-0xAB12'; valueState = 'encryptedValueToken' }) } }
            ); break
        }
        # An unassigned policy: Disable Local Admin Merge and a removable storage setting are kept, and nothing else of it.
        '^deviceManagement/configurationPolicies/sc5/settings' {
            & $u @(
                @{ settingInstance = @{ settingDefinitionId = 'com.apple.systempolicy.control_enableassessment'; choiceSettingValue = @{ value = 'com.apple.systempolicy.control_enableassessment_true'; children = @() } } },
                @{ settingInstance = @{ settingDefinitionId = 'com.apple.security.firewall_enablefirewall'; choiceSettingValue = @{ value = 'com.apple.security.firewall_enablefirewall_true'; children = @() } } }
            ); break
        }
        '^deviceManagement/configurationPolicies/sc4/settings' {
            if ($env:TKP_TEST_DRAFT -eq 'refused') { throw 'Response status code does not indicate success: Forbidden (Forbidden). {"error":{"code":"Forbidden","message":"draft refused"}}' }
            & $u @(
                @{ settingInstance = @{ settingDefinitionId = 'device_vendor_msft_defender_configuration_disablelocaladminmerge'; choiceSettingValue = @{ value = 'device_vendor_msft_defender_configuration_disablelocaladminmerge_1'; children = @() } } },
                @{ settingInstance = @{ settingDefinitionId = 'device_vendor_msft_defender_configuration_devicecontrol_policygroups_{groupid}'; groupSettingCollectionValue = @(@{ children = @(@{ settingDefinitionId = 'device_vendor_msft_defender_configuration_devicecontrol_policygroups_{groupid}_secret'; simpleSettingValue = @{ '@odata.type' = '#microsoft.graph.deviceManagementConfigurationSecretSettingValue'; value = 'FIXTURE-DRAFT-SECRET'; valueState = 'notEncrypted' } }) }) } },
                @{ settingInstance = @{ settingDefinitionId = 'device_vendor_msft_policy_config_storage_removablediskdenywriteaccess'; simpleSettingValue = @{ value = 'FIXTURE-DRAFT-PLAIN' } } },
                @{ settingInstance = @{ settingDefinitionId = 'device_vendor_msft_policy_config_draft_script'; simpleSettingValue = @{ value = 'FIXTURE-DRAFT-SCRIPT' } } }
            ); break
        }
        '^deviceManagement/configurationPolicies' {
            & $u @(
                @{ id = 'sc1'; name = 'AV baseline'; platforms = 'windows10'; technologies = 'mdm'; templateReference = @{ templateFamily = 'endpointSecurityAntivirus'; templateDisplayName = 'Microsoft Defender Antivirus' }; settingCount = 12; assignments = @(@{ id = 'a'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }, @{ id = 'b'; target = @{ '@odata.type' = '#microsoft.graph.exclusionGroupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) },
                @{ id = 'sc2'; name = 'BitLocker'; platforms = 'windows10'; technologies = 'mdm'; templateReference = @{ templateFamily = 'endpointSecurityDiskEncryption'; templateDisplayName = 'BitLocker' }; settingCount = 8; assignments = @(@{ id = 'a'; target = @{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget'; deviceAndAppManagementAssignmentFilterType = 'include' } }) },
                # One of sc3's assignments does not say its target, which says nothing of whom it reaches; the other includes a
                # group, which settles that sc3 reaches somebody.
                @{ id = 'sc3'; name = 'LAPS'; platforms = 'windows10'; technologies = 'mdm'; templateReference = @{ templateFamily = 'endpointSecurityAccountProtection'; templateDisplayName = 'Local admin password solution (Windows LAPS)' }; settingCount = 4; assignments = @(@{ id = 'a' }, @{ id = 'b'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) },
                @{ id = 'sc4'; name = 'Firewall draft'; platforms = 'windows10'; technologies = 'mdm'; templateReference = @{ templateFamily = 'endpointSecurityFirewall'; templateDisplayName = 'Firewall' }; settingCount = 3; assignments = @() }
                # TKP_TEST_EXCLUDED: a macOS policy that turns Gatekeeper and the firewall on, assigned as the compliance policies
                # are, except with untyped, where it is assigned to a group, so that only the compliance policies are not known.
                $(if ($env:TKP_TEST_EXCLUDED) { @{ id = 'sc5'; name = 'macOS hardening'; platforms = 'macOS'; technologies = 'mdm,appleRemoteManagement'; templateReference = @{ templateFamily = 'none'; templateDisplayName = $null }; settingCount = 2; assignments = (& $script:FixtureAssignments $(if ($env:TKP_TEST_EXCLUDED -eq 'untyped') { 'mixed' } else { $env:TKP_TEST_EXCLUDED })) } })
            ); break
        }
        '^deviceAppManagement/managedAppPolicies' { & $u @(@{ id = 'mam1'; displayName = 'iOS MAM'; '@odata.type' = '#microsoft.graph.iosManagedAppProtection'; isAssigned = $true; deployedAppCount = 12 }, @{ id = 'mam2'; displayName = 'Android MAM draft'; '@odata.type' = '#microsoft.graph.androidManagedAppProtection'; isAssigned = $false; deployedAppCount = 0 }); break }
        '^deviceManagement/windowsFeatureUpdateProfiles' { & $u @(@{ id = 'fu1'; displayName = 'Windows 11 25H2'; featureUpdateVersion = 'Windows 11, version 25H2'; endOfSupportDate = [datetime]::UtcNow.AddYears(3).ToString('yyyy-MM-ddT00:00:00Z'); assignments = @(@{ id = 'a'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) }); break }
        '^deviceAppManagement/mobileApps' { & $u @(@{ id = 'app1'; displayName = 'Company Portal'; publisher = 'Microsoft'; '@odata.type' = '#microsoft.graph.winGetApp' }); break }
        '^deviceManagement/applePushNotificationCertificate$' { if ($env:TKP_TEST_APNS -eq 'missing') { throw 'Response status code does not indicate success: NotFound (Not Found).' }; @{ appleIdentifier = 'apple@contoso.example'; expirationDateTime = '2026-11-20T00:00:00Z'; topicIdentifier = 'com.apple.mgmt.x' }; break }
        '^deviceManagement/roleAssignments' { & $u @(@{ id = 'ra1'; displayName = 'Help desk'; scopeType = 'allDevicesAndLicensedUsers'; members = @('g1', 'g2'); scopeMembers = @(); resourceScopes = @(); roleDefinition = @{ id = 'rd1'; displayName = 'Help Desk Operator'; isBuiltIn = $true } }, @{ id = 'ra2'; displayName = 'Mac team'; scopeType = 'resourceScope'; members = @('g3'); scopeMembers = @('g9'); resourceScopes = @('g9'); roleDefinition = @{ id = 'rd2'; displayName = 'Policy and Profile manager'; isBuiltIn = $true } }); break }
        '^deviceManagement/roleScopeTags' { & $u @(@{ id = '0'; displayName = 'Default'; isBuiltIn = $true }, @{ id = '1'; displayName = 'Mac'; isBuiltIn = $false }); break }
        # The list leaves the approver groups out, as Microsoft's Zero Trust Assessment says it can; each policy's own read has them.
        '^deviceManagement/operationApprovalPolicies/p1$' { if ($env:TKP_TEST_APPROVAL -eq 'refused') { throw 'Response status code does not indicate success: Forbidden (Forbidden). {"error":{"code":"Forbidden","message":"approval refused"}}' }; @{ id = 'p1'; displayName = 'Wipe needs a second admin'; policyType = 'deviceWipe'; approverGroupIds = @('g-approvers') }; break }
        '^deviceManagement/operationApprovalPolicies' { & $u @(@{ id = 'p1'; displayName = 'Wipe needs a second admin'; policyType = 'deviceWipe'; policyPlatform = 'notApplicable' }); break }
        '^admin/serviceAnnouncement/issues' { & $u @(@{ id = 'EX1'; title = 'Mail delays'; service = 'Exchange Online'; feature = 'Delivery'; classification = 'advisory'; status = 'serviceDegradation'; isResolved = $false; startDateTime = '2026-10-13T00:00:00Z' }, @{ id = 'TM2'; title = 'Meetings cannot start'; service = 'Microsoft Teams'; classification = 'incident'; status = 'investigating'; isResolved = $false }, @{ id = 'OLD'; title = 'Fixed last week'; service = 'SharePoint Online'; classification = 'incident'; isResolved = $true }); break }
        '^admin/serviceAnnouncement/messages' {
            & $u @(
                @{ id = 'MC1'; title = 'A setting changes unless you choose'; category = 'planForChange'; severity = 'high'; isMajorChange = $true; actionRequiredByDateTime = [datetime]::UtcNow.AddDays(20.5).ToString('o'); services = @('Microsoft Entra', 'Microsoft Teams') }
                @{ id = 'MC2'; title = 'News with no date'; category = 'stayInformed'; severity = 'normal'; isMajorChange = $false; actionRequiredByDateTime = $null; services = @('Microsoft 365 suite') }
                @{ id = 'MC3'; title = 'Acted on last year'; category = 'planForChange'; severity = 'normal'; isMajorChange = $true; actionRequiredByDateTime = '2025-06-01T00:00:00Z'; services = @('Exchange Online') }
            ); break
        }
        # The Mac and iPhone enrollment profiles of the token: the Mac ones carry the local administrator's name and
        # password, which never reach evidence.
        # The devices of one profile (24561): the first Mac profile has one, the second none. Their serial numbers never reach evidence.
        '^deviceManagement/depOnboardingSettings/dep1/importedAppleDeviceIdentities' { & $u @(if ([uri]::UnescapeDataString($Uri) -match "requestedEnrollmentProfileId eq 'ep1'") { @{ id = 'ad1'; serialNumber = 'FIXTURE-SERIAL'; requestedEnrollmentProfileId = 'ep1'; discoverySource = 'deviceEnrollmentProgram' } }); break }
        # App protection, beta, for the access settings (51013, 51019): the Android policy has no appActionIfUnableToAuthenticateUser.
        # TKP_TEST_CONDITIONS=refused: Intune refuses the attestation properties (EP-051's own read) and nothing else.
        { $_ -match '^deviceAppManagement/androidManagedAppProtections' -and $env:TKP_TEST_CONDITIONS -eq 'refused' -and $Uri -match 'SafetyNet' } { throw 'Response status code does not indicate success: BadRequest (Bad Request). {"error":{"code":"BadRequest","message":"no such property"}}' }
        '^deviceAppManagement/iosManagedAppProtections' { & $u @(@{ id = 'mam1'; displayName = 'iOS MAM'; isAssigned = $true; pinRequired = $true; organizationalCredentialsRequired = $false; periodOnlineBeforeAccessCheck = 'PT30M'; appActionIfUnableToAuthenticateUser = 'block'; deviceComplianceRequired = $true; appActionIfDeviceComplianceRequired = 'wipe'; customBrowserProtocol = 'FIXTURE-BROWSER' }); break }
        '^deviceAppManagement/androidManagedAppProtections' { & $u @(@{ id = 'mam2'; displayName = 'Android MAM draft'; isAssigned = $false; pinRequired = $true; organizationalCredentialsRequired = $false; periodOnlineBeforeAccessCheck = 'PT12H'; deviceComplianceRequired = $false; requiredAndroidSafetyNetDeviceAttestationType = 'none' }); break }
        '^deviceManagement/depOnboardingSettings/dep1/enrollmentProfiles' {
            # TKP_TEST_ADE=untyped: one Mac profile whose kind Graph did not send.
            if ($env:TKP_TEST_ADE -eq 'untyped') { & $u @(@{ id = 'ep9'; displayName = 'Macs'; isDefault = $true; adminAccountUserName = 'fixture-admin'; depProfileAdminAccountPasswordRotationSetting = $null }); break }
            & $u @(
                @{ id = 'ep1'; '@odata.type' = '#microsoft.graph.depMacOSEnrollmentProfile'; displayName = 'Macs'; isDefault = $true; adminAccountUserName = 'fixture-admin'; adminAccountFullName = 'fixture-admin'; adminAccountPassword = 'FIXTURE-ADE-PASSWORD'; hideAdminAccount = $true; depProfileAdminAccountPasswordRotationSetting = @{ autoRotationPeriodInDays = 30; depProfileDelayAutoRotationSetting = @{ onRetrievalAutoRotatePasswordEnabled = $true; onRetrievalDelayAutoRotatePasswordInHours = 4 } } }
                @{ id = 'ep2'; '@odata.type' = '#microsoft.graph.depMacOSEnrollmentProfile'; displayName = 'Lab Macs'; isDefault = $false; adminAccountUserName = 'fixture-admin'; adminAccountPassword = 'FIXTURE-ADE-PASSWORD'; depProfileAdminAccountPasswordRotationSetting = $null }
                @{ id = 'ep3'; '@odata.type' = '#microsoft.graph.depIOSEnrollmentProfile'; displayName = 'iPhones'; isDefault = $true }
            ); break
        }
        # The managed Google Play binding carries enrolment tokens and QR codes, and the owner; none reaches evidence.
        '^deviceManagement/androidManagedStoreAccountEnterpriseSettings$' { if ($env:TKP_TEST_ANDROID -eq 'missing') { throw 'Response status code does not indicate success: NotFound (Not Found).' }; if ($env:TKP_TEST_ANDROID -eq 'denied') { throw 'Response status code does not indicate success: Forbidden (Forbidden). {"error":{"code":"Forbidden","message":"ResourceNotFound: the caller cannot see the account"}}' }; @{ id = 'ae1'; bindStatus = 'boundAndValidated'; lastAppSyncStatus = 'success'; lastAppSyncDateTime = [datetime]::UtcNow.AddHours(-30).ToString('o'); ownerUserPrincipalName = 'owner@contoso.example'; ownerOrganizationName = 'Contoso'; managedGooglePlayEnterpriseType = 'managedGoogleDomain'; companyCodes = @(@{ enrollmentToken = 'FIXTURE-ENROLLMENT-TOKEN'; qrCodeContent = 'FIXTURE-QR'; qrCodeImage = @{ type = 'image/png'; value = 'FIXTURE-QR' } }) }; break }
        '^deviceManagement/intuneBrandingProfiles' {
            & $u @(
                @{ id = 'b0'; profileName = 'Default'; isDefaultProfile = $true; displayName = 'Contoso'; privacyUrl = $null; contactITPhoneNumber = 'FIXTURE-PHONE'; contactITEmailAddress = ''; themeColorLogo = @{ type = 'image/png'; value = 'FIXTURE-LOGO' } }
                @{ id = 'b1'; profileName = 'Sales'; isDefaultProfile = $false; displayName = ''; privacyUrl = 'https://contoso.example/privacy'; lightBackgroundLogo = @{ type = 'image/png'; value = 'FIXTURE-LOGO' } }
            ); break
        }
        '^organization/([^/?]+)\?\$select=mobileDeviceManagementAuthority$' { @{ id = $Matches[1]; mobileDeviceManagementAuthority = 'intune' }; break }
        '^deviceManagement/depOnboardingSettings' { & $u @(@{ id = 'dep1'; tokenName = 'Apple Business Manager'; appleIdentifier = 'apple@contoso.example'; tokenType = 'dep'; tokenExpirationDateTime = '2027-03-01T00:00:00Z'; lastSuccessfulSyncDateTime = '2026-10-13T00:00:00Z'; lastSyncErrorCode = 0 }); break }
        '^deviceManagement/ndesConnectors' { & $u @(@{ id = 'c1'; displayName = 'Certificate Connector'; machineName = 'PKI01'; state = 'active'; lastConnectionDateTime = [datetime]::UtcNow.AddHours(-2).ToString('o'); connectorVersion = '6.2406.0.1001' }, @{ id = 'c2'; displayName = 'Certificate Connector'; machineName = 'PKI02'; state = 'inactive'; lastConnectionDateTime = [datetime]::UtcNow.AddDays(-12.5).ToString('o') }, @{ id = 'c3'; displayName = 'Certificate Connector'; machineName = 'PKI03'; state = 'none' }); break }
        '^directory/subscriptions' { & $u @(@{ id = 'sub1'; skuPartNumber = 'SPB'; skuId = 's1'; status = 'Enabled'; isTrial = $false; totalLicenses = 12; createdDateTime = '2024-01-01T00:00:00Z'; nextLifecycleDateTime = '2027-01-01T00:00:00Z' }, @{ id = 'sub2'; skuPartNumber = 'TEAMS_PREMIUM'; skuId = 's2'; status = 'Warning'; isTrial = $true; totalLicenses = 25; nextLifecycleDateTime = '2026-11-01T00:00:00Z' }); break }
        '^reports/servicePrincipalSignInActivities' {
            & $u @(
                @{ id = 'a1'; appId = 'app-1'; lastSignInActivity = @{ lastSignInDateTime = '2026-10-01T00:00:00Z' }; applicationAuthenticationClientSignInActivity = @{ lastSignInDateTime = '2026-10-12T08:00:00Z' }; delegatedClientSignInActivity = @{ lastSignInDateTime = $null } }
                @{ id = 'a2'; appId = 'app-2'; lastSignInActivity = @{} }
            ); break
        }
        '^deviceAppManagement/vppTokens' { & $u @(@{ organizationName = 'Contoso'; appleId = 'apple@contoso.example'; state = 'valid'; expirationDateTime = '2027-06-01T00:00:00Z'; lastSyncDateTime = '2026-10-12T00:00:00Z' }); break }
        '^deviceManagement/deviceEnrollmentConfigurations' { & $u @(@{ id = 'er1'; displayName = 'All users and all devices'; '@odata.type' = '#microsoft.graph.deviceEnrollmentPlatformRestrictionsConfiguration'; priority = 0; windowsRestriction = @{ platformBlocked = $false; personalDeviceEnrollmentBlocked = $true }; macOSRestriction = @{ platformBlocked = $false; personalDeviceEnrollmentBlocked = $false }; assignments = @() }, @{ id = 'whfb'; displayName = 'All users and all devices'; '@odata.type' = '#microsoft.graph.deviceEnrollmentWindowsHelloForBusinessConfiguration'; priority = 0; state = 'enabled'; pinMinimumLength = 6; securityDeviceRequired = $true; unlockWithBiometricsEnabled = $true; assignments = @() }, @{ id = 'er2'; displayName = 'iOS pilot'; '@odata.type' = '#microsoft.graph.deviceEnrollmentPlatformRestrictionConfiguration'; priority = 1; platformType = 'ios'; platformRestriction = @{ platformBlocked = $false; personalDeviceEnrollmentBlocked = $true }; deviceEnrollmentConfigurationType = 'singlePlatformRestriction'; assignments = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.allLicensedUsersAssignmentTarget'; deviceAndAppManagementAssignmentFilterType = 'none' } }, @{ id = 'a2'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP'; deviceAndAppManagementAssignmentFilterId = 'f1'; deviceAndAppManagementAssignmentFilterType = 'include' } }) }); break }
        '^deviceManagement/complianceManagementPartners' { & $u @(@{ id = 'jamf'; displayName = 'Jamf'; partnerState = 'enabled'; lastHeartbeatDateTime = '2026-10-13T00:00:00Z'; macOsOnboarded = $true; iosOnboarded = $false; macOsEnrollmentAssignments = @(@{ target = @{ groupId = 'g1' } }) }); break }
        '^deviceManagement/deviceManagementPartners' { & $u @(); break }
        '^deviceManagement/mobileThreatDefenseConnectors' { & $u @(@{ id = 'fc780465-2017-40d4-a0c5-307022471b92'; partnerState = 'enabled'; windowsEnabled = $true; macEnabled = $true; lastHeartbeatDateTime = $(if ($env:TKP_FIXTURE_HEARTBEAT) { $env:TKP_FIXTURE_HEARTBEAT } else { [datetime]::UtcNow.ToString('yyyy-MM-ddT00:00:00Z') }) }); break }
        '^deviceManagement/managedDeviceCleanupRules' { & $u @(@{ id = 'r1'; displayName = 'Windows 90d'; deviceCleanupRulePlatformType = 'windows'; deviceInactivityBeforeRetirementInDays = 90 }); break }
        '^informationProtection/bitlocker/recoveryKeys' { & $u @(@{ id = 'k1'; deviceId = 'dev-1'; volumeType = 'operatingSystemVolume' }, @{ id = 'k2'; deviceId = 'dev-1'; volumeType = 'fixedDataVolume' }); break }
        '^identity/conditionalAccess/policies$' { & $u @(); break }
        '^identity/conditionalAccess/namedLocations$' { & $u @(); break }
        '^identity/conditionalAccess/authenticationContextClassReferences$' { & $u @(); break }
        # Agent identities, the blueprint they are made from and its service principal: owners come with each list,
        # sponsors in a second pass. tests/AgentIdentities.Tests.ps1 has the cases; this is one of each.
        '^servicePrincipals/microsoft\.graph\.agentIdentity\?\$select=id&\$expand=sponsors' { & $u @(@{ id = 'ag1'; sponsors = @(@{ id = 'u1' }) }); break }
        '^servicePrincipals/microsoft\.graph\.agentIdentity\?' { & $u @(@{ id = 'ag1'; appId = 'ag-app-1'; displayName = 'Invoice agent'; accountEnabled = $true; createdDateTime = '2026-06-01T00:00:00Z'; agentIdentityBlueprintId = 'bp-app-1'; owners = @(@{ id = 'u1' }) }); break }
        '^servicePrincipals/microsoft\.graph\.agentIdentityBlueprintPrincipal\?\$select=id&\$expand=sponsors' { & $u @(@{ id = 'bpp1'; sponsors = @() }); break }
        '^servicePrincipals/microsoft\.graph\.agentIdentityBlueprintPrincipal\?' { & $u @(@{ id = 'bpp1'; appId = 'bp-app-1'; displayName = 'Invoice blueprint'; accountEnabled = $true; appOwnerOrganizationId = 'tenant-guid'; appRoleAssignmentRequired = $false; appRoles = @(); owners = @(@{ id = 'u1' }) }); break }
        '^applications/microsoft\.graph\.agentIdentityBlueprint\?\$select=id&\$expand=sponsors' { & $u @(@{ id = 'bp1'; sponsors = @(@{ id = 'u1' }) }); break }
        '^applications/microsoft\.graph\.agentIdentityBlueprint\?' { & $u @(@{ id = 'bp1'; appId = 'bp-app-1'; displayName = 'Invoice blueprint'; createdDateTime = '2026-05-01T00:00:00Z'; signInAudience = 'AzureADMyOrg'; passwordCredentials = @(); keyCredentials = @(); web = @{ redirectUris = @() }; owners = @(@{ id = 'u1' }) }); break }
        '^applications/bp1/microsoft\.graph\.agentIdentityBlueprint/inheritablePermissions' { & $u @(); break }
        '^users/microsoft\.graph\.agentUser\?' { & $u @(); break }
        default { throw "Unexpected Graph call in test: $path" }
    }
}
