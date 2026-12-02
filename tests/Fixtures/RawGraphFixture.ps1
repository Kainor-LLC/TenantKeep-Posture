# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The Graph documents the Entra collector saves whole, as Microsoft's v1.0 pages show them (beta where the collector
# reads beta), with every property that holds text, for tests/ShareCopy.Tests.ps1: each property is classified as a name
# or not, so a value of Microsoft's (notRequired, enabledForCount) is never hidden as a name in a copy made to share.
# Written from Microsoft's resource pages for each type (verify against a live tenant: no tenant was read for this).
# Synthetic data only: the names are made up, the ids are made up.

function Get-RawGraphDocument {
    <#
    .SYNOPSIS
        Evidence name to document, for each Graph document the collectors save whole. Names of the tenant's own are
        Fernvale's (a made-up company); every other text is a value Microsoft sends alike to every tenant.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param()

    $group = 'a1000000-0000-4000-8000-0000000000a1'
    $user = 'a1000000-0000-4000-8000-0000000000b1'
    $target = { param([string] $Id = 'all_users', [hashtable] $More = @{}) $t = [ordered]@{ targetType = 'group'; id = $Id; isRegistrationRequired = $false }; foreach ($k in $More.get_Keys()) { $t[$k] = $More[$k] }; $t }
    $state = { param([string] $State) [ordered]@{ state = $State; includeTarget = [ordered]@{ targetType = 'group'; id = 'all_users' }; excludeTarget = [ordered]@{ targetType = 'group'; id = '00000000-0000-0000-0000-000000000000' } } }
    $access = { param([string] $Kind, [string] $Who) [ordered]@{ usersAndGroups = [ordered]@{ accessType = $Kind; targets = @([ordered]@{ target = $Who; targetType = 'user' }) }; applications = [ordered]@{ accessType = $Kind; targets = @([ordered]@{ target = 'AllApplications'; targetType = 'application' }) } } }
    $restriction = { param([string] $Type, $Lifetime) [ordered]@{ restrictionType = $Type; state = 'enabled'; maxLifetime = $Lifetime; restrictForAppsCreatedAfterDateTime = '2019-10-19T10:37:00Z' } }
    $crossTenant = [ordered]@{
        inboundTrust = [ordered]@{ isMfaAccepted = $true; isCompliantDeviceAccepted = $false; isHybridAzureADJoinedDeviceAccepted = $false }
        b2bCollaborationOutbound = & $access 'allowed' 'AllUsers'; b2bCollaborationInbound = & $access 'allowed' 'AllUsers'
        b2bDirectConnectOutbound = & $access 'blocked' 'AllUsers'; b2bDirectConnectInbound = & $access 'blocked' $group
        automaticUserConsentSettings = [ordered]@{ inboundAllowed = $false; outboundAllowed = $false }
        tenantRestrictions = [ordered]@{ devices = $null; usersAndGroups = [ordered]@{ accessType = 'blocked'; targets = @([ordered]@{ target = 'AllUsers'; targetType = 'user' }) }; applications = [ordered]@{ accessType = 'blocked'; targets = @([ordered]@{ target = 'AllApplications'; targetType = 'application' }) } }
    }
    $partner = [ordered]@{ tenantId = 'a1000000-0000-4000-8000-0000000000c1'; isServiceProvider = $false; isInMultiTenantOrganization = $false }
    foreach ($k in $crossTenant.get_Keys()) { $partner[$k] = $crossTenant[$k] }
    $defaults = [ordered]@{ isServiceDefault = $true }
    foreach ($k in $crossTenant.get_Keys()) { $defaults[$k] = $crossTenant[$k] }
    $defaults['invitationRedemptionIdentityProviderConfiguration'] = [ordered]@{ primaryIdentityProviderPrecedenceOrder = @('externalFederation', 'azureActiveDirectory', 'socialIdentityProviders'); fallbackIdentityProvider = 'defaultConfiguredIdp' }

    [ordered]@{
        '02-device-registration-policy'     = [ordered]@{
            id = 'deviceRegistrationPolicy'; displayName = 'Device Registration Policy'; description = 'Tenant-wide policy that manages initial provisioning controls using quota restrictions, additional authentication and authorization checks'
            userDeviceQuota = 50; multiFactorAuthConfiguration = 'notRequired'
            azureADRegistration = [ordered]@{ isAdminConfigurable = $false; allowedToRegister = [ordered]@{ '@odata.type' = '#microsoft.graph.allDeviceRegistrationMembership' } }
            azureADJoin = [ordered]@{ isAdminConfigurable = $true; allowedToJoin = [ordered]@{ '@odata.type' = '#microsoft.graph.enumeratedDeviceRegistrationMembership'; users = @($user); groups = @($group) }; localAdmins = [ordered]@{ enableGlobalAdmins = $true; registeringUsers = [ordered]@{ '@odata.type' = '#microsoft.graph.noDeviceRegistrationMembership' } } }
            localAdminPassword = [ordered]@{ isEnabled = $true }
        }
        '02-authorization-policy'           = [ordered]@{
            id = 'authorizationPolicy'; displayName = 'Authorization Policy'; description = 'Used to manage authorization related settings across the company.'
            allowInvitesFrom = 'adminsAndGuestInviters'; allowedToSignUpEmailBasedSubscriptions = $true; allowedToUseSSPR = $true; allowEmailVerifiedUsersToJoinOrganization = $false; allowUserConsentForRiskyApps = $false; blockMsolPowerShell = $true
            guestUserRoleId = '2af84b1e-32c8-42b7-82bc-daa82404023b'
            defaultUserRolePermissions = [ordered]@{ allowedToCreateApps = $false; allowedToCreateSecurityGroups = $false; allowedToCreateTenants = $false; allowedToReadBitlockerKeysForOwnedDevice = $true; allowedToReadOtherUsers = $true; permissionGrantPoliciesAssigned = @('ManagePermissionGrantsForSelf.microsoft-user-default-low') }
        }
        '02-security-defaults'              = [ordered]@{ id = '00000000-0000-0000-0000-000000000005'; displayName = 'Security Defaults'; description = 'Security defaults is a set of basic identity security mechanisms recommended by Microsoft.'; isEnabled = $false }
        '02-authentication-methods-policy'  = [ordered]@{
            id = 'authenticationMethodsPolicy'; displayName = 'Authentication Methods Policy'; description = 'The tenant-wide policy that controls which authentication methods are allowed in the tenant, authentication method registration requirements, and self-service password reset settings'
            lastModifiedDateTime = '2026-10-01T08:00:00Z'; policyVersion = '1.5'; policyMigrationState = 'migrationComplete'; reconfirmationInDays = 0
            registrationEnforcement = [ordered]@{ authenticationMethodsRegistrationCampaign = [ordered]@{ snoozeDurationInDays = 1; enforceRegistrationAfterAllowedSnoozes = $true; state = 'default'; excludeTargets = @(); includeTargets = @([ordered]@{ id = 'all_users'; targetType = 'group'; targetedAuthenticationMethod = 'microsoftAuthenticator' }) } }
            reportSuspiciousActivitySettings = [ordered]@{ state = 'enabled'; includeTarget = [ordered]@{ targetType = 'group'; id = 'all_users' }; voiceReportingCode = 0 }
            systemCredentialPreferences = [ordered]@{ state = 'default'; excludeTargets = @(); includeTargets = @([ordered]@{ id = 'all_users'; targetType = 'group' }) }
            authenticationMethodConfigurations = @(
                [ordered]@{ '@odata.type' = '#microsoft.graph.fido2AuthenticationMethodConfiguration'; id = 'Fido2'; state = 'enabled'; isSelfServiceRegistrationAllowed = $true; isAttestationEnforced = $true; excludeTargets = @(); keyRestrictions = [ordered]@{ isEnforced = $false; enforcementType = 'block'; aaGuids = @('90a3ccdf-635c-4729-a248-9b709135078f') }; includeTargets = @(& $target) }
                [ordered]@{ '@odata.type' = '#microsoft.graph.microsoftAuthenticatorAuthenticationMethodConfiguration'; id = 'MicrosoftAuthenticator'; state = 'enabled'; isSoftwareOathEnabled = $false; excludeTargets = @([ordered]@{ targetType = 'group'; id = $group }); featureSettings = [ordered]@{ displayAppInformationRequiredState = & $state 'enabled'; displayLocationInformationRequiredState = & $state 'default'; companionAppAllowedState = & $state 'disabled' }; includeTargets = @(& $target 'all_users' @{ authenticationMode = 'any' }) }
                [ordered]@{ '@odata.type' = '#microsoft.graph.smsAuthenticationMethodConfiguration'; id = 'Sms'; state = 'disabled'; excludeTargets = @(); includeTargets = @(& $target 'all_users' @{ isUsableForSignIn = $true }) }
                [ordered]@{ '@odata.type' = '#microsoft.graph.temporaryAccessPassAuthenticationMethodConfiguration'; id = 'TemporaryAccessPass'; state = 'enabled'; defaultLifetimeInMinutes = 60; defaultLength = 8; minimumLifetimeInMinutes = 60; maximumLifetimeInMinutes = 480; isUsableOnce = $false; excludeTargets = @(); includeTargets = @(& $target) }
                [ordered]@{ '@odata.type' = '#microsoft.graph.softwareOathAuthenticationMethodConfiguration'; id = 'SoftwareOath'; state = 'disabled'; excludeTargets = @(); includeTargets = @(& $target) }
                [ordered]@{ '@odata.type' = '#microsoft.graph.voiceAuthenticationMethodConfiguration'; id = 'Voice'; state = 'disabled'; isOfficePhoneAllowed = $false; excludeTargets = @(); includeTargets = @(& $target) }
                [ordered]@{ '@odata.type' = '#microsoft.graph.emailAuthenticationMethodConfiguration'; id = 'Email'; state = 'enabled'; allowExternalIdToUseEmailOtp = 'default'; excludeTargets = @(); includeTargets = @(& $target) }
                [ordered]@{
                    '@odata.type' = '#microsoft.graph.x509CertificateAuthenticationMethodConfiguration'; id = 'X509Certificate'; state = 'enabled'; excludeTargets = @(); includeTargets = @(& $target)
                    certificateUserBindings = @([ordered]@{ x509CertificateField = 'PrincipalName'; userProperty = 'onPremisesUserPrincipalName'; priority = 1; trustAffinityLevel = 'low' })
                    authenticationModeConfiguration = [ordered]@{ x509CertificateAuthenticationDefaultMode = 'x509CertificateSingleFactor'; x509CertificateDefaultRequiredAffinityLevel = 'low'; rules = @([ordered]@{ x509CertificateRuleType = 'issuerSubject'; identifier = 'CN=Fernvale Issuing CA, O=Fernvale Holdings'; x509CertificateAuthenticationMode = 'x509CertificateMultiFactor'; x509CertificateRequiredAffinityLevel = 'high' }) }
                    crlValidationConfiguration = [ordered]@{ state = 'disabled'; exemptedCertificateAuthoritiesSubjectKeyIdentifiers = @() }
                    issuerHintsConfiguration = [ordered]@{ state = 'disabled' }
                }
                [ordered]@{ '@odata.type' = '#microsoft.graph.hardwareOathAuthenticationMethodConfiguration'; id = 'HardwareOath'; state = 'disabled'; excludeTargets = @(); includeTargets = @(& $target) }
                [ordered]@{ '@odata.type' = '#microsoft.graph.qrCodePinAuthenticationMethodConfiguration'; id = 'QRCodePin'; state = 'disabled'; standardQRCodeLifetimeInDays = 365; pinLength = 8; excludeTargets = @(); includeTargets = @(& $target) }
            )
        }
        '02-authentication-strengths'       = @(
            [ordered]@{ id = '00000000-0000-0000-0000-000000000004'; createdDateTime = '2021-12-01T00:00:00Z'; modifiedDateTime = '2021-12-01T00:00:00Z'; displayName = 'Phishing-resistant MFA'; description = 'Phishing-resistant, Passwordless methods for the strongest authentication, such as a FIDO2 security key'; policyType = 'builtIn'; requirementsSatisfied = 'mfa'; allowedCombinations = @('windowsHelloForBusiness', 'fido2', 'x509CertificateMultiFactor'); combinationConfigurations = @() }
            [ordered]@{ id = 'a1000000-0000-4000-8000-0000000000d1'; createdDateTime = '2025-02-01T00:00:00Z'; modifiedDateTime = '2025-02-01T00:00:00Z'; displayName = 'Fernvale plant keys'; description = 'Keys issued at the Fernvale plant'; policyType = 'custom'; requirementsSatisfied = 'mfa'; allowedCombinations = @('fido2'); combinationConfigurations = @([ordered]@{ '@odata.type' = '#microsoft.graph.fido2CombinationConfiguration'; id = 'a1000000-0000-4000-8000-0000000000d2'; appliesToCombinations = @('fido2'); allowedAAGUIDs = @('90a3ccdf-635c-4729-a248-9b709135078f') }) }
        )
        '02-admin-consent-request-policy'   = [ordered]@{ isEnabled = $true; notifyReviewers = $true; remindersEnabled = $true; requestDurationInDays = 30; version = 2; reviewers = @([ordered]@{ query = "/users/$user"; queryType = 'MicrosoftGraph'; queryRoot = $null }, [ordered]@{ query = "/v1.0/groups/$group/transitiveMembers/microsoft.graph.user"; queryType = 'MicrosoftGraph'; queryRoot = $null }) }
        '02-app-management-policy'          = [ordered]@{
            id = '00000000-0000-0000-0000-000000000000'; displayName = 'Default app management tenant policy'; description = 'Default tenant policy that enforces app management restrictions on applications and service principals. To apply policy to targeted resources, create a new policy under appManagementPolicies collection.'; isEnabled = $true
            applicationRestrictions = [ordered]@{ passwordCredentials = @((& $restriction 'passwordAddition' $null), (& $restriction 'passwordLifetime' 'P365D')); keyCredentials = @(& $restriction 'asymmetricKeyLifetime' 'P90D') }
            servicePrincipalRestrictions = [ordered]@{ passwordCredentials = @(& $restriction 'passwordAddition' $null); keyCredentials = @() }
        }
        '02-cross-tenant-access-defaults'   = $defaults
        '02-cross-tenant-access-partners'   = @($partner)
        '02-authentication-flows-policy'    = [ordered]@{ id = 'authenticationFlowsPolicy'; displayName = 'Authentication flows policy'; description = 'Authentication flows policy allows modification of settings related to authentication flows in AAD tenant, such as self-service sign up configuration.'; selfServiceSignUp = [ordered]@{ isEnabled = $false } }
        '01-onprem-sync-features'           = @([ordered]@{
                id = 'a1000000-0000-4000-8000-0000000000e1'
                configuration = [ordered]@{
                    accidentalDeletionPrevention = [ordered]@{ synchronizationPreventionType = 'enabledForCount'; alertThreshold = 500 }
                    synchronizationInterval = 'PT30M'; customerRequestedSynchronizationInterval = $null; anchorAttribute = 'mS-DS-ConsistencyGuid'; applicationId = 'a1000000-0000-4000-8000-0000000000e2'; synchronizationClientVersion = '2.4.27.0'
                    currentExportData = [ordered]@{ pendingObjectsAddition = 0; pendingObjectsDeletion = 0; pendingObjectsUpdate = 0; successfulLinksProvisioningCount = 0; totalConnectorSpaceObjects = 12; clientMachineName = 'FVSYNC01'; serviceAccount = 'Sync_FVSYNC01_1a2b@contoso.onmicrosoft.com' }
                }
                features = [ordered]@{ passwordSyncEnabled = $true; passwordWritebackEnabled = $false; blockSoftMatchEnabled = $true; blockCloudObjectTakeoverThroughHardMatchEnabled = $true; groupWriteBackEnabled = $false; userWritebackEnabled = $false; deviceWritebackEnabled = $false; directoryExtensionsEnabled = $false; quarantineUponProxyAddressesConflictEnabled = $true; quarantineUponUpnConflictEnabled = $true; softMatchOnUpnEnabled = $true; synchronizeUpnForManagedUsersEnabled = $true; unifiedGroupWritebackEnabled = $false; userForcePasswordChangeOnLogonEnabled = $false; concurrentCredentialUpdateEnabled = $false; concurrentOrgIdProvisioningEnabled = $true; bypassDirSyncOverridesEnabled = $false; cloudPasswordPolicyForPasswordSyncedUsersEnabled = $false; fopeConflictResolutionEnabled = $false }
            })
        'spo-tenant-settings-graph'         = [ordered]@{
            allowedDomainGuidsForSyncApp = @('a1000000-0000-4000-8000-0000000000f1'); availableManagedPathsForSiteCreation = @('/sites/', '/teams/'); deletedUserPersonalSiteRetentionPeriodInDays = 30; excludedFileExtensionsForSyncApp = @('.exe', '.bat')
            idleSessionSignOut = [ordered]@{ isEnabled = $true; warnAfterInSeconds = 3300; signOutAfterInSeconds = 3600 }; imageTaggingOption = 'basic'
            isCommentingOnSitePagesEnabled = $true; isFileActivityNotificationEnabled = $true; isLegacyAuthProtocolsEnabled = $false; isLoopEnabled = $true; isMacSyncAppEnabled = $true; isRequireAcceptingUserToMatchInvitedUserEnabled = $true; isResharingByExternalUsersEnabled = $false; isSharePointMobileNotificationEnabled = $true; isSharePointNewsfeedEnabled = $false; isSiteCreationEnabled = $true; isSiteCreationUIEnabled = $true; isSitePagesCreationEnabled = $true; isSitesStorageLimitAutomatic = $true; isSyncButtonHiddenOnPersonalSite = $false; isUnmanagedSyncAppForTenantRestricted = $false
            personalSiteDefaultStorageLimitInMB = 1048576; sharingAllowedDomainList = @('fernvale-partners.example'); sharingBlockedDomainList = @(); sharingCapability = 'externalUserAndGuestSharing'; sharingDomainRestrictionMode = 'allowList'
            siteCreationDefaultManagedPath = '/sites/'; siteCreationDefaultStorageLimitInMB = 26214400; tenantDefaultTimezone = '(UTC-08:00) Pacific Time (US and Canada)'
        }
    }
}

function Get-RawGraphName {
    <#
    .SYNOPSIS
        The texts in Get-RawGraphDocument that are the tenant's own names, each a part a copy made to share must hide.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    @('CN=Fernvale Issuing CA, O=Fernvale Holdings', 'Fernvale plant keys', 'FVSYNC01', 'Sync_FVSYNC01_1a2b@contoso.onmicrosoft.com', 'fernvale-partners.example')
}
