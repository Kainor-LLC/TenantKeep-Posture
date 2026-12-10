# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-ExchangeFixtureObject {
    <#
    .SYNOPSIS
        Synthetic Exchange Online cmdlet output by cmdlet name, for mocking Invoke-PostureExoCommand. Every value is made up.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Name, [hashtable] $Parameters = @{})

    $o = { param([hashtable] $h) [pscustomobject]$h }
    switch ($Name) {
        'Get-OrganizationConfig' { & $o @{ Name = 'contoso.example'; RejectDirectSend = $false; OAuth2ClientProfileEnabled = $true; DefaultAuthenticationPolicy = 'Block Basic'; AuditDisabled = $false; ArcTrustedSealers = @(); SmtpClientAuthenticationDisabled = $true; CustomerLockboxEnabled = $false; Identity = 'contoso.example'; DelayedDelicensingEnabledState = 'Enabled: False' } }
        # Get-ArcConfig gives the trusted sealers as one value, the domains separated by commas (verify the shape on a
        # tenant that has sealers). The organisation config above has an empty list, as a tenant that set them only
        # through Set-ArcConfig would show if Get-OrganizationConfig carried the property at all.
        'Get-ArcConfig' { & $o @{ Identity = 'default'; ArcTrustedSealers = 'gateway.example,relay.example' } }
        'Get-TransportConfig' { & $o @{ SmtpClientAuthenticationDisabled = $false; ExternalPostmasterAddress = $null; MaxRecipientEnvelopeLimit = 'Unlimited' } }
        'Get-AuthenticationPolicy' { & $o @{ Name = 'Block Basic'; AllowBasicAuthSmtp = $false; AllowBasicAuthImap = $false; AllowBasicAuthPop = $false } }
        'Get-AdminAuditLogConfig' { & $o @{ UnifiedAuditLogIngestionEnabled = $true; UnifiedAuditLogFirstOptInDate = [datetime]'2024-01-01'; AdminAuditLogEnabled = $true } }
        'Get-AcceptedDomain' {
            & $o @{ DomainName = 'contoso.example'; DomainType = 'Authoritative'; Default = $true; AuthenticationType = 'Managed'; InitialDomain = $false }
            & $o @{ DomainName = 'contoso.onmicrosoft.com'; DomainType = 'Authoritative'; Default = $false; AuthenticationType = 'Managed'; InitialDomain = $true }
            & $o @{ DomainName = 'legacy.example'; DomainType = 'Authoritative'; Default = $false; AuthenticationType = 'Managed'; InitialDomain = $false }
        }
        'Get-DkimSigningConfig' {
            & $o @{ Domain = 'contoso.example'; Enabled = $true; Status = 'Valid'; Selector1CNAME = 'selector1-contoso-example._domainkey.contoso.onmicrosoft.com'; Selector2CNAME = 's2'; LastChecked = [datetime]'2026-10-01'; RotateOnDate = [datetime]'2026-12-01' }
            & $o @{ Domain = 'contoso.onmicrosoft.com'; Enabled = $true; Status = 'Valid'; Selector1CNAME = 'a'; Selector2CNAME = 'b'; LastChecked = [datetime]'2026-10-01'; RotateOnDate = [datetime]'2026-12-01' }
            & $o @{ Domain = 'legacy.example'; Enabled = $false; Status = 'CnameMissing'; Selector1CNAME = 'a'; Selector2CNAME = 'b'; LastChecked = $null; RotateOnDate = $null }
        }
        'Get-InboundConnector' {
            & $o @{ Name = 'Gateway inbound'; Enabled = $true; ConnectorType = 'Partner'; ConnectorSource = 'Default'; RestrictDomainsToIPAddresses = $true; RestrictDomainsToCertificate = $false; TreatMessagesAsInternal = $false; EFSkipLastIP = $false; EFSkipIPs = @(); EFUsers = @(); SenderIPAddresses = @('203.0.113.10'); SenderDomains = @('smtp:*;1'); TlsSenderCertificateName = $null; WhenChanged = [datetime]'2026-01-01' }
            & $o @{ Name = 'Old gateway'; Enabled = $false; ConnectorType = 'Partner'; ConnectorSource = 'Default'; RestrictDomainsToIPAddresses = $true; RestrictDomainsToCertificate = $false; TreatMessagesAsInternal = $false; EFSkipLastIP = $false; EFSkipIPs = @(); EFUsers = @(); SenderIPAddresses = @('198.51.100.5'); SenderDomains = @(); TlsSenderCertificateName = $null; WhenChanged = [datetime]'2024-01-01' }
        }
        'Get-OutboundConnector' { & $o @{ Name = 'Gateway outbound'; Enabled = $true; ConnectorType = 'Partner'; UseMXRecord = $false; SmartHosts = @('relay.gateway.example'); RecipientDomains = @('*'); TlsSettings = 'EncryptionOnly'; TlsDomain = $null; RouteAllMessagesViaOnPremises = $false; WhenChanged = [datetime]'2026-01-01' } }
        'Get-TransportRule' {
            & $o @{ Name = 'Bypass spam for gateway'; State = 'Enabled'; Priority = 0; Mode = 'Enforce'; SetSCL = -1; SetHeaderName = $null; SetHeaderValue = $null; SenderIpRanges = @('203.0.113.0/24'); FromScope = 'NotInOrganization'; SentToScope = $null; HeaderContainsMessageHeader = $null; Description = 'x'; WhenChanged = [datetime]'2026-01-01' }
            & $o @{ Name = 'Bypass spam for partner domain'; State = 'Enabled'; Priority = 1; Mode = 'Enforce'; SetSCL = -1; SetHeaderName = $null; SetHeaderValue = $null; SenderIpRanges = @(); FromScope = 'NotInOrganization'; SentToScope = $null; HeaderContainsMessageHeader = $null; Description = 'x'; WhenChanged = [datetime]'2026-01-01' }
            & $o @{ Name = 'Disclaimer'; State = 'Enabled'; Priority = 2; Mode = 'Enforce'; SetSCL = $null; SetHeaderName = $null; SetHeaderValue = $null; SenderIpRanges = @(); FromScope = $null; SentToScope = 'NotInOrganization'; HeaderContainsMessageHeader = $null; Description = 'x'; WhenChanged = [datetime]'2026-01-01' }
        }
        'Get-HostedContentFilterPolicy' {
            & $o @{ Name = 'Default'; IsDefault = $true; ZapEnabled = $true; SpamZapEnabled = $true; PhishZapEnabled = $true; HighConfidencePhishQuarantineTag = 'AdminOnlyAccessPolicy'; BulkThreshold = 6 }
            & $o @{ Name = 'Standard Preset Security Policy1234'; IsDefault = $false; ZapEnabled = $true; SpamZapEnabled = $true; PhishZapEnabled = $false; HighConfidencePhishQuarantineTag = 'DefaultFullAccessPolicy'; BulkThreshold = 6 }
        }
        'Get-HostedConnectionFilterPolicy' { & $o @{ Name = 'Default'; IPAllowList = @('198.51.100.0/24', '203.0.113.77'); IPBlockList = @(); EnableSafeList = $false } }
        'Get-MalwareFilterPolicy' { & $o @{ Name = 'Default'; ZapEnabled = $true; EnableFileFilter = $true; FileTypes = @('exe', 'js') } }
        # The Tenant Allow/Block List, allow entries only, by list type (Parameters are the cmdlet's). The
        # shape is Microsoft's Zero Trust Assessment's reading of it, not yet seen on a tenant (verify).
        # TKP_TEST_TABL=denied: the URL list is refused.
        'Get-TenantAllowBlockListItems' {
            if ($env:TKP_TEST_TABL -eq 'denied' -and $Parameters['ListType'] -eq 'Url') { throw 'Access denied: the URL list' }
            switch ([string]$Parameters['ListType']) {
                'Sender' {
                    & $o @{ Value = 'vendor.example'; Action = 'Allow'; ListSubType = 'Tenant'; ExpirationDate = $null; Notes = 'FIXTURE-NOTE ticket 42'; LastModifiedDateTime = [datetime]::new(2026, 1, 2, 3, 4, 5, [System.DateTimeKind]::Utc); ModifiedBy = 'FIXTURE-MODIFIER' }
                    & $o @{ Value = 'old.example'; Action = 'Allow'; ListSubType = 'Tenant'; ExpirationDate = $null; Notes = ''; LastModifiedDateTime = [datetime]::new(2025, 1, 2, 3, 4, 5, [System.DateTimeKind]::Utc) }
                    & $o @{ Value = 'billing#eu@vendor.example'; Action = 'Allow'; ListSubType = 'Tenant'; ExpirationDate = $null; Notes = 'FIXTURE-NOTE ticket 43'; LastModifiedDateTime = [datetime]::new(2026, 1, 2, 3, 4, 5, [System.DateTimeKind]::Utc) }
                    & $o @{ Value = 'what?now@vendor.example'; Action = 'Allow'; ListSubType = 'Tenant'; ExpirationDate = $null; Notes = 'FIXTURE-NOTE ticket 44'; LastModifiedDateTime = [datetime]::new(2026, 1, 2, 3, 4, 5, [System.DateTimeKind]::Utc) }
                }
                'Url' {
                    & $o @{ Value = 'contoso.example/path?token=FIXTURE-TOKEN'; Action = 'Allow'; ListSubType = 'Tenant'; ExpirationDate = [datetime]::new(2027, 1, 2, 3, 4, 5, [System.DateTimeKind]::Utc); Notes = $null; LastModifiedDateTime = $null }
                    & $o @{ Value = 'contoso.example/page#token=FIXTURE-TOKEN'; Action = 'Allow'; ListSubType = 'Tenant'; ExpirationDate = [datetime]::new(2027, 1, 2, 3, 4, 5, [System.DateTimeKind]::Utc); Notes = $null; LastModifiedDateTime = $null }
                }
            }
        }
        'Get-IRMConfiguration' { & $o @{ Identity = 'ControlPoint Config'; AzureRMSLicensingEnabled = $true; InternalLicensingEnabled = $true; ExternalLicensingEnabled = $true; LicensingLocation = @('https://FIXTURE-RMS.example/_wmcs/licensing') } }
        'Get-AntiPhishPolicy' {
            & $o @{ Name = 'Office365 AntiPhish Default'; Enabled = $true; IsDefault = $true; EnableSpoofIntelligence = $true; HonorDmarcPolicy = $true; EnableTargetedUserProtection = $false; TargetedUsersToProtect = @(); EnableOrganizationDomainsProtection = $true; EnableMailboxIntelligence = $true; PhishThresholdLevel = 1 }
            & $o @{ Name = 'Execs'; Enabled = $true; IsDefault = $false; EnableSpoofIntelligence = $false; HonorDmarcPolicy = $true; EnableTargetedUserProtection = $true; TargetedUsersToProtect = @('CEO;ceo@contoso.example'); EnableOrganizationDomainsProtection = $true; EnableMailboxIntelligence = $true; PhishThresholdLevel = 3 }
        }
        'Get-HostedOutboundSpamFilterPolicy' {
            & $o @{ Name = 'Default'; IsDefault = $true; AutoForwardingMode = 'Off'; RecipientLimitExternalPerHour = 500 }
            & $o @{ Name = 'Allow forward for finance'; IsDefault = $false; AutoForwardingMode = 'On'; RecipientLimitExternalPerHour = 500 }
        }
        # The default policy has no rule (Microsoft); a custom one is applied by its rule (verify the shape on a live tenant).
        'Get-HostedOutboundSpamFilterRule' { & $o @{ Name = 'Allow forward for finance'; State = 'Enabled'; Priority = 0; HostedOutboundSpamFilterPolicy = 'Allow forward for finance'; From = $null; FromMemberOf = @('Finance team'); SenderDomainIs = $null; ExceptIfFrom = @(); ExceptIfFromMemberOf = @(); ExceptIfSenderDomainIs = @(); Comments = 'not kept' } }
        'Get-EOPProtectionPolicyRule' { & $o @{ Name = 'Standard Preset Security Policy'; State = 'Enabled'; Priority = 0; SentTo = @(); SentToMemberOf = @(); RecipientDomainIs = @(); ExceptIfSentTo = @(); ExceptIfSentToMemberOf = @(); ExceptIfRecipientDomainIs = @() } }
        'Get-ATPProtectionPolicyRule' { & $o @{ Name = 'Standard Preset Security Policy'; State = 'Enabled'; Priority = 0; SentTo = @(); SentToMemberOf = @('Pilot users'); RecipientDomainIs = @(); ExceptIfSentTo = @(); ExceptIfSentToMemberOf = @(); ExceptIfRecipientDomainIs = @() } }
        # The one rule of the built-in protection preset, with one recipient left out (ORCA.239, EM-045). The group list
        # comes back empty as null, which the collector writes as it finds it (verify the shape on a live tenant).
        'Get-ATPBuiltInProtectionRule' { & $o @{ Identity = 'ATP Built-In Protection Rule'; Name = 'ATP Built-In Protection Rule'; State = 'Enabled'; Priority = -1; ExceptIfSentTo = @('pilot@contoso.example'); ExceptIfSentToMemberOf = $null; ExceptIfRecipientDomainIs = @(); WhenChanged = [datetime]'2026-01-01' } }
        'Get-SafeLinksPolicy' { & $o @{ Name = 'Standard Preset Security Policy1234'; IsEnabled = $true; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true; EnableSafeLinksForOffice = $true; ScanUrls = $true; DeliverMessageAfterScan = $true; TrackClicks = $true; AllowClickThrough = $false } }
        'Get-SafeAttachmentPolicy' { & $o @{ Name = 'Standard Preset Security Policy1234'; Enable = $true; Action = 'Block'; Redirect = $false; QuarantineTag = 'AdminOnlyAccessPolicy' } }
        # One policy in an organisation (Microsoft); the shape is not yet seen on a tenant (verify).
        'Get-TeamsProtectionPolicy' { & $o @{ Name = 'Teams Protection Policy'; ZapEnabled = $true; HighConfidencePhishQuarantineTag = 'AdminOnlyAccessPolicy'; MalwareQuarantineTag = 'AdminOnlyAccessPolicy' } }
        'Get-AtpPolicyForO365' { & $o @{ Name = 'Default'; EnableATPForSPOTeamsODB = $true; EnableSafeDocs = $false; AllowSafeDocsOpen = $false } }
        'Get-QuarantinePolicy' {
            & $o @{ Name = 'AdminOnlyAccessPolicy'; EndUserQuarantinePermissions = 'none'; ESNEnabled = $false; QuarantinePolicyType = 'QuarantinePolicy'; EndUserQuarantinePermissionsValue = 0 }
            & $o @{ Name = 'DefaultFullAccessWithNotificationPolicy'; EndUserQuarantinePermissions = 'full'; ESNEnabled = $true; QuarantinePolicyType = 'QuarantinePolicy'; EndUserQuarantinePermissionsValue = 23 }
        }
        'Get-RemoteDomain' { & $o @{ Name = 'Default'; DomainName = '*'; AutoForwardEnabled = $true; AutoReplyEnabled = $true; AllowedOOFType = 'External'; TNEFEnabled = $null } }
        'Get-SharingPolicy' { & $o @{ Name = 'Default Sharing Policy'; Enabled = $true; Domains = @('Anonymous:CalendarSharingFreeBusySimple') } }
        'Get-OwaMailboxPolicy' { & $o @{ Name = 'OwaMailboxPolicy-Default'; IsDefault = $true; OfflineEnabledWin = $true; OfflineEnabledWeb = $true; ThirdPartyFileProvidersEnabled = $false; ConditionalAccessPolicy = 'Off'; LinkedInEnabled = $false } }
        'Get-ActiveSyncOrganizationSettings' { & $o @{ DefaultAccessLevel = 'Allow'; AdminMailRecipients = @() } }
        'Get-MobileDeviceMailboxPolicy' { & $o @{ Name = 'Default'; IsDefault = $true; PasswordEnabled = $false; RequireDeviceEncryption = $false } }
        'Get-RoleGroup' { & $o @{ Name = 'Organization Management'; Members = @('admin@contoso.example'); Roles = @('Mail Recipients', 'Transport Rules') } }
        # A custom anti-phishing policy's rule (the default policy has none); Exchange's empty lists come back as null
        # (verify the shape on a live tenant).
        'Get-AntiPhishRule' { & $o @{ Name = 'Execs'; State = 'Enabled'; Priority = 0; AntiPhishPolicy = 'Execs'; SentTo = @('ceo@contoso.example'); SentToMemberOf = $null; RecipientDomainIs = $null; ExceptIfSentTo = $null; ExceptIfSentToMemberOf = $null; ExceptIfRecipientDomainIs = $null } }
        'Get-RoleAssignmentPolicy' {
            & $o @{ Name = 'Default Role Assignment Policy'; IsDefault = $true; Description = 'x' }
            & $o @{ Name = 'Kiosk'; IsDefault = $false; Description = 'x' }
        }
        'Get-ManagementRoleAssignment' {
            # The assignments of applications (RBAC for Applications), which the collector asks for by assignee type: one
            # scoped to a management scope, and one off with no scope, which does not send two of the scope properties.
            if ($Parameters['RoleAssigneeType'] -eq 'ServicePrincipal') {
                & $o @{ Name = 'Finance reader'; Role = 'Application Mail.Read'; App = 'sp-fixture-1'; RoleAssigneeName = 'Finance export'; RoleAssigneeType = 'ServicePrincipal'; Enabled = $true; CustomResourceScope = 'Finance mailboxes'; RecipientAdministrativeUnitScope = $null; RecipientGroupScope = $null; RecipientOrganizationalUnitScope = $null }
                & $o @{ Name = 'Calendar sync'; Role = 'Application Calendars.Read'; App = 'sp-fixture-2'; RoleAssigneeName = 'Room sync'; RoleAssigneeType = 'ServicePrincipal'; Enabled = $false; CustomResourceScope = $null; RecipientAdministrativeUnitScope = $null }
                return
            }
            & $o @{ Name = 'a1'; Role = 'MyBaseOptions'; RoleAssigneeName = 'Default Role Assignment Policy'; RoleAssigneeType = 'RoleAssignmentPolicy' }
            & $o @{ Name = 'a2'; Role = 'My Marketplace Apps'; RoleAssigneeName = 'Default Role Assignment Policy'; RoleAssigneeType = 'RoleAssignmentPolicy' }
            & $o @{ Name = 'a3'; Role = 'Mail Recipients'; RoleAssigneeName = 'Organization Management'; RoleAssigneeType = 'RoleGroup' }
        }
        # Two application access policies: one restricts an app to a group, one denies another app a group and does
        # not send the group's identity. Both carry a description, which the collector does not write.
        'Get-ApplicationAccessPolicy' {
            & $o @{ Identity = 'tenant\policy-1'; AppId = 'app-fixture-1'; AccessRight = 'RestrictAccess'; ScopeName = 'Finance staff'; ScopeIdentity = 'Finance staff'; Description = 'Finance export only' }
            & $o @{ Identity = 'tenant\policy-2'; AppId = 'app-fixture-2'; AccessRight = 'DenyAccess'; ScopeName = 'Board'; Description = 'Not the board' }
        }
        'Get-EXOMailbox' {
            & $o @{ UserPrincipalName = 'admin1@contoso.example'; DisplayName = 'Admin One'; PrimarySmtpAddress = 'admin1@contoso.example'; RecipientTypeDetails = 'UserMailbox'; LitigationHoldEnabled = $false; InPlaceHolds = @(); ArchiveStatus = 'None'; ForwardingSmtpAddress = 'smtp:someone@gmail.example'; ForwardingAddress = $null; DeliverToMailboxAndForward = $true; AuditEnabled = $true; WhenMailboxCreated = [datetime]'2024-01-01'; ExternalDirectoryObjectId = 'u1' }
            & $o @{ UserPrincipalName = 'admin3@contoso.example'; DisplayName = 'Admin Three'; PrimarySmtpAddress = 'admin3@contoso.onmicrosoft.com'; RecipientTypeDetails = 'UserMailbox'; LitigationHoldEnabled = $true; InPlaceHolds = @('h1'); ArchiveStatus = 'Active'; ForwardingSmtpAddress = 'smtp:admin1@contoso.example'; ForwardingAddress = $null; DeliverToMailboxAndForward = $true; AuditEnabled = $true; WhenMailboxCreated = [datetime]'2024-01-01'; ExternalDirectoryObjectId = 'u3' }
            & $o @{ UserPrincipalName = 'billing@contoso.example'; DisplayName = 'Billing'; PrimarySmtpAddress = 'billing@contoso.example'; RecipientTypeDetails = 'SharedMailbox'; LitigationHoldEnabled = $false; InPlaceHolds = @(); ArchiveStatus = 'None'; ForwardingSmtpAddress = $null; ForwardingAddress = $null; DeliverToMailboxAndForward = $false; AuditEnabled = $true; WhenMailboxCreated = [datetime]'2024-01-01'; ExternalDirectoryObjectId = 'u2' }
            & $o @{ UserPrincipalName = 'support@contoso.example'; DisplayName = 'Support'; PrimarySmtpAddress = 'support@contoso.mail.onmicrosoft.com'; RecipientTypeDetails = 'SharedMailbox'; LitigationHoldEnabled = $false; InPlaceHolds = @(); ArchiveStatus = 'None'; ForwardingSmtpAddress = $null; ForwardingAddress = 'Vendor Contact'; DeliverToMailboxAndForward = $false; AuditEnabled = $true; WhenMailboxCreated = [datetime]'2024-01-01'; ExternalDirectoryObjectId = 'blocked-9' }
            # Exchange's own discovery mailbox, on the onmicrosoft.com domain: Maester's MT.1074 leaves it out, so EM-044 does.
            & $o @{ UserPrincipalName = 'DiscoverySearchMailbox{D919BA05-46A6-415f-80AD-7E09334BB852}@contoso.onmicrosoft.com'; DisplayName = 'Discovery Search Mailbox'; PrimarySmtpAddress = 'DiscoverySearchMailbox{D919BA05-46A6-415f-80AD-7E09334BB852}@contoso.onmicrosoft.com'; RecipientTypeDetails = 'DiscoveryMailbox'; LitigationHoldEnabled = $false; InPlaceHolds = @(); ArchiveStatus = 'None'; ForwardingSmtpAddress = $null; ForwardingAddress = $null; DeliverToMailboxAndForward = $false; AuditEnabled = $true; WhenMailboxCreated = [datetime]'2024-01-01'; ExternalDirectoryObjectId = $null }
        }
        'Get-EXOCASMailbox' {
            & $o @{ PrimarySmtpAddress = 'admin1@contoso.example'; ActiveSyncEnabled = $true; ImapEnabled = $true; PopEnabled = $false; SmtpClientAuthenticationDisabled = $null; OWAEnabled = $true; MAPIEnabled = $true; EwsEnabled = $null }
            & $o @{ PrimarySmtpAddress = 'admin3@contoso.example'; ActiveSyncEnabled = $true; ImapEnabled = $false; PopEnabled = $false; SmtpClientAuthenticationDisabled = $false; OWAEnabled = $true; MAPIEnabled = $true; EwsEnabled = $null }
            & $o @{ PrimarySmtpAddress = 'billing@contoso.example'; ActiveSyncEnabled = $false; ImapEnabled = $false; PopEnabled = $false; SmtpClientAuthenticationDisabled = $null; OWAEnabled = $true; MAPIEnabled = $true; EwsEnabled = $null }
            & $o @{ PrimarySmtpAddress = 'support@contoso.example'; ActiveSyncEnabled = $false; ImapEnabled = $false; PopEnabled = $false; SmtpClientAuthenticationDisabled = $null; OWAEnabled = $true; MAPIEnabled = $true; EwsEnabled = $null }
        }
        'Get-ExternalInOutlook' { & $o @{ Identity = 'contoso'; Enabled = $true; AllowList = @() } }
        'Get-ReportSubmissionPolicy' { & $o @{ Identity = 'DefaultReportSubmissionPolicy'; EnableReportToMicrosoft = $true; ReportPhishToCustomizedAddress = $false; ReportJunkToCustomizedAddress = $false } }
        'Get-User' {
            & $o @{ UserPrincipalName = 'admin1@contoso.example'; RecipientTypeDetails = 'UserMailbox' }
            & $o @{ UserPrincipalName = 'user1@contoso.example'; RecipientTypeDetails = 'UserMailbox' }
            & $o @{ UserPrincipalName = 'billing@contoso.example'; RecipientTypeDetails = 'SharedMailbox' }
        }
        default { throw "Fixture has no output for $Name" }
    }
}

function Get-ExchangeFixtureDnsRecord {
    <#
    .SYNOPSIS
        Synthetic DNS answers by name and type, for mocking Resolve-PostureDnsRecord.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Name, [string] $Type = 'TXT')

    switch ("$Type $Name") {
        'MX contoso.example' { @('0 contoso-example.mail.protection.outlook.com') }
        'TXT contoso.example' { @('v=spf1 include:spf.protection.outlook.com include:_spf.gateway.example -all', 'MS=ms12345678') }
        'TXT _dmarc.contoso.example' { @('v=DMARC1; p=reject; rua=mailto:dmarc@contoso.example; pct=100') }
        'TXT _mta-sts.contoso.example' { @('v=STSv1; id=20260101') }
        'TXT _smtp._tls.contoso.example' { @('v=TLSRPTv1; rua=mailto:tlsrpt@contoso.example') }
        'MX legacy.example' { @('10 mail.legacy.example') }
        'TXT legacy.example' { @('v=spf1 a mx include:a.example include:b.example include:c.example include:d.example include:e.example include:f.example include:g.example include:h.example include:i.example ~all') }
        'TXT _dmarc.legacy.example' { @('v=DMARC1; p=none; rua=mailto:dmarc@legacy.example') }
        default { @() }
    }
}
