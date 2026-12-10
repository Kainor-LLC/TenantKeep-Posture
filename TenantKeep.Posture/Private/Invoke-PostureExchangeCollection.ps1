# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Invoke-PostureExchangeCollection {
    <#
    .SYNOPSIS
        The A.2 Exchange Online collector plus the spec 4.10 additions: org, ARC and transport config, authentication and
        audit settings, accepted domains, DKIM, connectors, transport rules, EOP and MDO policies, preset policy
        rules and the built-in protection rule, the allow entries of the Tenant Allow/Block List, the IRM configuration, quarantine, remote domains, sharing and OWA policies, mobile settings, role groups, the roles assigned to applications and the application access policies, mailboxes and CAS
        protocols, and the mail DNS records (MX, SPF, DMARC, MTA-STS, TLS-RPT).
    .DESCRIPTION
        Needs a connected Exchange Online session (Connect-ExchangeOnline, read-only roles such as View-Only
        Organization Management). Never connects. One step per file; a failed cmdlet is one line in errors.txt.
        -SkipMailboxEnumeration skips the two mailbox-wide pulls that take 10 to 20 minutes at 20k mailboxes.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [switch] $SkipMailboxEnumeration
    )

    $ErrorActionPreference = 'Stop'
    $files = [System.Collections.Generic.List[string]]::new()
    $save = { param($Data, [string] $Name, [bool] $Csv = $false) $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data -AsArray -Csv:$Csv)) }
    $saveOne = { param($Data, [string] $Name) $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data)) }
    $exo = { param([string] $Name, [hashtable] $Params = @{}) @(Invoke-PostureExoCommand -Name $Name -Parameters $Params) }
    $flat = { param($Objects, [string[]] $Props) @($Objects | Where-Object { $_ } | ForEach-Object { if ($Props) { $_ | ConvertTo-PostureFlatObject -Property $Props } else { $_ | ConvertTo-PostureFlatObject } }) }

    $simple = @(
        ('Org config', 'Get-OrganizationConfig', 'exo-01-orgconfig', $true, @('Name', 'OAuth2ClientProfileEnabled', 'DefaultAuthenticationPolicy', 'AuditDisabled', 'IsDehydrated', 'SendFromAliasEnabled', 'FocusedInboxOn', 'MailTipsAllTipsEnabled', 'MailTipsExternalRecipientsTipsEnabled', 'MailTipsLargeAudienceThreshold', 'AutoExpandingArchiveEnabled', 'EwsEnabled', 'EwsApplicationAccessPolicy', 'ActivityBasedAuthenticationTimeoutEnabled', 'ActivityBasedAuthenticationTimeoutInterval', 'ArcTrustedSealers', 'SmtpClientAuthenticationDisabled', 'CustomerLockboxEnabled', 'RejectDirectSend', 'DelayedDelicensingEnabledState')),
        # The trusted ARC sealers (EM-021). Microsoft documents them on Get-ArcConfig and Set-ArcConfig; whether
        # Get-OrganizationConfig carries ArcTrustedSealers too is not known (verify), so the org config keeps asking
        # for it, as earlier runs did. An empty ArcTrustedSealers here is no sealer trusted (verify). Global Reader is
        # expected to be enough for Get-ArcConfig, as for the other Get cmdlets here; not yet seen on a tenant (verify).
        ('ARC config', 'Get-ArcConfig', 'exo-01-arc-config', $true, @('Identity', 'ArcTrustedSealers')),
        ('Transport config', 'Get-TransportConfig', 'exo-01-transport-config', $true, @('SmtpClientAuthenticationDisabled', 'ExternalPostmasterAddress', 'MaxRecipientEnvelopeLimit', 'DSNConversionMode')),
        ('Authentication policies', 'Get-AuthenticationPolicy', 'exo-01-auth-policies', $false, $null),
        ('Audit config', 'Get-AdminAuditLogConfig', 'exo-01-audit-config', $true, @('UnifiedAuditLogIngestionEnabled', 'UnifiedAuditLogFirstOptInDate', 'AdminAuditLogEnabled')),
        ('Accepted domains', 'Get-AcceptedDomain', 'exo-02-accepted-domains', $false, @('DomainName', 'DomainType', 'Default', 'AuthenticationType', 'InitialDomain')),
        ('DKIM', 'Get-DkimSigningConfig', 'exo-02-dkim', $false, @('Domain', 'Enabled', 'Status', 'Selector1CNAME', 'Selector2CNAME', 'LastChecked', 'RotateOnDate')),
        ('Inbound connectors', 'Get-InboundConnector', 'exo-03-inbound-connectors', $false, @('Name', 'Enabled', 'ConnectorType', 'ConnectorSource', 'RestrictDomainsToIPAddresses', 'RestrictDomainsToCertificate', 'TreatMessagesAsInternal', 'EFSkipLastIP', 'EFSkipIPs', 'EFUsers', 'EFTestMode', 'SenderIPAddresses', 'SenderDomains', 'TlsSenderCertificateName', 'WhenChanged')),
        ('Outbound connectors', 'Get-OutboundConnector', 'exo-03-outbound-connectors', $false, @('Name', 'Enabled', 'ConnectorType', 'UseMXRecord', 'SmartHosts', 'RecipientDomains', 'TlsSettings', 'TlsDomain', 'RouteAllMessagesViaOnPremises', 'WhenChanged')),
        ('Transport rules', 'Get-TransportRule', 'exo-03-transport-rules', $false, @('Name', 'State', 'Priority', 'Mode', 'SetSCL', 'SetHeaderName', 'SetHeaderValue', 'SenderIpRanges', 'FromScope', 'SentToScope', 'HeaderContainsMessageHeader', 'HeaderContainsWords', 'HeaderMatchesMessageHeader', 'HeaderMatchesPatterns', 'ExceptIfHeaderContainsMessageHeader', 'ExceptIfHeaderContainsWords', 'ExceptIfHeaderMatchesMessageHeader', 'ExceptIfHeaderMatchesPatterns', 'Description', 'WhenChanged')),
        ('EOP content filter', 'Get-HostedContentFilterPolicy', 'exo-04-eop-content-filter', $false, $null),
        ('EOP connection filter', 'Get-HostedConnectionFilterPolicy', 'exo-04-eop-connection-filter', $false, $null),
        ('EOP anti-malware', 'Get-MalwareFilterPolicy', 'exo-04-eop-malware', $false, $null),
        ('Anti-phish', 'Get-AntiPhishPolicy', 'exo-04-antiphish', $false, $null),
        # Whom each custom anti-phishing policy covers, for EM-048 (CISA MS.SECURITYSUITE.2.3). The default policy has no
        # rule and a preset has its own (below). Read with the same roles as the policies; not yet seen on a tenant (verify).
        ('Anti-phish rules', 'Get-AntiPhishRule', 'exo-04-antiphish-rules', $false, @('Name', 'State', 'Priority', 'AntiPhishPolicy', 'SentTo', 'SentToMemberOf', 'RecipientDomainIs', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs')),
        ('Outbound spam', 'Get-HostedOutboundSpamFilterPolicy', 'exo-04-outbound-spam', $false, $null),
        # Which outbound spam policy each rule applies, whether the rule is on, and whose mail it covers (EM-008). The
        # default policy has no rule. Global Reader and View-Only Organization Management read outbound spam policies
        # (Microsoft's outbound spam policy page); this cmdlet is not yet seen on a tenant (verify).
        ('Outbound spam rules', 'Get-HostedOutboundSpamFilterRule', 'exo-04-outbound-spam-rules', $false, @('Name', 'State', 'Priority', 'HostedOutboundSpamFilterPolicy', 'From', 'FromMemberOf', 'SenderDomainIs', 'ExceptIfFrom', 'ExceptIfFromMemberOf', 'ExceptIfSenderDomainIs')),
        ('Preset policy rules (EOP)', 'Get-EOPProtectionPolicyRule', 'exo-04-preset-rules-eop', $false, @('Name', 'State', 'Priority', 'SentTo', 'SentToMemberOf', 'RecipientDomainIs', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs')),
        ('Preset policy rules (MDO)', 'Get-ATPProtectionPolicyRule', 'exo-04-preset-rules-mdo', $false, @('Name', 'State', 'Priority', 'SentTo', 'SentToMemberOf', 'RecipientDomainIs', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs')),
        # The one rule of the built-in protection preset (Defender for Office 365): who it leaves out, for EM-045
        # (Maester ORCA.239). Where the tenant has no Defender for Office 365 the cmdlet is expected to be missing and the
        # step to fail, as for the other Defender for Office 365 steps (verify).
        ('Built-in protection rule', 'Get-ATPBuiltInProtectionRule', 'exo-04-builtin-protection-rule', $false, @('Identity', 'State', 'ExceptIfSentTo', 'ExceptIfSentToMemberOf', 'ExceptIfRecipientDomainIs')),
        ('MDO Safe Links', 'Get-SafeLinksPolicy', 'exo-05-mdo-safelinks', $false, $null),
        ('MDO Safe Attachments', 'Get-SafeAttachmentPolicy', 'exo-05-mdo-safeattachments', $false, $null),
        ('MDO global settings', 'Get-AtpPolicyForO365', 'exo-05-mdo-global', $false, $null),
        # Whether messages in Teams are purged after delivery (EM-049); its exclusions are another cmdlet's and are not read.
        # Microsoft's page (2026-10-28) has one policy in an organisation. Global Reader is expected to be enough, as for
        # the other Defender for Office 365 cmdlets; not yet seen on a tenant (verify).
        ('Teams protection policy', 'Get-TeamsProtectionPolicy', 'exo-05-teams-protection', $false, @('Name', 'ZapEnabled')),
        ('External sender tag', 'Get-ExternalInOutlook', 'exo-13-external-in-outlook', $false, $null),
        ('User reported settings', 'Get-ReportSubmissionPolicy', 'exo-13-report-submission', $false, $null),
        ('Quarantine policies', 'Get-QuarantinePolicy', 'exo-05-quarantine-policies', $false, @('Name', 'EndUserQuarantinePermissions', 'ESNEnabled', 'QuarantinePolicyType', 'EndUserQuarantinePermissionsValue')),
        # Whether the rights management service behind encrypting labels and mail is on (PV-021), and nothing else of it:
        # the configuration also holds licensing addresses. Global Reader is expected to be enough, as for the other Get
        # cmdlets here; not yet seen on a tenant (verify).
        ('IRM configuration', 'Get-IRMConfiguration', 'exo-15-irm-configuration', $true, @('AzureRMSLicensingEnabled', 'InternalLicensingEnabled')),
        ('Remote domains', 'Get-RemoteDomain', 'exo-06-remote-domains', $false, @('Name', 'DomainName', 'AutoForwardEnabled', 'AutoReplyEnabled', 'AllowedOOFType', 'TNEFEnabled')),
        ('Sharing policies', 'Get-SharingPolicy', 'exo-06-sharing-policies', $false, $null),
        ('OWA mailbox policies', 'Get-OwaMailboxPolicy', 'exo-06-owa-policies', $false, @('Name', 'IsDefault', 'OfflineEnabledWin', 'OfflineEnabledWeb', 'ThirdPartyFileProvidersEnabled', 'ConditionalAccessPolicy', 'LinkedInEnabled')),
        ('ActiveSync org settings', 'Get-ActiveSyncOrganizationSettings', 'exo-07-eas-org-settings', $true, $null),
        ('Mobile device mailbox policies', 'Get-MobileDeviceMailboxPolicy', 'exo-07-mobile-device-policies', $false, $null),
        ('Role groups', 'Get-RoleGroup', 'exo-08-role-groups', $false, @('Name', 'Members', 'Roles'))
    )
    foreach ($step in $simple) {
        $label, $cmd, $name, $single, $props = $step
        Invoke-PostureStep -Label $label -Folder $Folder -Script {
            $objects = & $exo $cmd
            $rows = @(& $flat $objects $props)   # @( ) outside the call: a one-element array unrolls on return
            if ($single) { & $saveOne $(if ($rows.Count -gt 0) { $rows[0] } else { [ordered]@{} }) $name } else { & $save $rows $name $false }
        } | Out-Null
    }

    # Exchange's application access policies, for EM-050 and EM-051: each limits the permissions an app holds in Entra
    # to the members of a mail-enabled security group (RestrictAccess) or keeps it from them (DenyAccess), the app named
    # by its application id. RBAC for Applications replaces them, and Microsoft's page on it says they limit only the
    # grants in Entra. A policy's description is free text the checks do not need, so it is not read. Global Reader and
    # View-Only Organization Management are expected to read it, as for the other Get cmdlets here; not yet seen on a
    # tenant (verify). Maester 3.0.0 reads an organisation with no policy from the error Get-ApplicationAccessPolicy
    # then gives (verify on a tenant that has none): Exchange's ManagementObjectNotFoundException, by the type name the
    # remote error carries, or, when it carries none, a message that an object couldn't be found. Only that error is no policy, written as
    # an empty list; any other error fails the step and no file is written.
    Invoke-PostureStep -Label 'Application access policies' -Folder $Folder -Script {
        $noPolicy = {
            param($ErrorRecord)
            # A type name decides alone; only an error without one is read by its message, which must name an object.
            $remote = $ErrorRecord.Exception.Data['RemoteException']
            $type = $(if ($remote -and $remote.PSObject.Properties['TypeName']) { [string]$remote.TypeName })
            if ($type) { $type -eq 'Microsoft.Exchange.Configuration.Tasks.ManagementObjectNotFoundException' }
            else { [string]$ErrorRecord.Exception.Message -like "*object*couldn't be found*" }
        }
        $objects = @(try { & $exo 'Get-ApplicationAccessPolicy' } catch { if (-not (& $noPolicy $_)) { throw } })
        & $save @(& $flat $objects @('AppId', 'AccessRight', 'ScopeName', 'ScopeIdentity')) 'exo-08-app-access-policies' $false
    } | Out-Null

    Invoke-PostureStep -Label 'Tenant Allow/Block List' -Folder $Folder -Script {
        # The allow entries of the four lists (EM-046): what is allowed, until when, and whether a note says why, never
        # the note itself or who wrote it. A URL is kept without its query and its fragment. A property an entry does
        # not have is left out; an end date Exchange returns empty is null, which is no end date. One list refused does not lose the
        # others: the rows read are kept, and the step then fails, so the file is known to be read in part. Microsoft
        # documents -Allow on every list; the shape is not yet seen on a tenant (verify).
        $refused = [System.Collections.Generic.List[string]]::new(); $firstRefusal = ''
        $listTypes = 'Sender', 'Url', 'FileHash', 'IP'
        $stream = Open-PostureEvidenceStream -Folder $Folder -Name 'exo-14-allow-block-list' -Csv -Confirm:$false
        try {
            foreach ($listType in $listTypes) {
                $valueOf = $(if ($listType -eq 'Url') { { param($x) ([string]$x -split '[?#]')[0] } } else { { param($x) [string]$x } })
                try {
                    Invoke-PostureExoCommand -Name 'Get-TenantAllowBlockListItems' -Parameters @{ ListType = $listType; Allow = $true } -OnItem {
                        param($entry)
                        $of = { param([string] $Name, [scriptblock] $Then) Get-PostureReturnedValue -Object $entry -Path $Name -Then $Then }
                        $asText = { param($x) if ($null -eq $x) { $null } else { [string]$x } }
                        Add-PostureEvidenceRow -Stream $stream -Row ([ordered]@{
                                ListType = $listType; Value = (& $of 'Value' $valueOf); Action = (& $of 'Action' $asText); ListSubType = (& $of 'ListSubType' $asText)
                                ExpirationDate = (& $of 'ExpirationDate'); HasNotes = (& $of 'Notes' { param($x) -not [string]::IsNullOrWhiteSpace([string]$x) }); LastModifiedDateTime = (& $of 'LastModifiedDateTime')
                            })
                    }
                }
                catch { $refused.Add($listType); if (-not $firstRefusal) { $firstRefusal = [string]$_.Exception.Message } }
            }
            if ($refused.Count -eq $listTypes.Count) { throw $firstRefusal }
            $files.Add((Close-PostureEvidenceStream -Stream $stream))
        }
        catch { Stop-PostureEvidenceStream -Stream $stream -Confirm:$false; throw }
        if ($refused.Count -gt 0) { throw "The $($refused -join ', ') entries of the Tenant Allow/Block List could not be read. The first: $firstRefusal" }
    } | Out-Null

    # Which user roles each role assignment policy gives the mailboxes it is on (EM-047, Maester MT.1041). The roles come
    # from the assignments, as Maester reads them, streamed and kept by policy; the assignments of role groups and people
    # are passed over. One that does not say its role or who holds it could be any, so then no policy's roles are written.
    # Global Reader and View-Only Organization Management are expected to read both (verify on a live tenant).
    Invoke-PostureStep -Label 'Role assignment policies' -Folder $Folder -Script {
        $policies = @(& $flat (& $exo 'Get-RoleAssignmentPolicy') @('Name', 'IsDefault'))
        $held = @{}
        foreach ($p in $policies) { if ($p['Name']) { $held[[string]$p['Name']] = [System.Collections.Generic.List[string]]::new() } }
        $tally = @{ seen = 0; notSaid = 0 }
        Invoke-PostureExoCommand -Name 'Get-ManagementRoleAssignment' -OnItem {
            param($a)
            $tally.seen++
            $said = { param([string] $Name) $x = $a.PSObject.Properties[$Name]; if ($x -and $null -ne $x.Value) { [string]$x.Value } else { '' } }
            $role = & $said 'Role'; $holder = & $said 'RoleAssigneeName'
            if (-not $role -or -not $holder) { $tally.notSaid++; return }
            if ($held.ContainsKey($holder)) { $held[$holder].Add($role) }
        }
        if ($tally.seen -eq 0) { throw 'Exchange returned no management role assignment, and every organisation has some, so the roles of the role assignment policies are not known.' }
        & $save @($policies | ForEach-Object {
                $row = $_
                if ($tally.notSaid -eq 0 -and $row['Name']) { $row['Roles'] = @($held[[string]$row['Name']] | Sort-Object -Unique) }
                $row
            }) 'exo-08-role-assignment-policies'
    } | Out-Null

    # The Exchange roles assigned to applications (RBAC for Applications), with the scope each is limited to, for EM-050
    # (Maester MT.1252): the read Maester 3.0.0 makes, by assignee type. Every assignment Exchange returns is written,
    # whatever its role; the check picks the Application roles. A property Exchange does not send is left out, so the
    # check reads it as unknown; a scope it sends empty is null, which is no scope. App is the application's service
    # principal in Entra, by object id as Maester reads it (verify on a live tenant). Global Reader and View-Only
    # Organization Management are expected to read it, as for the role assignment policies above (verify).
    Invoke-PostureStep -Label 'Exchange application role assignments' -Folder $Folder -Script {
        $asText = { param($x) if ($null -eq $x) { $null } else { [string]$x } }
        $found = [System.Collections.Generic.List[object]]::new()
        $asScope = { param($x) if ([string]::IsNullOrWhiteSpace([string]$x)) { $null } else { [string]$x } }
        Invoke-PostureExoCommand -Name 'Get-ManagementRoleAssignment' -Parameters @{ RoleAssigneeType = 'ServicePrincipal' } -OnItem {
            param($a)
            # Get-PostureReturnedValue marks what Exchange did not send, and the evidence writer leaves it out of the row.
            $of = { param([string] $Name, [scriptblock] $Then) Get-PostureReturnedValue -Object $a -Path $Name -Then $Then }
            $found.Add([ordered]@{
                    Name = (& $of 'Name' $asText); Role = (& $of 'Role' $asText); App = (& $of 'App' $asText); RoleAssigneeName = (& $of 'RoleAssigneeName' $asText); RoleAssigneeType = (& $of 'RoleAssigneeType' $asText)
                    Enabled = (& $of 'Enabled' { param($x) ConvertTo-PostureBool $x })
                    CustomResourceScope = (& $of 'CustomResourceScope' $asScope); RecipientAdministrativeUnitScope = (& $of 'RecipientAdministrativeUnitScope' $asScope); RecipientGroupScope = (& $of 'RecipientGroupScope' $asScope); RecipientOrganizationalUnitScope = (& $of 'RecipientOrganizationalUnitScope' $asScope)
                })
        }
        & $save $found.ToArray() 'exo-08-app-role-assignments' $true
    } | Out-Null

    if (-not $SkipMailboxEnumeration) {
        # The two mailbox lists are the long reads here. Exchange has no page link to carry on from, so a list that
        # stopped part way is read again whole; one that finished in this run is kept when the run is resumed.
        $keepFiles = { param($kept) foreach ($f in @($kept.files)) { $files.Add((Join-Path $Folder "$([string]$f.name).json")) } }
        # Streamed as Exchange returns them: rows written one at a time, the summaries and the forwarding list kept.
        # The key names what this version of the step writes: a Mailboxes step finished in this folder by a version
        # before exo-09-mailboxes-summary was recorded under no key, so on a resume it is read again, not kept.
        Invoke-PostureStep -Label 'Mailboxes' -Folder $Folder -KeepDone -KeepKey 'with primary address summary' -WhenKept $keepFiles -Script {
            $byType = @{}; $forwarding = [System.Collections.Generic.List[object]]::new()
            # EM-044 (Maester MT.1074): the mailboxes, discovery mailboxes aside, whose primary address is on an
            # onmicrosoft.com domain, counted here as the rows go by so the check never reads the list. The first 500
            # are kept by name. Get-EXOMailbox gives PrimarySmtpAddress in its smallest property set (verify).
            $onMs = @{ n = 0; onMicrosoft = 0; notSaid = 0; listed = [System.Collections.Generic.List[object]]::new() }
            $maxOnMicrosoftListed = 500
            $stream = Open-PostureEvidenceStream -Folder $Folder -Name 'exo-09-mailboxes' -Csv -Confirm:$false
            try {
                Invoke-PostureExoCommand -Name 'Get-EXOMailbox' -Parameters @{ ResultSize = 'Unlimited'; Properties = @('RecipientTypeDetails', 'LitigationHoldEnabled', 'InPlaceHolds', 'ArchiveStatus', 'ForwardingSmtpAddress', 'ForwardingAddress', 'DeliverToMailboxAndForward', 'AuditEnabled', 'WhenMailboxCreated', 'ExternalDirectoryObjectId') } -OnItem {
                    param($m)
                    # Each column as the mailbox has it. One it does not have, or has empty, is written empty: never
                    # cast to false or to text first, which would read as "off" (the evidence contract). Every row keeps
                    # every column, as a CSV needs.
                    $get = { param([string] $Name) $p = $m.PSObject.Properties[$Name]; if ($p) { $p.Value } else { $null } }
                    $text = { param([string] $Name) $x = & $get $Name; if ($null -eq $x) { $null } else { [string]$x } }
                    # Strict: a value that is neither a boolean nor the text true or false is written empty, as unknown.
                    $flag = { param([string] $Name) ConvertTo-PostureBool (& $get $Name) }
                    $holds = & $get 'InPlaceHolds'
                    $row = [ordered]@{
                        UserPrincipalName = (& $text 'UserPrincipalName'); DisplayName = (& $text 'DisplayName'); PrimarySmtpAddress = (& $text 'PrimarySmtpAddress'); RecipientTypeDetails = (& $text 'RecipientTypeDetails'); LitigationHoldEnabled = (& $flag 'LitigationHoldEnabled')
                        InPlaceHoldCount = $(if ($null -eq $m.PSObject.Properties['InPlaceHolds']) { $null } else { @($holds | Where-Object { $_ }).Count }); ArchiveStatus = (& $text 'ArchiveStatus'); ForwardingSmtpAddress = (& $text 'ForwardingSmtpAddress'); ForwardingAddress = (& $text 'ForwardingAddress')
                        DeliverToMailboxAndForward = (& $flag 'DeliverToMailboxAndForward'); AuditEnabled = (& $flag 'AuditEnabled'); WhenMailboxCreated = (& $get 'WhenMailboxCreated'); ExternalDirectoryObjectId = (& $text 'ExternalDirectoryObjectId')
                    }
                    Add-PostureEvidenceRow -Stream $stream -Row $row
                    # As text: a mailbox with no kind is counted under the empty name, never as a null key.
                    $t = [string]$row.RecipientTypeDetails; $byType[$t] = 1 + $(if ($byType.ContainsKey($t)) { $byType[$t] } else { 0 })
                    if ($row.ForwardingSmtpAddress -or $row.ForwardingAddress) { $forwarding.Add($row) }
                    if ($t -ne 'DiscoveryMailbox') {
                        $onMs.n++
                        if (-not $row.PrimarySmtpAddress) { $onMs.notSaid++ }
                        elseif ($row.PrimarySmtpAddress -match '(?i)@.+\.onmicrosoft\.com$') {
                            $onMs.onMicrosoft++
                            if ($onMs.listed.Count -lt $maxOnMicrosoftListed) { $onMs.listed.Add([ordered]@{ PrimarySmtpAddress = $row.PrimarySmtpAddress; RecipientTypeDetails = $row.RecipientTypeDetails }) }
                        }
                    }
                }
                $files.Add((Close-PostureEvidenceStream -Stream $stream))
            }
            catch { Stop-PostureEvidenceStream -Stream $stream -Confirm:$false; throw }
            & $save @($byType.Keys | ForEach-Object { [ordered]@{ Name = $_; Count = $byType[$_] } }) 'exo-09-mailboxes-by-type' $true
            & $save @($forwarding) 'exo-09-mailboxes-with-forwarding' $true
            & $saveOne ([ordered]@{ Mailboxes = $onMs.n; OnMicrosoftPrimary = $onMs.onMicrosoft; PrimaryNotSaid = $onMs.notSaid; OnMicrosoftPrimaryListed = $onMs.listed.ToArray(); Coverage = (Get-PostureCoverage -Read $onMs.listed.Count -Total $onMs.onMicrosoft -Limit $maxOnMicrosoftListed) }) 'exo-09-mailboxes-summary'
        } | Out-Null
        Invoke-PostureStep -Label 'CAS mailbox protocols' -Folder $Folder -KeepDone -WhenKept $keepFiles -Script {
            # ProtocolsNotSaid: the mailboxes that did not say one of the protocols, which the counts cannot include.
            $sum = [ordered]@{ Total = 0; ImapEnabled = 0; PopEnabled = 0; ActiveSyncEnabled = 0; SmtpAuthExplicitlyEnabled = 0; ProtocolsNotSaid = 0 }
            $stream = Open-PostureEvidenceStream -Folder $Folder -Name 'exo-10-cas-mailboxes' -Csv -Confirm:$false
            try {
                Invoke-PostureExoCommand -Name 'Get-EXOCASMailbox' -Parameters @{ ResultSize = 'Unlimited'; Properties = @('ActiveSyncEnabled', 'ImapEnabled', 'PopEnabled', 'SmtpClientAuthenticationDisabled', 'OWAEnabled', 'MAPIEnabled', 'EwsEnabled') } -OnItem {
                    param($c)
                    # As for the mailboxes: a protocol the mailbox does not say is written empty, never as off.
                    $get = { param([string] $Name) $p = $c.PSObject.Properties[$Name]; if ($p) { $p.Value } else { $null } }
                    $flag = { param([string] $Name) ConvertTo-PostureBool (& $get $Name) }
                    $row = [ordered]@{ PrimarySmtpAddress = [string](& $get 'PrimarySmtpAddress'); ActiveSyncEnabled = (& $flag 'ActiveSyncEnabled'); ImapEnabled = (& $flag 'ImapEnabled'); PopEnabled = (& $flag 'PopEnabled'); SmtpClientAuthenticationDisabled = (& $get 'SmtpClientAuthenticationDisabled'); OWAEnabled = (& $flag 'OWAEnabled'); MAPIEnabled = (& $flag 'MAPIEnabled'); EwsEnabled = (& $get 'EwsEnabled') }
                    Add-PostureEvidenceRow -Stream $stream -Row $row
                    $sum.Total++
                    if ($null -eq $row.ImapEnabled -or $null -eq $row.PopEnabled) { $sum.ProtocolsNotSaid++ }
                    if ($row.ImapEnabled) { $sum.ImapEnabled++ }
                    if ($row.PopEnabled) { $sum.PopEnabled++ }
                    if ($row.ActiveSyncEnabled) { $sum.ActiveSyncEnabled++ }
                    if ($row.SmtpClientAuthenticationDisabled -eq $false) { $sum.SmtpAuthExplicitlyEnabled++ }
                }
                $files.Add((Close-PostureEvidenceStream -Stream $stream))
            }
            catch { Stop-PostureEvidenceStream -Stream $stream -Confirm:$false; throw }
            & $saveOne $sum 'exo-10-cas-summary'
        } | Out-Null
        Invoke-PostureStep -Label 'Exchange Online PowerShell access' -Folder $Folder -Script {
            # Not read at all when the Exchange Online PowerShell app is closed to everyone but the people assigned to
            # it: the Entra collector's service principals in this folder say so, and EM-025 passes on that alone.
            $tools = Get-PostureAdminToolRestriction -Evidence $Folder
            $exoApp = $(if ($tools) { @($tools | Where-Object { $_.appId -eq 'fb78d390-0c51-40cd-8e17-fdbfab77341b' })[0] })
            if ($exoApp -and $exoApp.restricted -eq $true) {
                & $saveOne ([ordered]@{ RemotePowerShellEnabled = $null; NonAdmin = $null; Listed = 0; AdminsExcluded = $false; Skipped = 'The Exchange Online PowerShell app is closed to everyone but the people assigned to it, so the per-user setting was not read.' }) 'exo-12-remote-powershell-summary'
                return
            }
            # The setting is on for every user unless someone turned it off, so the answer is most of the directory.
            # Everyone is counted. The list keeps the first 500 accounts that are people (shared, room and equipment
            # mailboxes do not sign in) and, when the role holders are in this folder, not administrators: those are
            # the accounts EM-025 is about. The filter on RemotePowerShellEnabled runs in Exchange (verify on a large
            # tenant that it is honoured server-side).
            $adminsKnown = Test-Path -LiteralPath (Join-Path $Folder '04-role-assignments-active.json')
            $admins = $(if ($adminsKnown) { (Get-PostureRoleHolder -Folder $Folder).upns })
            $count = @{ Enabled = 0; NonAdmin = 0; Listed = 0 }
            $maxListed = 500
            $stream = Open-PostureEvidenceStream -Folder $Folder -Name 'exo-12-remote-powershell-users' -Csv -Confirm:$false
            try {
                Invoke-PostureExoCommand -Name 'Get-User' -Parameters @{ ResultSize = 'Unlimited'; Filter = "RemotePowerShellEnabled -eq 'True'" } -OnItem {
                    param($u)
                    $count.Enabled++
                    if ([string]$u.RecipientTypeDetails -match '^(SharedMailbox|RoomMailbox|EquipmentMailbox|SchedulingMailbox)$') { return }
                    if ($adminsKnown -and $admins.Contains([string]$u.UserPrincipalName)) { return }
                    $count.NonAdmin++
                    if ($count.Listed -ge $maxListed) { return }
                    Add-PostureEvidenceRow -Stream $stream -Row ([ordered]@{ UserPrincipalName = [string]$u.UserPrincipalName; RecipientTypeDetails = [string]$u.RecipientTypeDetails })
                    $count.Listed++
                }
                $files.Add((Close-PostureEvidenceStream -Stream $stream))
            }
            catch { Stop-PostureEvidenceStream -Stream $stream -Confirm:$false; throw }
            & $saveOne ([ordered]@{ RemotePowerShellEnabled = $count.Enabled; NonAdmin = $count.NonAdmin; Listed = $count.Listed; AdminsExcluded = [bool]$adminsKnown; Coverage = (Get-PostureCoverage -Read $count.Listed -Total $count.NonAdmin -Limit $maxListed) }) 'exo-12-remote-powershell-summary'
        } | Out-Null
    }

    Invoke-PostureStep -Label 'Attack simulations' -Folder $Folder -Script {
        $ctx = try { Assert-PostureGraphScope -RequiredScope 'AttackSimulation.Read.All' } catch { $null }
        if (-not $ctx) { Write-Verbose 'AttackSimulation.Read.All not granted; skipping attack simulations.'; return }
        $sims = @(Invoke-PostureGraphRequest -Uri 'security/attackSimulation/simulations' -ApiVersion v1.0)
        & $save @($sims | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = $_.displayName; Status = $_.status; AttackType = $_.attackType; AttackTechnique = $_.attackTechnique; LaunchDateTime = $_.launchDateTime; CompletionDateTime = $_.completionDateTime; IsAutomated = $_.isAutomated } }) 'exo-11-attack-simulations' $true
    } | Out-Null

    Invoke-PostureStep -Label 'Mail DNS' -Folder $Folder -Script {
        $domains = @(& $exo 'Get-AcceptedDomain' | Where-Object { [string]$_.DomainType -eq 'Authoritative' -and [string]$_.DomainName -notmatch '(?i)\.onmicrosoft\.com$' } | ForEach-Object { [string]$_.DomainName })
        # A lookup that fails (a timeout, a server failure) is recorded as failed, by record, in LookupFailed: the
        # checks then read that record as unknown for the domain, never as "not published".
        $rows = foreach ($d in $domains) {
            $failed = [System.Collections.Generic.List[string]]::new()
            $lookup = { param([string] $Record, [string] $Name, [string] $Type) try { @(Resolve-PostureDnsRecord -Name $Name -Type $Type) } catch { Write-Verbose $_.Exception.Message; $failed.Add($Record); @() } }
            $txt = @(& $lookup 'SPF' $d 'TXT')
            [ordered]@{
                Domain = $d
                MX     = (@(& $lookup 'MX' $d 'MX') -join ' | ')
                SPF    = (@($txt | Where-Object { $_ -match '^v=spf1' }) -join '')
                DMARC  = (@(& $lookup 'DMARC' "_dmarc.$d" 'TXT' | Where-Object { $_ -match '^v=DMARC1' }) -join '')
                MTASTS = (@(& $lookup 'MTASTS' "_mta-sts.$d" 'TXT' | Where-Object { $_ -match '^v=STSv1' }) -join '')
                TLSRPT = (@(& $lookup 'TLSRPT' "_smtp._tls.$d" 'TXT' | Where-Object { $_ -match '^v=TLSRPTv1' }) -join '')
                LookupFailed = ($failed -join ';')
            }
        }
        & $save @($rows) 'dns-01-mail-records' $true
    } | Out-Null

    $errorsPath = Join-Path (Get-PostureRunLayout -Folder $Folder).errors 'errors.txt'
    return @{ files = $files.ToArray(); errors = @(if (Test-Path -LiteralPath $errorsPath) { Get-Content -LiteralPath $errorsPath }) }
}
