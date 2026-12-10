# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Invoke-PostureEntraCollection {
    <#
    .SYNOPSIS
        The A.1 identity collector: organization, licensing, tenant policies, roles, authentication registration, users,
        groups, applications and Identity Protection, written with the audit plan's file names.
    .DESCRIPTION
        One step per file through Invoke-PostureStep: a permission failure lands in errors.txt and the run goes on.
        Added beyond the audit plan's A.1: 04-pim-role-policies (activation rules per role), 05-per-user-mfa (legacy
        per-user MFA state, batched reads: every member up to 5,000 or with -FullPerUserMfa, else a sample of every admin and a random 1,000 members, which the summary and the check say; -SkipPerUserMfa leaves it out), 08-entra-devices.
        JSON holds what Graph returned (selected properties, untouched casing); CSV holds the flat projection the
        audit plan defines. Two fallbacks: users without signInActivity when AuditLog.Read.All is missing, and plain
        role assignments when PIM schedule instances are unavailable (no P2).
        Returns the list of files written and the step failures.
    #>
    [CmdletBinding()]
    [System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'One line that says the per-user MFA read is carrying on from where it stopped, as Invoke-PostureListRead says it for a Graph list.')]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [int] $StaleDays = 90,
        [int] $RiskDetectionDays = 30,
        [switch] $SkipPerUserMfa,
        [switch] $FullPerUserMfa,
        [datetime] $AsOf = [datetime]::UtcNow
    )

    $ErrorActionPreference = 'Stop'
    $files = [System.Collections.Generic.List[string]]::new()
    $save = { param($Data, [string] $Name, [bool] $Csv = $false) $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data -AsArray -Csv:$Csv)) }
    $saveOne = { param($Data, [string] $Name) $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data)) }
    $get = { param([string] $Uri, [string] $Api = 'v1.0') @(Invoke-PostureGraphRequest -Uri $Uri -ApiVersion $Api) }
    # A list written a row at a time as its pages arrive, so none of it is held: -Row turns one Graph item ($_) into
    # the row to write, or into nothing to leave the item out. Returns how many rows were written.
    $streamed = {
        param([string] $Uri, [string] $Name, [scriptblock] $Row, [string] $Api = 'v1.0')
        $written = @{ n = 0 }
        $stream = Open-PostureEvidenceStream -Folder $Folder -Name $Name -Csv -Confirm:$false
        try {
            $null = Invoke-PostureGraphRequest -Uri $Uri -ApiVersion $Api -Label $Name -OnPage {
                param($page)
                foreach ($item in $page) { $r = ForEach-Object -InputObject $item -Process $Row; if ($r) { Add-PostureEvidenceRow -Stream $stream -Row $r; $written.n++ } }
            }
            $files.Add((Close-PostureEvidenceStream -Stream $stream))
        }
        catch { Stop-PostureEvidenceStream -Stream $stream -Confirm:$false; throw }
        $written.n
    }
    # A refusal or a licence the tenant does not have: the two reasons a read falls back to a lesser one. Anything
    # else (a timeout, throttling that outlasted the retries, a server error) is the step's failure, with its cause.
    $refusal = { param($e) (Get-PostureHttpStatus -ErrorRecord $e) -eq 403 -or [string]$e.Exception.Message -match '(?i)Authorization_RequestDenied|Forbidden|AccessDenied|insufficient privileges|PermissionScopeNotGranted|licen[cs]e|not licensed|premium|RequestFromNonPremiumTenant' }
    $one = { param([string] $Uri, [string] $Api = 'v1.0') Invoke-PostureGraphRequest -Uri $Uri -ApiVersion $Api -Single }
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    # A row property from what Graph sent: left out of the JSON row when the object does not have it, null when it
    # has it with no value (Get-PostureReturnedValue); -Then turns a returned value into what the row holds. In a CSV
    # the column stays and the cell is empty, which the readers take for no value. A row still held here is read
    # back through $v, which answers a property that was not returned as not there.
    $given = { param($o, [string] $p, [scriptblock] $Then) Get-PostureReturnedValue -Object $o -Path $p -Then $Then }
    # For the two flags it is used for, onPremisesSyncEnabled (users and groups) and isAssignableToRole (groups), where
    # Graph sends null on an ordinary cloud object and Microsoft gives the null a meaning. The user page says
    # onPremisesSyncEnabled is "true if this user object is currently being synced from an on-premises Active
    # Directory (AD); otherwise the user isn't being synced", and the group and organization pages say null is "never
    # synced (default)" (read 2026-11-29). For isAssignableToRole a null is taken as not role-assignable: the List
    # groups example shows null on an ordinary group, and the property can only be set to true when a group is made
    # (verify the group page's wording for null; not reread here). So a null Graph sent is false. A value that is there is read strictly: a boolean, or the text
    # true or false; anything else is not known (ConvertTo-PostureBool), never the [bool] of it, which reads the text
    # "false" or any object as true. A property Graph did not send at all stays out of the row ($given).
    $asFlag = { param($x) if ($null -eq $x) { $false } else { ConvertTo-PostureBool $x } }
    $asText = { param($x) [string]$x }
    $cutoff = $AsOf.AddDays(-$StaleDays)
    $date = { param($s) ConvertTo-PostureUtcDateTime $s }
    $load = { param([string] $Name) $f = Join-Path $Folder "$Name.json"; if (Test-Path -LiteralPath $f) { ConvertFrom-Json -InputObject (Get-Content -Raw -LiteralPath $f) -AsHashtable -Depth 20 } }

    # ---------- 1. Tenant and licensing ----------
    Invoke-PostureStep -Label 'Organization' -Folder $Folder -Script {
        $org = & $get 'organization?$select=id,displayName,tenantType,countryLetterCode,onPremisesSyncEnabled,onPremisesLastSyncDateTime,verifiedDomains,createdDateTime'
        & $save $org '01-organization'
    } | Out-Null
    Invoke-PostureStep -Label 'Domains' -Folder $Folder -Script {
        # Federated domains say ADFS or another federation is in play; the profile discovery reads this for the identity model.
        $domains = & $get 'domains?$select=id,isDefault,isInitial,isRoot,isVerified,authenticationType,supportedServices,passwordValidityPeriodInDays,passwordNotificationWindowInDays'
        & $save @($domains | ForEach-Object { [ordered]@{ Id = $_.id; IsDefault = (& $given $_ 'isDefault'); IsInitial = (& $given $_ 'isInitial'); IsRoot = (& $given $_ 'isRoot'); IsVerified = (& $given $_ 'isVerified'); AuthenticationType = (& $given $_ 'authenticationType'); SupportedServices = (& $given $_ 'supportedServices'); PasswordValidityPeriodInDays = (& $given $_ 'passwordValidityPeriodInDays'); PasswordNotificationWindowInDays = (& $given $_ 'passwordNotificationWindowInDays') } }) '01-domains' $true
    } | Out-Null
    # The federated domains come from the domain list above. Without it the step would find none and write an
    # empty list, which says no domain is federated.
    Invoke-PostureStep -Label 'Federation settings' -Folder $Folder -DependsOn @{ 'Domains' = 'the domain list was not read' } -Script {
        # For each federated domain: when the token-signing certificate Entra trusts runs out, whether a next one is
        # staged, and how the last automatic renewal went. The day it lapses, everyone in the domain stops signing
        # in. Only the dates and the thumbprint are kept, never the certificate. A tenant with no federated domain
        # sends nothing and writes an empty list. Domain-InternalFederation.Read.All.
        $federated = @((& $load '01-domains') | Where-Object { $_ -and [string]$_.AuthenticationType -eq 'Federated' })
        $certificate = {
            param([string] $Base64)
            if (-not $Base64) { return $null }
            try { $x = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([System.Convert]::FromBase64String($Base64)); try { @{ notAfter = $x.NotAfter.ToUniversalTime().ToString('o'); thumbprint = $x.Thumbprint } } finally { $x.Dispose() } }
            catch { $null }
        }
        $rows = foreach ($domain in $federated) {
            foreach ($f in @(& $get "domains/$([uri]::EscapeDataString([string]$domain.Id))/federationConfiguration")) {
                $current = & $certificate ([string](& $v $f 'signingCertificate')); $next = & $certificate ([string](& $v $f 'nextSigningCertificate'))
                [ordered]@{
                    Domain = [string]$domain.Id; DisplayName = (& $given $f 'displayName'); IssuerUri = (& $given $f 'issuerUri')
                    SigningCertificateExpiry = $(if ($current) { $current.notAfter }); SigningCertificateThumbprint = $(if ($current) { $current.thumbprint }); SigningCertificateRead = ($null -ne $current)
                    NextSigningCertificateExpiry = $(if ($next) { $next.notAfter })
                    LastCertificateUpdateResult = (& $given $f 'signingCertificateUpdateStatus.certificateUpdateResult'); LastCertificateUpdateRun = (& $given $f 'signingCertificateUpdateStatus.lastRunDateTime')
                    FederatedIdpMfaBehavior = (& $given $f 'federatedIdpMfaBehavior'); IsSignedAuthenticationRequestRequired = (& $given $f 'isSignedAuthenticationRequestRequired'); PreferredAuthenticationProtocol = (& $given $f 'preferredAuthenticationProtocol')
                }
            }
        }
        & $save @($rows) '01-federation-settings' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Company branding' -Folder $Folder -Script {
        # What the sign-in page shows, as presence only: a page with the organisation's logo and words is one users
        # learn to recognise. A tenant without branding answers 404, which means none.
        $orgId = [string](@(& $load '01-organization')[0].id)
        $b = $null
        try { $b = & $one "organization/$orgId/branding" }
        catch { if ([string]$_.Exception.Message -notmatch '404|NotFound|ResourceNotFound') { throw } }
        & $saveOne ([ordered]@{ Present = ($null -ne $b); HasBackground = [bool](& $v $b 'backgroundImageRelativeUrl'); HasBannerLogo = [bool](& $v $b 'bannerLogoRelativeUrl'); HasSquareLogo = [bool](& $v $b 'squareLogoRelativeUrl'); HasFavicon = [bool](& $v $b 'faviconRelativeUrl'); HasSignInText = [bool](& $v $b 'signInPageText'); HasUsernameHint = [bool](& $v $b 'usernameHintText') }) '01-company-branding'
    } | Out-Null
    Invoke-PostureStep -Label 'Company branding logos' -Folder $Folder -Script {
        # The organisation's own logo and icon, as its sign-in page shows them, for the top of the report and the
        # browser tab (in a redacted copy they are left out). Read only when the branding says there is one. What
        # comes back is the tenant's to choose, so it is kept only when its first bytes are those of a PNG, a JPEG,
        # a GIF or an icon, and never above half a megabyte. No check reads this.
        $branding = @((& $load '01-company-branding') | Where-Object { $_ })
        $orgId = [string](@(& $load '01-organization')[0].id)
        $kindOf = {
            param([byte[]] $Bytes)
            if ($null -eq $Bytes -or $Bytes.Length -lt 8) { return $null }
            $head = [System.BitConverter]::ToString($Bytes, 0, 8)
            if ($head.StartsWith('89-50-4E-47')) { return 'image/png' }
            if ($head.StartsWith('FF-D8-FF')) { return 'image/jpeg' }
            if ($head.StartsWith('47-49-46-38')) { return 'image/gif' }
            if ($head.StartsWith('00-00-01-00')) { return 'image/x-icon' }
            return $null
        }
        $doc = [ordered]@{}
        $wanted = [ordered]@{ BannerLogo = 'bannerLogo'; SquareLogo = 'squareLogo'; Favicon = 'favicon' }
        $has = @{ BannerLogo = 'HasBannerLogo'; SquareLogo = 'HasSquareLogo'; Favicon = 'HasFavicon' }
        if ($branding.Count -gt 0 -and $orgId) {
            foreach ($name in $wanted.get_Keys()) {
                if ((& $v $branding[0] $has[$name]) -ne $true) { continue }
                $bytes = Invoke-PostureGraphStream -Uri "organization/$orgId/branding/localizations/default/$($wanted[$name])" -ApiVersion 'v1.0'
                $type = & $kindOf $bytes
                if ($type) { $doc[$name] = [ordered]@{ ContentType = $type; Bytes = $bytes.Length; Base64 = [System.Convert]::ToBase64String($bytes) } }
            }
        }
        & $saveOne $doc '01-company-branding-logos'
    } | Out-Null
    Invoke-PostureStep -Label 'Subscribed SKUs' -Folder $Folder -Script {
        # The same read and files as Export-PostureCaSnapshot's (Save-PostureSubscribedSku).
        $files.Add((Save-PostureSubscribedSku -Folder $Folder))
    } | Out-Null
    Invoke-PostureStep -Label 'Subscriptions' -Folder $Folder -Script {
        # What the tenant has bought, with what the SKU list does not say: whether it is a trial, its state
        # (Enabled, Warning for the grace period, Suspended, LockedOut, Deleted) and the date it moves to the next
        # state if nothing is done. For a paid subscription that renews by itself that date is the next renewal.
        $subs = & $get 'directory/subscriptions'
        & $save @($subs | ForEach-Object { [ordered]@{ SkuPartNumber = (& $given $_ 'skuPartNumber'); SkuId = (& $given $_ 'skuId'); Status = (& $given $_ 'status'); IsTrial = (& $given $_ 'isTrial'); TotalLicenses = (& $given $_ 'totalLicenses'); CreatedDateTime = (& $given $_ 'createdDateTime'); NextLifecycleDateTime = (& $given $_ 'nextLifecycleDateTime') } }) '01-subscriptions' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Hybrid sync features' -Folder $Folder -Script {
        & $save (& $get 'directory/onPremisesSynchronization') '01-onprem-sync-features'
    } | Out-Null
    # The synced users whose name starts with krbtgt, for HY-038 (Maester MT.1147): krbtgt_AzureAD, the account of cloud
    # Kerberos trust, belongs in Active Directory alone. Asked only of a tenant that syncs. One advanced query in place
    # of Maester's three (verify that Graph takes the or across the three names).
    if (@((& $load '01-organization') | Where-Object { $_ -and (& $v $_ 'onPremisesSyncEnabled') -eq $true }).Count -gt 0) {
        Invoke-PostureStep -Label 'Synced krbtgt accounts' -Folder $Folder -Script {
            $uri = "users?`$count=true&`$filter=onPremisesSyncEnabled eq true and (startsWith(displayName,'krbtgt') or startsWith(userPrincipalName,'krbtgt') or startsWith(mailNickname,'krbtgt'))&`$select=id,displayName,userPrincipalName,mailNickname,onPremisesSamAccountName,onPremisesDistinguishedName"
            $found = @(Invoke-PostureGraphRequest -Uri $uri -ApiVersion 'v1.0' -Headers @{ ConsistencyLevel = 'eventual' })
            & $save @($found | Where-Object { $_ } | ForEach-Object { [ordered]@{ Id = (& $given $_ 'id'); DisplayName = (& $given $_ 'displayName'); UserPrincipalName = (& $given $_ 'userPrincipalName'); MailNickname = (& $given $_ 'mailNickname'); OnPremisesSamAccountName = (& $given $_ 'onPremisesSamAccountName'); OnPremisesDistinguishedName = (& $given $_ 'onPremisesDistinguishedName') } }) '01-krbtgt-azuread-synced'
        } | Out-Null
    }

    # ---------- 2. Tenant-wide policies ----------
    # Comma-separated on purpose: newline-separated nested arrays inside @( ) are flattened by PowerShell.
    $policySteps = @(
        ('Authorization policy', 'policies/authorizationPolicy', '02-authorization-policy', $true),
        ('Security defaults', 'policies/identitySecurityDefaultsEnforcementPolicy', '02-security-defaults', $true),
        ('Authentication methods policy', 'policies/authenticationMethodsPolicy', '02-authentication-methods-policy', $true),
        ('Authentication strengths', 'policies/authenticationStrengthPolicies', '02-authentication-strengths', $false),
        ('Admin consent request policy', 'policies/adminConsentRequestPolicy', '02-admin-consent-request-policy', $true),
        ('App management policy', 'policies/defaultAppManagementPolicy', '02-app-management-policy', $true),
        ('Cross-tenant access defaults', 'policies/crossTenantAccessPolicy/default', '02-cross-tenant-access-defaults', $true),
        ('Cross-tenant access partners', 'policies/crossTenantAccessPolicy/partners', '02-cross-tenant-access-partners', $false),
        # Who may join a device to Entra, who becomes its local administrator, and whether joining asks for MFA
        # (DEV-041 to DEV-045, CA-036). Microsoft documents the read on v1.0. A step of its own: a scheduled run's
        # identity reads it only with Policy.Read.DeviceConfiguration, so a refusal fails this step alone.
        # It also holds the device limit per person and the Entra LAPS switch (DEV-044, DEV-045).
        ('Device registration policy', 'policies/deviceRegistrationPolicy', '02-device-registration-policy', $true),
        # Whether guests may create their own account through a self-service sign-up user flow (ID-075). v1.0, Policy.Read.All.
        ('Authentication flows policy', 'policies/authenticationFlowsPolicy', '02-authentication-flows-policy', $true)
    )
    foreach ($pol in $policySteps) {
        $label, $uri, $name, $single = $pol
        Invoke-PostureStep -Label $label -Folder $Folder -Script {
            if ($single) { & $saveOne (& $one $uri) $name } else { & $save (& $get $uri) $name }
        } | Out-Null
    }

    Invoke-PostureStep -Label 'Automatic enrolment' -Folder $Folder -Script {
        # Who Windows automatic enrolment applies to, for each MDM service the tenant lists (DEV-046). Microsoft
        # documents the read on beta only, for a person with Policy.Read.All; an application cannot read it (verify),
        # so a scheduled run's step fails alone. The addresses of the service and the groups are not asked for.
        $policies = & $get 'policies/mobileDeviceManagementPolicies?$select=id,displayName,appliesTo' 'beta'
        & $save @($policies | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); AppliesTo = (& $given $_ 'appliesTo') } }) '02-mdm-policies' $true
    } | Out-Null

    Invoke-PostureStep -Label 'System-preferred MFA' -Folder $Folder -Script {
        # Only the beta endpoint returns systemCredentialPreferences (Microsoft offering each person their strongest
        # registered method first). The whole policy, not $select: Graph answered 400 to the $select on Kainor, 2026-11-21.
        # The same answer carries Report suspicious activity (AU-010), which the v1.0 policy may leave out (verify).
        $p = & $one 'policies/authenticationMethodsPolicy' 'beta'
        $row = [ordered]@{
            State = (& $given $p 'systemCredentialPreferences.state')
            ReportSuspiciousActivityState = (& $given $p 'reportSuspiciousActivitySettings.state')
            ReportSuspiciousActivityTarget = (& $given $p 'reportSuspiciousActivitySettings.includeTarget.id')
        }
        # AU-017: whom each method names, from the beta policy, which also lists methods the v1.0 one does not (QR code,
        # hardware OATH tokens), as Maester's MT.1067 reads it. The ids only, never a name. Left out when Graph did not
        # send the methods, or sent them null or as an empty list, so a file without it cannot say that no method names
        # a group: the policy lists every method, on or off, so one with none was not read.
        $methods = @(& $v $p 'authenticationMethodConfigurations')
        if (@($methods | Where-Object { $null -ne $_ }).Count -gt 0) {
            $row.MethodTargets = @(foreach ($m in $methods) {
                    # Targets not sent, or sent null, are a row with the method alone, which AU-017 has no answer on. An
                    # empty list names nobody and writes no row. A null among the methods, or among a method's targets, says
                    # nothing of whom it names, so it is a row too: an empty one for a method, the method alone for a target.
                    if (-not (Test-PostureRowValue $m 'includeTargets')) { [ordered]@{ Method = (& $given $m 'id' $asText) }; continue }
                    foreach ($target in @(& $v $m 'includeTargets')) {
                        # A field Graph did not send is left out, not written empty, so AU-017 can tell it has no answer.
                        [ordered]@{ Method = (& $given $m 'id' $asText); Id = (& $given $target 'id' $asText); TargetType = (& $given $target 'targetType' $asText) }
                    }
                })
        }
        & $saveOne $row '02-auth-system-preferred'
    } | Out-Null

    Invoke-PostureStep -Label 'Directory settings' -Folder $Folder -Script {
        # Tenant-wide directory settings, among them Entra Password Protection (Password Rule Settings). The custom
        # banned password list is kept as a count: its words are often the organisation's own names.
        $settings = & $get 'groupSettings'
        & $save @($settings | ForEach-Object {
                $vals = [ordered]@{}
                foreach ($x in @(& $v $_ 'values')) { $n = [string](& $v $x 'name'); $val = [string](& $v $x 'value'); if ($n -eq 'BannedPasswordList') { $vals.BannedPasswordCount = @($val -split "[`t,;`r`n]+" | Where-Object { $_.Trim() }).Count } else { $vals[$n] = $val } }
                [ordered]@{ DisplayName = (& $given $_ 'displayName'); TemplateId = (& $given $_ 'templateId'); Values = $vals }
            }) '02-directory-settings'
    } | Out-Null

    # ---------- 3. Global Secure Access, only where licensed ----------
    # A tenant without Internet Access or Private Access answers these APIs with errors that would land in Run Health
    # on every run, so they are read only when the subscriptions carry one of them.
    $gsaOwned = @(Get-PostureOwnedFeature -Sku @((& $load '01-subscribed-skus') | Where-Object { $_ }) | Where-Object { $_ -in 'internetAccess', 'privateAccess' })
    if ($gsaOwned.Count) {
        # In a file of its own (Invoke-PostureNetworkAccessCollection.ps1): the profiles, what is linked to them, the
        # filtering and TLS inspection policies, the Private Access applications and the tenant settings.
        foreach ($written in @((Invoke-PostureNetworkAccessCollection -Folder $Folder -Licensed $gsaOwned -AsOf $AsOf)['files'])) { $files.Add([string]$written) }
    }

    # ---------- 4. Privileged roles ----------
    Invoke-PostureStep -Label 'Role assignments' -Folder $Folder -Script {
        # isPrivileged is not asked for here: v1.0 refused it in a $select on a live run on 2026-10-13 (verify that it
        # still does; Microsoft's v1.0 page now lists it). The Role privilege step below reads it from beta.
        $defs = & $get 'roleManagement/directory/roleDefinitions?$select=id,displayName,isBuiltIn,templateId'
        $roleName = @{}; foreach ($d in $defs) { $roleName[[string]$d.id] = [string]$d.displayName }
        $files.Add((Write-PostureEvidence -Folder $Folder -Name '04-role-definitions' -InputObject $defs -AsArray))
        $flatten = {
            param($rows, [bool] $eligible)
            @($rows | ForEach-Object {
                    $p = & $v $_ 'principal'
                    [ordered]@{
                        Role = $roleName[[string](& $v $_ 'roleDefinitionId')]; RoleDefinitionId = (& $given $_ 'roleDefinitionId')
                        AssignmentType = $(if ($eligible) { 'Eligible' } else { [string](& $v $_ 'assignmentType') }); MemberType = (& $given $_ 'memberType')
                        DirectoryScopeId = (& $given $_ 'directoryScopeId'); StartDateTime = (& $given $_ 'startDateTime'); EndDateTime = (& $given $_ 'endDateTime')
                        PrincipalType = $(if ($p) { [string]$p['@odata.type'] -replace '^#microsoft\.graph\.', '' } else { '' }); PrincipalName = (& $given $p 'displayName')
                        PrincipalUpn = (& $given $p 'userPrincipalName'); PrincipalSynced = (& $given $p 'onPremisesSyncEnabled'); PrincipalId = (& $given $_ 'principalId')
                    }
                })
        }
        $active = $null; $eligibleRows = $null; $source = 'pim'
        try {
            $active = & $get 'roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal'
            $eligibleRows = & $get 'roleManagement/directory/roleEligibilityScheduleInstances?$expand=principal'
        }
        catch {
            if (-not (& $refusal $_)) { throw }
            Write-Warning "PIM schedule instances unavailable ($($_.Exception.Message)); falling back to roleAssignments (no eligibility data)."
            $active = & $get 'roleManagement/directory/roleAssignments?$expand=principal'
            $eligibleRows = @(); $source = 'roleAssignments'
        }
        $a = @(& $flatten $active $false); $e = @(& $flatten $eligibleRows $true)
        & $save $a '04-role-assignments-active' $true
        & $save $e '04-role-assignments-pim-eligible' $true
        & $saveOne ([ordered]@{ source = $source; active = $a.Count; eligible = $e.Count; permanentGlobalAdmins = @($a | Where-Object { $_.Role -eq 'Global Administrator' -and $_.AssignmentType -ne 'Activated' }).Count; roleDefinitions = $defs.Count }) '04-role-assignments-summary'
    } | Out-Null

    # Which roles Entra marks as privileged: a role with at least one sensitive permission, built in or custom
    # (Get-PosturePrivilegedRole). A step of its own, so a refusal leaves the role assignments read: the checks then
    # count the catalog's own list and say so. isPrivileged is read from beta: v1.0 refused it in a $select on a live
    # run on 2026-10-13. Microsoft's v1.0 page now lists it, so whether v1.0 still refuses it is not known (verify).
    # Written as Graph sent it: a definition without the property has none in its row, one with it empty ("the
    # privileged classification is unavailable") carries IsPrivileged null, and either is a role whose classification is
    # unknown. RoleManagement.Read.Directory, the same read as the step above.
    Invoke-PostureStep -Label 'Role privilege' -Folder $Folder -Script {
        $null = & $streamed 'roleManagement/directory/roleDefinitions?$select=id,displayName,isBuiltIn,isPrivileged' '04-role-privilege' {
            [ordered]@{ Id = (& $given $_ 'id' $asText); DisplayName = (& $given $_ 'displayName'); IsBuiltIn = (& $given $_ 'isBuiltIn'); IsPrivileged = (& $given $_ 'isPrivileged') }
        } 'beta'
    } | Out-Null

    # ---------- 4a. Everyone who holds a role ----------
    # A role is held directly, as eligible, or through a group that holds it: as a member, or as someone PIM for
    # Groups lets become a member or an owner. The assignments above name the group, never its people. This step
    # reads who is in each group that holds a role and writes one row per person and role, so every admin set
    # (registration, users, sign-in tallies, the checks, the admins table) counts people. The service principals in
    # those groups are read by the next step, into files of their own.
    Invoke-PostureStep -Label 'Role holders' -Folder $Folder -Script {
        # Nothing to open when the role step did not write its file; its own error is already logged.
        if (-not (Test-Path -LiteralPath (Join-Path $Folder '04-role-assignments-active.json'))) { return }
        $assignments = @(@(& $load '04-role-assignments-active') + @(& $load '04-role-assignments-pim-eligible') | Where-Object { $_ })
        $pim = [string](& $v (& $load '04-role-assignments-summary') 'source') -eq 'pim'
        $userSelect = '$select=id,userPrincipalName,displayName,accountEnabled,onPremisesSyncEnabled&$top=999'
        $groups = @{}; $firstError = $null
        $notRead = [System.Collections.Generic.List[string]]::new(); $eligibleNotRead = [System.Collections.Generic.List[string]]::new()
        $oneLine = { param($e) (([string]$e.Exception.Message) -replace '\s*[\r\n]+\s*', ' ').Trim() }
        foreach ($a in @($assignments | Where-Object { [string]$_['PrincipalType'] -eq 'group' })) {
            $gid = [string]$a['PrincipalId']
            if (-not $gid -or $groups.ContainsKey($gid)) { continue }
            $g = @{ id = $gid; name = [string]$a['PrincipalName']; people = [System.Collections.Generic.List[object]]::new() }
            $groups[$gid] = $g
            # Members, nested groups included (Group.Read.All or Directory.Read.All). When this fails the people in
            # the group are unknown: the summary says so, the other groups are still read, and the step fails at the end.
            try { foreach ($u in (& $get "groups/$gid/transitiveMembers/microsoft.graph.user?$userSelect")) { $g.people.Add(@{ user = $u; membership = 'Member' }) } }
            catch { $g.people = $null; $notRead.Add($g.name); if (-not $firstError) { $firstError = & $oneLine $_ }; continue }
            # PIM for Groups, where the tenant has PIM: whoever can make themselves a member, or an owner who can
            # add members (PrivilegedEligibilitySchedule.Read.AzureADGroup). The principal is a person or a group.
            # (verify) live: directoryObjects/{id} answers with the derived type and its default properties.
            if (-not $pim) { continue }
            try {
                foreach ($s in (& $get "identityGovernance/privilegedAccess/group/eligibilitySchedules?`$filter=groupId eq '$gid'&`$select=id,groupId,accessId,principalId,status,memberType")) {
                    $membership = $(if ([string](& $v $s 'accessId') -eq 'owner') { 'EligibleOwner' } else { 'EligibleMember' })
                    $principalId = [string](& $v $s 'principalId')
                    if (-not $principalId) { continue }
                    # One object, not a list: read with -Single.
                    $p = & $one "directoryObjects/$principalId"
                    # Read by its key: the name has a dot in it, which Get-PostureValue would take for a path.
                    $type = [string]$(if ($p -is [System.Collections.IDictionary]) { $p['@odata.type'] })
                    if ($type -match 'group$') { foreach ($u in (& $get "groups/$principalId/transitiveMembers/microsoft.graph.user?$userSelect")) { $g.people.Add(@{ user = $u; membership = $membership }) } }
                    elseif ($type -match 'user$') { $g.people.Add(@{ user = $p; membership = $membership }) }
                }
            }
            catch { $eligibleNotRead.Add($g.name); if (-not $firstError) { $firstError = & $oneLine $_ } }
        }
        $rows = [System.Collections.Generic.List[object]]::new()
        $holder = {
            param($User, $Assignment, [string] $Held, [string] $Membership, $Group)
            if (-not (& $v $User 'userPrincipalName')) { return }
            $rows.Add([ordered]@{
                    UserId = (& $given $User 'id' $asText); UserPrincipalName = (& $given $User 'userPrincipalName'); DisplayName = (& $given $User 'displayName')
                    AccountEnabled = (& $given $User 'accountEnabled'); Synced = (& $given $User 'onPremisesSyncEnabled')
                    Role = $Assignment['Role']; RoleDefinitionId = $Assignment['RoleDefinitionId']; DirectoryScopeId = $Assignment['DirectoryScopeId']; AssignmentType = $Assignment['AssignmentType']
                    Held = $Held; GroupId = $(if ($Group) { [string]$Group.id }); GroupName = $(if ($Group) { [string]$Group.name }); Membership = $Membership
                })
        }
        foreach ($a in $assignments) {
            $eligible = [string]$a['AssignmentType'] -eq 'Eligible'
            switch ([string]$a['PrincipalType']) {
                'user' {
                    # The person as the assignment row has them: a property the row does not carry (Graph did not return
                    # it with the principal) is not carried here either, so the holder row does not say it.
                    $person = @{}
                    foreach ($pair in @(@('id', 'PrincipalId'), @('userPrincipalName', 'PrincipalUpn'), @('displayName', 'PrincipalName'), @('onPremisesSyncEnabled', 'PrincipalSynced'))) { if ($a.Contains($pair[1])) { $person[$pair[0]] = $a[$pair[1]] } }
                    & $holder $person $a $(if ($eligible) { 'Eligible' } else { 'Direct' }) '' $null
                }
                'group' {
                    $g = $groups[[string]$a['PrincipalId']]
                    if ($g -and $null -ne $g.people) { foreach ($m in $g.people) { & $holder $m.user $a $(if ($eligible -or $m.membership -ne 'Member') { 'EligibleGroup' } else { 'Group' }) $m.membership $g } }
                }
            }
        }
        $all = $rows.ToArray()
        $people = { param([string[]] $Held) @($all | Where-Object { $_.Held -in $Held } | ForEach-Object { [string]$_.UserPrincipalName } | Sort-Object -Unique) }
        $standing = @(& $people @('Direct', 'Group'))
        & $save $all '04-role-holders' $true
        & $saveOne ([ordered]@{
                Holders = @(& $people @('Direct', 'Group', 'Eligible', 'EligibleGroup')).Count
                Direct = @(& $people @('Direct')).Count; ThroughGroup = @(& $people @('Group')).Count
                EligibleOnly = @(& $people @('Eligible', 'EligibleGroup') | Where-Object { $_ -notin $standing }).Count
                GroupsHoldingRoles = $groups.get_Count(); GroupsRead = $groups.get_Count() - $notRead.Count; GroupsNotRead = @($notRead); EligibleMembersNotRead = @($eligibleNotRead)
            }) '04-role-holders-summary'
        # Both files are written; the step still counts as failed so Run Health shows what was not read.
        if ($notRead.Count -gt 0) { throw "The members of $(Format-PostureCount $notRead.Count 'group that holds a role could not be read, so who holds the role through that group is' 'groups that hold a role could not be read, so who holds a role through those groups is') unknown: $firstError" }
        if ($eligibleNotRead.Count -gt 0) { throw "Who can join $(Format-PostureCount $eligibleNotRead.Count 'group that holds' 'groups that hold') a role through PIM for Groups could not be read: $firstError" }
    } | Out-Null

    # The service principals among the members of each group that holds a role (nested groups included), one row per
    # service principal and role, in files of their own so the people files stay people. ID-063 counts them, as
    # Microsoft's Zero Trust Assessment (21812) counts the service principals among a role group's members. Only
    # members: PIM for Groups lets people join, and Microsoft's test reads a group's members only. Directory.Read.All.
    # A step of its own, so a refusal is logged and marks only these files as read in part: the people were read by
    # the step before. The summary names each group not read (ServicePrincipalGroupsNotRead).
    Invoke-PostureStep -Label 'Role group service principals' -Folder $Folder -DependsOn @{ 'Role holders' = 'the people who hold a role were not read' } -Script {
        if (-not (Test-Path -LiteralPath (Join-Path $Folder '04-role-assignments-active.json'))) { return }
        $groupRows = @(@(& $load '04-role-assignments-active') + @(& $load '04-role-assignments-pim-eligible') | Where-Object { $_ -and [string]$_['PrincipalType'] -eq 'group' })
        $read = @{}; $spNotRead = [System.Collections.Generic.List[string]]::new(); $firstError = $null
        foreach ($a in $groupRows) {
            $gid = [string]$a['PrincipalId']
            if (-not $gid -or $read.ContainsKey($gid)) { continue }
            try { $read[$gid] = @(& $get "groups/$gid/transitiveMembers/microsoft.graph.servicePrincipal?`$select=id,appId,displayName,accountEnabled&`$top=999") }
            catch { $read[$gid] = $null; $spNotRead.Add([string]$a['PrincipalName']); if (-not $firstError) { $firstError = (([string]$_.Exception.Message) -replace '\s*[\r\n]+\s*', ' ').Trim() } }
        }
        $spRows = [System.Collections.Generic.List[object]]::new()
        foreach ($a in $groupRows) {
            $members = $read[[string]$a['PrincipalId']]
            if ($null -eq $members) { continue }
            foreach ($sp in $members) {
                $spRows.Add([ordered]@{
                        ServicePrincipalId = (& $given $sp 'id' $asText); AppId = (& $given $sp 'appId'); DisplayName = (& $given $sp 'displayName'); AccountEnabled = (& $given $sp 'accountEnabled')
                        Role = $a['Role']; RoleDefinitionId = $a['RoleDefinitionId']; DirectoryScopeId = $a['DirectoryScopeId']; AssignmentType = $a['AssignmentType']
                        Held = $(if ([string]$a['AssignmentType'] -eq 'Eligible') { 'EligibleGroup' } else { 'Group' }); GroupId = [string]$a['PrincipalId']; GroupName = [string]$a['PrincipalName']
                    })
            }
        }
        & $save $spRows.ToArray() '04-role-holders-service-principals'
        & $saveOne ([ordered]@{ GroupsHoldingRoles = $read.get_Count(); GroupsRead = $read.get_Count() - $spNotRead.Count; ServicePrincipalGroupsNotRead = @($spNotRead | Sort-Object -Unique) }) '04-role-holders-service-principals-summary'
        if ($spNotRead.Count -gt 0) { throw "The service principals among the members of $(Format-PostureCount $spNotRead.Count 'group that holds' 'groups that hold') a role could not be read: $firstError" }
    } | Out-Null

    # ---------- 4b. PIM role management policies (ID-006) ----------
    # The policies are named by the role definitions the step above wrote; without them every row would have no role.
    # PIM's alerts, each in a step and a file of its own, so that one that fails leaves the others whole: whether the alert
    # is on, whether it found anyone, and each person and role it names. The incidents are read page by page only while the
    # alert is active, as an alert that is not names nobody. RoleManagementAlert.Read.Directory, beta: Microsoft has no
    # v1.0 for it.
    $pimAlert = {
        param([string] $AlertName, [string] $File, [string] $DateColumn, [string] $DateProperty)
        $orgId = [string](& $v @(& $load '01-organization')[0] 'id')
        $alertId = "DirectoryRole_$($orgId)_$AlertName"
        $alert = & $one "identityGovernance/roleManagementAlerts/alerts/$($alertId)?`$expand=alertConfiguration" 'beta'
        $active = & $given $alert 'isActive'
        $incidents = $(if ($active -eq $true) { @(& $get "identityGovernance/roleManagementAlerts/alerts/$alertId/alertIncidents" 'beta' | Where-Object { $_ }) })
        # The stale account alert's window, the number of days the tenant set, as Graph sends it (P30D).
        $window = $(if ($AlertName -eq 'StaleSignInAlert') { & $given $alert 'alertConfiguration.duration' })
        $doc = [ordered]@{
            Alert = $AlertName; IsActive = $active; IsEnabled = (& $given $alert 'alertConfiguration.isEnabled'); LastScannedDateTime = (& $given $alert 'lastScannedDateTime')
            Incidents = @($incidents | Where-Object { $_ } | ForEach-Object { [ordered]@{ AssigneeDisplayName = (& $given $_ 'assigneeDisplayName'); AssigneeUserPrincipalName = (& $given $_ 'assigneeUserPrincipalName'); Role = (& $given $_ 'roleDisplayName'); $DateColumn = (& $given $_ $DateProperty) } })
        }
        if ($AlertName -eq 'StaleSignInAlert') { $doc['Window'] = $window }
        & $saveOne $doc $File
    }
    # "Administrators aren't using their privileged roles" (ID-081).
    Invoke-PostureStep -Label 'PIM alerts' -Folder $Folder -DependsOn @{ 'Organization' = 'the tenant id was not read' } -Script {
        & $pimAlert 'RedundantAssignmentAlert' '04-pim-alerts' 'LastActivationDateTime' 'lastActivationDateTime'
    } | Out-Null
    # "Potential stale accounts in a privileged role" (ID-084).
    Invoke-PostureStep -Label 'PIM stale account alert' -Folder $Folder -DependsOn @{ 'Organization' = 'the tenant id was not read' } -Script {
        & $pimAlert 'StaleSignInAlert' '04-pim-alert-stale' 'LastSignInDateTime' 'lastSignInDateTime'
    } | Out-Null
    # "Roles are being assigned outside of Privileged Identity Management" (ID-085).
    Invoke-PostureStep -Label 'PIM outside assignment alert' -Folder $Folder -DependsOn @{ 'Organization' = 'the tenant id was not read' } -Script {
        & $pimAlert 'RolesAssignedOutsidePimAlert' '04-pim-alert-outside' 'AssignmentCreatedDateTime' 'assignmentCreatedDateTime'
    } | Out-Null
    Invoke-PostureStep -Label 'PIM role policies' -Folder $Folder -DependsOn @{ 'Role assignments' = 'the role definitions were not read' } -Script {
        # Policy assignments map a role to its policy; the rules carry activation MFA, justification, duration and approval. (verify) scope: RoleManagement.Read.Directory
        $assignments = & $get "policies/roleManagementPolicyAssignments?`$filter=scopeId eq '/' and scopeType eq 'DirectoryRole'&`$expand=policy(`$expand=rules)"
        $defs = @(& $load '04-role-definitions')
        $roleName = @{}; foreach ($d in $defs) { $roleName[[string]$d.id] = [string]$d.displayName }
        $flat = @($assignments | ForEach-Object {
                $rules = @(& $v $_ 'policy.rules')
                $rule = { param([string] $Id) @($rules | Where-Object { [string]$_.id -eq $Id }) | Select-Object -First 1 }
                $exp = & $rule 'Expiration_EndUser_Assignment'; $en = & $rule 'Enablement_EndUser_Assignment'; $ap = & $rule 'Approval_EndUser_Assignment'
                $duration = [string](& $v $exp 'maximumDuration')
                $hours = $null
                if ($duration) { try { $hours = [System.Xml.XmlConvert]::ToTimeSpan($duration).TotalHours } catch { $hours = $null } }
                $enabled = @(& $v $en 'enabledRules')
                # Who is emailed when someone is made eligible, is made active, or activates the role (ID-026, ID-027):
                # whether the administrators who get it by default do, and how many further addresses. The addresses
                # are counted, not saved. A rule Graph did not return leaves both values empty, and one that does not
                # say whether the default recipients get it leaves that empty. The six below them are the notices to the
                # assignee or the person activating, and to the approvers (ID-083).
                $notice = {
                    param([string] $Id)
                    $r = & $rule $Id
                    if ($null -eq $r) { return @{ admins = $null; others = $null } }
                    @{ admins = $(if ((& $v $r 'isDefaultRecipientsEnabled') -is [bool]) { & $v $r 'isDefaultRecipientsEnabled' }); others = @(& $v $r 'notificationRecipients' | Where-Object { $_ }).Count }
                }
                $nEligible = & $notice 'Notification_Admin_Admin_Eligibility'; $nActive = & $notice 'Notification_Admin_Admin_Assignment'; $nActivation = & $notice 'Notification_Admin_EndUser_Assignment'
                $toAssignee = @{}; $toApprover = @{}
                foreach ($ruleEvent in 'Admin_Eligibility', 'Admin_Assignment', 'EndUser_Assignment') { $toAssignee[$ruleEvent] = & $notice "Notification_Requestor_$ruleEvent"; $toApprover[$ruleEvent] = & $notice "Notification_Approver_$ruleEvent" }
                # How many approvers the rule names, over its stages; not known when the rule or its stages did not come back.
                $stages = & $v $ap 'setting.approvalStages'
                $approvers = $(if (Test-PostureValuePresent $ap 'setting.approvalStages') { $named = 0; $said = $true; foreach ($stage in @($stages | Where-Object { $_ })) { if (Test-PostureValuePresent $stage 'primaryApprovers') { $named += @(& $v $stage 'primaryApprovers' | Where-Object { $_ }).Count } else { $said = $false } }; if ($said -or $named -gt 0) { $named } })
                # The other way to ask for MFA on activation: a Conditional Access authentication context. The claim value when
                # the rule is on, empty when it is off, left out when Graph did not return the rule or whether it is on.
                $context = & $rule 'AuthenticationContext_EndUser_Assignment'
                $contextOn = & $v $context 'isEnabled'
                $contextClaim = $(if ($contextOn -is [bool] -and -not $contextOn) { '' } elseif ($contextOn -eq $true -and (& $v $context 'claimValue')) { [string](& $v $context 'claimValue') } else { $script:PostureNotReturned })
                # A rule Graph did not return is written as no value, never as "not required".
                $isOn = { param($Rule, [string] $Name) if ($null -eq $Rule) { $null } else { $enabled -contains $Name } }
                $flag = { param($x) if ($null -eq $x) { $null } else { [bool]($x -eq $true) } }
                [ordered]@{
                    RoleDefinitionId = (& $given $_ 'roleDefinitionId'); Role = $roleName[[string](& $v $_ 'roleDefinitionId')]; PolicyId = (& $given $_ 'policyId')
                    MaxActivationHours = $hours; ActivationExpirationRequired = (& $flag (& $v $exp 'isExpirationRequired'))
                    ActivationMfaRequired = (& $isOn $en 'MultiFactorAuthentication'); ActivationAuthContext = $contextClaim; ActivationJustificationRequired = (& $isOn $en 'Justification'); ActivationTicketRequired = (& $isOn $en 'Ticketing')
                    ApprovalRequired = (& $flag (& $v $ap 'setting.isApprovalRequired')); ApproverCount = $approvers
                    EligibleAlertToAdmins = $nEligible.admins; EligibleAlertOtherRecipients = $nEligible.others
                    ActiveAlertToAdmins = $nActive.admins; ActiveAlertOtherRecipients = $nActive.others
                    ActivationAlertToAdmins = $nActivation.admins; ActivationAlertOtherRecipients = $nActivation.others
                    EligibleNoticeToAssignee = $toAssignee['Admin_Eligibility'].admins; EligibleNoticeOtherRecipients = $toAssignee['Admin_Eligibility'].others
                    EligibleNoticeToApprovers = $toApprover['Admin_Eligibility'].admins; EligibleApproverOtherRecipients = $toApprover['Admin_Eligibility'].others
                    ActiveNoticeToAssignee = $toAssignee['Admin_Assignment'].admins; ActiveNoticeOtherRecipients = $toAssignee['Admin_Assignment'].others
                    ActiveNoticeToApprovers = $toApprover['Admin_Assignment'].admins; ActiveApproverOtherRecipients = $toApprover['Admin_Assignment'].others
                    ActivationNoticeToRequestor = $toAssignee['EndUser_Assignment'].admins; ActivationNoticeOtherRecipients = $toAssignee['EndUser_Assignment'].others
                    ActivationNoticeToApprovers = $toApprover['EndUser_Assignment'].admins; ActivationApproverOtherRecipients = $toApprover['EndUser_Assignment'].others
                }
            })
        & $save $flat '04-pim-role-policies' $true
    } | Out-Null

    # Admins: everyone who holds a role, directly, as eligible or through a group (04-role-holders). The
    # registration and users passes write admin-only files from the set, so the report and the facts never reload
    # the full lists to find admins.
    $roleHolders = Get-PostureRoleHolder -Folder $Folder
    $adminUpns = $roleHolders.upns
    # Whether the role step wrote its file: without it there is no admin set, and the admin files below say nothing
    # rather than "no administrators".
    $adminsKnown = [bool]$roleHolders.available
    # The long lists below are hours of reading in a large tenant. Each carries on from a cursor when a read stopped
    # part way (Invoke-PostureListRead), and each that finished in this run is kept when the run is resumed
    # (Invoke-PostureStep -KeepDone). What a list's files depend on besides the tenant goes in its key: a list
    # read under other inputs (other role holders, another -StaleDays) is read again.
    $adminKey = $(if ($adminsKnown) { "admins $(Get-PostureSetKey -Value $adminUpns)" } else { 'admins unknown' })
    # "counted" since the summary carries MfaRegistered and rounds down: a registration list an earlier version read is
    # read again when its run is resumed.
    $registrationKey = "$adminKey, counted"
    $keepFiles = { param($kept) foreach ($f in @($kept.files)) { $files.Add((Join-Path $Folder "$([string]$f.name).json")) } }

    # ---------- 5. Authentication method registration ----------
    # One streaming pass: rows written as they come, the summary and the strongest-method counts tallied, admin rows kept.
    Invoke-PostureStep -Label 'Auth method registration' -Folder $Folder -KeepDone -KeepKey $registrationKey -WhenKept $keepFiles -Script {
        $c = @{ members = 0; mfa = 0; passwordless = 0; sspr = 0; admins = 0; adminsNotPasswordless = 0; adminsNoMfa = 0; sms = 0; fido = 0; whfb = 0 }
        $strength = [ordered]@{ PhishingResistant = 0; Passwordless = 0; Authenticator = 0; PhoneOnly = 0; None = 0 }
        # What the report reads from this list, counted here so the report never loads it (Add-PostureRegistrationTally).
        $tally = @{ Users = 0; SsprEnabled = 0; Phishable = 0; PhishableAdmins = 0 }
        $adminRows = [System.Collections.Generic.List[object]]::new()
        $read = Invoke-PostureListRead -Folder $Folder -ListName '05-auth-registration' -ListUri 'reports/authenticationMethods/userRegistrationDetails?$top=999' -ListApi 'v1.0' -ListLabel 'Registration' -ListStream '05-auth-registration' -ListKey $registrationKey -ListState @{ c = $c; strength = $strength; tally = $tally; adminRows = $adminRows } -ListOnPage {
            param($page, $info, $streams)
            $stream = $streams['05-auth-registration']
            foreach ($r in $page) {
                $methods = @($r['methodsRegistered'] | Where-Object { $_ })
                $row = [ordered]@{
                    UserPrincipalName = (& $given $r 'userPrincipalName'); UserDisplayName = (& $given $r 'userDisplayName'); UserType = (& $given $r 'userType'); IsAdmin = (& $given $r 'isAdmin')
                    IsMfaRegistered = (& $given $r 'isMfaRegistered'); IsMfaCapable = (& $given $r 'isMfaCapable'); IsPasswordlessCapable = (& $given $r 'isPasswordlessCapable')
                    IsSsprRegistered = (& $given $r 'isSsprRegistered'); IsSsprEnabled = (& $given $r 'isSsprEnabled'); IsSsprCapable = (& $given $r 'isSsprCapable')
                    IsSystemPreferredAuthenticationMethodEnabled = (& $given $r 'isSystemPreferredAuthenticationMethodEnabled')
                    SystemPreferredAuthenticationMethods = (@($r['systemPreferredAuthenticationMethods']) -join ';')
                    UserPreferredMethodForSecondaryAuthentication = (& $given $r 'userPreferredMethodForSecondaryAuthentication'); LastUpdatedDateTime = (& $given $r 'lastUpdatedDateTime')
                    MethodsRegistered = ($methods -join ';')
                }
                Add-PostureEvidenceRow -Stream $stream -Row $row
                Add-PostureRegistrationTally -Tally $tally -Row $row -AdminUpns $adminUpns
                # Counted from what Graph sent, as before: a flag it did not return counts as not set. The admin rows
                # are the role holders' only: Graph's flag misses an administrator who is eligible or holds the role
                # through a group, so a list built on it would claim to know who the administrators are.
                # A flag that is neither true nor false (ConvertTo-PostureBool gives null) counts as not set, as one not returned does.
                $upn = [string](& $v $row 'UserPrincipalName'); $isAdminFlag = (ConvertTo-PostureBool (& $v $row 'IsAdmin')) -eq $true
                if ($adminUpns.Contains($upn)) { $adminRows.Add($row) }
                if ((& $v $row 'UserType') -ne 'member') { continue }
                $c.members++
                $mfa = (ConvertTo-PostureBool (& $v $row 'IsMfaRegistered')) -eq $true; $passwordless = (ConvertTo-PostureBool (& $v $row 'IsPasswordlessCapable')) -eq $true
                if ($mfa) { $c.mfa++ }
                if ($passwordless) { $c.passwordless++ }
                if ((ConvertTo-PostureBool (& $v $row 'IsSsprRegistered')) -eq $true) { $c.sspr++ }
                if ($isAdminFlag) { $c.admins++; if (-not $passwordless) { $c.adminsNotPasswordless++ }; if (-not $mfa) { $c.adminsNoMfa++ } }
                if ($methods -contains 'mobilePhone') { $c.sms++ }
                $joined = $row.MethodsRegistered
                if ($joined -match 'fido2|passKey') { $c.fido++ }
                if ($methods -contains 'windowsHelloForBusiness') { $c.whfb++ }
                # Strongest method registered, the categories the report charts.
                if ($joined -match 'fido2|passKey|x509Certificate|windowsHelloForBusiness') { $strength.PhishingResistant++ }
                elseif ($joined -match 'microsoftAuthenticatorPasswordless|macOsSecureEnclaveKey') { $strength.Passwordless++ }
                elseif ($joined -match 'microsoftAuthenticator|softwareOneTimePasscode|hardwareOneTimePasscode') { $strength.Authenticator++ }
                elseif ($joined -match 'mobilePhone|alternateMobilePhone|officePhone|email') { $strength.PhoneOnly++ }
                else { $strength.None++ }
            }
        }
        foreach ($f in $read.files) { $files.Add($f) }
        # Without the role files there is no admin set: no admin file (the readers then take the rows Graph flags from
        # the full report, and AU-008 says who it could not see), and the count of phishable admins is unknown.
        if ($adminsKnown) { & $save @($adminRows) '05-auth-registration-admins' }
        $n = [Math]::Max(1, $c.members)
        & $saveOne ([ordered]@{
                TotalMembers = $c.members
                # Rounded down to a tenth: 9,996 of 10,000 is 99.9, never 100. The count is written beside it.
                MfaRegistered = $c.mfa
                MfaRegisteredPct = [Math]::Floor(1000 * $c.mfa / $n) / 10
                PasswordlessCapablePct = [Math]::Floor(1000 * $c.passwordless / $n) / 10
                SsprRegisteredPct = [Math]::Floor(1000 * $c.sspr / $n) / 10
                Admins = $c.admins
                AdminsNotPasswordless = $c.adminsNotPasswordless
                AdminsNoMfa = $c.adminsNoMfa
                UsersWithSms = $c.sms
                UsersWithPasskeyOrFido = $c.fido
                UsersWithWhfb = $c.whfb
                StrongestMethod = $strength
                Tally = [ordered]@{ Users = $tally.Users; SsprEnabled = $tally.SsprEnabled; Phishable = $tally.Phishable; PhishableAdmins = $(if ($adminsKnown) { $tally.PhishableAdmins } else { $null }) }
            }) '05-auth-registration-summary'
    } | Out-Null

    # ---------- 6. Users ----------
    # One streaming pass, at any size: each page is flattened, written and counted. Nothing holds the user list, and
    # no later step takes anything from this one in memory: the per-user MFA step reads the members from the file.
    # The rows' columns are part of the key ("last success" since LastSuccessfulSignIn was added), so a list an earlier
    # version read, whole or in part, is read again rather than kept without the column or carried on with another.
    # "unused" since the enabled members and those who never signed in are counted for GV-001.
    $usersKey = "$adminKey, stale $StaleDays, last success, unused"
    $adminUsers = [System.Collections.Generic.List[object]]::new()
    # Break-glass candidates for ID-005: every role holder (a break-glass account holds Global Administrator) and any
    # account named like one. Small, so the check never needs the full user list.
    $breakGlass = [System.Collections.Generic.List[object]]::new()
    Invoke-PostureStep -Label 'Users' -Folder $Folder -KeepDone -KeepKey $usersKey -WhenKept $keepFiles -Script {
        $base = 'id,userPrincipalName,displayName,givenName,surname,mail,accountEnabled,userType,onPremisesSyncEnabled,onPremisesSecurityIdentifier,createdDateTime,assignedLicenses,department,jobTitle,companyName,usageLocation,creationType,externalUserState'
        $c = [ordered]@{ Total = 0; Members = 0; Guests = 0; Synced = 0; CloudOnlyMembers = 0; EntraManagedFromAd = 0; Disabled = 0; DisabledWithLicenses = 0; EnabledInactiveMembers = 0; EnabledNeverSignedIn = 0; EnabledMembers = 0; EnabledMembersUnused = 0; EnabledMembersUndated = 0; InactiveGuests = 0; PendingGuestInvites = 0; WithSignIn = 0; WithSuccess = 0; MembersTried = 0; MembersTriedUndated = 0 }
        # Which service plans each enabled user actually has: a licence's plans minus the ones switched off for that
        # user, so a feature bought but disabled for most people shows as partial. Counts only, from the SKU file.
        $skuPlans = @{}
        # Without the SKU file the plans are not known, and the plan counts are not written: "no plan in use" would be
        # wrong. Read through the evidence reader, which leaves out a file an earlier attempt wrote and this one did not.
        $skus = Read-PostureEvidenceFile -Folder $Folder -Name '01-subscribed-skus'
        foreach ($s in @($skus | Where-Object { $_ })) {
            $skuPlans[[string](& $v $s 'skuId')] = @(& $v $s 'servicePlans' | Where-Object { $_ -and (& $v $_ 'provisioningStatus') -ne 'Disabled' } | ForEach-Object { @{ id = [string](& $v $_ 'servicePlanId'); name = [string](& $v $_ 'servicePlanName') } })
        }
        # A hashtable, like $c: the page handler runs in a child scope, where a plain counter would not stick.
        $planUse = @{}; $licensing = @{ enabled = 0 }
        $read = {
            param([string] $Select)
            # Two lists from one pass: every user, and the guests alone with the columns ID-012 reads, so the
            # inactive guest check reads that instead of every user.
            $got = Invoke-PostureListRead -Folder $Folder -ListName '06-users' -ListUri "users?`$select=$Select&`$top=999" -ListApi 'v1.0' -ListLabel 'Users' -ListStream '06-users', '06-users-guests' -ListKey $usersKey -ListState @{ c = $c; planUse = $planUse; licensing = $licensing; adminUsers = $adminUsers; breakGlass = $breakGlass } -ListOnPage {
                param($page, $info, $streams)
                $stream = $streams['06-users']; $guestStream = $streams['06-users-guests']
                foreach ($u in $page) {
                    $sia = $(if ($u.ContainsKey('signInActivity')) { $u['signInActivity'] } else { $null })
                    $last = $(if ($sia) { $sia['lastSignInDateTime'] } else { $null })
                    $licences = $(if ($u.ContainsKey('assignedLicenses')) { @($u['assignedLicenses']).Count } else { 0 })
                    # LicenseCount and the three sign-in dates are worked out, not read: a user without signInActivity
                    # has none on record, and the summary says whether the list was read with it at all.
                    $row = [ordered]@{
                        Id = (& $given $u 'id'); UserPrincipalName = (& $given $u 'userPrincipalName'); DisplayName = (& $given $u 'displayName'); GivenName = (& $given $u 'givenName'); Surname = (& $given $u 'surname'); Mail = (& $given $u 'mail'); AccountEnabled = (& $given $u 'accountEnabled'); UserType = (& $given $u 'userType')
                        OnPremisesSyncEnabled = (& $given $u 'onPremisesSyncEnabled' $asFlag); Source = (Get-PostureObjectSource -Object $u); CreatedDateTime = (& $given $u 'createdDateTime'); Department = (& $given $u 'department'); JobTitle = (& $given $u 'jobTitle')
                        CompanyName = (& $given $u 'companyName'); UsageLocation = (& $given $u 'usageLocation'); CreationType = (& $given $u 'creationType'); ExternalUserState = (& $given $u 'externalUserState')
                        LicenseCount = $licences; LastInteractiveSignIn = $last; LastNonInteractiveSignIn = $(if ($sia) { $sia['lastNonInteractiveSignInDateTime'] } else { $null })
                        # The last sign-in that succeeded, of either kind; the two before it are attempts, successful or not.
                        # Null where none is on record, whether Graph sent it null, empty or not at all (verify which).
                        LastSuccessfulSignIn = $(if ($sia -and $sia['lastSuccessfulSignInDateTime']) { $sia['lastSuccessfulSignInDateTime'] } else { $null })
                    }
                    Add-PostureEvidenceRow -Stream $stream -Row $row
                    # Read back through $v: what Graph did not return is not there, and counts as it did before.
                    $upn = [string](& $v $row 'UserPrincipalName'); $userType = & $v $row 'UserType'; $enabled = (ConvertTo-PostureBool (& $v $row 'AccountEnabled')) -eq $true
                    if ($licences -gt 0 -and $enabled) {
                        $licensing.enabled++
                        $userPlans = [System.Collections.Generic.HashSet[string]]::new()
                        foreach ($al in @($u['assignedLicenses'])) {
                            $off = @($al['disabledPlans'] | ForEach-Object { [string]$_ })
                            foreach ($sp in @($skuPlans[[string]$al['skuId']])) { if ($sp -and $sp.id -notin $off) { $null = $userPlans.Add($sp.name) } }
                        }
                        foreach ($n in $userPlans) { $planUse[$n] = 1 + $(if ($planUse.ContainsKey($n)) { $planUse[$n] } else { 0 }) }
                    }
                    $isAdmin = $adminUpns.Contains($upn)
                    if ($isAdmin) { $adminUsers.Add($row) }
                    if ($isAdmin -or $upn -match '(?i)break.?glass|emergency' -or [string](& $v $row 'DisplayName') -match '(?i)break.?glass|emergency') { $breakGlass.Add($row) }
                    # The guest row is copied from the user row as it stands, a property not returned included.
                    if ($userType -eq 'Guest') { $guestRow = [ordered]@{}; foreach ($k in 'Id', 'UserPrincipalName', 'DisplayName', 'AccountEnabled', 'CreatedDateTime', 'ExternalUserState', 'LastInteractiveSignIn', 'LastSuccessfulSignIn') { $guestRow[$k] = $row[$k] }; Add-PostureEvidenceRow -Stream $guestStream -Row $guestRow }
                    $member = $userType -eq 'Member'; $guest = $userType -eq 'Guest'
                    $old = $(if ($last) { (& $date $last) -lt $cutoff } else { $false })
                    $c.Total++
                    if ($member) { $c.Members++ }
                    if ($guest) { $c.Guests++ }
                    if ((& $v $row 'OnPremisesSyncEnabled')) { $c.Synced++ } elseif ($member) { $c.CloudOnlyMembers++ }
                    if ($member -and $row.Source -eq 'EntraFromAD') { $c.EntraManagedFromAd++ }
                    if (-not $enabled) { $c.Disabled++; if ($licences -gt 0) { $c.DisabledWithLicenses++ } }
                    # GV-001. The last sign-in that succeeded counts, of either kind, so an account whose apps sign in
                    # without a person is in use. The two other dates are attempts, and somebody guessing at an account
                    # is not its use: a member with a recent attempt and no success on record is held back until the
                    # list is read ($c.MembersTried, below). One that never signed in is unused once it is older than
                    # the window; one with no creation date beside it cannot be told. The year 1 is no date, as for a
                    # guest (Get-PostureGuestActivity).
                    $success = & $date (& $v $row 'LastSuccessfulSignIn'); if ($success -and $success.Year -le 1) { $success = $null }
                    if ($success) { $c.WithSuccess++ }
                    if ($enabled -and $member) {
                        $c.EnabledMembers++
                        $seen = $(if ($success) { $success } else { $last, (& $v $row 'LastNonInteractiveSignIn') | Where-Object { $_ } | ForEach-Object { & $date $_ } | Sort-Object -Descending | Select-Object -First 1 })
                        $made = & $date (& $v $row 'CreatedDateTime')
                        if ($seen -and $seen -lt $cutoff) { $c.EnabledMembersUnused++ }
                        elseif ($seen -and -not $success) { if (-not $made) { $c.MembersTriedUndated++ } elseif ($made -lt $cutoff) { $c.MembersTried++ } }
                        elseif (-not $seen) { if (-not $made) { $c.EnabledMembersUndated++ } elseif ($made -lt $cutoff) { $c.EnabledMembersUnused++ } }
                    }
                    if ($enabled -and $member) { if (-not $last) { $c.EnabledNeverSignedIn++ } elseif ($old) { $c.EnabledInactiveMembers++ } }
                    # As ID-012 counts them, at this run's number of days.
                    if ($guest -and (Get-PostureGuestActivity -Row $row -Cutoff $cutoff).state -eq 'inactive') { $c.InactiveGuests++ }
                    if ((& $v $row 'ExternalUserState') -eq 'PendingAcceptance') { $c.PendingGuestInvites++ }
                    if ($last) { $c.WithSignIn++ }
                }
            }
            foreach ($f in $got.files) { $files.Add($f) }
        }
        # A read that stopped part way carries on with the request it was making: when that was the one without
        # signInActivity (the first had been refused), the first is not tried again.
        $usersCursor = Get-PostureListCursor -Folder $Folder -ListName '06-users'
        if ($usersCursor -and [string]$usersCursor['uri'] -eq "users?`$select=$base&`$top=999" -and [string]$usersCursor['key'] -eq $usersKey) { & $read $base }
        else {
            try { & $read "$base,signInActivity" }
            catch {
                if (-not (& $refusal $_)) { throw }
                Write-Warning "Users with signInActivity failed ($($_.Exception.Message)); reading them again without it (needs AuditLog.Read.All and Entra ID P1)."
                foreach ($k in @($c.get_Keys())) { $c[$k] = 0 }
                $planUse.Clear(); $licensing.enabled = 0
                $adminUsers.Clear(); $breakGlass.Clear()
                & $read $base
            }
        }
        if ($adminsKnown) {
            & $save @($adminUsers) '06-users-admins'
            & $save @($breakGlass) '06-users-breakglass-candidates'
        }
        # A list that holds a success for anyone holds one for everyone who had one, so an attempt with none beside it
        # failed, as ID-012 reads it for a guest. A list with none at all cannot tell them apart, and the attempt counts.
        if ($c.WithSuccess -gt 0) { $c.EnabledMembersUnused += $c.MembersTried; $c.EnabledMembersUndated += $c.MembersTriedUndated }
        $summary = [ordered]@{}
        foreach ($k in 'Total', 'Members', 'Guests', 'Synced', 'CloudOnlyMembers', 'EntraManagedFromAd', 'Disabled', 'DisabledWithLicenses', 'EnabledInactiveMembers', 'EnabledNeverSignedIn', 'EnabledMembers', 'EnabledMembersUnused', 'EnabledMembersUndated', 'InactiveGuests', 'PendingGuestInvites') { $summary[$k] = $c[$k] }
        $summary.SignInActivityAvailable = $c.WithSignIn -gt 0
        $summary.StaleDays = $StaleDays
        & $saveOne $summary '06-users-summary'
        $planRows = [ordered]@{}; foreach ($k in @($planUse.Keys | Sort-Object)) { $planRows[$k] = $planUse[$k] }
        if ($null -ne $skus) { & $saveOne ([ordered]@{ LicensedEnabledUsers = $licensing.enabled; UsersByServicePlan = $planRows }) '06-users-license-plans' }
    } | Out-Null

    # ---------- 6a. Sponsors of guests (GV-022) ----------
    Invoke-PostureStep -Label 'Guest sponsors' -Folder $Folder -Script {
        # Every guest and how many sponsors it has, never who they are. A list of its own, so that a refusal leaves the
        # user list whole. $expand=sponsors on a list of guests is the form the agent identities are read in (verify: not
        # yet seen live, nor $top=999 beside $expand); a guest sent without sponsors leaves the count out. User.Read.All, v1.0.
        $null = & $streamed 'users?$filter=userType eq ''Guest''&$select=id,userPrincipalName&$expand=sponsors($select=id)&$top=999' '06-guest-sponsors' {
            $sent = & $given $_ 'sponsors'
            [ordered]@{ Id = $_.id; UserPrincipalName = (& $given $_ 'userPrincipalName'); SponsorCount = $(if (Test-PostureNotReturned $sent) { $sent } else { @(@($sent) | Where-Object { $_ }).Count }) }
        }
    } | Out-Null

    # ---------- 6b. Legacy per-user MFA state (AU-009) ----------
    if (-not $SkipPerUserMfa) {
        $mfaKey = "$usersKey, full $([bool]$FullPerUserMfa)"
        Invoke-PostureStep -Label 'Per-user MFA state' -Folder $Folder -KeepDone -KeepKey $mfaKey -WhenKept $keepFiles -Script {
            # One read per user, batched 20 at a time through $batch. authentication/requirements is beta-only (confirmed 2026-10-14).
            # (verify) scope: UserAuthenticationMethod.Read.All
            # The members come from the user list on disk, a row at a time, twice: once to count them, once to read
            # them. What is held is the batch being asked about (20 accounts) and, for a sample, the positions chosen
            # (1,000 numbers). Without the list there is no one to ask about, and the step says so; it never writes
            # a summary of zero.
            $count = @{ members = 0; admins = 0 }
            $haveUsers = Read-PostureEvidenceRow -Folder $Folder -Name '06-users' -OnRow { param($u) if ([string](& $v $u 'UserType') -eq 'Member') { $count.members++; if ($adminUpns.Contains([string](& $v $u 'UserPrincipalName'))) { $count.admins++ } } }
            if (-not $haveUsers) { throw 'The user list (06-users) was not collected, so there is no one to read the per-user MFA state of.' }

            # Per-user MFA is legacy and Microsoft is retiring it, so most tenants have none. Up to 5,000 members, or with
            # -FullPerUserMfa, every member is read. Above that the read is a sample, and the summary says so: every
            # administrator and 1,000 other members at random. None among 1,000 puts the rate under 0.3% (95%); one
            # among them fails the check on the sample. Reading everyone takes a request per account, hours on a
            # tenant of hundreds of thousands, so it happens only when it is asked for.
            $full = $FullPerUserMfa -or $count.members -le 5000
            $rest = $count.members - $count.admins
            $sampled = [Math]::Min(1000, $rest)

            # A cursor (logs/cursor-05-per-user-mfa.json), saved after every batch, as Invoke-PostureListRead saves one
            # for a Graph list: how far the file has got, how many members of the user list have been dealt with, the
            # tallies and the seed the sample was drawn with. The file first, then the cursor that points into it, so
            # a cursor never points past what is on disk; a batch that was written and not yet saved is cut off when
            # the read carries on, and asked for again. It is used only for the same user list (the file's hash), the
            # same role holders and the same -FullPerUserMfa: a position in another list names other people.
            $source = Join-Path $Folder '06-users.csv'
            if (-not (Test-Path -LiteralPath $source)) { $source = Join-Path $Folder '06-users.json' }
            $cursorKey = "$mfaKey, users $((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash)"
            $cursorPath = Join-Path (Get-PostureRunLayout -Folder $Folder).logs 'cursor-05-per-user-mfa.json'
            # Rows are written and counted as each batch answers; nothing is held for the whole tenant.
            $tally = @{ rows = 0; enforced = 0; enabled = 0; disabled = 0; errors = 0; firstError = $null }
            $run = @{ from = [long]0; member = [long]0; rest = 0; saved = $false; seed = 0 }
            $stream = $null
            $cursor = Get-PostureListCursor -Folder $Folder -ListName '05-per-user-mfa' -ByPosition
            if ($cursor -and [string]$cursor['key'] -eq $cursorKey -and @($cursor['streams']).Count -eq 1 -and [string]@($cursor['streams'])[0]['name'] -eq '05-per-user-mfa') {
                try {
                    $stream = Resume-PostureEvidenceStream -Folder $Folder -Mark @($cursor['streams'])[0]
                    foreach ($k in @($tally.get_Keys())) { if ($cursor['state'] -is [System.Collections.IDictionary] -and $cursor['state'].Contains($k)) { $tally[$k] = $cursor['state'][$k] } }
                    $run.from = [long]$cursor['position']; $run.seed = [int]$cursor['seed']; $run.saved = $true
                    Write-Host "Per-user MFA state: carrying on after $('{0:N0}' -f $run.from) members ($('{0:N0}' -f $tally.rows) accounts already read)"
                    Write-PostureJournal -Folder $Folder -Entry @{ kind = 'list'; state = 'resumed'; list = '05-per-user-mfa'; collector = [string]$script:PostureCurrentCollector; step = [string]$script:PostureCurrentStep; rows = [long]$tally.rows }
                }
                catch {
                    Write-Verbose "05-per-user-mfa could not carry on from its cursor ($($_.Exception.Message)); reading it from the start."
                    # The writers a resumed stream opened are closed before the fresh stream removes its .part files:
                    # Windows does not delete a file that is still open.
                    Suspend-PostureEvidenceStream -Stream $stream
                    $stream = $null
                    $tally = @{ rows = 0; enforced = 0; enabled = 0; disabled = 0; errors = 0; firstError = $null }
                    $run.from = 0; $run.saved = $false
                }
            }
            if (-not $stream) {
                if (Test-Path -LiteralPath $cursorPath) { Remove-Item -LiteralPath $cursorPath -Force }
                $stream = Open-PostureEvidenceStream -Folder $Folder -Name '05-per-user-mfa' -Csv -Confirm:$false
                $run.seed = Get-Random -Minimum 0 -Maximum ([int]::MaxValue)
            }
            # The sample, as positions among the members who hold no role: $sampled distinct numbers below $rest, drawn
            # from the seed (Floyd's method, one draw each), so an attempt that carries on draws the same ones.
            $chosen = [System.Collections.Generic.HashSet[int]]::new()
            if (-not $full) {
                $random = [System.Random]::new($run.seed)
                for ($j = $rest - $sampled; $j -lt $rest; $j++) { $t = $random.Next(0, $j + 1); if (-not $chosen.Add($t)) { $null = $chosen.Add($j) } }
            }
            $asking = $(if ($full) { $count.members } else { $count.admins + $sampled })
            $saveCursor = {
                param([long] $Position)
                $mark = Get-PostureEvidenceStreamMark -Stream $stream
                Save-PostureJsonFile -Path $cursorPath -Confirm:$false -InputObject ([ordered]@{
                        list = '05-per-user-mfa'; key = $cursorKey; savedUtc = [datetime]::UtcNow.ToString('o'); position = $Position; seed = $run.seed; streams = @($mark); state = $tally
                    })
                $run.saved = $true
            }
            # Graph throttles inside a batch per sub-request: a 429 or 503 there is sent again, after its Retry-After.
            $chunk = [System.Collections.Generic.List[hashtable]]::new()
            $send = {
                param([long] $Position)
                $pending = @(0..($chunk.Count - 1))
                for ($try = 1; $pending.Count -gt 0; $try++) {
                    $requests = @(foreach ($n in $pending) { @{ id = [string]$n; method = 'GET'; url = "/users/$($chunk[$n].Id)/authentication/requirements" } })
                    $batch = Invoke-PostureGraphRequest -Uri '$batch' -Method 'POST' -Body @{ requests = $requests } -ApiVersion 'beta' -Single   # posture:read-only-post
                    $again = [System.Collections.Generic.List[int]]::new(); $wait = 0
                    foreach ($resp in @(& $v $batch 'responses')) {
                        $idx = [int](& $v $resp 'id'); $m = $chunk[$idx]; $status = [int](& $v $resp 'status')
                        if ($status -in 429, 503 -and $try -lt $script:PostureGraphRetry.maxAttempts) {
                            $again.Add($idx)
                            $ra = 0; if ([int]::TryParse([string](& $v $resp 'headers.Retry-After'), [ref]$ra)) { $wait = [Math]::Max($wait, $ra) }
                            continue
                        }
                        $row = [ordered]@{ UserPrincipalName = $m.UserPrincipalName; Status = $status; PerUserMfaState = (& $given $resp 'body.perUserMfaState'); Error = (& $given $resp 'body.error.message') }
                        Add-PostureEvidenceRow -Stream $stream -Row $row
                        $tally.rows++
                        if ($status -ge 400) { $tally.errors++; if (-not $tally.firstError) { $tally.firstError = "$status $(& $v $row 'Error')" } }
                        switch ([string](& $v $row 'PerUserMfaState')) { 'enforced' { $tally.enforced++ } 'enabled' { $tally.enabled++ } 'disabled' { $tally.disabled++ } }
                    }
                    $pending = @($again)
                    if ($pending.Count -gt 0) {
                        $delay = [Math]::Min($script:PostureGraphRetry.maxWaitSeconds, [Math]::Max($wait, $script:PostureGraphRetry.baseSeconds * [Math]::Pow(2, $try - 1)))
                        if ($delay -gt 0) { Start-Sleep -Seconds $delay }
                    }
                }
                $chunk.Clear()
                & $saveCursor $Position
                # After every batch: the display draws at most four times a second by itself. Every 500 accounts, as it
                # was, left a sample of 1,000 standing at "20 of 1,004" for most of the step.
                if ($script:PostureProgress) { $script:PostureProgress.label = "Per-user MFA state: $('{0:N0}' -f $tally.rows) of $('{0:N0}' -f $asking) accounts"; Write-PostureProgress }
            }
            try {
                # Every member is counted in the order of the file, the ones before the cursor too, so a position means the
                # same member on every attempt; only the ones after it are asked about.
                $null = Read-PostureEvidenceRow -Folder $Folder -Name '06-users' -OnRow {
                    param($u)
                    if ([string](& $v $u 'UserType') -ne 'Member') { return }
                    $at = $run.member; $run.member++
                    $upn = [string](& $v $u 'UserPrincipalName')
                    $take = $true
                    if (-not $full -and -not $adminUpns.Contains($upn)) { $take = $chosen.Contains($run.rest); $run.rest++ }
                    if ($at -lt $run.from -or -not $take) { return }
                    $chunk.Add(@{ Id = [string](& $v $u 'Id'); UserPrincipalName = $upn })
                    if ($chunk.Count -eq 20) { & $send ($at + 1) }
                }
                if ($chunk.Count -gt 0) { & $send $run.member }
                $files.Add((Close-PostureEvidenceStream -Stream $stream))
                if (Test-Path -LiteralPath $cursorPath) { Remove-Item -LiteralPath $cursorPath -Force }
            }
            catch {
                # With a cursor on disk, what was read stays for the next attempt to carry on from. Without one there is
                # nothing to carry on from, and the unfinished file goes.
                if ($run.saved) { Suspend-PostureEvidenceStream -Stream $stream } else { Stop-PostureEvidenceStream -Stream $stream -Confirm:$false }
                throw
            }
            & $saveOne ([ordered]@{
                    Users = $tally.rows; Members = $count.members; Mode = $(if ($full) { 'full' } else { 'sample' }); SampleSize = $asking
                    SampledAdmins = $(if ($full) { $null } else { $count.admins }); SampledMembers = $(if ($full) { $null } else { $sampled })
                    Enforced = $tally.enforced; Enabled = $tally.enabled; Disabled = $tally.disabled; Errors = $tally.errors; FirstError = $tally.firstError
                }) '05-per-user-mfa-summary'
        } | Out-Null
    }

    # ---------- 6c. SharePoint tenant settings through Graph ----------
    # Beside the PnP read (which needs SharePoint Administrator): Graph's admin/sharepoint/settings may answer to Global
    # Reader. Written as Graph sends it, to compare on a live run before any check moves to it (verify).
    Invoke-PostureStep -Label 'SharePoint tenant settings (Graph)' -Folder $Folder -Script {
        $context = Get-MgContext
        if ($context -and 'SharePointTenantSettings.Read.All' -notin @($context.Scopes)) {
            if (-not (Test-PostureAppOnlySignIn -AuthType ([string]$context.AuthType))) {
                # Named as the registration the run signed in through: the organisation's own adds the permission to it.
                $clientId = Get-PostureSessionClientId -App main
                if (Test-PostureOwnRegistration -App main -ClientId $clientId) { throw "missing scope SharePointTenantSettings.Read.All: your own registration $clientId was granted consent before this permission was added; an admin adds it to the registration and grants admin consent again." }
                throw 'missing scope SharePointTenantSettings.Read.All: the tenant consented to the TenantKeep app before this permission was added; an admin consents again to add it.'
            }
            throw 'missing scope SharePointTenantSettings.Read.All: the identity that runs this was granted its roles before this one was added. Run deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -IncludePosture again; a role reaches a running identity within a day.'
        }
        & $saveOne (Invoke-PostureGraphRequest -Uri 'admin/sharepoint/settings' -ApiVersion 'v1.0' -Single) 'spo-tenant-settings-graph'
    } | Out-Null

    # ---------- 7. Groups ----------
    Invoke-PostureStep -Label 'Group lifecycle policy' -Folder $Folder -Script {
        # Spec 4.6: the Microsoft 365 group expiration policy. One policy per tenant, or none.
        $p = @(& $get 'groupLifecyclePolicies')
        & $saveOne $(if ($p.Count -gt 0) { [ordered]@{ Present = $true; GroupLifetimeInDays = (& $given $p[0] 'groupLifetimeInDays'); ManagedGroupTypes = (& $given $p[0] 'managedGroupTypes'); AlternateNotificationEmails = (& $given $p[0] 'alternateNotificationEmails') } } else { [ordered]@{ Present = $false } }) '02-group-lifecycle-policy'
    } | Out-Null

    Invoke-PostureStep -Label 'Ownerless Microsoft 365 groups' -Folder $Folder -Script {
        # Owners expanded with ids only; a group with none is a team or site nobody can administer.
        # Paged; a group with owners is counted and let go.
        $seen = @{ unified = 0 }
        $ownerless = & $streamed 'groups?$filter=groupTypes/any(c:c eq ''Unified'')&$select=id,displayName,createdDateTime,visibility&$expand=owners($select=id)' '07-groups-ownerless' {
            $seen.unified++
            if (@(& $v $_ 'owners').Count -eq 0) { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); CreatedDateTime = (& $given $_ 'createdDateTime'); Visibility = (& $given $_ 'visibility') } }
        }
        & $saveOne ([ordered]@{ UnifiedGroups = $seen.unified; Ownerless = $ownerless }) '07-groups-ownerless-summary'
    } | Out-Null

    # Streamed. The PIM for Groups step reads the role-assignable groups from the file.
    Invoke-PostureStep -Label 'Groups' -Folder $Folder -KeepDone -WhenKept $keepFiles -Script {
        # Counted as the list is written, so the report reads a handful of numbers and never the list.
        $tally = @{ groups = 0; byKind = [ordered]@{}; roleAssignable = 0; synced = 0; licensed = 0; dynamic = 0 }
        $read = Invoke-PostureListRead -Folder $Folder -ListName '07-groups' -ListUri 'groups?$select=id,displayName,groupTypes,mailEnabled,securityEnabled,onPremisesSyncEnabled,onPremisesSecurityIdentifier,assignedLicenses,membershipRule,membershipRuleProcessingState,createdDateTime,visibility,isAssignableToRole,expirationDateTime&$top=999' -ListApi 'v1.0' -ListLabel 'Groups' -ListStream '07-groups' -ListState @{ tally = $tally } -ListOnPage {
            param($page, $info, $streams)
            $stream = $streams['07-groups']
            foreach ($g in $page) {
                $types = @($g['groupTypes'])
                $kind = if ($types -contains 'Unified') { 'M365' } elseif ($types -contains 'DynamicMembership') { 'DynamicSecurity' } elseif ($g['mailEnabled'] -and $g['securityEnabled']) { 'MailEnabledSecurity' } elseif ($g['mailEnabled']) { 'Distribution' } else { 'Security' }
                $row = [ordered]@{
                    Id = (& $given $g 'id'); DisplayName = (& $given $g 'displayName'); OnPremisesSyncEnabled = (& $given $g 'onPremisesSyncEnabled' $asFlag); Source = (Get-PostureObjectSource -Object $g); Licensed = (@($g['assignedLicenses'] | Where-Object { $_ }).Count -gt 0); CreatedDateTime = (& $given $g 'createdDateTime')
                    Visibility = (& $given $g 'visibility'); IsAssignableToRole = (& $given $g 'isAssignableToRole' $asFlag); ExpirationDateTime = (& $given $g 'expirationDateTime'); MembershipRule = (& $given $g 'membershipRule')
                    Kind = $kind; Dynamic = ($types -contains 'DynamicMembership')
                }
                Add-PostureEvidenceRow -Stream $stream -Row $row
                if ((& $v $row 'IsAssignableToRole')) { $tally.roleAssignable++ }
                $tally.groups++
                $tally.byKind[$kind] = 1 + $(if ($tally.byKind.Contains($kind)) { $tally.byKind[$kind] } else { 0 })
                if ((& $v $row 'OnPremisesSyncEnabled')) { $tally.synced++ }
                if ($row.Licensed) { $tally.licensed++ }
                if ($row.Dynamic) { $tally.dynamic++ }
            }
        }
        foreach ($f in $read.files) { $files.Add($f) }
        & $saveOne ([ordered]@{ Groups = $tally.groups; ByKind = $tally.byKind; RoleAssignable = $tally.roleAssignable; Synced = $tally.synced; Licensed = $tally.licensed; Dynamic = $tally.dynamic }) '07-groups-summary'
    } | Out-Null

    # Which engine each group with a memberOf rule is on (GV-014). Microsoft ended the earlier memberOf preview on
    # November 3, 2026; a group moved to MemberOf Next keeps its rule and has the priority Standard, which only beta
    # returns (its page on dynamic groups reads it this way; not on the group resource page, verify live). The groups
    # are found in the list on disk, a row at a time, and asked for twenty to a request. Directory.Read.All.
    Invoke-PostureStep -Label 'Groups with a memberOf rule' -Folder $Folder -DependsOn @{ 'Groups' = 'the group list (07-groups) was not read' } -Script {
        $memberOf = [System.Collections.Generic.List[object]]::new(); $noRule = @{ n = 0 }
        $haveGroups = Read-PostureEvidenceRow -Folder $Folder -Name '07-groups' -OnRow {
            param($g)
            if ([string](& $v $g 'Dynamic') -ne 'True') { return }
            $rule = [string](& $v $g 'MembershipRule')
            if (-not $rule) { $noRule.n++ }
            elseif ($rule -match '(?i)\b(user|device)\.memberOf\b') { $memberOf.Add(@{ Id = [string](& $v $g 'Id'); DisplayName = [string](& $v $g 'DisplayName') }) }
        }
        if (-not $haveGroups) { throw 'The group list (07-groups) was not collected, so the groups with a memberOf rule are not known.' }
        $answers = @(Invoke-PostureGraphBatch -Url @($memberOf | ForEach-Object { "groups/$($_.Id)?`$select=id,displayName,dynamicMembershipPriority" }) -ApiVersion 'beta' -Label 'Groups with a memberOf rule')
        $refused = [System.Collections.Generic.List[object]]::new()
        $rows = @(for ($i = 0; $i -lt $memberOf.Count; $i++) {
                $a = $answers[$i]
                # Deleted since the list was read: no group, so no row.
                if ($a.status -eq 404) { continue }
                $ok = $a.status -gt 0 -and $a.status -lt 400
                if (-not $ok) { $refused.Add($a) }
                [ordered]@{ Id = $memberOf[$i].Id; DisplayName = $memberOf[$i].DisplayName; DynamicMembershipPriority = $(if ($ok) { & $given $a.body 'dynamicMembershipPriority' } else { $script:PostureNotReturned }) }
            })
        & $save $rows '07-groups-memberof' $true
        if ($refused.Count -gt 0) { throw "The priority could not be read for $($refused.Count) of $($memberOf.Count) groups with a memberOf rule: $($refused[0].status) $($refused[0].error)" }
        if ($noRule.n -gt 0) { throw "$(Format-PostureCount $noRule.n 'dynamic group came back without a membership rule, so whether it uses' 'dynamic groups came back without a membership rule, so whether they use') memberOf is not known." }
    } | Out-Null

    # Whether each dynamic group's rule processing failed (GV-023, Maester MT.1265). membershipRuleProcessingStatus is on
    # Graph beta only (v1.0 has the processing state alone, read 2026-12-06), "returned only on $select" and "supported
    # only on the Get group API", so each dynamic group in the list on disk is asked for by itself, twenty to a request,
    # two hundred at a time: no more than that is held. A row for each, written as the answers arrive: its processing
    # state (On or Paused) and, from the status, Microsoft's status and error message. A paused group has a null status,
    # which the row leaves out. A group deleted since the list was read has no row. A read refused leaves the group's row
    # with neither, and the step fails once every row is written, so the file is read in part. Directory.Read.All.
    Invoke-PostureStep -Label 'Dynamic group processing' -Folder $Folder -DependsOn @{ 'Groups' = 'the group list (07-groups) was not read' } -Script {
        # Refused reads: how many, and the first, which the step's error quotes; no other is kept.
        $pending = [System.Collections.Generic.List[object]]::new(); $refused = @{ n = 0; first = $null }; $asked = @{ n = 0 }
        $stream = Open-PostureEvidenceStream -Folder $Folder -Name '07-groups-dynamic-status' -Csv -Confirm:$false
        try {
            $flush = {
                if ($pending.Count -eq 0) { return }
                $answers = @(Invoke-PostureGraphBatch -Url @($pending | ForEach-Object { "groups/$($_.Id)?`$select=id,displayName,membershipRuleProcessingState,membershipRuleProcessingStatus" }) -ApiVersion 'beta' -Label 'Dynamic group processing')
                for ($i = 0; $i -lt $pending.Count; $i++) {
                    $a = $answers[$i]
                    if ($a.status -eq 404) { continue }
                    $ok = $a.status -gt 0 -and $a.status -lt 400
                    if (-not $ok) { $refused.n++; if ($null -eq $refused.first) { $refused.first = $a } }
                    $none = $script:PostureNotReturned
                    Add-PostureEvidenceRow -Stream $stream -Row ([ordered]@{
                            Id = $pending[$i].Id; DisplayName = $pending[$i].DisplayName
                            ProcessingState = $(if ($ok) { & $given $a.body 'membershipRuleProcessingState' } else { $none })
                            Status = $(if ($ok -and [string](& $v $a.body 'membershipRuleProcessingStatus.status')) { & $given $a.body 'membershipRuleProcessingStatus.status' } else { $none })
                            ErrorMessage = $(if ($ok -and [string](& $v $a.body 'membershipRuleProcessingStatus.errorMessage')) { & $given $a.body 'membershipRuleProcessingStatus.errorMessage' } else { $none })
                        })
                }
                $asked.n += $pending.Count
                $pending.Clear()
            }
            $haveGroups = Read-PostureEvidenceRow -Folder $Folder -Name '07-groups' -OnRow {
                param($g)
                if ([string](& $v $g 'Dynamic') -ne 'True') { return }
                $pending.Add(@{ Id = [string](& $v $g 'Id'); DisplayName = [string](& $v $g 'DisplayName') })
                if ($pending.Count -ge 200) { & $flush }
            }
            if (-not $haveGroups) { throw 'The group list (07-groups) was not collected, so the dynamic groups are not known.' }
            & $flush
            $files.Add((Close-PostureEvidenceStream -Stream $stream))
        }
        catch { Stop-PostureEvidenceStream -Stream $stream -Confirm:$false; throw }
        if ($refused.n -gt 0) { throw "The processing status could not be read for $($refused.n) of $($asked.n) dynamic groups: $($refused.first.status) $($refused.first.error)" }
    } | Out-Null

    # Whether each group a Conditional Access policy includes or excludes is protected (CA-039): the policies that are on
    # or in report-only, from the snapshot in this folder. A run without a snapshot has no list of groups, writes no
    # file, and CA-039 says so. Directory.Read.All.
    if (Test-Path -LiteralPath (Join-Path $Folder 'policies.json')) {
        Invoke-PostureStep -Label 'Conditional Access groups' -Folder $Folder -Script {
            $caPolicies = & $load 'policies'
            $used = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($p in @($caPolicies | ForEach-Object { if ($_ -is [System.Collections.IDictionary] -and $_.Contains('value') -and -not $_.Contains('id')) { $_['value'] } else { $_ } } | Where-Object { $_ })) {
                if ([string](& $v $p 'state') -notin 'enabled', 'enabledForReportingButNotEnforced') { continue }
                foreach ($id in @(& $v $p 'conditions.users.includeGroups') + @(& $v $p 'conditions.users.excludeGroups')) { if ($id) { $null = $used.Add([string]$id) } }
            }
            $read = Read-PostureGroupProtection -Id @($used) -Label 'Conditional Access groups'
            & $save $read.rows '07-ca-groups' $true
            if ($read.refused.Count -gt 0) { throw "Whether a group is protected could not be read for $($read.refused.Count) of the $($used.Count) groups Conditional Access policies name: $($read.refused[0].status) $($read.refused[0].error)" }
        } | Out-Null
    }

    # ---------- 8. Entra devices ----------
    # Streamed, with the join type and staleness counts tallied in the same pass.
    Invoke-PostureStep -Label 'Entra devices' -Folder $Folder -KeepDone -KeepKey "stale $StaleDays" -WhenKept $keepFiles -Script {
        $byJoinOs = @{}; $byJoinStale = @{}
        $read = Invoke-PostureListRead -Folder $Folder -ListName '08-entra-devices' -ListUri 'devices?$select=id,deviceId,displayName,operatingSystem,operatingSystemVersion,trustType,approximateLastSignInDateTime,isCompliant,isManaged,accountEnabled,registrationDateTime,profileType,managementType,enrollmentType&$top=999' -ListApi 'v1.0' -ListLabel 'Entra devices' -ListStream '08-entra-devices' -ListKey "stale $StaleDays" -ListState @{ byJoinOs = $byJoinOs; byJoinStale = $byJoinStale } -ListOnPage {
            param($page, $info, $streams)
            $stream = $streams['08-entra-devices']
            foreach ($d in $page) {
                $last = & $date $d['approximateLastSignInDateTime']
                $join = switch ([string]$d['trustType']) { 'AzureAd' { 'EntraJoined' } 'ServerAd' { 'HybridJoined' } 'Workplace' { 'Registered' } default { [string]$d['trustType'] } }
                $stale = (-not $last -or $last -lt $cutoff)
                $row = [ordered]@{
                    Id = (& $given $d 'id'); DeviceId = (& $given $d 'deviceId'); DisplayName = (& $given $d 'displayName'); OperatingSystem = (& $given $d 'operatingSystem'); OperatingSystemVersion = (& $given $d 'operatingSystemVersion')
                    AccountEnabled = (& $given $d 'accountEnabled'); IsCompliant = (& $given $d 'isCompliant'); IsManaged = (& $given $d 'isManaged'); ApproximateLastSignInDateTime = (& $given $d 'approximateLastSignInDateTime')
                    RegistrationDateTime = (& $given $d 'registrationDateTime'); ProfileType = (& $given $d 'profileType'); ManagementType = (& $given $d 'managementType'); EnrollmentType = (& $given $d 'enrollmentType'); TrustType = (& $given $d 'trustType')
                    JoinType = $join; Stale = $stale
                }
                Add-PostureEvidenceRow -Stream $stream -Row $row
                $k1 = "$join, $(& $v $row 'OperatingSystem')"; $byJoinOs[$k1] = 1 + $(if ($byJoinOs.ContainsKey($k1)) { $byJoinOs[$k1] } else { 0 })
                $k2 = "$join, $stale"; $byJoinStale[$k2] = 1 + $(if ($byJoinStale.ContainsKey($k2)) { $byJoinStale[$k2] } else { 0 })
            }
        }
        foreach ($f in $read.files) { $files.Add($f) }
        # Same shape Group-Object gave: Name "JoinType, OperatingSystem" and Count, largest first.
        $rows = { param([hashtable] $Map) @($Map.Keys | ForEach-Object { [ordered]@{ Name = $_; Count = $Map[$_] } } | Sort-Object { - $_.Count }) }
        & $save (& $rows $byJoinOs) '08-entra-devices-by-join-os' $true
        & $save (& $rows $byJoinStale) '08-entra-devices-stale' $true
    } | Out-Null

    # ---------- 10. Applications and service principals ----------
    Invoke-PostureStep -Label 'App registrations' -Folder $Folder -Script {
        # Every secret and certificate by the day it ends (UTC), for the 200 days the report's calendar can need, and the
        # rest counted as later. Counted as the pages go by: the calendar reads this and never the list. From the same request as the rows; no other is made.
        # An application Graph sent without its secrets or its certificates is counted as not read: the totals are then at least.
        $credentialTally = @{ applications = 0; notRead = 0; credentials = 0; expired = 0; undated = 0; later = 0; byDay = @{} }
        $null = & $streamed 'applications?$select=id,appId,displayName,signInAudience,createdDateTime,passwordCredentials,keyCredentials,publisherDomain,servicePrincipalLockConfiguration,web,spa,publicClient&$top=999' '10-app-registrations' {
            $ends = @(@(& $v $_ 'passwordCredentials') + @(& $v $_ 'keyCredentials') | ForEach-Object { & $date (& $v $_ 'endDateTime') } | Where-Object { $_ })
            $secretsSent = Test-PostureRowValue $_ 'passwordCredentials'; $certsSent = Test-PostureRowValue $_ 'keyCredentials'
            # What rests on both lists is not returned when either was not sent.
            $of = { param([bool] $Sent, $Value) if ($Sent) { $Value } else { $script:PostureNotReturned } }
            $credentialTally.applications++
            if (-not ($secretsSent -and $certsSent)) { $credentialTally.notRead++ }
            foreach ($credential in @(@(& $v $_ 'passwordCredentials') + @(& $v $_ 'keyCredentials') | Where-Object { $_ })) {
                $credentialTally.credentials++
                $end = & $date (& $v $credential 'endDateTime')
                if (-not $end) { $credentialTally.undated++ } elseif ($end -lt $AsOf) { $credentialTally.expired++ }
                elseif ($end -gt $AsOf.AddDays(200)) { $credentialTally.later++ }
                else { $day = $end.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture); $credentialTally.byDay[$day] = 1 + $(if ($credentialTally.byDay.ContainsKey($day)) { $credentialTally.byDay[$day] } else { 0 }) }
            }
            # What is wrong with its redirect addresses, as counts (ID-086): the addresses are not kept. Not returned when
            # Graph left out one of the three places that hold them, a platform's null and an empty list alike being none.
            $app = $_
            $redirects = $(if (@('web', 'spa', 'publicClient' | Where-Object { Test-PostureNotReturned (& $given $app $_) }).Count -gt 0) { $null } else { Get-PostureRedirectSummary -Uri @('web', 'spa', 'publicClient' | ForEach-Object { @(& $v $app "$_.redirectUris") } | Where-Object { $_ }) })
            [ordered]@{
                Id = $_.id; AppId = $_.appId; DisplayName = (& $given $_ 'displayName'); SignInAudience = (& $given $_ 'signInAudience'); PublisherDomain = (& $given $_ 'publisherDomain'); CreatedDateTime = (& $given $_ 'createdDateTime')
                Secrets = (& $of $secretsSent @(& $v $_ 'passwordCredentials').Count); Certs = (& $of $certsSent @(& $v $_ 'keyCredentials').Count)
                EarliestExpiry = (& $of ($secretsSent -and $certsSent) $(if ($ends.Count -gt 0) { ($ends | Sort-Object | Select-Object -First 1).ToString('o') } else { $null }))
                # For the expiry calendar (OP-006): the earliest end still ahead, empty when every credential has lapsed or
                # there is none, and the last end of them all.
                NextExpiry = (& $of ($secretsSent -and $certsSent) $(if (@($ends | Where-Object { $_ -ge $AsOf }).Count -gt 0) { ($ends | Where-Object { $_ -ge $AsOf } | Sort-Object | Select-Object -First 1).ToString('o') } else { $null }))
                LatestExpiry = (& $of ($secretsSent -and $certsSent) $(if ($ends.Count -gt 0) { ($ends | Sort-Object -Descending | Select-Object -First 1).ToString('o') } else { $null }))
                ExpiredCredentials = (& $of ($secretsSent -and $certsSent) @($ends | Where-Object { $_ -lt $AsOf }).Count)
                # The app instance property lock (ID-074). Microsoft's null, no lock set up, is off; not returned is left out.
                PropertyLockEnabled = $(if (Test-PostureNotReturned (& $given $_ 'servicePrincipalLockConfiguration')) { $script:PostureNotReturned } elseif ($null -eq (& $v $_ 'servicePrincipalLockConfiguration')) { $false } else { & $given $_ 'servicePrincipalLockConfiguration.isEnabled' })
                # The longest any of its certificates is valid for, start to end, in days; 0 with none.
                LongestCertDays = (& $of $certsSent $([int](@(@(& $v $_ 'keyCredentials') | Where-Object { $_ } | ForEach-Object { $from = & $date (& $v $_ 'startDateTime'); $to = & $date (& $v $_ 'endDateTime'); if ($from -and $to) { [Math]::Ceiling(($to - $from).TotalDays) } }) + 0 | Measure-Object -Maximum).Maximum))
                WildcardRedirects = $(if ($redirects) { $redirects.wildcard } else { $script:PostureNotReturned }); HttpRedirects = $(if ($redirects) { $redirects.http } else { $script:PostureNotReturned })
                ShortenerRedirects = $(if ($redirects) { $redirects.shortener } else { $script:PostureNotReturned })
            }
        }
        $dueByDay = [ordered]@{}; foreach ($day in @($credentialTally.byDay.get_Keys() | Sort-Object)) { $dueByDay[$day] = $credentialTally.byDay[$day] }
        & $saveOne ([ordered]@{ Applications = $credentialTally.applications; CredentialsNotRead = $credentialTally.notRead; Credentials = $credentialTally.credentials; Expired = $credentialTally.expired; Undated = $credentialTally.undated; Later = $credentialTally.later; DueByDay = $dueByDay }) '10-app-registrations-summary'
    } | Out-Null
    # The owners of each app registration, in a step of their own so a refusal leaves the registrations read. Plain
    # $expand=owners, as Microsoft documents it (verify: not yet seen live, nor $top=999 beside $expand): an expanded
    # list of directory objects holds at most 20, with no link to the rest, so a registration with 20 owners may have
    # more (OwnersCapped). ID-070 looks each user owner up in the registration report by sign-in name; ID-071 counts
    # the owners of an application that holds a directory role. It reads nothing another step returned.
    Invoke-PostureStep -Label 'App registration owners' -Folder $Folder -Script {
        $null = & $streamed 'applications?$select=id,appId,displayName&$expand=owners&$top=999' '10-app-registration-owners' {
            # Not $row: the streaming helper's -Row parameter is a script block this one runs beside, and the name would
            # overwrite it for the next registration.
            $sent = & $given $_ 'owners'
            $entry = [ordered]@{ Id = $_.id; AppId = $_.appId; DisplayName = (& $given $_ 'displayName') }
            # Not returned when Graph sent no owners property, so a reader tells "not read" from "none": the JSON row
            # leaves the six out and the CSV keeps their columns, empty, whichever row comes first (as the service
            # principal row's OwnerCount does through $given).
            if (Test-PostureNotReturned $sent) {
                foreach ($key in 'OwnerCount', 'UserOwnerCount', 'OwnerUpns', 'OwnersCapped', 'OwnerIds', 'OwnerIdsComplete') { $entry[$key] = $script:PostureNotReturned }
            }
            else {
                $owners = @($sent | Where-Object { $_ })
                # The type by its key: '@odata.type' holds a dot, which Get-PostureValue reads as a path.
                $users = @($owners | Where-Object { $_ -is [System.Collections.IDictionary] -and [string]$_['@odata.type'] -eq '#microsoft.graph.user' })
                $entry.OwnerCount = $owners.Count
                $entry.UserOwnerCount = $users.Count
                $entry.OwnerUpns = (@($users | ForEach-Object { [string](Get-PostureValue $_ 'userPrincipalName') } | Where-Object { $_ }) -join ';')
                $entry.OwnersCapped = ($owners.Count -ge 20)
                # Every owner by object id, for the guests among them (ID-076), and whether those are all the owners:
                # fewer than the 20 Graph sends, each with an id.
                $ownerIds = @($owners | ForEach-Object { [string](Get-PostureValue $_ 'id') } | Where-Object { $_ })
                $entry.OwnerIds = ($ownerIds -join ';')
                $entry.OwnerIdsComplete = ($owners.Count -lt 20 -and $ownerIds.Count -eq $owners.Count)
            }
            $entry
        }
    } | Out-Null
    # The federated identity credentials of every app registration (ID-088, Maester MT.1226): a row for each, with its
    # issuer and the subject or claims matching expression it trusts, so a GitHub or GitLab trust on a repository path
    # someone can rename is seen. Read on beta, where Microsoft documents claimsMatchingExpression (the flexible
    # credential; v1.0 has subject only), expanded from the registration list as Maester 3.0.0 reads it, with Graph's
    # page size, as $top beside this $expand is not documented (verify on a live tenant). Microsoft allows 20 such
    # credentials on an application, so the expanded list holds them all (verify). A registration Graph sent without
    # the list is counted in the summary as not read. Application.Read.All. This collector does not read the credentials of a
    # managed identity; the Azure collector reads those of user-assigned ones (az-25-managed-identity-federated-credentials). Written as the pages arrive; a step of its own, so
    # a refusal leaves the registrations read. The tally is the summary, named as the file names its counts.
    Invoke-PostureStep -Label 'Federated identity credentials' -Folder $Folder -Script {
        $tally = [ordered]@{ Applications = 0; ApplicationsWithCredentials = 0; Credentials = 0; CredentialsNotRead = 0 }
        $stream = Open-PostureEvidenceStream -Folder $Folder -Name '10-app-federated-credentials' -Csv -Confirm:$false
        try {
            $null = Invoke-PostureGraphRequest -Uri 'applications?$select=id,appId,displayName&$expand=federatedIdentityCredentials' -ApiVersion 'beta' -Label '10-app-federated-credentials' -OnPage {
                param($page)
                foreach ($app in $page) {
                    $tally.Applications++
                    $sent = & $given $app 'federatedIdentityCredentials'
                    if (Test-PostureNotReturned $sent) { $tally.CredentialsNotRead++; continue }
                    $credentials = @($sent | Where-Object { $_ })
                    if ($credentials.Count -gt 0) { $tally.ApplicationsWithCredentials++ }
                    foreach ($credential in $credentials) {
                        $tally.Credentials++
                        Add-PostureEvidenceRow -Stream $stream -Row ([ordered]@{
                                Id = (& $given $app 'id'); AppId = (& $given $app 'appId'); DisplayName = (& $given $app 'displayName')
                                CredentialId = (& $given $credential 'id'); CredentialName = (& $given $credential 'name'); Issuer = (& $given $credential 'issuer')
                                # Graph sends a null subject beside an expression, and a null expression beside a subject;
                                # either one empty is left out of the row, as not there.
                                Subject = $(if ([string](& $v $credential 'subject')) { & $given $credential 'subject' } else { $script:PostureNotReturned })
                                Expression = $(if ([string](& $v $credential 'claimsMatchingExpression.value')) { & $given $credential 'claimsMatchingExpression.value' } else { $script:PostureNotReturned })
                            })
                    }
                }
            }
            $files.Add((Close-PostureEvidenceStream -Stream $stream))
        }
        catch { Stop-PostureEvidenceStream -Stream $stream -Confirm:$false; throw }
        & $saveOne $tally '10-app-federated-credentials-summary'
    } | Out-Null
    # The applications with single sign-on that ask for no assignment, gathered by the step that reads the list.
    $openSso = [System.Collections.Generic.List[object]]::new()
    Invoke-PostureStep -Label 'Service principals' -Folder $Folder -Script {
        $tenantId = [string](Get-MgContext).TenantId
        $openSso.Clear()
        # The token signing certificates of SAML applications by the day they end, counted as the pages go by.
        $samlTally = @{ principals = 0; notRead = 0; certificates = 0; expired = 0; undated = 0; later = 0; byDay = @{} }
        $null = & $streamed 'servicePrincipals?$select=id,appId,displayName,accountEnabled,servicePrincipalType,appOwnerOrganizationId,preferredSingleSignOnMode,signInAudience,tags,keyCredentials,passwordCredentials,createdDateTime,appRoleAssignmentRequired&$expand=owners($select=id)&$top=999' '10-service-principals' {
            $ends = @(@(& $v $_ 'passwordCredentials') + @(& $v $_ 'keyCredentials') | ForEach-Object { & $date (& $v $_ 'endDateTime') } | Where-Object { $_ })
            $saml = @(@(& $v $_ 'keyCredentials') | Where-Object { (& $v $_ 'usage') -eq 'Verify' } | ForEach-Object { & $date (& $v $_ 'endDateTime') } | Where-Object { $_ } | Sort-Object | Select-Object -First 1)
            # The token signing certificate of a SAML application is a set Entra makes on the service principal: a
            # key with usage Sign, the matching key with usage Verify and the password of the private key, all three
            # carrying the certificate's thumbprint as customKeyIdentifier (Graph's addTokenSigningCertificate; verify
            # on a tenant with SAML applications). Only a Sign key marks the set: a Verify key alone is how a
            # certificate an application signs in with is held, and is a credential of its own. A key with usage Encrypt is
            # the public key SAML tokens are encrypted for (howto-saml-token-encryption, 2025-03-06): nobody signs in with it,
            # so it is set aside with the signing set.
            $keys = @(@(& $v $_ 'keyCredentials') | Where-Object { $_ }); $passwords = @(@(& $v $_ 'passwordCredentials') | Where-Object { $_ })
            $signing = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            foreach ($k in $keys) { $id = [string](& $v $k 'customKeyIdentifier'); if ((& $v $k 'usage') -eq 'Sign' -and $id) { $null = $signing.Add($id) } }
            $isSigning = { param($c) $id = [string](& $v $c 'customKeyIdentifier'); [bool]($id -and $signing.Contains($id)) }
            $samlTally.principals++
            # A service principal sent without its secrets or its keys is counted as not read, and what rests on them is not
            # returned: which of the secrets belong to a signing certificate is told from the keys.
            $keysSent = Test-PostureRowValue $_ 'keyCredentials'; $allSent = $keysSent -and (Test-PostureRowValue $_ 'passwordCredentials')
            $of = { param([bool] $Sent, $Value) if ($Sent) { $Value } else { $script:PostureNotReturned } }
            if (-not $allSent) { $samlTally.notRead++ }
            # One certificate is a Sign key, its Verify key and a password, so the Verify key of the set stands for it.
            foreach ($certificate in @($keys | Where-Object { (& $v $_ 'usage') -eq 'Verify' -and (& $isSigning $_) })) {
                $samlTally.certificates++
                $end = & $date (& $v $certificate 'endDateTime')
                if (-not $end) { $samlTally.undated++ } elseif ($end -lt $AsOf) { $samlTally.expired++ }
                elseif ($end -gt $AsOf.AddDays(200)) { $samlTally.later++ }
                else { $day = $end.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture); $samlTally.byDay[$day] = 1 + $(if ($samlTally.byDay.ContainsKey($day)) { $samlTally.byDay[$day] } else { 0 }) }
            }
            $ownKeys = @($keys | Where-Object { (& $v $_ 'usage') -notin 'Sign', 'Encrypt' -and -not (& $isSigning $_) })
            $ownPasswords = @($passwords | Where-Object { -not (& $isSigning $_) })
            # For the provisioning step below (GV-018): on, with single sign-on set up, and open to every account.
            if ((& $v $_ 'accountEnabled') -eq $true -and (& $v $_ 'appRoleAssignmentRequired') -eq $false -and [string](& $v $_ 'preferredSingleSignOnMode') -in $script:PostureSsoModes) {
                $openSso.Add([ordered]@{ Id = [string]$_.id; AppId = (& $given $_ 'appId'); DisplayName = (& $given $_ 'displayName') })
            }
            [ordered]@{
                Id = $_.id; AppId = $_.appId; DisplayName = (& $given $_ 'displayName'); AccountEnabled = (& $given $_ 'accountEnabled'); ServicePrincipalType = (& $given $_ 'servicePrincipalType')
                AppOwnerOrganizationId = (& $given $_ 'appOwnerOrganizationId'); PreferredSingleSignOnMode = (& $given $_ 'preferredSingleSignOnMode'); SignInAudience = (& $given $_ 'signInAudience')
                AppRoleAssignmentRequired = (& $given $_ 'appRoleAssignmentRequired'); CreatedDateTime = (& $given $_ 'createdDateTime')
                HomeTenantApp = ([string](& $v $_ 'appOwnerOrganizationId') -eq $tenantId); IsEnterpriseAppListed = (@(& $v $_ 'tags') -contains 'WindowsAzureActiveDirectoryIntegratedApp')
                SamlCertExpiry = (& $of $keysSent $(if ($saml.Count -gt 0) { $saml[0].ToString('o') } else { $null })); HasExpiredCreds = (& $of $allSent (@($ends | Where-Object { $_ -lt $AsOf }).Count -gt 0))
                # Credentials added to the service principal itself: secrets and certificates other than the token
                # signing set of a SAML application, which belongs there and is counted apart (SigningCredentials).
                Secrets = (& $of $allSent $ownPasswords.Count); Certs = (& $of $allSent $ownKeys.Count); SigningCredentials = (& $of $allSent ($keys.Count + $passwords.Count - $ownKeys.Count - $ownPasswords.Count))
                # Owners expanded with ids only (Graph caps it at 20). Left out when Graph sent no owners property, so a
                # reader tells "not read" from "none".
                OwnerCount = (& $given $_ 'owners' { param($x) @($x | Where-Object { $_ }).Count })
                OwnerIds = (& $given $_ 'owners' { param($x) @($x | Where-Object { $_ } | ForEach-Object { [string](Get-PostureValue $_ 'id') } | Where-Object { $_ }) -join ';' })
                # Whether those are all the owners: fewer than the 20 Graph sends, each with an id.
                OwnerIdsComplete = (& $given $_ 'owners' { param($x) $o = @($x | Where-Object { $_ }); $o.Count -lt 20 -and @($o | Where-Object { [string](Get-PostureValue $_ 'id') }).Count -eq $o.Count })
            }
        }
        $dueByDay = [ordered]@{}; foreach ($day in @($samlTally.byDay.get_Keys() | Sort-Object)) { $dueByDay[$day] = $samlTally.byDay[$day] }
        & $saveOne ([ordered]@{ ServicePrincipals = $samlTally.principals; CredentialsNotRead = $samlTally.notRead; SamlCertificates = $samlTally.certificates; SamlExpired = $samlTally.expired; SamlUndated = $samlTally.undated; SamlLater = $samlTally.later; SamlDueByDay = $dueByDay }) '10-service-principals-summary'
    } | Out-Null
    Invoke-PostureStep -Label 'Application provisioning' -Folder $Folder -DependsOn @{ 'Service principals' = 'the service principal list was not read' } -Script {
        # Whether an application with single sign-on that asks for no assignment provisions accounts for a chosen set
        # (GV-018): its provisioning jobs, and for each the mappings of its schema that have no scope. v1.0,
        # Synchronization.Read.All, batched twenty to a request; nothing is asked when every such application asks for an
        # assignment. Kept: how many jobs, and how many of them provision without a scope. Not the jobs, their status,
        # their secrets or the mappings. (verify) on a tenant that provisions, and that Global Reader may read it.
        $asked = $openSso.ToArray()
        $jobs = @(Invoke-PostureGraphBatch -Url @($asked | ForEach-Object { "servicePrincipals/$($_.Id)/synchronization/jobs" }) -ApiVersion 'v1.0' -Label 'Application provisioning')
        $answered = { param($a) $a.status -gt 0 -and $a.status -lt 400 }
        $schemas = [System.Collections.Generic.List[object]]::new(); $rows = [System.Collections.Generic.List[object]]::new(); $failures = [System.Collections.Generic.List[string]]::new()
        for ($i = 0; $i -lt $asked.Count; $i++) {
            $row = [ordered]@{ Id = $asked[$i].Id; AppId = $asked[$i].AppId; DisplayName = $asked[$i].DisplayName; Jobs = $script:PostureNotReturned; UnscopedJobs = $script:PostureNotReturned }
            $rows.Add($row)
            $sent = $(if (& $answered $jobs[$i]) { & $given $jobs[$i].body 'value' } else { $script:PostureNotReturned })
            if (Test-PostureNotReturned $sent) { $failures.Add("$($jobs[$i].status) $($jobs[$i].error)"); continue }
            $list = @($sent | Where-Object { $_ })
            $row.Jobs = $list.Count; $row.UnscopedJobs = 0
            foreach ($job in $list) { $schemas.Add(@{ row = $row; url = "servicePrincipals/$($row.Id)/synchronization/jobs/$([uri]::EscapeDataString([string](& $v $job 'id')))/schema" }) }
        }
        # Twenty at a time, so no more than one request's schemas, which are long, are held.
        for ($start = 0; $start -lt $schemas.Count; $start += 20) {
            $part = @($schemas.GetRange($start, [Math]::Min(20, $schemas.Count - $start)))
            $answers = @(Invoke-PostureGraphBatch -Url @($part | ForEach-Object { $_.url }) -ApiVersion 'v1.0' -Label 'Application provisioning')
            for ($i = 0; $i -lt $part.Count; $i++) {
                $row = $part[$i].row
                $rules = $(if (& $answered $answers[$i]) { & $given $answers[$i].body 'synchronizationRules' } else { $script:PostureNotReturned })
                if (Test-PostureNotReturned $rules) { $failures.Add("$($answers[$i].status) $($answers[$i].error)"); $row.UnscopedJobs = $script:PostureNotReturned; continue }
                if (Test-PostureNotReturned $row.UnscopedJobs) { continue }
                # No rules at all, or a mapping whose scope is empty: the job provisions whoever signs up, as Microsoft's
                # test counts it. A mapping Graph sent without the property is not known.
                $mappings = @($rules | Where-Object { $_ } | ForEach-Object { @(& $v $_ 'objectMappings') } | Where-Object { $_ })
                if (@($mappings | Where-Object { Test-PostureNotReturned (& $given $_ 'scope') }).Count -gt 0) { $row.UnscopedJobs = $script:PostureNotReturned }
                elseif (@($rules | Where-Object { $_ }).Count -eq 0 -or @($mappings | Where-Object { -not (& $v $_ 'scope') }).Count -gt 0) { $row.UnscopedJobs++ }
            }
        }
        & $save $rows.ToArray() '10-app-provisioning' $true
        if ($failures.Count -gt 0) { throw "The provisioning of $(Format-PostureCount $failures.Count 'application or job' 'applications or jobs') could not be read: $($failures[0])" }
    } | Out-Null
    Invoke-PostureStep -Label 'Application Proxy applications' -Folder $Folder -Script {
        # How each application published through Application Proxy checks people before it lets them through (ID-077).
        # Beta only. The list is asked for names alone: Microsoft's own Zero Trust Assessment notes that the list answers
        # with default publishing settings, so each application's are read one at a time, twenty to a request. (verify)
        # on a tenant with Application Proxy: the filter, and that Application.Read.All is enough. Of the settings only
        # the pre-authentication kind is kept; the internal and external addresses and the credentials are not.
        $published = @(& $get "applications?`$filter=onPremisesPublishing/isOnPremPublishingEnabled eq true&`$select=id,appId,displayName&`$top=999" 'beta')
        $answers = @(Invoke-PostureGraphBatch -Url @($published | ForEach-Object { "applications/$($_.id)?`$select=id,onPremisesPublishing" }) -ApiVersion 'beta' -Label 'Application Proxy applications')
        $refused = @($answers | Where-Object { $_.status -ge 400 -or $_.status -eq 0 })
        $rows = @(for ($i = 0; $i -lt $published.Count; $i++) {
                $ok = $answers[$i].status -gt 0 -and $answers[$i].status -lt 400
                [ordered]@{ Id = $published[$i].id; AppId = (& $given $published[$i] 'appId'); DisplayName = (& $given $published[$i] 'displayName'); ExternalAuthenticationType = $(if ($ok) { & $given $answers[$i].body 'onPremisesPublishing.externalAuthenticationType' } else { $script:PostureNotReturned }) }
            })
        & $save $rows '10-app-proxy' $true
        if ($refused.Count -gt 0) { throw "The Application Proxy settings could not be read for $($refused.Count) of $($published.Count) applications: $($refused[0].status) $($refused[0].error)" }
    } | Out-Null
    Invoke-PostureStep -Label 'Graph application permissions' -Folder $Folder -Script {
        $graphSp = @(& $get "servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,appRoles")[0]
        $roleMap = @{}; foreach ($r in @(& $v $graphSp 'appRoles')) { $roleMap[[string]$r.id] = [string]$r.value }
        $grants = & $get "servicePrincipals/$($graphSp.id)/appRoleAssignedTo?`$top=999"
        $flat = @($grants | ForEach-Object { [ordered]@{ PrincipalDisplayName = (& $given $_ 'principalDisplayName'); PrincipalId = (& $given $_ 'principalId'); PrincipalType = (& $given $_ 'principalType'); Permission = $roleMap[[string](& $v $_ 'appRoleId')]; CreatedDateTime = (& $given $_ 'createdDateTime') } } | Sort-Object { $_.Permission })
        & $save $flat '10-graph-app-permissions' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Exchange and SharePoint application permissions' -Folder $Folder -Script {
        # The application permissions granted on the two other APIs that reach every mailbox or every site: Office 365
        # Exchange Online (full_access_as_app) and Office 365 SharePoint Online. ID-011 reads them
        # beside Graph's. v1.0, Application.Read.All, the same read as the step above. A tenant without the service has
        # no service principal for it, and nothing to read.
        $flat = @(foreach ($api in @(@{ AppId = '00000002-0000-0ff1-ce00-000000000000'; Name = 'Office 365 Exchange Online' }, @{ AppId = '00000003-0000-0ff1-ce00-000000000000'; Name = 'Office 365 SharePoint Online' })) {
                $resource = @(& $get "servicePrincipals?`$filter=appId eq '$($api.AppId)'&`$select=id,appRoles") | Select-Object -First 1
                if ($null -eq $resource) { continue }
                $roleMap = @{}; foreach ($r in @(& $v $resource 'appRoles' | Where-Object { $_ })) { $roleMap[[string]$r.id] = [string]$r.value }
                foreach ($g in @(& $get "servicePrincipals/$($resource.id)/appRoleAssignedTo?`$top=999")) {
                    # An assignment without a permission (the all-zero id: the default access role) grants nothing on the API.
                    if ([string](& $v $g 'appRoleId') -eq '00000000-0000-0000-0000-000000000000') { continue }
                    [ordered]@{ Resource = $api.Name; PrincipalDisplayName = (& $given $g 'principalDisplayName'); PrincipalId = (& $given $g 'principalId'); PrincipalType = (& $given $g 'principalType'); Permission = $roleMap[[string](& $v $g 'appRoleId')]; CreatedDateTime = (& $given $g 'createdDateTime') }
                }
            })
        & $save $flat '10-exchange-sharepoint-app-permissions' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Application sign-in activity' -Folder $Folder -Script {
        # When each application last signed in, as itself or for a user, as the client or as the resource: one row
        # for each application Entra has seen sign in. AuditLog.Read.All; beta only. An application that is not in
        # the list has no sign-in on record. (verify) how far back the record goes on a live tenant.
        $null = & $streamed 'reports/servicePrincipalSignInActivities' '10-app-signin-activity' {
            # The latest of the kinds of sign-in the report keeps apart.
            $last = $null
            foreach ($kind in 'lastSignInActivity', 'delegatedClientSignInActivity', 'delegatedResourceSignInActivity', 'applicationAuthenticationClientSignInActivity', 'applicationAuthenticationResourceSignInActivity') {
                $when = & $date (& $v $_ "$kind.lastSignInDateTime")
                if ($when -and (-not $last -or $when -gt $last)) { $last = $when }
            }
            [ordered]@{ AppId = (& $given $_ 'appId'); LastSignIn = $(if ($last) { $last.ToString('o') } else { $null }) }
        } 'beta'
    } | Out-Null
    Invoke-PostureStep -Label 'Delegated OAuth2 grants' -Folder $Folder -Script {
        # Every delegated grant, hundreds of thousands where user consent was ever open: written as the pages arrive.
        $null = & $streamed 'oauth2PermissionGrants?$top=999' '10-oauth2-delegated-grants' { [ordered]@{ ClientId = (& $given $_ 'clientId'); ConsentType = (& $given $_ 'consentType'); PrincipalId = (& $given $_ 'principalId'); ResourceId = (& $given $_ 'resourceId'); Scope = (& $given $_ 'scope') } }
    } | Out-Null

    # ---------- 10a. Agent identities ----------
    # In a file of its own (Invoke-PostureAgentIdentityCollection.ps1): agent identities, their blueprints, the
    # blueprints' service principals, agent users, and the Conditional Access policies that name agents.
    foreach ($written in @((Invoke-PostureAgentIdentityCollection -Folder $Folder -AsOf $AsOf)['files'])) { $files.Add([string]$written) }

    # ---------- 11. Identity Protection (P2; fails gracefully) ----------
    Invoke-PostureStep -Label 'Risky users' -Folder $Folder -Script {
        # The users at risk now, not everyone who ever had a risk: the list is the open cases, which is what ID-015
        # and the chart read. Remediated and dismissed users stay out of it.
        $null = & $streamed "identityProtection/riskyUsers?`$filter=riskState eq 'atRisk' or riskState eq 'confirmedCompromised'&`$top=500" '11-risky-users' { [ordered]@{ UserPrincipalName = (& $given $_ 'userPrincipalName'); RiskLevel = (& $given $_ 'riskLevel'); RiskState = (& $given $_ 'riskState'); RiskDetail = (& $given $_ 'riskDetail'); RiskLastUpdatedDateTime = (& $given $_ 'riskLastUpdatedDateTime'); IsDeleted = (& $given $_ 'isDeleted'); IsProcessing = (& $given $_ 'isProcessing') } }
    } | Out-Null
    # Not asked for where the subscriptions hold no Workload ID: the refusal would stand in Run Health on every run. Where
    # a subscription does not say what it includes, it is asked for; where the subscriptions were not read, not attempted.
    if ((Test-PostureFeatureHeld -Sku @((& $load '01-subscribed-skus') | Where-Object { $_ }) -Feature 'workloadId') -ne $false) {
        Invoke-PostureStep -Label 'Risky workload identities' -Folder $Folder -DependsOn @{ 'Subscribed SKUs' = 'the subscriptions were not read' } -Script {
            # Applications Entra ID Protection flags (ID-087). IdentityRiskyServicePrincipal.Read.All, v1.0; Microsoft asks for
            # Workload ID Premium, and refuses a tenant without it (verify). Read unfiltered: Microsoft says $filter works and not on which properties, and a filter
            # Graph refused would take the whole answer with it, for little: the list holds only applications that ever had a
            # risk, and the provider leaves out the ones decided on (verify).
            $null = & $streamed 'identityProtection/riskyServicePrincipals?$top=500' '11-risky-workload-identities' { [ordered]@{ Id = (& $given $_ 'id'); AppId = (& $given $_ 'appId'); DisplayName = (& $given $_ 'displayName'); IsEnabled = (& $given $_ 'isEnabled'); RiskLevel = (& $given $_ 'riskLevel'); RiskState = (& $given $_ 'riskState'); RiskLastUpdatedDateTime = (& $given $_ 'riskLastUpdatedDateTime') } }
        } | Out-Null
    }
    Invoke-PostureStep -Label 'Risk detections' -Folder $Folder -Script {
        $since = $AsOf.AddDays(-$RiskDetectionDays).ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture)
        $null = & $streamed "identityProtection/riskDetections?`$filter=activityDateTime ge $since&`$top=500" "11-risk-detections-$($RiskDetectionDays)d" { [ordered]@{ UserPrincipalName = (& $given $_ 'userPrincipalName'); RiskEventType = (& $given $_ 'riskEventType'); RiskLevel = (& $given $_ 'riskLevel'); RiskState = (& $given $_ 'riskState'); RiskDetail = (& $given $_ 'riskDetail'); DetectionTimingType = (& $given $_ 'detectionTimingType'); ActivityDateTime = (& $given $_ 'activityDateTime'); IPAddress = (& $given $_ 'ipAddress'); Country = (& $given $_ 'location.countryOrRegion') } }
    } | Out-Null

    $errorsPath = Join-Path (Get-PostureRunLayout -Folder $Folder).errors 'errors.txt'
    # ---------- Governance (spec 4.8): identity governance reads, each behind its own optional scope ----------
    Invoke-PostureStep -Label 'Access review definitions' -Folder $Folder -Script {
        # AccessReview.Read.All. The scope query says what is reviewed: a role assignment path, a guest filter, a group.
        $defs = & $get 'identityGovernance/accessReviews/definitions?$select=id,displayName,status,scope,settings,createdDateTime,lastModifiedDateTime'
        & $save @($defs | ForEach-Object {
                $scope = & $v $_ 'scope'
                $queries = @(@(& $v $scope 'query') + @(@(& $v $scope 'principalScopes') | ForEach-Object { & $v $_ 'query' }) + @(@(& $v $scope 'resourceScopes') | ForEach-Object { & $v $_ 'query' }) | Where-Object { $_ })
                [ordered]@{
                    Id = $_.id; DisplayName = (& $given $_ 'displayName'); Status = (& $given $_ 'status'); ScopeType = ([string]$(if ($scope -is [System.Collections.IDictionary]) { $scope['@odata.type'] })) -replace '^#microsoft\.graph\.', ''
                    ScopeQuery = ($queries -join ' | '); Recurring = [bool](& $v $_ 'settings.recurrence.pattern.type'); RecurrencePattern = (& $given $_ 'settings.recurrence.pattern.type')
                    RecurrenceInterval = (& $given $_ 'settings.recurrence.pattern.interval'); CreatedDateTime = (& $given $_ 'createdDateTime'); LastModifiedDateTime = (& $given $_ 'lastModifiedDateTime')
                }
            }) 'gov-01-access-reviews' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Access packages' -Folder $Folder -Script {
        # EntitlementManagement.Read.All
        $packages = & $get 'identityGovernance/entitlementManagement/accessPackages?$select=id,displayName,isHidden,createdDateTime'
        $catalogs = & $get 'identityGovernance/entitlementManagement/catalogs?$select=id,displayName,state,isExternallyVisible'
        $orgs = & $get 'identityGovernance/entitlementManagement/connectedOrganizations?$select=id,displayName,state'
        & $save @($packages | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); IsHidden = (& $given $_ 'isHidden'); CreatedDateTime = (& $given $_ 'createdDateTime') } }) 'gov-02-access-packages' $true
        & $saveOne ([ordered]@{ Packages = @($packages).Count; Catalogs = @($catalogs).Count; ConnectedOrganizations = @($orgs).Count }) 'gov-02-access-packages-summary'
    } | Out-Null
    # What each access package policy says about approval, for the step that looks its approvers up.
    $packageApproval = [System.Collections.Generic.List[hashtable]]::new()
    # Which of these groups are there and whether they hold anyone, by id, twenty to a request: @{ there; members },
    # each true, false, or null where it could not be read. The expansion carries the first members only, which is all
    # the answer needs (v1.0).
    $groupState = {
        param([string[]] $Ids, [string] $Label)
        $state = @{}
        if (@($Ids).Count -eq 0) { return $state }
        $answers = @(Invoke-PostureGraphBatch -Url @($Ids | ForEach-Object { "groups/$_`?`$select=id&`$expand=members(`$select=id)" }) -ApiVersion 'v1.0' -Label $Label)
        for ($i = 0; $i -lt @($Ids).Count; $i++) {
            $a = $answers[$i]; $ok = $a.status -gt 0 -and $a.status -lt 400
            $state[$Ids[$i]] = @{
                there   = $(if ($a.status -eq 404) { $false } elseif ($ok) { $true } else { $null })
                members = $(if ($ok -and (Test-PostureValuePresent $a.body 'members')) { @(@(& $v $a.body 'members') | Where-Object { $_ }).Count -gt 0 } else { $null })
            }
        }
        $state
    }
    Invoke-PostureStep -Label 'Access package policies' -Folder $Folder -Script {
        # Who each access package policy lets in (GV-019), whether it asks for approval (GV-020) and what ends the access
        # (GV-013, GV-021). EntitlementManagement.Read.All, v1.0.
        # A step of its own, so a refusal leaves the packages read. The people and groups a policy names are not kept:
        # the approvers are held only until the step after this one has looked them up.
        $packageApproval.Clear()
        $null = & $streamed 'identityGovernance/entitlementManagement/assignmentPolicies?$expand=accessPackage' 'gov-02-assignment-policies' {
            # Whether anyone can ask through the policy: true when one of the requestor settings allows it, false when all
            # six say no or Microsoft sent none (null), left out when some were not sent and none says yes.
            $flags = 'enableTargetsToSelfAddAccess', 'enableTargetsToSelfRemoveAccess', 'enableTargetsToSelfUpdateAccess', 'enableOnBehalfRequestorsToAddAccess', 'enableOnBehalfRequestorsToRemoveAccess', 'enableOnBehalfRequestorsToUpdateAccess'
            $settings = & $given $_ 'requestorSettings'
            $policy = $_
            $said = @($flags | ForEach-Object { & $v $policy "requestorSettings.$_" } | Where-Object { $_ -is [bool] })
            $requests = $(if ($null -eq $settings) { $false } elseif (Test-PostureNotReturned $settings) { $settings } elseif ($said -contains $true) { $true } elseif ($said.Count -eq $flags.Count) { $false } else { $script:PostureNotReturned })
            # Whether anyone can ask to be let in through it (GV-020): the two of the six that add access, answered the same way.
            $addSaid = @('enableTargetsToSelfAddAccess', 'enableOnBehalfRequestorsToAddAccess' | ForEach-Object { & $v $policy "requestorSettings.$_" } | Where-Object { $_ -is [bool] })
            $addRequests = $(if ($null -eq $settings) { $false } elseif (Test-PostureNotReturned $settings) { $settings } elseif ($addSaid -contains $true) { $true } elseif ($addSaid.Count -eq 2) { $false } else { $script:PostureNotReturned })
            # Microsoft's null is no expiration, no reviews or no repeat: the row says so with null, and leaves out a
            # part Microsoft did not send.
            $part = { param([string[]] $Path) foreach ($p in $Path) { $x = & $given $policy $p; if ((Test-PostureNotReturned $x) -or $null -eq $x) { return $x } }; $x }
            # Microsoft's null approval settings are no approval. Either kind of approval, to get access or to change it,
            # counts as required.
            $approval = & $given $policy 'requestApprovalSettings'
            $adds = & $v $policy 'requestApprovalSettings.isApprovalRequiredForAdd'; $updates = & $v $policy 'requestApprovalSettings.isApprovalRequiredForUpdate'
            $packageApproval.Add(@{
                    id = (& $given $policy 'id'); name = (& $given $policy 'displayName'); package = (& $given $policy 'accessPackage.displayName')
                    required = $(if ($null -eq $approval) { $false } elseif (Test-PostureNotReturned $approval) { $approval } elseif ($adds -eq $true -or $updates -eq $true) { $true } elseif ($adds -is [bool] -and $updates -is [bool]) { $false } else { $script:PostureNotReturned })
                    stagesKnown = ($null -eq $approval -or (Test-PostureValuePresent $policy 'requestApprovalSettings.stages'))
                    stages = @(@(& $v $policy 'requestApprovalSettings.stages') | Where-Object { $_ })
                })
            [ordered]@{
                Id = $_.id; DisplayName = (& $given $_ 'displayName'); AccessPackageId = (& $given $_ 'accessPackage.id'); AccessPackageName = (& $given $_ 'accessPackage.displayName')
                AllowedTargetScope = (& $given $_ 'allowedTargetScope'); RequestsAllowed = $requests
                ExpirationType = (& $part 'expiration', 'expiration.type')
                ReviewEnabled = (& $part 'reviewSettings', 'reviewSettings.isEnabled')
                ReviewRecurrence = (& $part 'reviewSettings', 'reviewSettings.schedule', 'reviewSettings.schedule.recurrence', 'reviewSettings.schedule.recurrence.pattern', 'reviewSettings.schedule.recurrence.pattern.type')
                AddRequestsAllowed = $addRequests
                AddApprovalRequired = $(if ($null -eq $approval) { $false } elseif (Test-PostureNotReturned $approval) { $approval } elseif ($adds -is [bool]) { $adds } else { $script:PostureNotReturned })
                # Microsoft: the settings are only present for an automatic assignment policy, so not there is an answer.
                Automatic = ($null -ne (& $v $policy 'automaticRequestSettings'))
            }
        }
    } | Out-Null
    Invoke-PostureStep -Label 'Access package approvers' -Folder $Folder -DependsOn @{ 'Access package policies' = 'the access package policies were not read' } -Script {
        # Whether the people and groups each policy names as approvers are still there (GV-015, GV-016): the primary
        # approvers of every stage and their fallbacks, which Graph beta, where Maester reads, keeps in one list. Counts
        # are kept, never who. A manager or a sponsor is worked out per request and has nothing to look up. An approver
        # whose kind is not known, or that could not be read, is counted as not read. Directory.Read.All, v1.0.
        $typeOf = { param($o) ([string](& $v $o '@odata.type')) -replace '^#?microsoft\.graph\.', '' }
        $people = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase); $groups = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $approversOf = { param($Stage) @(@(& $v $Stage 'primaryApprovers') + @(& $v $Stage 'fallbackPrimaryApprovers') | Where-Object { $_ }) }
        # Graph v1.0 names the person userId and the group groupId; beta calls both id.
        $idOf = { param($o, [string] $Name) $x = [string](& $v $o $Name); $(if ($x) { $x } else { [string](& $v $o 'id') }) }
        foreach ($p in $packageApproval) {
            foreach ($stage in $p.stages) {
                foreach ($a in @(& $approversOf $stage)) {
                    switch (& $typeOf $a) {
                        'singleUser' { $id = & $idOf $a 'userId'; if ($id) { $null = $people.Add($id) } }
                        'groupMembers' { $id = & $idOf $a 'groupId'; if ($id) { $null = $groups.Add($id) } }
                    }
                }
            }
        }
        $groupIs = & $groupState @($groups) 'Access package approvers'
        $personIs = @{}
        $ids = @($people)
        if ($ids.Count -gt 0) {
            $answers = @(Invoke-PostureGraphBatch -Url @($ids | ForEach-Object { "users/$_`?`$select=id,accountEnabled" }) -ApiVersion 'v1.0' -Label 'Access package approvers')
            for ($i = 0; $i -lt $ids.Count; $i++) {
                $enabled = $(if ($answers[$i].status -gt 0 -and $answers[$i].status -lt 400) { & $v $answers[$i].body 'accountEnabled' })
                $personIs[$ids[$i]] = $(if ($answers[$i].status -eq 404) { 'gone' } elseif ($enabled -eq $true) { 'on' } elseif ($enabled -eq $false) { 'off' } else { 'unread' })
            }
        }
        $unread = @{ n = 0 }
        & $save @($packageApproval | ForEach-Object {
                $p = $_
                $c = @{ bare = 0; named = 0; noId = 0; gone = 0; off = 0; groupsGone = 0; groupsEmpty = 0; notRead = 0; refused = 0 }
                if (-not $p.stagesKnown) { $c.notRead++ }
                foreach ($stage in $p.stages) {
                    if (-not (Test-PostureValuePresent $stage 'primaryApprovers')) { $c.notRead++ }
                    elseif (@(@(& $v $stage 'primaryApprovers') | Where-Object { $_ }).Count -eq 0) { $c.bare++ }
                    foreach ($a in @(& $approversOf $stage)) {
                        switch (& $typeOf $a) {
                            'singleUser' {
                                $c.named++; $id = & $idOf $a 'userId'
                                if (-not $id) { $c.noId++ } else { switch ($personIs[$id]) { 'gone' { $c.gone++ } 'off' { $c.off++ } 'on' { } default { $c.notRead++; $c.refused++ } } }
                            }
                            'groupMembers' {
                                $c.named++; $id = & $idOf $a 'groupId'
                                if (-not $id) { $c.noId++ } else {
                                    $g = $groupIs[$id]
                                    if ($g.there -eq $false) { $c.groupsGone++ } elseif ($null -eq $g.there -or $null -eq $g.members) { $c.notRead++; $c.refused++ } elseif (-not $g.members) { $c.groupsEmpty++ }
                                }
                            }
                            '' { $c.notRead++ }
                        }
                    }
                }
                $unread.n += $c.refused
                [ordered]@{
                    PolicyId = $p.id; PolicyName = $p.name; AccessPackageName = $p.package; ApprovalRequired = $p.required; Stages = $(if ($p.stagesKnown) { @($p.stages).Count } else { $script:PostureNotReturned })
                    StagesWithoutApprover = $c.bare; PeopleAndGroups = $c.named; WithoutId = $c.noId; PeopleGone = $c.gone; PeopleOff = $c.off; GroupsGone = $c.groupsGone; GroupsEmpty = $c.groupsEmpty; NotRead = $c.notRead
                }
            }) 'gov-02-package-approvers' $true
        if ($unread.n -gt 0) { throw "$(Format-PostureCount $unread.n 'approver' 'approvers') named by the access package policies could not be read." }
    } | Out-Null
    Invoke-PostureStep -Label 'Access package resources' -Folder $Folder -DependsOn @{ 'Access packages' = 'the access packages were not read' } -Script {
        # What each catalog holds and what each access package hands out (GV-015, GV-017), and whether each group among
        # them is still there. EntitlementManagement.Read.All and Directory.Read.All, v1.0, twenty to a request. Graph
        # lists the SharePoint sites of a catalog only to a signed-in person, so a run by an application says they are
        # not in it.
        $context = Get-MgContext
        $packages = @(& $get 'identityGovernance/entitlementManagement/accessPackages?$select=id,displayName' | Where-Object { $_ })
        $catalogs = @(& $get 'identityGovernance/entitlementManagement/catalogs?$select=id,displayName' | Where-Object { $_ })
        $packageAnswers = @(Invoke-PostureGraphBatch -Url @($packages | ForEach-Object { "identityGovernance/entitlementManagement/accessPackages/$(& $v $_ 'id')?`$expand=catalog(`$select=id),resourceRoleScopes(`$expand=role,scope)" }) -ApiVersion 'v1.0' -Label 'Access package resources')
        $catalogAnswers = @(Invoke-PostureGraphBatch -Url @($catalogs | ForEach-Object { "identityGovernance/entitlementManagement/catalogs/$(& $v $_ 'id')/resources" }) -ApiVersion 'v1.0' -Label 'Access package resources')
        $ok = { param($a) $a.status -gt 0 -and $a.status -lt 400 }
        $resource = { param($o, [bool] $Named) $r = [ordered]@{}; if ($Named) { $r.DisplayName = & $given $o 'displayName' }; $r.OriginSystem = & $given $o 'originSystem'; $r.OriginId = & $given $o 'originId'; $r }
        $refused = [System.Collections.Generic.List[object]]::new()
        $packageRows = @(for ($i = 0; $i -lt $packages.Count; $i++) {
                $a = $packageAnswers[$i]
                # Deleted since the list was read.
                if ($a.status -eq 404) { continue }
                $read = (& $ok $a) -and (Test-PostureValuePresent $a.body 'resourceRoleScopes') -and -not ($a.body -is [System.Collections.IDictionary] -and $a.body.Contains('resourceRoleScopes@odata.nextLink'))
                if (-not $read) { $refused.Add($a) }
                $catalog = [string](& $v $a.body 'catalog.id'); if (-not $catalog) { $catalog = [string](& $v $a.body 'catalogId') }
                [ordered]@{
                    Id = (& $given $packages[$i] 'id'); Name = (& $given $packages[$i] 'displayName'); CatalogId = $(if ($catalog) { $catalog } else { $script:PostureNotReturned }); Read = [bool]$read
                    Resources = @($(if ($read) { @(& $v $a.body 'resourceRoleScopes') | Where-Object { $_ } | ForEach-Object { & $resource (& $v $_ 'scope') $false } }))
                }
            })
        $catalogRows = @(for ($i = 0; $i -lt $catalogs.Count; $i++) {
                $a = $catalogAnswers[$i]
                if ($a.status -eq 404) { continue }
                $read = (& $ok $a) -and (Test-PostureValuePresent $a.body 'value')
                if (-not $read) { $refused.Add($a) }
                [ordered]@{
                    Id = (& $given $catalogs[$i] 'id'); Name = (& $given $catalogs[$i] 'displayName'); Read = [bool]$read
                    Resources = @($(if ($read) { @(& $v $a.body 'value') | Where-Object { $_ } | ForEach-Object { & $resource $_ $true } }))
                }
            })
        $every = @(@($packageRows) + @($catalogRows) | ForEach-Object { $_.Resources } | Where-Object { [string](& $v $_ 'OriginSystem') -eq 'AadGroup' -and (& $v $_ 'OriginId') })
        $groupIs = & $groupState @($every | ForEach-Object { [string](& $v $_ 'OriginId') } | Sort-Object -Unique) 'Access package resources'
        $unread = 0
        foreach ($r in $every) { $there = $groupIs[[string](& $v $r 'OriginId')].there; if ($null -eq $there) { $unread++ }; $r.GroupExists = $there }
        & $saveOne ([ordered]@{ SharePointSitesListed = -not (Test-PostureAppOnlySignIn -AuthType ([string](& $v $context 'AuthType'))); Packages = $packageRows; Catalogs = $catalogRows }) 'gov-02-catalog-resources'
        if ($refused.Count -gt 0 -or $unread -gt 0) { throw "What $(Format-PostureCount $refused.Count 'access package or catalog holds' 'access packages or catalogs hold'), or whether a group in them exists ($unread), could not be read$(if ($refused.Count -gt 0) { ": $($refused[0].status) $($refused[0].error)" })." }
    } | Out-Null
    Invoke-PostureStep -Label 'Lifecycle workflows' -Folder $Folder -Script {
        # LifecycleWorkflows.Read.All (Entra ID Governance). A tenant without that licence answers Forbidden (Kainor, 2026-10-23);
        # GV-005 is gated on the licence, so the line in errors.txt says which of the two it is likely to be.
        try { $wf = & $get 'identityGovernance/lifecycleWorkflows/workflows?$select=id,displayName,category,isEnabled,isSchedulingEnabled,lastModifiedDateTime' }
        catch {
            if ($_.Exception.Message -match 'Forbidden') { throw "Forbidden: Entra ID Governance (Entra Suite) is not licensed in this tenant, or LifecycleWorkflows.Read.All was not consented. GV-005 needs that licence." }
            throw
        }
        & $save @($wf | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); Category = (& $given $_ 'category'); IsEnabled = (& $given $_ 'isEnabled'); IsSchedulingEnabled = (& $given $_ 'isSchedulingEnabled'); LastModifiedDateTime = (& $given $_ 'lastModifiedDateTime') } }) 'gov-03-lifecycle-workflows' $true
    } | Out-Null
    Invoke-PostureStep -Label 'PIM for Groups' -Folder $Folder -Script {
        # PrivilegedEligibilitySchedule.Read.AzureADGroup. The endpoint needs a groupId or principalId filter (confirmed 2026-10-15: unfiltered is BadRequest),
        # so it is read once per role-assignable group; those are the groups that carry admin roles (the service
        # limit is 500 per tenant (verify)). Every one is read; the summary says how many, so a short read is never
        # taken for all.
        # From the group list on disk. Without it the role-assignable groups are not known, and the step says so; it
        # never writes "none".
        $candidates = [System.Collections.Generic.List[object]]::new()
        $haveGroups = Read-PostureEvidenceRow -Folder $Folder -Name '07-groups' -OnRow { param($g) if ([string](& $v $g 'IsAssignableToRole') -eq 'True') { $candidates.Add(@{ Id = [string](& $v $g 'Id') }) } }
        if (-not $haveGroups) { throw 'The group list (07-groups) was not collected, so the role-assignable groups are not known.' }
        # Twenty groups to a request ($batch). A group whose read is refused counts as not read, and the step fails
        # after the others are written, so one group never costs the rest.
        $answers = @(Invoke-PostureGraphBatch -Url @($candidates | ForEach-Object { "identityGovernance/privilegedAccess/group/eligibilitySchedules?`$filter=groupId eq '$($_.Id)'&`$select=id,groupId,accessId,principalId,status,memberType" }) -ApiVersion 'v1.0' -Label 'PIM for Groups')
        $refused = @($answers | Where-Object { $_.status -ge 400 -or $_.status -eq 0 })
        $sched = @($answers | Where-Object { $_.status -gt 0 -and $_.status -lt 400 } | ForEach-Object { @(Get-PostureValue $_.body 'value') } | Where-Object { $_ })
        $rows = @($sched | ForEach-Object { [ordered]@{ Id = $_.id; GroupId = (& $given $_ 'groupId'); AccessId = (& $given $_ 'accessId'); PrincipalId = (& $given $_ 'principalId'); Status = (& $given $_ 'status'); MemberType = (& $given $_ 'memberType') } })
        & $save $rows 'gov-04-pim-groups' $true
        & $saveOne ([ordered]@{ EligibleAssignments = $rows.Count; Groups = @($rows | ForEach-Object { & $v $_ 'GroupId' } | Where-Object { $_ } | Sort-Object -Unique).Count; RoleAssignableGroups = $candidates.Count; GroupsRead = $candidates.Count - $refused.Count }) 'gov-04-pim-groups-summary'
        if ($refused.Count -gt 0) { throw "PIM for Groups could not be read for $($refused.Count) of $($candidates.Count) role-assignable groups: $($refused[0].status) $($refused[0].error)" }
    } | Out-Null
    Invoke-PostureStep -Label 'Administrative units' -Folder $Folder -Script {
        # AdministrativeUnit.Read.All
        $aus = & $get 'directory/administrativeUnits?$select=id,displayName,membershipType,isMemberManagementRestricted'
        & $save @($aus | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); MembershipType = (& $given $_ 'membershipType'); IsMemberManagementRestricted = (& $given $_ 'isMemberManagementRestricted') } }) 'gov-05-administrative-units' $true
    } | Out-Null

    # ---------- 12. Microsoft's own notices: service health and the Message Center ----------
    Invoke-PostureStep -Label 'Service health' -Folder $Folder -Script {
        # The incidents and advisories Microsoft has open for this tenant now. They are Microsoft's to fix, not a
        # finding; Run Health lists them, since an incident on the day of a run explains a read that failed.
        # ServiceHealth.Read.All.
        # Asked for the open ones; when Graph will not take the filter, every issue is read and the open ones kept.
        $issues = $(try { & $get 'admin/serviceAnnouncement/issues?$filter=isResolved eq false' } catch { if ((Get-PostureHttpStatus -ErrorRecord $_) -ne 400) { throw }; & $get 'admin/serviceAnnouncement/issues' })
        & $save @($issues | Where-Object { (& $v $_ 'isResolved') -ne $true } | ForEach-Object { [ordered]@{ Id = $_.id; Title = (& $given $_ 'title'); Service = (& $given $_ 'service'); Feature = (& $given $_ 'feature'); Classification = (& $given $_ 'classification'); Status = (& $given $_ 'status'); StartDateTime = (& $given $_ 'startDateTime'); LastModifiedDateTime = (& $given $_ 'lastModifiedDateTime') } }) '12-service-health' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Message Center' -Folder $Folder -Script {
        # The Message Center posts that carry a date to act by. Every post is read (a few hundred, a hundred to a
        # page) and counted; the ones with a date that is still ahead, or passed in the last 30 days, are kept.
        # ServiceMessage.Read.All.
        $seen = @{ posts = 0; major = 0 }
        $keepFrom = $AsOf.AddDays(-30)
        $due = [System.Collections.Generic.List[object]]::new()
        $null = Invoke-PostureGraphRequest -Uri 'admin/serviceAnnouncement/messages' -ApiVersion 'v1.0' -Label 'Message Center' -OnPage {
            param($page)
            foreach ($m in $page) {
                $seen.posts++
                if ((& $v $m 'isMajorChange') -eq $true) { $seen.major++ }
                $by = & $date (& $v $m 'actionRequiredByDateTime')
                if (-not $by -or $by -lt $keepFrom) { continue }
                $due.Add([ordered]@{ Id = $m['id']; Title = (& $given $m 'title'); Category = (& $given $m 'category'); Severity = (& $given $m 'severity'); IsMajorChange = (& $given $m 'isMajorChange'); ActionRequiredByDateTime = $by.ToString('o'); Services = (@(& $v $m 'services' | Where-Object { $_ }) -join ';'); LastModifiedDateTime = (& $given $m 'lastModifiedDateTime') })
            }
        }
        & $save @($due | Sort-Object { $_.ActionRequiredByDateTime }) '12-message-center' $true
        & $saveOne ([ordered]@{ Posts = $seen.posts; MajorChanges = $seen.major; WithActionDate = $due.Count }) '12-message-center-summary'
    } | Out-Null

    # ---------- 13. Defender for Identity (hybrid tenants) ----------
    # Its sensors sit on the domain controllers, so a tenant that does not sync from a domain is not asked: the
    # read would only say that there is no Defender for Identity here. SecurityIdentitiesHealth.Read.All.
    $syncs = $false
    foreach ($o in @((& $load '01-organization') | Where-Object { $_ })) { if ((& $v $o 'onPremisesSyncEnabled') -eq $true) { $syncs = $true } }
    if ($syncs) {
        Invoke-PostureStep -Label 'Defender for Identity health' -Folder $Folder -Script {
            $open = & $get "security/identities/healthIssues?`$filter=status eq 'open'"
            & $save @($open | Where-Object { [string](& $v $_ 'status') -eq 'open' } | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); HealthIssueType = (& $given $_ 'healthIssueType'); Severity = (& $given $_ 'severity'); Status = (& $given $_ 'status'); CreatedDateTime = (& $given $_ 'createdDateTime'); LastModifiedDateTime = (& $given $_ 'lastModifiedDateTime'); Domains = (@(& $v $_ 'domainNames' | Where-Object { $_ }) -join ';'); Sensors = (@(& $v $_ 'sensorDNSNames' | Where-Object { $_ }) -join ';') } }) '13-mdi-health-issues' $true
        } | Out-Null
        # SecurityIdentitiesSensors.Read.All, approved for the app on 2026-11-29: a tenant that approved it earlier refuses
        # this step until an administrator approves the app again. A server's name and state, no account: HY-036.
        Invoke-PostureStep -Label 'Defender for Identity sensors' -Folder $Folder -Script {
            $sensors = & $get 'security/identities/sensors'
            & $save @($sensors | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); DomainName = (& $given $_ 'domainName'); SensorType = (& $given $_ 'sensorType'); Version = (& $given $_ 'version'); DeploymentStatus = (& $given $_ 'deploymentStatus'); ServiceStatus = (& $given $_ 'serviceStatus'); HealthStatus = (& $given $_ 'healthStatus'); OpenHealthIssuesCount = (& $given $_ 'openHealthIssuesCount') } }) '13-mdi-sensors' $true
        } | Out-Null
    }

    return @{
        files  = $files.ToArray()
        errors = @(if (Test-Path -LiteralPath $errorsPath) { Get-Content -LiteralPath $errorsPath })
    }
}
