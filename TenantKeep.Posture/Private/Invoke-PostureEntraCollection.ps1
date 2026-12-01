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
    $asFlag = { param($x) [bool]$x }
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
        $domains = & $get 'domains?$select=id,isDefault,isInitial,isVerified,authenticationType,passwordValidityPeriodInDays,passwordNotificationWindowInDays'
        & $save @($domains | ForEach-Object { [ordered]@{ Id = $_.id; IsDefault = (& $given $_ 'isDefault'); IsInitial = (& $given $_ 'isInitial'); IsVerified = (& $given $_ 'isVerified'); AuthenticationType = (& $given $_ 'authenticationType'); PasswordValidityPeriodInDays = (& $given $_ 'passwordValidityPeriodInDays'); PasswordNotificationWindowInDays = (& $given $_ 'passwordNotificationWindowInDays') } }) '01-domains' $true
    } | Out-Null
    # The federated domains come from the domain list above. Without it the step would find none and write an
    # empty list, which says no domain is federated.
    Invoke-PostureStep -Label 'Federation settings' -Folder $Folder -DependsOn @{ 'Domains' = 'the domain list was not read' } -Script {
        # For each federated domain: when the token-signing certificate Entra trusts runs out, whether a next one is
        # staged, and how the last automatic renewal went. The day it lapses, everyone in the domain stops signing
        # in. Only the dates and the thumbprint are kept, never the certificate. A tenant with no federated domain
        # sends nothing and writes an empty list. Domain-InternalFederation.Read.All.
        $federated = @(& $load '01-domains' | Where-Object { $_ -and [string]$_.AuthenticationType -eq 'Federated' })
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
        $branding = @(& $load '01-company-branding' | Where-Object { $_ })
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
        $skus = & $get 'subscribedSkus'
        $flat = @($skus | ForEach-Object {
                [ordered]@{
                    # A table for people to open; the JSON beside it is the list as Graph sent it, so this is read
                    # with $v and a property Graph did not send is an empty cell.
                    SkuPartNumber = $_.skuPartNumber; SkuId = $_.skuId; CapabilityStatus = (& $v $_ 'capabilityStatus'); ConsumedUnits = (& $v $_ 'consumedUnits')
                    Enabled = (& $v $_ 'prepaidUnits.enabled'); Suspended = (& $v $_ 'prepaidUnits.suspended'); Warning = (& $v $_ 'prepaidUnits.warning')
                    ServicePlans = (@(& $v $_ 'servicePlans' | Where-Object { (& $v $_ 'provisioningStatus') -eq 'Success' } | ForEach-Object { $_.servicePlanName }) -join ';')
                }
            })
        $files.Add((Write-PostureEvidence -Folder $Folder -Name '01-subscribed-skus' -InputObject $skus -AsArray))
        $skuCsv = Join-Path $Folder '01-subscribed-skus.csv'
        @($flat | ForEach-Object { [pscustomobject]$_ }) | Export-Csv -Path "$skuCsv.part"
        [System.IO.File]::Move("$skuCsv.part", $skuCsv, $true)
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
        ('Cross-tenant access partners', 'policies/crossTenantAccessPolicy/partners', '02-cross-tenant-access-partners', $false)
    )
    foreach ($pol in $policySteps) {
        $label, $uri, $name, $single = $pol
        Invoke-PostureStep -Label $label -Folder $Folder -Script {
            if ($single) { & $saveOne (& $one $uri) $name } else { & $save (& $get $uri) $name }
        } | Out-Null
    }

    Invoke-PostureStep -Label 'System-preferred MFA' -Folder $Folder -Script {
        # Only the beta endpoint returns systemCredentialPreferences (Microsoft offering each person their strongest
        # registered method first). The whole policy, not $select: Graph answered 400 to the $select on Kainor, 2026-11-21.
        # The same answer carries Report suspicious activity (AU-010), which the v1.0 policy may leave out (verify).
        $p = & $one 'policies/authenticationMethodsPolicy' 'beta'
        & $saveOne ([ordered]@{
                State = (& $given $p 'systemCredentialPreferences.state')
                ReportSuspiciousActivityState = (& $given $p 'reportSuspiciousActivitySettings.state')
                ReportSuspiciousActivityTarget = (& $given $p 'reportSuspiciousActivitySettings.includeTarget.id')
            }) '02-auth-system-preferred'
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
    $gsaOwned = @(Get-PostureOwnedFeature -Sku @(& $load '01-subscribed-skus' | Where-Object { $_ }) | Where-Object { $_ -in 'internetAccess', 'privateAccess' })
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
    # (registration, users, sign-in tallies, the checks, the admins table) counts people.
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
                    $p = @(& $get "directoryObjects/$principalId")[0]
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
        if ($notRead.Count -gt 0) { throw "The members of $($notRead.Count) group(s) that hold a role could not be read, so the people who hold it through them are unknown: $firstError" }
        if ($eligibleNotRead.Count -gt 0) { throw "Who can join $($eligibleNotRead.Count) group(s) that hold a role through PIM for Groups could not be read: $firstError" }
    } | Out-Null

    # ---------- 4b. PIM role management policies (ID-006) ----------
    # The policies are named by the role definitions the step above wrote; without them every row would have no role.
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
                # are counted, not saved. A rule Graph did not return leaves both values empty.
                $notice = {
                    param([string] $Id)
                    $r = & $rule $Id
                    if ($null -eq $r) { return @{ admins = $null; others = $null } }
                    @{ admins = [bool]((& $v $r 'isDefaultRecipientsEnabled') -eq $true); others = @(& $v $r 'notificationRecipients' | Where-Object { $_ }).Count }
                }
                $nEligible = & $notice 'Notification_Admin_Admin_Eligibility'; $nActive = & $notice 'Notification_Admin_Admin_Assignment'; $nActivation = & $notice 'Notification_Admin_EndUser_Assignment'
                # A rule Graph did not return is written as no value, never as "not required".
                $isOn = { param($Rule, [string] $Name) if ($null -eq $Rule) { $null } else { $enabled -contains $Name } }
                $flag = { param($x) if ($null -eq $x) { $null } else { [bool]($x -eq $true) } }
                [ordered]@{
                    RoleDefinitionId = (& $given $_ 'roleDefinitionId'); Role = $roleName[[string](& $v $_ 'roleDefinitionId')]; PolicyId = (& $given $_ 'policyId')
                    MaxActivationHours = $hours; ActivationExpirationRequired = (& $flag (& $v $exp 'isExpirationRequired'))
                    ActivationMfaRequired = (& $isOn $en 'MultiFactorAuthentication'); ActivationJustificationRequired = (& $isOn $en 'Justification'); ActivationTicketRequired = (& $isOn $en 'Ticketing')
                    ApprovalRequired = (& $flag (& $v $ap 'setting.isApprovalRequired'))
                    EligibleAlertToAdmins = $nEligible.admins; EligibleAlertOtherRecipients = $nEligible.others
                    ActiveAlertToAdmins = $nActive.admins; ActiveAlertOtherRecipients = $nActive.others
                    ActivationAlertToAdmins = $nActivation.admins; ActivationAlertOtherRecipients = $nActivation.others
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
    $keepFiles = { param($kept) foreach ($f in @($kept.files)) { $files.Add((Join-Path $Folder "$([string]$f.name).json")) } }

    # ---------- 5. Authentication method registration ----------
    # One streaming pass: rows written as they come, the summary and the strongest-method counts tallied, admin rows kept.
    Invoke-PostureStep -Label 'Auth method registration' -Folder $Folder -KeepDone -KeepKey $adminKey -WhenKept $keepFiles -Script {
        $c = @{ members = 0; mfa = 0; passwordless = 0; sspr = 0; admins = 0; adminsNotPasswordless = 0; adminsNoMfa = 0; sms = 0; fido = 0; whfb = 0 }
        $strength = [ordered]@{ PhishingResistant = 0; Passwordless = 0; Authenticator = 0; PhoneOnly = 0; None = 0 }
        # What the report reads from this list, counted here so the report never loads it (Add-PostureRegistrationTally).
        $tally = @{ Users = 0; SsprEnabled = 0; Phishable = 0; PhishableAdmins = 0 }
        $adminRows = [System.Collections.Generic.List[object]]::new()
        $read = Invoke-PostureListRead -Folder $Folder -ListName '05-auth-registration' -ListUri 'reports/authenticationMethods/userRegistrationDetails?$top=999' -ListApi 'v1.0' -ListLabel 'Registration' -ListStream '05-auth-registration' -ListKey $adminKey -ListState @{ c = $c; strength = $strength; tally = $tally; adminRows = $adminRows } -ListOnPage {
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
                $upn = [string](& $v $row 'UserPrincipalName'); $isAdminFlag = [bool](& $v $row 'IsAdmin')
                if ($adminUpns.Contains($upn)) { $adminRows.Add($row) }
                if ((& $v $row 'UserType') -ne 'member') { continue }
                $c.members++
                $mfa = [bool](& $v $row 'IsMfaRegistered'); $passwordless = [bool](& $v $row 'IsPasswordlessCapable')
                if ($mfa) { $c.mfa++ }
                if ($passwordless) { $c.passwordless++ }
                if ((& $v $row 'IsSsprRegistered')) { $c.sspr++ }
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
                MfaRegisteredPct = [Math]::Round(100 * $c.mfa / $n, 1)
                PasswordlessCapablePct = [Math]::Round(100 * $c.passwordless / $n, 1)
                SsprRegisteredPct = [Math]::Round(100 * $c.sspr / $n, 1)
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
    $usersKey = "$adminKey, stale $StaleDays"
    $adminUsers = [System.Collections.Generic.List[object]]::new()
    # Break-glass candidates for ID-005: every role holder (a break-glass account holds Global Administrator) and any
    # account named like one. Small, so the check never needs the full user list.
    $breakGlass = [System.Collections.Generic.List[object]]::new()
    Invoke-PostureStep -Label 'Users' -Folder $Folder -KeepDone -KeepKey $usersKey -WhenKept $keepFiles -Script {
        $base = 'id,userPrincipalName,displayName,givenName,surname,mail,accountEnabled,userType,onPremisesSyncEnabled,onPremisesSecurityIdentifier,createdDateTime,assignedLicenses,department,jobTitle,companyName,usageLocation,creationType,externalUserState'
        $c = [ordered]@{ Total = 0; Members = 0; Guests = 0; Synced = 0; CloudOnlyMembers = 0; EntraManagedFromAd = 0; Disabled = 0; DisabledWithLicenses = 0; EnabledInactiveMembers = 0; EnabledNeverSignedIn = 0; InactiveGuests = 0; PendingGuestInvites = 0; WithSignIn = 0 }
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
                    # LicenseCount and the two sign-in dates are worked out, not read: a user without signInActivity
                    # has none on record, and the summary says whether the list was read with it at all.
                    $row = [ordered]@{
                        Id = (& $given $u 'id'); UserPrincipalName = (& $given $u 'userPrincipalName'); DisplayName = (& $given $u 'displayName'); GivenName = (& $given $u 'givenName'); Surname = (& $given $u 'surname'); Mail = (& $given $u 'mail'); AccountEnabled = (& $given $u 'accountEnabled'); UserType = (& $given $u 'userType')
                        OnPremisesSyncEnabled = (& $given $u 'onPremisesSyncEnabled' $asFlag); Source = (Get-PostureObjectSource -Object $u); CreatedDateTime = (& $given $u 'createdDateTime'); Department = (& $given $u 'department'); JobTitle = (& $given $u 'jobTitle')
                        CompanyName = (& $given $u 'companyName'); UsageLocation = (& $given $u 'usageLocation'); CreationType = (& $given $u 'creationType'); ExternalUserState = (& $given $u 'externalUserState')
                        LicenseCount = $licences; LastInteractiveSignIn = $last; LastNonInteractiveSignIn = $(if ($sia) { $sia['lastNonInteractiveSignInDateTime'] } else { $null })
                    }
                    Add-PostureEvidenceRow -Stream $stream -Row $row
                    # Read back through $v: what Graph did not return is not there, and counts as it did before.
                    $upn = [string](& $v $row 'UserPrincipalName'); $userType = & $v $row 'UserType'; $enabled = [bool](& $v $row 'AccountEnabled')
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
                    if ($userType -eq 'Guest') { $guestRow = [ordered]@{}; foreach ($k in 'Id', 'UserPrincipalName', 'DisplayName', 'AccountEnabled', 'CreatedDateTime', 'ExternalUserState', 'LastInteractiveSignIn') { $guestRow[$k] = $row[$k] }; Add-PostureEvidenceRow -Stream $guestStream -Row $guestRow }
                    $member = $userType -eq 'Member'; $guest = $userType -eq 'Guest'
                    $old = $(if ($last) { (& $date $last) -lt $cutoff } else { $false })
                    $c.Total++
                    if ($member) { $c.Members++ }
                    if ($guest) { $c.Guests++ }
                    if ((& $v $row 'OnPremisesSyncEnabled')) { $c.Synced++ } elseif ($member) { $c.CloudOnlyMembers++ }
                    if ($member -and $row.Source -eq 'EntraFromAD') { $c.EntraManagedFromAd++ }
                    if (-not $enabled) { $c.Disabled++; if ($licences -gt 0) { $c.DisabledWithLicenses++ } }
                    if ($enabled -and $member) { if (-not $last) { $c.EnabledNeverSignedIn++ } elseif ($old) { $c.EnabledInactiveMembers++ } }
                    if ($guest -and (-not $last -or $old)) { $c.InactiveGuests++ }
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
        $summary = [ordered]@{}
        foreach ($k in 'Total', 'Members', 'Guests', 'Synced', 'CloudOnlyMembers', 'Disabled', 'DisabledWithLicenses', 'EnabledInactiveMembers', 'EnabledNeverSignedIn', 'InactiveGuests', 'PendingGuestInvites') { $summary[$k] = $c[$k] }
        $summary.SignInActivityAvailable = $c.WithSignIn -gt 0
        $summary.StaleDays = $StaleDays
        & $saveOne $summary '06-users-summary'
        $planRows = [ordered]@{}; foreach ($k in @($planUse.Keys | Sort-Object)) { $planRows[$k] = $planUse[$k] }
        if ($null -ne $skus) { & $saveOne ([ordered]@{ LicensedEnabledUsers = $licensing.enabled; UsersByServicePlan = $planRows }) '06-users-license-plans' }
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
            if (-not (Test-PostureAppOnlySignIn -AuthType ([string]$context.AuthType))) { throw 'missing scope SharePointTenantSettings.Read.All: the tenant consented to the TenantKeep app before this permission was added; an admin consents again to add it.' }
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
        $null = & $streamed 'applications?$select=id,appId,displayName,signInAudience,createdDateTime,passwordCredentials,keyCredentials,publisherDomain&$top=999' '10-app-registrations' {
            $ends = @(@(& $v $_ 'passwordCredentials') + @(& $v $_ 'keyCredentials') | ForEach-Object { & $date (& $v $_ 'endDateTime') } | Where-Object { $_ })
            [ordered]@{
                Id = $_.id; AppId = $_.appId; DisplayName = (& $given $_ 'displayName'); SignInAudience = (& $given $_ 'signInAudience'); PublisherDomain = (& $given $_ 'publisherDomain'); CreatedDateTime = (& $given $_ 'createdDateTime')
                Secrets = @(& $v $_ 'passwordCredentials').Count; Certs = @(& $v $_ 'keyCredentials').Count
                EarliestExpiry = $(if ($ends.Count -gt 0) { ($ends | Sort-Object | Select-Object -First 1).ToString('o') } else { $null })
                ExpiredCredentials = @($ends | Where-Object { $_ -lt $AsOf }).Count
                # The longest any of its certificates is valid for, start to end, in days; 0 with none.
                LongestCertDays = [int](@(@(& $v $_ 'keyCredentials') | Where-Object { $_ } | ForEach-Object { $from = & $date (& $v $_ 'startDateTime'); $to = & $date (& $v $_ 'endDateTime'); if ($from -and $to) { [Math]::Ceiling(($to - $from).TotalDays) } }) + 0 | Measure-Object -Maximum).Maximum
            }
        }
    } | Out-Null
    Invoke-PostureStep -Label 'Service principals' -Folder $Folder -Script {
        $tenantId = [string](Get-MgContext).TenantId
        $null = & $streamed 'servicePrincipals?$select=id,appId,displayName,accountEnabled,servicePrincipalType,appOwnerOrganizationId,preferredSingleSignOnMode,signInAudience,tags,keyCredentials,passwordCredentials,createdDateTime,appRoleAssignmentRequired&$expand=owners($select=id)&$top=999' '10-service-principals' {
            $ends = @(@(& $v $_ 'passwordCredentials') + @(& $v $_ 'keyCredentials') | ForEach-Object { & $date (& $v $_ 'endDateTime') } | Where-Object { $_ })
            $saml = @(@(& $v $_ 'keyCredentials') | Where-Object { (& $v $_ 'usage') -eq 'Verify' } | ForEach-Object { & $date (& $v $_ 'endDateTime') } | Where-Object { $_ } | Sort-Object | Select-Object -First 1)
            # The token signing certificate of a SAML application is a set Entra makes on the service principal: a
            # key with usage Sign, the matching key with usage Verify and the password of the private key, all three
            # carrying the certificate's thumbprint as customKeyIdentifier (Graph's addTokenSigningCertificate; verify
            # on a tenant with SAML applications). Only a Sign key marks the set: a Verify key alone is how a
            # certificate an application signs in with is held, and is a credential of its own.
            $keys = @(@(& $v $_ 'keyCredentials') | Where-Object { $_ }); $passwords = @(@(& $v $_ 'passwordCredentials') | Where-Object { $_ })
            $signing = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            foreach ($k in $keys) { $id = [string](& $v $k 'customKeyIdentifier'); if ((& $v $k 'usage') -eq 'Sign' -and $id) { $null = $signing.Add($id) } }
            $isSigning = { param($c) $id = [string](& $v $c 'customKeyIdentifier'); [bool]($id -and $signing.Contains($id)) }
            $ownKeys = @($keys | Where-Object { (& $v $_ 'usage') -ne 'Sign' -and -not (& $isSigning $_) })
            $ownPasswords = @($passwords | Where-Object { -not (& $isSigning $_) })
            [ordered]@{
                Id = $_.id; AppId = $_.appId; DisplayName = (& $given $_ 'displayName'); AccountEnabled = (& $given $_ 'accountEnabled'); ServicePrincipalType = (& $given $_ 'servicePrincipalType')
                AppOwnerOrganizationId = (& $given $_ 'appOwnerOrganizationId'); PreferredSingleSignOnMode = (& $given $_ 'preferredSingleSignOnMode'); SignInAudience = (& $given $_ 'signInAudience')
                AppRoleAssignmentRequired = (& $given $_ 'appRoleAssignmentRequired'); CreatedDateTime = (& $given $_ 'createdDateTime')
                HomeTenantApp = ([string](& $v $_ 'appOwnerOrganizationId') -eq $tenantId); IsEnterpriseAppListed = (@(& $v $_ 'tags') -contains 'WindowsAzureActiveDirectoryIntegratedApp')
                SamlCertExpiry = $(if ($saml.Count -gt 0) { $saml[0].ToString('o') } else { $null }); HasExpiredCreds = (@($ends | Where-Object { $_ -lt $AsOf }).Count -gt 0)
                # Credentials added to the service principal itself: secrets and certificates other than the token
                # signing set of a SAML application, which belongs there and is counted apart (SigningCredentials).
                Secrets = $ownPasswords.Count; Certs = $ownKeys.Count; SigningCredentials = $keys.Count + $passwords.Count - $ownKeys.Count - $ownPasswords.Count
                OwnerCount = @(@(& $v $_ 'owners') | Where-Object { $_ }).Count   # owners expanded with ids only (Graph caps it at 20); an absent property is zero, not a one-element array of null
            }
        }
    } | Out-Null
    Invoke-PostureStep -Label 'Graph application permissions' -Folder $Folder -Script {
        $graphSp = @(& $get "servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,appRoles")[0]
        $roleMap = @{}; foreach ($r in @(& $v $graphSp 'appRoles')) { $roleMap[[string]$r.id] = [string]$r.value }
        $grants = & $get "servicePrincipals/$($graphSp.id)/appRoleAssignedTo?`$top=999"
        $flat = @($grants | ForEach-Object { [ordered]@{ PrincipalDisplayName = (& $given $_ 'principalDisplayName'); PrincipalId = (& $given $_ 'principalId'); PrincipalType = (& $given $_ 'principalType'); Permission = $roleMap[[string](& $v $_ 'appRoleId')]; CreatedDateTime = (& $given $_ 'createdDateTime') } } | Sort-Object { $_.Permission })
        & $save $flat '10-graph-app-permissions' $true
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
    Invoke-PostureStep -Label 'Risk detections' -Folder $Folder -Script {
        $since = $AsOf.AddDays(-$RiskDetectionDays).ToString('yyyy-MM-ddTHH:mm:ssZ')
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
    foreach ($o in @(& $load '01-organization' | Where-Object { $_ })) { if ((& $v $o 'onPremisesSyncEnabled') -eq $true) { $syncs = $true } }
    if ($syncs) {
        Invoke-PostureStep -Label 'Defender for Identity health' -Folder $Folder -Script {
            $open = & $get "security/identities/healthIssues?`$filter=status eq 'open'"
            & $save @($open | Where-Object { [string](& $v $_ 'status') -eq 'open' } | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); HealthIssueType = (& $given $_ 'healthIssueType'); Severity = (& $given $_ 'severity'); Status = (& $given $_ 'status'); CreatedDateTime = (& $given $_ 'createdDateTime'); LastModifiedDateTime = (& $given $_ 'lastModifiedDateTime'); Domains = (@(& $v $_ 'domainNames' | Where-Object { $_ }) -join ';'); Sensors = (@(& $v $_ 'sensorDNSNames' | Where-Object { $_ }) -join ';') } }) '13-mdi-health-issues' $true
        } | Out-Null
    }

    return @{
        files  = $files.ToArray()
        errors = @(if (Test-Path -LiteralPath $errorsPath) { Get-Content -LiteralPath $errorsPath })
    }
}
