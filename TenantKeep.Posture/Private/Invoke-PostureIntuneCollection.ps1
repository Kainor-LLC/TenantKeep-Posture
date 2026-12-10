# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Invoke-PostureIntuneCollection {
    <#
    .SYNOPSIS
        The A.1 section 9 collector plus the spec 4.4 additions: Intune managed devices and summaries, Autopilot,
        compliance policies, configuration profiles, settings catalog, apps, Apple certificates, enrollment
        restrictions, endpoint security policies by template family, the MDE connector, the cleanup rule, and
        BitLocker recovery key presence.
    .DESCRIPTION
        One step per file; a denied endpoint is a line in errors.txt. Scopes: DeviceManagementManagedDevices.Read.All,
        DeviceManagementConfiguration.Read.All, DeviceManagementServiceConfig.Read.All, DeviceManagementApps.Read.All,
        BitlockerKey.ReadBasic.All. Several endpoints are beta; each call pins its version. Items marked (verify) in
        the code are endpoints confirmed only against documentation until the first real run.
    .PARAMETER TenantId
        The tenant the collection signed in to. The MDM authority is read from that tenant's organization object;
        when it is empty the MDM authority step fails and says why, and DEV-039 has no answer.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [int] $StaleDays = 90,
        [datetime] $AsOf = [datetime]::UtcNow,
        # Asked of every caller; empty when the collection knows no tenant, and then that one step says so.
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $TenantId
    )

    $ErrorActionPreference = 'Stop'
    $files = [System.Collections.Generic.List[string]]::new()
    $save = { param($Data, [string] $Name, [bool] $Csv = $false) $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data -AsArray -Csv:$Csv)) }
    $saveOne = { param($Data, [string] $Name) $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data)) }
    $get = { param([string] $Uri, [string] $Api = 'v1.0') @(Invoke-PostureGraphRequest -Uri $Uri -ApiVersion $Api) }
    $one = { param([string] $Uri, [string] $Api = 'v1.0') Invoke-PostureGraphRequest -Uri $Uri -ApiVersion $Api -Single }
    # A list written a row at a time as its pages arrive, so none of it is held: -Row turns one Graph item ($_) into
    # the row to write. Returns how many rows were written.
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
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    # A row property from what Graph sent: left out of the JSON row when the object does not have it, null when it
    # has it with no value (Get-PostureReturnedValue); -Then turns a returned value into what the row holds. In a CSV
    # the column stays and the cell is empty, which the readers take for no value. Read a row back through $v.
    $given = { param($o, [string] $p, [scriptblock] $Then) Get-PostureReturnedValue -Object $o -Path $p -Then $Then }
    # The device flags (autopilotEnrolled, isEncrypted, isSupervised), the enrollment restriction flags
    # (platformBlocked, personalDeviceEnrollmentBlocked) and the Enrollment Status Page flags: Microsoft's pages give
    # each as a Boolean and say nothing of what a null means (verify), so a null is not known, never false. Strict: a
    # boolean, or the text true or false (ConvertTo-PostureBool), never the [bool] of it, which reads the text "false"
    # or any object as true.
    $asFlag = { param($x) ConvertTo-PostureBool $x }
    $group = { param($rows, [string[]] $keys) @(@($rows | ForEach-Object { [pscustomobject]$_ }) | Group-Object -Property $keys | ForEach-Object { [ordered]@{ Name = $_.Name; Count = $_.Count } } | Sort-Object { -$_.Count }) }
    $odataType = { param($o) ([string]$o['@odata.type']) -replace '^#microsoft\.graph\.', '' }
    # The same, for a row that must tell "Graph did not say" from a kind: an absent or empty @odata.type is not returned.
    $odataTypeGiven = { param($o) $t = & $odataType $o; if ([string]::IsNullOrEmpty($t)) { $script:PostureNotReturned } else { $t } }

    # Whom a policy reaches: the kind of an assignment target and whether a filter narrows it, never which group or
    # filter. A target that does not say its kind is unknown, and so is one that would reach somebody on an assignment
    # with no id, which $reaching does not count either. An exclusion is groupExcluded whichever way its kind is
    # written (with the leading # or without), as $reaching matches it, so Targets and Assignments read it alike.
    $targetKind = @{ allLicensedUsersAssignmentTarget = 'allUsers'; allDevicesAssignmentTarget = 'allDevices'; groupAssignmentTarget = 'group'; exclusionGroupAssignmentTarget = 'groupExcluded'; configurationManagerCollectionAssignmentTarget = 'configurationManagerCollection' }
    $targetOf = {
        param($Assignment)
        $target = & $v $Assignment 'target'
        $written = $(if ($null -ne $target) { [string](& $odataType $target) } else { '' })
        $kind = $(if ($targetKind.ContainsKey($written)) { $targetKind[$written] } elseif ($written -match '(^|\.)exclusion') { 'groupExcluded' })
        if ($kind -and $kind -ne 'groupExcluded' -and [string]::IsNullOrEmpty([string](& $v $Assignment 'id'))) { $kind = $null }
        $filter = [string](& $v $Assignment 'target.deviceAndAppManagementAssignmentFilterType')
        "$(if ($kind) { $kind } else { 'unknown' })$(if ($filter -and $filter -ne 'none') { '+filter' })"
    }
    # How many of a policy's assignments reach somebody. An assignment counts when it has an id and its target says a
    # kind that is not an exclusion. Maester 3.0.0's compliance and app protection helpers count one whose target says
    # a kind that is not an exclusion (Get-MtMacOSCompliancePolicy, Get-MtMobileCompliancePolicy,
    # Get-MtAppProtectionPolicy, which also counts a policy as assigned when Graph's isAssigned says so), and its
    # Gatekeeper helper (Get-MtMacOSGatekeeperEnforcement) first drops one with no id; its Windows helper,
    # Get-MtIntuneConfigurationPolicySetting, counts every assignment, exclusions too, which is laxer than this.
    # One whose target excludes a group (exclusionGroupAssignmentTarget, or any exclusion kind Graph adds, with or
    # without the leading #) reaches nobody, so a policy assigned only to excluded groups is assigned to nobody; a policy
    # with a group it includes and one it excludes still reaches the first. A kind not in $targetKind counts, as Maester
    # counts it, and so does a target a filter narrows: the filter is not read here. A Configuration Manager collection
    # counts too, as Maester counts it; Microsoft's Zero Trust test 41051 does not, so the settings catalog checks read
    # Targets for it (Get-PostureEndpointFact).
    # Three assignments are unknown here: one whose target does not say its kind and one with no target, which Maester's
    # helpers count for nobody, and one with no id that would otherwise count, which its Gatekeeper helper drops before
    # counting. Each says nothing of whom it reaches. Graph is not known to send any of them (verify). A policy with such
    # an assignment and none that counts gives $null, never 0, which would fail it on data that is missing.
    # This count is what the files write as Assignments, and what decides whose settings are saved as those of an
    # assigned policy; Targets keeps the exclusions and the collections for a later reader. A policy that came back
    # without its assignments gives $null too. Either way its row leaves Assignments out, so the facts that count
    # assigned policies have no answer, and its settings are saved with the assigned ones. The facts that read those
    # settings give no answer on such a policy's settings: the compliance policy and update ring settings look each
    # policy up in its list (Get-PostureAssignedPolicy), and the settings catalog checks judge each policy by itself.
    $reaching = {
        param($Policy)
        if (-not (Test-PostureValuePresent $Policy 'assignments')) { return $null }
        $counted = 0; $unsaid = 0
        foreach ($assignment in @(@(& $v $Policy 'assignments') | Where-Object { $_ })) {
            $target = & $v $assignment 'target'
            $kind = $(if ($null -ne $target) { [string](& $odataType $target) })
            if ([string]::IsNullOrEmpty($kind)) { $unsaid++ }
            elseif ($kind -match '(^|\.)exclusion') { continue }
            elseif ([string]::IsNullOrEmpty([string](& $v $assignment 'id'))) { $unsaid++ }
            else { $counted++ }
        }
        if ($counted -eq 0 -and $unsaid -gt 0) { return $null }
        $counted
    }
    # What a row writes as Assignments, from $reaching.
    $assignedCount = { param($Policy) $n = & $reaching $Policy; if ($null -eq $n) { $script:PostureNotReturned } else { $n } }
    # Whom a policy reaches, a kind per assignment (exclusions included, as groupExcluded), for the row's Targets.
    $targetsOf = { param($Policy) if (Test-PostureValuePresent $Policy 'assignments') { , @(@(& $v $Policy 'assignments') | Where-Object { $_ } | ForEach-Object { & $targetOf $_ } | Sort-Object -Unique) } else { $script:PostureNotReturned } }

    # ---------- 9. Intune managed devices (beta for joinType and autopilotEnrolled) ----------
    # The step returns the flattened list so the summaries and the return value share it.
    # Streamed: one pass writes the device rows and tallies the three summaries (the Group-Object shape: Name
    # "a, b, c" and Count, largest first), so a fleet of hundreds of thousands is never held in memory.
    $managed = @{ Count = 0 }
    # Carries on from a cursor when a read stopped part way, and is kept when it finished in this run and the run is
    # resumed; the device count the collector returns then comes from the record of what the step wrote.
    $keepFiles = { param($kept) foreach ($f in @($kept.files)) { $files.Add((Join-Path $Folder "$([string]$f.name).json")) } }
    Invoke-PostureStep -Label 'Intune managed devices' -Folder $Folder -KeepDone -WhenKept {
        param($kept)
        & $keepFiles $kept
        foreach ($f in @($kept.files)) { if ([string]$f.name -eq '09-intune-managed-devices') { $managed['Count'] = [int]$f.rows } }
    } -Script {
        $byOsAgentJoin = @{}; $byOsCompliance = @{}; $byWindowsBuild = @{}
        # Co-management: for each device Configuration Manager and Intune share, which workloads Intune has taken over.
        $workloadNames = @('compliancePolicy', 'deviceConfiguration', 'windowsUpdateForBusiness', 'endpointProtection', 'resourceAccess', 'modernApps', 'officeApps', 'inventory')
        $co = @{ devices = 0 }; foreach ($w in $workloadNames) { $co[$w] = 0 }
        $tally = { param([hashtable] $Map, [string] $Key) $Map[$Key] = 1 + $(if ($Map.ContainsKey($Key)) { $Map[$Key] } else { 0 }) }
        $read = Invoke-PostureListRead -Folder $Folder -ListName '09-intune-managed-devices' -ListUri 'deviceManagement/managedDevices?$select=id,deviceName,configurationManagerClientEnabledFeatures,userPrincipalName,operatingSystem,osVersion,skuFamily,complianceState,managementAgent,joinType,deviceEnrollmentType,managedDeviceOwnerType,autopilotEnrolled,isEncrypted,isSupervised,lastSyncDateTime,enrolledDateTime,manufacturer,model,serialNumber,azureADDeviceId&$top=999' -ListApi 'beta' -ListLabel 'Intune devices' -ListStream '09-intune-managed-devices' -ListState @{ byOsAgentJoin = $byOsAgentJoin; byOsCompliance = $byOsCompliance; byWindowsBuild = $byWindowsBuild; co = $co; managed = $managed } -ListOnPage {
            param($page, $info, $streams)
            $stream = $streams['09-intune-managed-devices']
            foreach ($d in $page) {
                $row = [ordered]@{
                    Id = (& $given $d 'id'); DeviceName = (& $given $d 'deviceName'); UserPrincipalName = (& $given $d 'userPrincipalName'); OperatingSystem = (& $given $d 'operatingSystem'); OSVersion = (& $given $d 'osVersion'); SkuFamily = (& $given $d 'skuFamily')
                    ComplianceState = (& $given $d 'complianceState'); ManagementAgent = (& $given $d 'managementAgent'); JoinType = (& $given $d 'joinType'); DeviceEnrollmentType = (& $given $d 'deviceEnrollmentType'); ManagedDeviceOwnerType = (& $given $d 'managedDeviceOwnerType')
                    AutopilotEnrolled = (& $given $d 'autopilotEnrolled' $asFlag); IsEncrypted = (& $given $d 'isEncrypted' $asFlag); IsSupervised = (& $given $d 'isSupervised' $asFlag); LastSyncDateTime = (& $given $d 'lastSyncDateTime'); EnrolledDateTime = (& $given $d 'enrolledDateTime')
                    Manufacturer = (& $given $d 'manufacturer'); Model = (& $given $d 'model'); SerialNumber = (& $given $d 'serialNumber'); AzureAdDeviceId = (& $given $d 'azureADDeviceId')
                    IntuneWorkloads = ''
                }
                $agent = [string](& $v $row 'ManagementAgent'); $os = [string](& $v $row 'OperatingSystem')
                if ($agent -like 'configurationManagerClientMdm*') {
                    $features = $d['configurationManagerClientEnabledFeatures']
                    $on = @($workloadNames | Where-Object { $features -and $features[$_] -eq $true })
                    $row.IntuneWorkloads = $on -join ';'
                    $co.devices++; foreach ($w in $on) { $co[$w]++ }
                }
                Add-PostureEvidenceRow -Stream $stream -Row $row
                $managed.Count++
                & $tally $byOsAgentJoin "$os, $agent, $(& $v $row 'JoinType')"
                & $tally $byOsCompliance "$os, $(& $v $row 'ComplianceState')"
                if ($os -eq 'Windows') { & $tally $byWindowsBuild ([string](& $v $row 'OSVersion')) }
            }
        }
        foreach ($f in $read.files) { $files.Add($f) }
        $rows = { param([hashtable] $Map) @($Map.Keys | ForEach-Object { [ordered]@{ Name = $_; Count = $Map[$_] } } | Sort-Object { - $_.Count }) }
        & $save (& $rows $byOsAgentJoin) '09-intune-summary-os-agent-join' $true
        & $save (& $rows $byOsCompliance) '09-intune-summary-compliance' $true
        & $save (& $rows $byWindowsBuild) '09-intune-summary-windows-builds' $true
        & $saveOne ([ordered]@{ CoManagedDevices = $co.devices; Workloads = @($workloadNames | ForEach-Object { [ordered]@{ Name = $_; OnIntune = $co[$_] } }) }) '09-intune-comanagement'
    } | Out-Null

    Invoke-PostureStep -Label 'Group Policy analytics' -Folder $Folder -Script {
        # GPOs an admin imported into Intune Group Policy analytics, with how many of their settings MDM supports:
        # the view of Group Policy from the Intune side, without reading Active Directory. Counts only.
        $rows = & $get 'deviceManagement/groupPolicyMigrationReports' 'beta'
        & $save @($rows | ForEach-Object { [ordered]@{ DisplayName = (& $given $_ 'displayName'); MigrationReadiness = (& $given $_ 'migrationReadiness'); TotalSettings = (& $given $_ 'totalSettingsCount'); SupportedSettings = (& $given $_ 'supportedSettingsCount'); SupportedPercent = (& $given $_ 'supportedSettingsPercent'); TargetedInActiveDirectory = (& $given $_ 'targetedInActiveDirectory'); LastModifiedDateTime = (& $given $_ 'lastModifiedDateTime') } }) '09-intune-gpo-analytics' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Intune tenant settings' -Folder $Folder -Script {
        # Compliance defaults: whether a device with no compliance policy counts as compliant (secureByDefault).
        # settings (deviceManagementSettings) is a property of the deviceManagement object in Graph's v1.0 schema
        # ($metadata, read 2026-11-29), and "Get deviceManagement" takes DeviceManagementConfiguration.Read.All or
        # DeviceManagementServiceConfig.Read.All. The object is read whole: asked with $select=settings, a live tenant
        # sent no settings at all (2026-11-29), which left DEV-017 with no answer. That the whole object carries
        # settings on a live tenant is (verify). When it does not, the file says nothing and DEV-017 stays unknown.
        $dm = Invoke-PostureGraphRequest -Uri 'deviceManagement' -ApiVersion 'v1.0' -Single
        & $saveOne ([ordered]@{ SecureByDefault = (& $given $dm 'settings.secureByDefault'); ComplianceCheckinThresholdDays = (& $given $dm 'settings.deviceComplianceCheckinThresholdDays'); IsScheduledActionEnabled = (& $given $dm 'settings.isScheduledActionEnabled') }) '09-intune-settings'
    } | Out-Null
    Invoke-PostureStep -Label 'Autopilot profiles' -Folder $Folder -Script {
        # How new devices are set up: the naming template and the join type, for the experience checks.
        $rows = & $get 'deviceManagement/windowsAutopilotDeploymentProfiles?$expand=assignments' 'beta'
        & $save @($rows | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); Type = (& $odataType $_); DeviceNameTemplate = (& $given $_ 'deviceNameTemplate'); Language = (& $given $_ 'language'); Assignments = (& $assignedCount $_); Targets = (& $targetsOf $_) } }) '09-autopilot-profiles' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Autopilot devices' -Folder $Folder -Script {
        $null = & $streamed 'deviceManagement/windowsAutopilotDeviceIdentities?$top=999' '09-autopilot-devices' { [ordered]@{ SerialNumber = (& $given $_ 'serialNumber'); Manufacturer = (& $given $_ 'manufacturer'); Model = (& $given $_ 'model'); GroupTag = (& $given $_ 'groupTag'); EnrollmentState = (& $given $_ 'enrollmentState'); LastContactedDateTime = (& $given $_ 'lastContactedDateTime'); DeploymentProfileAssignmentStatus = (& $given $_ 'deploymentProfileAssignmentStatus'); ManagedDeviceId = (& $given $_ 'managedDeviceId'); AzureActiveDirectoryDeviceId = (& $given $_ 'azureActiveDirectoryDeviceId') } }
    } | Out-Null

    # The compliance policies and the template profiles are read on beta (since 0.4.1; v1.0 before). Microsoft
    # documents several kinds in these lists on beta only: androidDeviceOwnerCompliancePolicy, iosWiFiConfiguration
    # and iosEnterpriseWiFiConfiguration, macOSWiFiConfiguration, androidDeviceOwnerEnterpriseWiFiConfiguration and
    # macOSSoftwareUpdateConfiguration (learn.microsoft.com, read 2026-11-29: their v1.0 pages fall back to beta).
    # Whether a v1.0 read leaves them out or returns them is (verify). The rows keep the v1.0 projection: beta adds
    # properties (roleScopeTagIds, the applicability rules) that the scalar rows below already leave out, and renames
    # none the facts read. Each list has a summary saying which version read it, so a fact can tell a list read on
    # beta, where finding none of these kinds is an answer, from one read on v1.0, where it is not.
    $onBeta = { param([object[]] $Rows, [string] $Name) & $saveOne ([ordered]@{ ApiVersion = 'beta'; Rows = @($Rows | Where-Object { $_ }).Count }) $Name }
    $compliance = @(Invoke-PostureStep -Label 'Intune compliance policies' -Folder $Folder -Script {
            $rows = & $get 'deviceManagement/deviceCompliancePolicies?$expand=assignments' 'beta'
            & $save @($rows | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); Type = (& $odataType $_); CreatedDateTime = (& $given $_ 'createdDateTime'); LastModifiedDateTime = (& $given $_ 'lastModifiedDateTime'); Version = (& $given $_ 'version'); Assignments = (& $assignedCount $_); Targets = (& $targetsOf $_); DeviceThreatProtectionEnabled = (& $given $_ 'deviceThreatProtectionEnabled'); DeviceThreatProtectionRequiredSecurityLevel = (& $given $_ 'deviceThreatProtectionRequiredSecurityLevel'); AdvancedThreatProtectionRequiredSecurityLevel = (& $given $_ 'advancedThreatProtectionRequiredSecurityLevel') } }) '09-intune-compliance-policies' $true
            & $onBeta $rows '09-intune-compliance-policies-summary'
            $rows
        })

    $templates = @(Invoke-PostureStep -Label 'Intune config profiles (templates)' -Folder $Folder -Script {
            $rows = & $get 'deviceManagement/deviceConfigurations?$expand=assignments' 'beta'
            & $save @($rows | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); Type = (& $odataType $_); CreatedDateTime = (& $given $_ 'createdDateTime'); LastModifiedDateTime = (& $given $_ 'lastModifiedDateTime'); Assignments = (& $assignedCount $_); Targets = (& $targetsOf $_) } }) '09-intune-config-profiles-templates' $true
            & $onBeta $rows '09-intune-config-profiles-templates-summary'
            $rows
        })

    $catalog = @(Invoke-PostureStep -Label 'Intune settings catalog and endpoint security policies' -Folder $Folder -Script {
            # Settings catalog policies carry templateReference.templateFamily: endpointSecurityAntivirus, endpointSecurityDiskEncryption,
            # endpointSecurityFirewall, endpointSecurityEndpointDetectionAndResponse, endpointSecurityAttackSurfaceReductionRules, endpointSecurityAccountProtection (LAPS), none. (beta)
            # platforms is a list of flags whose newer members (androidEnterprise, aosp, visionOS, tvOS) Graph sends as
            # unknownFutureValue unless this header asks for them, and the endpoint checks read a platform they do not
            # know as no answer. Whether Graph honours it on this endpoint has not been seen on a live tenant (verify).
            # The settings reads below ($batch) carry no platforms: each row takes its policy's from this list.
            $rows = @(Invoke-PostureGraphRequest -Uri 'deviceManagement/configurationPolicies?$expand=assignments&$top=999' -ApiVersion 'beta' -Headers @{ Prefer = 'include-unknown-enum-members' })
            # Targets is whom the policy reaches, for EP-048 and EP-049: one assigned to an excluded group alone reaches nobody.
            & $save @($rows | ForEach-Object { [ordered]@{ Id = $_.id; Name = (& $given $_ 'name'); Platforms = (& $given $_ 'platforms'); Technologies = (& $given $_ 'technologies'); TemplateFamily = (& $given $_ 'templateReference.templateFamily'); TemplateDisplayName = (& $given $_ 'templateReference.templateDisplayName'); SettingCount = (& $given $_ 'settingCount'); CreatedDateTime = (& $given $_ 'createdDateTime'); LastModifiedDateTime = (& $given $_ 'lastModifiedDateTime'); Assignments = (& $assignedCount $_); Targets = (& $targetsOf $_) } }) '09-intune-config-profiles-settings-catalog' $true
            $rows
        })

    Invoke-PostureStep -Label 'Intune apps' -Folder $Folder -Script {
        # Only the properties that are written: an app's full record carries its icon and its detection rules.
        $null = & $streamed 'deviceAppManagement/mobileApps?$select=id,displayName,publisher,isFeatured,createdDateTime,lastModifiedDateTime&$top=999' '09-intune-apps' { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); Publisher = (& $given $_ 'publisher'); Type = (& $odataType $_); IsFeatured = (& $given $_ 'isFeatured'); CreatedDateTime = (& $given $_ 'createdDateTime'); LastModifiedDateTime = (& $given $_ 'lastModifiedDateTime') } }
    } | Out-Null

    Invoke-PostureStep -Label 'Apple push certificate' -Folder $Folder -Script {
        # NotFound means no APNs certificate has been uploaded: a fact, not a failure.
        $c = $null
        try { $c = & $one 'deviceManagement/applePushNotificationCertificate' }
        catch { if ($_.Exception.Message -match 'NotFound|404') { $c = @{} } else { throw } }
        & $saveOne ([ordered]@{ AppleIdentifier = (& $given $c 'appleIdentifier'); ExpirationDateTime = (& $given $c 'expirationDateTime'); LastModifiedDateTime = (& $given $c 'lastModifiedDateTime'); TopicIdentifier = (& $given $c 'topicIdentifier'); Present = [bool](& $v $c 'expirationDateTime') }) '09-apple-push-cert'
    } | Out-Null
    Invoke-PostureStep -Label 'Apple VPP tokens' -Folder $Folder -Script {
        # DaysSinceLastSync is worked out now, against the time of this read, as for the certificate connectors.
        $rows = & $get 'deviceAppManagement/vppTokens'
        & $save @($rows | ForEach-Object { $synced = ConvertTo-PostureUtcDateTime (& $v $_ 'lastSyncDateTime'); [ordered]@{ OrganizationName = (& $given $_ 'organizationName'); AppleId = (& $given $_ 'appleId'); VppTokenAccountType = (& $given $_ 'vppTokenAccountType'); State = (& $given $_ 'state'); ExpirationDateTime = (& $given $_ 'expirationDateTime'); LastSyncDateTime = (& $given $_ 'lastSyncDateTime'); DaysSinceLastSync = $(if ($synced) { [int][Math]::Max(0, [Math]::Floor(($AsOf - $synced).TotalDays)) } else { $null }); LastSyncStatus = (& $given $_ 'lastSyncStatus'); AutomaticallyUpdateApps = (& $given $_ 'automaticallyUpdateApps') } }) '09-apple-vpp-tokens' $true
    } | Out-Null
    $adeTokens = @(Invoke-PostureStep -Label 'Apple ADE tokens' -Folder $Folder -Script {
            # Automated Device Enrollment (the old DEP) tokens: each lasts a year, and new Apple devices stop enrolling
            # the day one lapses. Beta only. A tenant with none answers an empty list. The tokens go on to the next step.
            $rows = & $get 'deviceManagement/depOnboardingSettings' 'beta'
            & $save @($rows | ForEach-Object { [ordered]@{ TokenName = (& $given $_ 'tokenName'); AppleIdentifier = (& $given $_ 'appleIdentifier'); TokenType = (& $given $_ 'tokenType'); TokenExpirationDateTime = (& $given $_ 'tokenExpirationDateTime'); LastSuccessfulSyncDateTime = (& $given $_ 'lastSuccessfulSyncDateTime'); LastSyncErrorCode = (& $given $_ 'lastSyncErrorCode') } }) '09-apple-ade-tokens' $true
            $rows
        })
    $adeAdminProfiles = @(Invoke-PostureStep -Label 'Apple ADE profiles' -Folder $Folder -DependsOn @{ 'Apple ADE tokens' = 'the Automated Device Enrollment tokens were not read' } -Script {
            # Each token's enrollment profiles (beta only), for macOS LAPS (DEV-040): whether a Mac profile provisions a
            # local administrator, and whether Intune rotates its password. A Mac profile carries the administrator's
            # name and password (adminAccountUserName, adminAccountPassword); only flags are written, never either value,
            # nor the primary account's name. A tenant with no token writes an empty list. Not yet seen from a live tenant
            # (verify). A profile whose @odata.type Graph did not send has no Type in its row, never an empty one.
            # The profiles that create an administrator go on to the next step.
            $flat = [System.Collections.Generic.List[object]]::new(); $withAdmin = [System.Collections.Generic.List[object]]::new()
            foreach ($token in @($adeTokens | Where-Object { $_ -and (& $v $_ 'id') })) {
                foreach ($p in @(& $get "deviceManagement/depOnboardingSettings/$(& $v $token 'id')/enrollmentProfiles" 'beta' | Where-Object { $_ })) {
                    $flat.Add([ordered]@{
                            TokenName = (& $given $token 'tokenName'); Id = (& $given $p 'id'); DisplayName = (& $given $p 'displayName'); Type = (& $odataTypeGiven $p); IsDefault = (& $given $p 'isDefault')
                            HasAdminAccount = (& $given $p 'adminAccountUserName' { param($x) -not [string]::IsNullOrWhiteSpace([string]$x) })
                            HasPasswordRotation = (& $given $p 'depProfileAdminAccountPasswordRotationSetting' { param($x) $null -ne $x })
                            AutoRotationPeriodInDays = (& $given $p 'depProfileAdminAccountPasswordRotationSetting.autoRotationPeriodInDays')
                            RotateOnRetrieval = (& $given $p 'depProfileAdminAccountPasswordRotationSetting.depProfileDelayAutoRotationSetting.onRetrievalAutoRotatePasswordEnabled')
                        })
                    if (-not [string]::IsNullOrWhiteSpace([string](& $v $p 'adminAccountUserName')) -and (& $v $p 'id')) { $withAdmin.Add(@{ tokenId = [string](& $v $token 'id'); tokenName = (& $given $token 'tokenName'); id = [string](& $v $p 'id'); displayName = (& $given $p 'displayName') }) }
                }
            }
            & $save @($flat) '09-apple-ade-profiles' $true
            $withAdmin.ToArray()
        })
    Invoke-PostureStep -Label 'Apple ADE profile devices' -Folder $Folder -DependsOn @{ 'Apple ADE profiles' = 'the Automated Device Enrollment profiles were not read' } -Script {
        # Whether any device is assigned to each profile that creates a local administrator (beta only), for DEV-040: one
        # device is asked for and only whether there is one is written, never its serial number. The query is the one
        # Microsoft's Zero Trust Assessment 24561 makes: a profile's own id is the part after the token's id and the
        # underscore. Not yet seen from a live tenant (verify).
        $flat = [System.Collections.Generic.List[object]]::new()
        foreach ($p in @($adeAdminProfiles | Where-Object { $_ })) {
            $answer = & $one "deviceManagement/depOnboardingSettings/$($p.tokenId)/importedAppleDeviceIdentities?`$top=1&`$filter=discoverySource eq 'deviceEnrollmentProgram' and requestedEnrollmentProfileId eq '$(@($p.id -split '_')[-1])'" 'beta'
            $flat.Add([ordered]@{ TokenName = $p.tokenName; ProfileId = $p.id; DisplayName = $p.displayName; HasDevices = (& $given $answer 'value' { param($x) @($x | Where-Object { $_ }).Count -gt 0 }) })
        }
        & $save @($flat) '09-apple-ade-profile-devices' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Certificate connectors' -Folder $Folder -Script {
        # The on-premises connectors that issue certificates to devices (SCEP through NDES, PKCS). One that has stopped
        # answering means no new Wi-Fi, VPN or email certificates. Beta only; state is none, active or inactive.
        # DaysSinceLastConnection is worked out now, against the time of this read: a report built from this
        # evidence a week later must not find every connector a week more silent.
        $rows = & $get 'deviceManagement/ndesConnectors' 'beta'
        & $save @($rows | ForEach-Object {
                $heard = ConvertTo-PostureUtcDateTime (& $v $_ 'lastConnectionDateTime')
                [ordered]@{ DisplayName = (& $given $_ 'displayName'); MachineName = (& $given $_ 'machineName'); State = (& $given $_ 'state'); LastConnectionDateTime = (& $given $_ 'lastConnectionDateTime'); DaysSinceLastConnection = $(if ($heard) { [int][Math]::Max(0, [Math]::Floor(($AsOf - $heard).TotalDays)) } else { $null }); EnrolledDateTime = (& $given $_ 'enrolledDateTime'); ConnectorVersion = (& $given $_ 'connectorVersion') }
            }) '09-certificate-connectors' $true
    } | Out-Null

    Invoke-PostureStep -Label 'Android Enterprise' -Folder $Folder -Script {
        # The managed Google Play binding (beta only): bound and validated, and whether its last app sync worked.
        # DaysSinceLastAppSync is worked out now, against the time of this read, as for the certificate connectors.
        # The object also carries the enrolment tokens and QR codes (companyCodes) and the owner's account, which are
        # never written. Intune answering 404 is a tenant with no managed Google Play account (verify): a fact. An
        # answer with an empty body is recorded the same way, as NotFound.
        $a = $null
        try { $a = & $one 'deviceManagement/androidManagedStoreAccountEnterpriseSettings' 'beta' }
        catch { if ((Get-PostureHttpStatus -ErrorRecord $_) -eq 404) { $a = $null } else { throw } }
        if ($null -eq $a) { & $saveOne ([ordered]@{ NotFound = $true }) '09-android-enterprise' }
        else {
            $synced = ConvertTo-PostureUtcDateTime (& $v $a 'lastAppSyncDateTime')
            & $saveOne ([ordered]@{
                    NotFound = $false; BindStatus = (& $given $a 'bindStatus'); LastAppSyncStatus = (& $given $a 'lastAppSyncStatus'); LastAppSyncDateTime = (& $given $a 'lastAppSyncDateTime')
                    DaysSinceLastAppSync = $(if ($synced) { [int][Math]::Max(0, [Math]::Floor(($AsOf - $synced).TotalDays)) } else { $null })
                    ManagedGooglePlayEnterpriseType = (& $given $a 'managedGooglePlayEnterpriseType'); LastModifiedDateTime = (& $given $a 'lastModifiedDateTime')
                }) '09-android-enterprise'
        }
    } | Out-Null
    Invoke-PostureStep -Label 'Intune branding' -Folder $Folder -Script {
        # The Company Portal branding profiles (beta only), for UX-025: which is the default, and whether it has the
        # organisation name, the privacy statement link, and the support phone number and email address. Flags only: no
        # logos, no contact details. Not yet seen from a live tenant (verify).
        $rows = & $get 'deviceManagement/intuneBrandingProfiles' 'beta'
        & $save @($rows | Where-Object { $_ } | ForEach-Object { [ordered]@{ Id = (& $given $_ 'id'); ProfileName = (& $given $_ 'profileName'); IsDefault = (& $given $_ 'isDefaultProfile'); HasDisplayName = (& $given $_ 'displayName' { param($x) -not [string]::IsNullOrEmpty([string]$x) }); HasPrivacyUrl = (& $given $_ 'privacyUrl' { param($x) -not [string]::IsNullOrEmpty([string]$x) }); HasSupportPhone = (& $given $_ 'contactITPhoneNumber' { param($x) -not [string]::IsNullOrEmpty([string]$x) }); HasSupportEmail = (& $given $_ 'contactITEmailAddress' { param($x) -not [string]::IsNullOrEmpty([string]$x) }) } }) '09-intune-branding' $true
    } | Out-Null
    Invoke-PostureStep -Label 'MDM authority' -Folder $Folder -Script {
        # The tenant's mobile device management authority (intune, office365, sccm or unknown), for DEV-039. Intune
        # documents it on the organization on v1.0; Entra's own page for the organization does not list it, so it is a
        # read of its own, and an answer without it cannot fail the organisation read the Entra collector makes.
        # Whether v1.0 returns it on a live tenant is (verify): Maester reads it on beta. It is read under the tenant id
        # the collection signed in to, in one request; with none, the organisation is not guessed.
        if ([string]::IsNullOrWhiteSpace($TenantId)) { throw 'Not read: the collection was given no tenant id, so the MDM authority was not read and DEV-039 has no answer.' }
        $o = & $one "organization/$([uri]::EscapeDataString($TenantId))?`$select=mobileDeviceManagementAuthority"
        & $saveOne ([ordered]@{ MobileDeviceManagementAuthority = (& $given $o 'mobileDeviceManagementAuthority') }) '09-intune-mdm-authority'
    } | Out-Null

    # ---------- 4.4 additions ----------
    $enrollment = @(Invoke-PostureStep -Label 'Enrollment restrictions' -Folder $Folder -Script {
            # deviceEnrollmentPlatformRestrictionsConfiguration carries a restriction for each platform. The newer
            # deviceEnrollmentPlatformRestrictionConfiguration is for one platform, named by platformType (allPlatforms,
            # ios, windows, windowsPhone, android, androidForWork, mac, linux; learn.microsoft.com, beta, ms.date
            # 2024-08-01, read 2026-11-30), so its restriction is written for that platform alone.
            # Whom each restriction reaches ($targetOf), for DEV-009 and DEV-016.
            $onePlatform = @{ windows = 'windows'; mac = 'macOS'; ios = 'ios'; android = 'android'; androidForWork = 'androidForWork' }
            $rows = & $get 'deviceManagement/deviceEnrollmentConfigurations?$expand=assignments' 'beta'
            $flat = @($rows | ForEach-Object {
                    $type = & $odataType $_
                    $entry = [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); Type = $type; Priority = (& $given $_ 'priority'); Assignments = (& $assignedCount $_) }
                    if ($type -like 'deviceEnrollmentPlatformRestriction*') {
                        $entry.ConfigurationType = (& $given $_ 'deviceEnrollmentConfigurationType')
                        if (Test-PostureValuePresent $_ 'assignments') { $entry.Targets = @(@(& $v $_ 'assignments') | Where-Object { $_ } | ForEach-Object { & $targetOf $_ } | Sort-Object -Unique) }
                    }
                    $single = [string](& $v $_ 'platformType')
                    foreach ($plat in 'windows', 'macOS', 'ios', 'android', 'androidForWork') {
                        $r = & $v $_ "${plat}Restriction"
                        if ($null -eq $r -and $type -eq 'deviceEnrollmentPlatformRestrictionConfiguration' -and ($single -eq 'allPlatforms' -or $onePlatform[$single] -eq $plat)) { $r = & $v $_ 'platformRestriction' }
                        if ($null -ne $r) { $entry["$plat`PlatformBlocked"] = (& $given $r 'platformBlocked' $asFlag); $entry["$plat`PersonalBlocked"] = (& $given $r 'personalDeviceEnrollmentBlocked' $asFlag) }
                    }
                    if ($type -eq 'deviceEnrollmentPlatformRestrictionConfiguration') { $entry.PlatformType = (& $given $_ 'platformType') }
                    # The Enrollment Status Page and Windows settings restore, for the experience checks (restore state verify).
                    if ($type -eq 'windows10EnrollmentCompletionPageConfiguration') { $entry.ShowInstallationProgress = (& $given $_ 'showInstallationProgress' $asFlag); $entry.AllowDeviceUseOnInstallFailure = (& $given $_ 'allowDeviceUseOnInstallFailure' $asFlag) }
                    if ($type -in 'windowsRestoreDeviceEnrollmentConfiguration', 'deviceEnrollmentWindowsHelloForBusinessConfiguration') { $entry.State = (& $given $_ 'state') }
                    $entry
                })
            & $save $flat '09-intune-enrollment-restrictions' $true
            $rows
        })

    # ---------- 4.11 policy state ----------
    # Settings catalog values, one row per setting instance, recursed through choice children and group collections.
    # Definition ids are self-describing (device_vendor_msft_bitlocker_requiredeviceencryption, value ..._1), so the
    # endpoint facts match on them without the settings definition catalog.
    $flattenSetting = {
        param($Instance, [string] $Prefix, $Policy, $Out)
        $defId = [string](& $v $Instance 'settingDefinitionId')
        # A secret setting (deviceManagementConfigurationSecretSettingValue, with a valueState of notEncrypted, the
        # plaintext, or encryptedValueToken, a token) is written with no value and Secret true: neither the secret nor
        # its token is ever saved. Every other row says Secret false. No check reads a secret setting's value.
        $add = { param($Value, [bool] $Secret = $false) $Out.Add([ordered]@{ PolicyId = $Policy.Id; PolicyName = $Policy.Name; TemplateFamily = $Policy.TemplateFamily; TemplateDisplayName = $Policy.TemplateDisplayName; Platforms = $Policy.Platforms; SettingDefinitionId = $defId; Value = $(if ($Secret) { $null } else { $Value }); Secret = $Secret }) }
        $secretValue = { param($x) $null -ne $x -and (([string](& $v $x '@odata.type')) -match 'SecretSettingValue$' -or ($x -is [System.Collections.IDictionary] -and $x.Contains('valueState'))) }
        $choice = & $v $Instance 'choiceSettingValue'
        if ($null -ne $choice) {
            & $add ([string](& $v $choice 'value'))
            foreach ($child in @(& $v $choice 'children')) { & $flattenSetting $child $defId $Policy $Out }
            return
        }
        $simple = & $v $Instance 'simpleSettingValue'
        if ($null -ne $simple) { if (& $secretValue $simple) { & $add $null $true } else { & $add (& $v $simple 'value') }; return }
        $simpleList = & $v $Instance 'simpleSettingCollectionValue'
        if ($null -ne $simpleList) { if (@(@($simpleList) | Where-Object { & $secretValue $_ }).Count -gt 0) { & $add $null $true } else { & $add (@(@($simpleList) | ForEach-Object { [string](& $v $_ 'value') }) -join '|') }; return }
        $choiceList = & $v $Instance 'choiceSettingCollectionValue'
        if ($null -ne $choiceList) {
            & $add (@(@($choiceList) | ForEach-Object { [string](& $v $_ 'value') }) -join '|')
            foreach ($c in @($choiceList)) { foreach ($child in @(& $v $c 'children')) { & $flattenSetting $child $defId $Policy $Out } }
            return
        }
        $group = & $v $Instance 'groupSettingValue'
        if ($null -ne $group) { foreach ($child in @(& $v $group 'children')) { & $flattenSetting $child $defId $Policy $Out }; return }
        $groups = & $v $Instance 'groupSettingCollectionValue'
        if ($null -ne $groups) { foreach ($g in @($groups)) { foreach ($child in @(& $v $g 'children')) { & $flattenSetting $child $defId $Policy $Out } }; return }
        & $add $null
    }
    # The steps below read the policies the steps above returned. When one of those failed, the step that reads it
    # is not attempted: written from an empty list, its file would say no assigned policy sets anything.
    Invoke-PostureStep -Label 'Settings catalog policy settings' -Folder $Folder -DependsOn @{ 'Intune settings catalog and endpoint security policies' = 'the settings catalog policies were not read' } -Script {
        $out = [System.Collections.Generic.List[object]]::new()
        # $catalog holds the raw Graph rows; the projection the facts read is what the step wrote.
        # One read per assigned policy, twenty to a request ($batch). A policy whose settings are refused fails the
        # step after the others are written down, so one policy never costs the rest.
        $assigned = @($catalog | Where-Object { $_ -and (& $reaching $_) -ne 0 })
        $answers = @(Invoke-PostureGraphBatch -Url @($assigned | ForEach-Object { "deviceManagement/configurationPolicies/$($_.id)/settings" }) -ApiVersion 'beta' -Label 'Settings catalog policy settings')
        $refused = [System.Collections.Generic.List[string]]::new()
        for ($n = 0; $n -lt $assigned.Count; $n++) {
            $raw = $assigned[$n]; $answer = $answers[$n]
            if ($answer.status -ge 400 -or $answer.status -eq 0) { $refused.Add("$(& $v $raw 'name'): $($answer.status) $($answer.error)"); continue }
            $p = [ordered]@{ Id = $raw.id; Name = (& $given $raw 'name'); TemplateFamily = (& $given $raw 'templateReference.templateFamily'); TemplateDisplayName = (& $given $raw 'templateReference.templateDisplayName'); Platforms = (& $given $raw 'platforms') }
            foreach ($s in @(& $v $answer.body 'value' | Where-Object { $_ })) { & $flattenSetting (& $v $s 'settingInstance') '' $p $out }
        }
        & $save $out.ToArray() '09-intune-policy-settings' $true
        if ($refused.Count -gt 0) { throw "The settings of $($refused.Count) of $($assigned.Count) assigned settings catalog policies could not be read: $($refused[0])" }
    } | Out-Null

    Invoke-PostureStep -Label 'Unassigned settings catalog policies' -Folder $Folder -DependsOn @{ 'Intune settings catalog and endpoint security policies' = 'the settings catalog policies were not read' } -Script {
        # A policy assigned to nobody protects nothing, and Microsoft's Zero Trust Assessment fails one that carries
        # device control (41051, EP-048) or Disable Local Admin Merge (41119, EP-049). Only the settings of those two
        # are written, and of them only Disable Local Admin Merge with its value, which EP-049 judges: EP-048 asks only
        # that a device control or removable storage setting is there. A draft's other settings are never saved.
        $kept = '^(device_vendor_msft_defender_configuration_(devicecontrol|disablelocaladminmerge$)|device_vendor_msft_policy_config_(admx_removablestorage_|storage_removable))'
        $out = [System.Collections.Generic.List[object]]::new()
        $unassigned = @($catalog | Where-Object { $_ -and (& $reaching $_) -eq 0 })
        $answers = @(Invoke-PostureGraphBatch -Url @($unassigned | ForEach-Object { "deviceManagement/configurationPolicies/$($_.id)/settings" }) -ApiVersion 'beta' -Label 'Unassigned settings catalog policies')
        $refused = [System.Collections.Generic.List[string]]::new()
        for ($n = 0; $n -lt $unassigned.Count; $n++) {
            $raw = $unassigned[$n]; $answer = $answers[$n]
            if ($answer.status -ge 400 -or $answer.status -eq 0) { $refused.Add("$(& $v $raw 'name'): $($answer.status) $($answer.error)"); continue }
            $p = [ordered]@{ Id = $raw.id; Name = (& $given $raw 'name'); TemplateFamily = (& $given $raw 'templateReference.templateFamily'); TemplateDisplayName = (& $given $raw 'templateReference.templateDisplayName'); Platforms = (& $given $raw 'platforms') }
            foreach ($s in @(& $v $answer.body 'value' | Where-Object { $_ })) { & $flattenSetting (& $v $s 'settingInstance') '' $p $out }
        }
        $rows = @($out.ToArray() | Where-Object { [string]$_.SettingDefinitionId -match $kept })
        foreach ($row in $rows) { if ([string]$row.SettingDefinitionId -ne 'device_vendor_msft_defender_configuration_disablelocaladminmerge') { $row.Value = $null } }
        & $save $rows '09-intune-unassigned-policy-settings' $true
        if ($refused.Count -gt 0) { throw "The settings of $($refused.Count) of $($unassigned.Count) unassigned settings catalog policies could not be read: $($refused[0])" }
    } | Out-Null

    # Template profiles and compliance policies: every scalar property of an assigned policy, so the facts can read
    # deadlines, jailbreak detection, SmartScreen and the other classic settings without a per-type projection.
    $meta = @('id', 'displayName', 'description', 'createdDateTime', 'lastModifiedDateTime', 'version', 'assignments', '@odata.type', 'roleScopeTagIds', 'supportsScopeTags', 'deviceManagementApplicabilityRuleOsEdition', 'deviceManagementApplicabilityRuleOsVersion', 'deviceManagementApplicabilityRuleDeviceMode', 'scheduledActionsForRule')
    # What a profile carries as content or as a secret is never written. A flag or a number is always written. A
    # text value is left out when:
    # - the setting is preSharedKey, or its name holds key, password, passcode, secret, exit code, token,
    #   certificate, payload, xml, blob or license (a Wi-Fi pre-shared key, a kiosk exit code, a VPN shared secret,
    #   a custom profile's payload, a VPN's EAP or custom XML, an edition upgrade licence, a Defender onboarding
    #   blob); or
    # - the value is longer than 64 characters or holds anything but letters, digits, space and _ . : @ - (base64
    #   with its padding, XML, a line break), whatever the setting is called. In a list every entry is held to it.
    # A setting with no value, preSharedKey apart, is written with its null whatever it is called (since 0.4.3): before,
    # one whose name matched was left out, so an unset passcode length could not be told from one not read.
    # passwordMinimumLength and preSharedKeyIsSet stay: they say how a setting is set, not what it is. Whether Graph
    # returns these values on a GET is (verify); either way they stay out. The settings the checks read
    # (the update ring deadlines, systemIntegrityProtectionEnabled, securityBlockJailbrokenDevices, wiFiSecurityType,
    # the iOS passcode settings and osMinimumVersion) are numbers, flags or short words, which both rules keep.
    $secretName = '(?i)(key|password|passcode|secret|exitcode|token|certificate|payload|xml|blob|license)'
    # Names that match but are no secret: the legacy Endpoint protection profile's attack surface reduction rule for
    # scripts that launch downloaded content, an enumeration (defenderProtectionType and defenderAttackSurfaceType in
    # Graph's beta metadata, read 2026-12-08), which EP-008 reads. Its value is still held to the plain text rule.
    $notSecretName = '^defenderScriptDownloadedPayloadExecution(Type)?$'
    # The longest text value written, in characters: it bounds the length of one value, not how many rows are read
    # (tests/Caps.Tests.ps1 lists it as no cap).
    $maxPlainSettingLength = 64
    $plainText = { param([string] $Text) $Text.Length -le $maxPlainSettingLength -and $Text -cmatch '^[A-Za-z0-9_.:@ -]*\z' }
    $isNumberOrFlag = { param($Value) $Value -is [bool] -or $Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal] }
    $isSecret = {
        param([string] $Name, $Value)
        if ($Name -eq 'preSharedKey') { return $true }
        # A setting Graph sent as null holds nothing to hide, whatever its name, and its null is Microsoft's "Not
        # configured": passcodeMinimumLength left unset is a fail for DEV-049, where a row left out would be no answer.
        if ($null -eq $Value) { return $false }
        if (& $isNumberOrFlag $Value) { return $false }
        if ($Name -match $secretName -and $Name -notmatch $notSecretName) { return $true }
        @(@($Value) | Where-Object { $null -ne $_ -and -not (& $isNumberOrFlag $_) -and -not (& $plainText ([string]$_)) }).Count -gt 0
    }
    $scalarRows = {
        param($Policies)
        @(foreach ($p in @($Policies | Where-Object { $_ -and (& $reaching $_) -ne 0 })) {
                foreach ($k in @($p.get_Keys() | Where-Object { $_ -notin $meta } | Sort-Object)) {
                    $val = $p[$k]
                    if (& $isSecret $k $val) { continue }
                    if ($null -eq $val -or $val -is [string] -or $val -is [bool] -or $val -is [int] -or $val -is [long] -or $val -is [double]) { [ordered]@{ PolicyId = $p.id; PolicyName = (& $given $p 'displayName'); Type = (& $odataType $p); Setting = $k; Value = $val } }
                    elseif ($val -is [System.Collections.IList] -and @($val | Where-Object { $_ -is [System.Collections.IDictionary] }).Count -eq 0) { [ordered]@{ PolicyId = $p.id; PolicyName = (& $given $p 'displayName'); Type = (& $odataType $p); Setting = $k; Value = (@($val) -join '|') } }
                }
            })
    }
    Invoke-PostureStep -Label 'Config profile settings' -Folder $Folder -DependsOn @{ 'Intune config profiles (templates)' = 'the configuration profiles were not read' } -Script { & $save (& $scalarRows $templates) '09-intune-config-profile-settings' $true } | Out-Null
    Invoke-PostureStep -Label 'Compliance policy settings' -Folder $Folder -DependsOn @{ 'Intune compliance policies' = 'the compliance policies were not read' } -Script { & $save (& $scalarRows $compliance) '09-intune-compliance-policy-settings' $true } | Out-Null

    Invoke-PostureStep -Label 'Intune template intents' -Folder $Folder -Script {
        # The security baselines and endpoint security profiles made from templates before the settings catalog (the
        # older Defender for Endpoint baseline among them) are intents: deviceManagement/intents, Graph beta only, under
        # DeviceManagementConfiguration.Read.All (deviceManagementIntent, deviceManagementTemplate,
        # deviceManagementSettingInstance and deviceManagementIntentAssignment, learn.microsoft.com, ms.date 2024-08-01,
        # read 2026-12-08). Intune merges their attack surface reduction rules with the others, so EP-008 reads them.
        # An intent says only its templateId; the template's templateType (securityBaseline,
        # advancedThreatProtectionSecurityBaseline, securityTemplate, ...) and templateSubtype (attackSurfaceReduction,
        # antivirus, ...) come from the template list. Whether that list holds a deprecated template an intent was made
        # from is (verify): an intent whose template is not in it leaves both out. Whom an intent reaches is read from
        # intents/{id}/assignments, batched, and its settings from intents/{id}/settings, for every intent that may reach
        # somebody. Each setting is a definitionId and a valueJson, and a string setting adds its value. Only the settings
        # of the legacy Endpoint protection profile's ASR rules are written: definitionId
        # deviceConfiguration--windows10EndpointProtectionConfiguration_ and the property's name, as intents exported
        # from tenants show it (Microsoft's pages do not list the definition ids: verify on a tenant), with the value in
        # the same words (block, enable, auditMode, warn, disable, userDefined); ids are matched whatever their case. SettingCount says how many settings were
        # read, so an intent whose settings were read and hold no rule is told from one whose settings were not read.
        $asrSetting = '^deviceConfiguration--windows10EndpointProtectionConfiguration_defender(AdobeReaderLaunchChildProcess|AdvancedRansomewareProtectionType|BlockPersistenceThroughWmiType|EmailContentExecution(Type)?|OfficeAppsExecutableContentCreationOrLaunch(Type)?|OfficeAppsLaunchChildProcess(Type)?|OfficeAppsOtherProcessInjection(Type)?|OfficeCommunicationAppsLaunchChildProcess|OfficeMacroCodeAllowWin32Imports(Type)?|PreventCredentialStealingType|ProcessCreation(Type)?|ScriptDownloadedPayloadExecution(Type)?|ScriptObfuscatedMacroCode(Type)?|UntrustedExecutable(Type)?|UntrustedUSBProcess(Type)?)$'
        # Any other setting of that Defender family is kept only when its value is one of the rule state words, so that
        # a rule under an id not listed above is seen rather than taken for one the intent does not set.
        $defenderSetting = '^deviceConfiguration--windows10EndpointProtectionConfiguration_defender'
        $stateWords = @('block', 'enable', 'auditMode', 'warn', 'disable', 'userDefined')
        $templateById = @{}
        foreach ($t in @(& $get 'deviceManagement/templates' 'beta' | Where-Object { $_ -and (& $v $_ 'id') })) { $templateById[[string](& $v $t 'id')] = $t }
        $intents = @(& $get 'deviceManagement/intents' 'beta' | Where-Object { $_ -and (& $v $_ 'id') })
        $refused = [System.Collections.Generic.List[string]]::new()
        $intentStream = Open-PostureEvidenceStream -Folder $Folder -Name '09-intune-intents' -Csv -Confirm:$false
        $settingStream = Open-PostureEvidenceStream -Folder $Folder -Name '09-intune-intent-settings' -Csv -Confirm:$false
        try {
            # Twenty intents at a time: their assignments, then the settings of those that may reach somebody.
            for ($start = 0; $start -lt $intents.Count; $start += 20) {
                $chunk = @($intents[$start..([Math]::Min($start + 20, $intents.Count) - 1)])
                $assignmentAnswers = @(Invoke-PostureGraphBatch -Url @($chunk | ForEach-Object { "deviceManagement/intents/$(& $v $_ 'id')/assignments" }) -ApiVersion 'beta' -Label 'Intune template intents')
                $withAssignments = @(for ($n = 0; $n -lt $chunk.Count; $n++) {
                        $raw = $chunk[$n]; $answer = $assignmentAnswers[$n]
                        # The intent with its assignments, as a policy read with $expand=assignments is, for $reaching and
                        # $targetsOf; refused, it has none, so whom it reaches is not known.
                        $copy = [ordered]@{}; foreach ($k in @($raw.get_Keys())) { $copy[$k] = $raw[$k] }
                        if ($answer.status -ge 400 -or $answer.status -eq 0) { $refused.Add("$(& $v $raw 'displayName') (assignments): $($answer.status) $($answer.error)") }
                        else { $copy['assignments'] = @(& $v $answer.body 'value' | Where-Object { $_ }) }
                        $copy
                    })
                $toRead = @($withAssignments | Where-Object { (& $reaching $_) -ne 0 })
                $settingAnswers = @(Invoke-PostureGraphBatch -Url @($toRead | ForEach-Object { "deviceManagement/intents/$(& $v $_ 'id')/settings" }) -ApiVersion 'beta' -Label 'Intune template intents')
                $readCount = @{}
                for ($n = 0; $n -lt $toRead.Count; $n++) {
                    $raw = $toRead[$n]; $answer = $settingAnswers[$n]
                    if ($answer.status -ge 400 -or $answer.status -eq 0) { $refused.Add("$(& $v $raw 'displayName') (settings): $($answer.status) $($answer.error)"); continue }
                    $found = @(& $v $answer.body 'value' | Where-Object { $_ })
                    $readCount[[string](& $v $raw 'id')] = $found.Count
                    foreach ($s in @($found | Where-Object { [string](& $v $_ 'definitionId') -imatch $defenderSetting })) {
                        # The value as a word: a string setting's value, or its valueJson when that is a JSON string. Held
                        # to the plain text rule; anything else is written with no value, which EP-008 does not read.
                        $said = $(if ((& $v $s 'value') -is [string]) { [string](& $v $s 'value') } else { $j = [string](& $v $s 'valueJson'); if ($j -cmatch '^"([A-Za-z0-9_.:@ -]*)"$') { $Matches[1] } })
                        # A rule this knows, whatever the case of its id; or another Defender setting whose value is a rule
                        # state, which may be a rule under an id this does not know (EP-008 names the intent then).
                        if ([string](& $v $s 'definitionId') -inotmatch $asrSetting -and $said -notin $stateWords) { continue }
                        Add-PostureEvidenceRow -Stream $settingStream -Row ([ordered]@{ IntentId = [string](& $v $raw 'id'); IntentName = (& $given $raw 'displayName'); DefinitionId = [string](& $v $s 'definitionId'); Value = $(if ($said -and (& $plainText $said)) { $said } else { $null }) })
                    }
                }
                foreach ($i in $withAssignments) {
                    $intentId = [string](& $v $i 'id')
                    $template = $(if ($templateById.ContainsKey([string](& $v $i 'templateId'))) { $templateById[[string](& $v $i 'templateId')] } else { $null })
                    Add-PostureEvidenceRow -Stream $intentStream -Row ([ordered]@{
                            Id = $intentId; DisplayName = (& $given $i 'displayName'); TemplateId = (& $given $i 'templateId')
                            TemplateDisplayName = $(if ($template) { & $given $template 'displayName' } else { $script:PostureNotReturned })
                            TemplateType = $(if ($template) { & $given $template 'templateType' } else { $script:PostureNotReturned })
                            TemplateSubtype = $(if ($template) { & $given $template 'templateSubtype' } else { $script:PostureNotReturned })
                            IsAssigned = (& $given $i 'isAssigned'); LastModifiedDateTime = (& $given $i 'lastModifiedDateTime')
                            Assignments = (& $assignedCount $i); Targets = (& $targetsOf $i)
                            SettingCount = $(if ($readCount.ContainsKey($intentId)) { $readCount[$intentId] } else { $script:PostureNotReturned })
                        })
                }
            }
            $files.Add((Close-PostureEvidenceStream -Stream $intentStream))
            $files.Add((Close-PostureEvidenceStream -Stream $settingStream))
        }
        catch { Stop-PostureEvidenceStream -Stream $intentStream -Confirm:$false; Stop-PostureEvidenceStream -Stream $settingStream -Confirm:$false; throw }
        if ($refused.Count -gt 0) { throw "$($refused.Count) reads of the template intents were refused: $($refused[0])" }
    } | Out-Null

    Invoke-PostureStep -Label 'Windows Hello for Business' -Folder $Folder -DependsOn @{ 'Enrollment restrictions' = 'the enrollment configurations were not read' } -Script {
        # ReadAs is the kind the read looked for: runs before 0.4.1 looked for one Graph does not have, found none whatever
        # the tenant has, and do not say it (EP-012).
        $whfb = @($enrollment | Where-Object { $_ -and (& $odataType $_) -eq 'deviceEnrollmentWindowsHelloForBusinessConfiguration' } | Select-Object -First 1)
        & $saveOne $(if ($whfb.Count -gt 0) { [ordered]@{ ReadAs = 'deviceEnrollmentWindowsHelloForBusinessConfiguration'; Present = $true; State = (& $given $whfb[0] 'state'); PinMinimumLength = (& $given $whfb[0] 'pinMinimumLength'); SecurityDeviceRequired = (& $given $whfb[0] 'securityDeviceRequired'); UnlockWithBiometricsEnabled = (& $given $whfb[0] 'unlockWithBiometricsEnabled'); EnhancedBiometricsState = (& $given $whfb[0] 'enhancedBiometricsState'); SecurityKeyForSignIn = (& $given $whfb[0] 'securityKeyForSignIn') } } else { [ordered]@{ ReadAs = 'deviceEnrollmentWindowsHelloForBusinessConfiguration'; Present = $false } }) '09-intune-windows-hello'
    } | Out-Null

    Invoke-PostureStep -Label 'App protection policies' -Folder $Folder -Script {
        $rows = & $get 'deviceAppManagement/managedAppPolicies'
        # The PIN and biometric settings on iOS and Android policies, for the user experience check (UX-018).
        & $save @($rows | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); Type = (& $odataType $_); IsAssigned = (& $given $_ 'isAssigned'); DeployedAppCount = (& $given $_ 'deployedAppCount'); LastModifiedDateTime = (& $given $_ 'lastModifiedDateTime'); PinRequired = (& $given $_ 'pinRequired'); FingerprintBlocked = (& $given $_ 'fingerprintBlocked'); FaceIdBlocked = (& $given $_ 'faceIdBlocked') } }) '09-intune-app-protection-policies' $true
    } | Out-Null

    Invoke-PostureStep -Label 'App protection access settings' -Folder $Folder -Script {
        # What an iOS or Android policy does when the person can no longer sign in (EP-039) and how soon it checks access
        # again (EP-040). appActionIfUnableToAuthenticateUser is on beta only. A policy without the setting has it null;
        # not yet seen from a live tenant (verify).
        $flat = foreach ($platform in 'ios', 'android') {
            foreach ($p in @(& $get "deviceAppManagement/$($platform)ManagedAppProtections?`$select=id,displayName,isAssigned,pinRequired,organizationalCredentialsRequired,periodOnlineBeforeAccessCheck,appActionIfUnableToAuthenticateUser" 'beta' | Where-Object { $_ })) {
                [ordered]@{ Id = (& $given $p 'id'); DisplayName = (& $given $p 'displayName'); Platform = $platform; IsAssigned = (& $given $p 'isAssigned'); PinRequired = (& $given $p 'pinRequired'); OrganizationalCredentialsRequired = (& $given $p 'organizationalCredentialsRequired'); PeriodOnlineBeforeAccessCheck = (& $given $p 'periodOnlineBeforeAccessCheck'); AppActionIfUnableToAuthenticateUser = (& $given $p 'appActionIfUnableToAuthenticateUser') }
            }
        }
        & $save @($flat) '09-intune-app-protection-access' $true
    } | Out-Null
    Invoke-PostureStep -Label 'App protection device conditions' -Folder $Folder -Script {
        # What an iOS or Android policy does on a jailbroken or rooted device, and what Android asks of Google's device
        # attestation (EP-051, EP-066). A read of its own, so that Intune refusing one of these properties takes only
        # the answers of EP-051 and EP-066 with it. Not yet seen from a live tenant (verify that beta takes them all in $select).
        $flat = foreach ($platform in 'ios', 'android') {
            $attestation = $(if ($platform -eq 'android') { ',requiredAndroidSafetyNetDeviceAttestationType,appActionIfAndroidSafetyNetDeviceAttestationFailed' })
            foreach ($p in @(& $get "deviceAppManagement/$($platform)ManagedAppProtections?`$select=id,displayName,isAssigned,deviceComplianceRequired,appActionIfDeviceComplianceRequired$attestation" 'beta' | Where-Object { $_ })) {
                [ordered]@{ Id = (& $given $p 'id'); DisplayName = (& $given $p 'displayName'); Platform = $platform; IsAssigned = (& $given $p 'isAssigned'); DeviceComplianceRequired = (& $given $p 'deviceComplianceRequired'); AppActionIfDeviceComplianceRequired = (& $given $p 'appActionIfDeviceComplianceRequired'); RequiredAndroidSafetyNetDeviceAttestationType = (& $given $p 'requiredAndroidSafetyNetDeviceAttestationType'); AppActionIfAndroidSafetyNetDeviceAttestationFailed = (& $given $p 'appActionIfAndroidSafetyNetDeviceAttestationFailed') }
            }
        }
        & $save @($flat) '09-intune-app-protection-device-conditions' $true
    } | Out-Null
    # The PIN, data protection and conditional launch settings of each iOS and Android policy (EP-058 to EP-060 and
    # EP-062 to EP-064, Maester MT.1238 to MT.1242 and MT.1244 to MT.1250), and in a read of its own the device threat
    # level (EP-061, EP-065), so that Intune refusing one of these properties takes only the answers that rest on it.
    # Each platform is asked only for the properties its type has: asking for another type's is refused. Every row has
    # every column, so the CSV has them all; a setting Graph did not send, another platform's among them, is left out
    # of the JSON row, and one sent as null stays null, Microsoft's Not configured. Not yet seen from a live tenant
    # (verify that beta takes every one of them in $select).
    # Each address is written out whole so that upkeep/graph-inventory.json can list it (build.ps1 -Task GraphInventory).
    # $mamRows turns what the two platforms returned into rows with every column.
    $mamRows = {
        param([hashtable] $Read, [string[]] $Columns)
        foreach ($platform in 'ios', 'android') {
            foreach ($p in @($Read[$platform] | Where-Object { $_ })) {
                $row = [ordered]@{ Id = (& $given $p 'id'); DisplayName = (& $given $p 'displayName'); Platform = $platform; IsAssigned = (& $given $p 'isAssigned') }
                foreach ($property in $Columns) { $row[$property.Substring(0, 1).ToUpperInvariant() + $property.Substring(1)] = & $given $p $property }
                $row
            }
        }
    }
    Invoke-PostureStep -Label 'App protection settings' -Folder $Folder -Script {
        $read = @{
            ios     = & $get 'deviceAppManagement/iosManagedAppProtections?$select=id,displayName,isAssigned,pinRequired,simplePinBlocked,minimumPinLength,maximumPinRetries,allowedOutboundDataTransferDestinations,allowedOutboundClipboardSharingLevel,saveAsBlocked,dataBackupBlocked,minimumRequiredOsVersion,minimumRequiredAppVersion,periodOfflineBeforeAccessCheck,periodOfflineBeforeWipeIsEnforced,appDataEncryptionType' 'beta'
            android = & $get 'deviceAppManagement/androidManagedAppProtections?$select=id,displayName,isAssigned,pinRequired,simplePinBlocked,minimumPinLength,maximumPinRetries,allowedOutboundDataTransferDestinations,allowedOutboundClipboardSharingLevel,saveAsBlocked,dataBackupBlocked,minimumRequiredOsVersion,minimumRequiredAppVersion,periodOfflineBeforeAccessCheck,periodOfflineBeforeWipeIsEnforced,encryptAppData,disableAppEncryptionIfDeviceEncryptionIsEnabled,screenCaptureBlocked' 'beta'
        }
        & $save @(& $mamRows $read @('pinRequired', 'simplePinBlocked', 'minimumPinLength', 'maximumPinRetries', 'allowedOutboundDataTransferDestinations', 'allowedOutboundClipboardSharingLevel', 'saveAsBlocked', 'dataBackupBlocked', 'minimumRequiredOsVersion', 'minimumRequiredAppVersion', 'periodOfflineBeforeAccessCheck', 'periodOfflineBeforeWipeIsEnforced', 'appDataEncryptionType', 'encryptAppData', 'disableAppEncryptionIfDeviceEncryptionIsEnabled', 'screenCaptureBlocked')) '09-intune-app-protection-settings' $true
    } | Out-Null
    Invoke-PostureStep -Label 'App protection threat level' -Folder $Folder -Script {
        $read = @{
            ios     = & $get 'deviceAppManagement/iosManagedAppProtections?$select=id,displayName,isAssigned,maximumAllowedDeviceThreatLevel,mobileThreatDefenseRemediationAction' 'beta'
            android = & $get 'deviceAppManagement/androidManagedAppProtections?$select=id,displayName,isAssigned,maximumAllowedDeviceThreatLevel,mobileThreatDefenseRemediationAction' 'beta'
        }
        & $save @(& $mamRows $read @('maximumAllowedDeviceThreatLevel', 'mobileThreatDefenseRemediationAction')) '09-intune-app-protection-threat' $true
    } | Out-Null

    Invoke-PostureStep -Label 'Feature update profiles' -Folder $Folder -Script {
        $rows = & $get 'deviceManagement/windowsFeatureUpdateProfiles?$expand=assignments' 'beta'
        & $save @($rows | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); FeatureUpdateVersion = (& $given $_ 'featureUpdateVersion'); EndOfSupportDate = (& $given $_ 'endOfSupportDate'); Assignments = (& $assignedCount $_); Targets = (& $targetsOf $_) } }) '09-intune-feature-update-profiles' $true
    } | Out-Null

    Invoke-PostureStep -Label 'MDE connector' -Folder $Folder -Script {
        # The Defender for Endpoint connector state lives on the mobileThreatDefenseConnectors collection as the Microsoft Defender partner. (verify) partner identification
        # DaysSinceLastHeartbeat is worked out now, against the time of this read, as for the certificate connectors. A
        # date in year 1 (0001-01-01, an empty date) is no heartbeat, so no count is written for it (verify whether Graph
        # sends one for a connector never heard from).
        # Ios- and AndroidMobileApplicationManagementEnabled say whether the partner's data is used by app protection
        # policies (EP-061, EP-065), where IosEnabled and AndroidEnabled are for compliance (Graph beta).
        # partnerUnresponsivenessThresholdInDays is the tenant's own count of days without a heartbeat before Intune marks
        # the partner unresponsive and ignores its data (Graph beta; no default documented, verify): DEV-012, EP-061 and
        # EP-065 judge the heartbeat against it where it is smaller than their own threshold.
        $rows = & $get 'deviceManagement/mobileThreatDefenseConnectors' 'beta'
        & $save @($rows | ForEach-Object { $heard = ConvertTo-PostureUtcDateTime (& $v $_ 'lastHeartbeatDateTime'); [ordered]@{ Id = $_.id; PartnerState = (& $given $_ 'partnerState'); LastHeartbeatDateTime = (& $given $_ 'lastHeartbeatDateTime'); DaysSinceLastHeartbeat = $(if ($heard -and $heard.Year -gt 1) { [int][Math]::Max(0, [Math]::Floor(($AsOf - $heard).TotalDays)) } else { $null }); PartnerUnresponsivenessThresholdInDays = (& $given $_ 'partnerUnresponsivenessThresholdInDays'); WindowsDeviceBlockedOnMissingPartnerData = (& $given $_ 'windowsDeviceBlockedOnMissingPartnerData'); WindowsEnabled = (& $given $_ 'windowsEnabled'); MacEnabled = (& $given $_ 'macEnabled'); LinuxEnabled = (& $given $_ 'linuxEnabled'); IosEnabled = (& $given $_ 'iosEnabled'); AndroidEnabled = (& $given $_ 'androidEnabled'); MicrosoftDefenderForEndpointAttachEnabled = (& $given $_ 'microsoftDefenderForEndpointAttachEnabled'); IosMobileApplicationManagementEnabled = (& $given $_ 'iosMobileApplicationManagementEnabled'); AndroidMobileApplicationManagementEnabled = (& $given $_ 'androidMobileApplicationManagementEnabled') } }) '09-intune-mde-connector' $true
    } | Out-Null

    # Who can do what in Intune itself, beside the Entra roles: role assignments with their scope, the scope tags,
    # and the multi-admin approval policies. DeviceManagementRBAC.Read.All; beta for the scope type and the policies.
    $roleMembers = @{ groups = [ordered]@{}; unsaid = 0 }
    Invoke-PostureStep -Label 'Intune roles' -Folder $Folder -Script {
        $assignments = & $get 'deviceManagement/roleAssignments?$expand=roleDefinition' 'beta'
        foreach ($a in @($assignments | Where-Object { $_ })) {
            # An assignment that came back without its member groups could be to any group.
            if (-not (Test-PostureValuePresent $a 'members')) { $roleMembers.unsaid++; continue }
            foreach ($id in @(& $v $a 'members' | Where-Object { $_ })) {
                if (-not $roleMembers.groups.Contains([string]$id)) { $roleMembers.groups[[string]$id] = [System.Collections.Generic.SortedSet[string]]::new() }
                $null = $roleMembers.groups[[string]$id].Add($(if ([string](& $v $a 'roleDefinition.displayName')) { [string](& $v $a 'roleDefinition.displayName') } else { [string](& $v $a 'displayName') }))
            }
        }
        & $save @($assignments | ForEach-Object {
                [ordered]@{
                    Id = $_.id; DisplayName = (& $given $_ 'displayName'); RoleName = (& $given $_ 'roleDefinition.displayName'); RoleBuiltIn = (& $given $_ 'roleDefinition.isBuiltIn')
                    ScopeType = (& $given $_ 'scopeType'); MemberGroups = @(& $v $_ 'members' | Where-Object { $_ }).Count
                    ScopeGroups = @(@(& $v $_ 'scopeMembers') + @(& $v $_ 'resourceScopes') | Where-Object { $_ } | Sort-Object -Unique).Count
                }
            }) '09-intune-role-assignments' $true
    } | Out-Null
    # Whether each group that holds an Intune role is protected (DEV-047), a group once however many roles it holds. The
    # groups are those of the assignments above. Directory.Read.All.
    Invoke-PostureStep -Label 'Intune role groups' -Folder $Folder -DependsOn @{ 'Intune roles' = 'the Intune role assignments were not read' } -Script {
        $groupIds = @($roleMembers.groups.get_Keys())
        $read = Read-PostureGroupProtection -Id $groupIds -Label 'Intune role groups'
        foreach ($row in $read.rows) { $row['Roles'] = @($roleMembers.groups[[string]$row['Id']]) -join '; ' }
        & $save $read.rows '09-intune-role-groups' $true
        if ($read.refused.Count -gt 0) { throw "Whether a group is protected could not be read for $($read.refused.Count) of the $($groupIds.Count) groups that hold an Intune role: $($read.refused[0].status) $($read.refused[0].error)" }
        if ($roleMembers.unsaid -gt 0) { throw "$(Format-PostureCount $roleMembers.unsaid 'Intune role assignment came back without its member groups' 'Intune role assignments came back without their member groups')." }
    } | Out-Null
    Invoke-PostureStep -Label 'Intune scope tags' -Folder $Folder -Script {
        $tags = & $get 'deviceManagement/roleScopeTags' 'beta'
        & $save @($tags | ForEach-Object { [ordered]@{ Id = $_.id; DisplayName = (& $given $_ 'displayName'); IsBuiltIn = (& $given $_ 'isBuiltIn') } }) '09-intune-scope-tags' $true
    } | Out-Null
    Invoke-PostureStep -Label 'Multi-admin approval' -Folder $Folder -Script {
        # ApproverGroupCount, for DEV-025, comes from a read of each policy: Microsoft's Zero Trust Assessment (51015) says
        # the list can leave approverGroupIds out, and Microsoft's Graph page says it does not (verify on a live tenant).
        $policies = @(& $get 'deviceManagement/operationApprovalPolicies' 'beta' | Where-Object { $_ })
        $answers = @(Invoke-PostureGraphBatch -Url @($policies | ForEach-Object { "deviceManagement/operationApprovalPolicies/$($_.id)" }) -ApiVersion 'beta' -Label 'Multi-admin approval')
        $refused = [System.Collections.Generic.List[string]]::new()
        $flat = @(for ($n = 0; $n -lt $policies.Count; $n++) {
                $p = $policies[$n]; $answer = $answers[$n]
                $read = $answer.status -lt 400 -and $answer.status -ne 0
                if (-not $read) { $refused.Add("$($answer.status) $($answer.error)") }
                [ordered]@{ Id = $p.id; DisplayName = (& $given $p 'displayName'); PolicyType = (& $given $p 'policyType'); PolicyPlatform = (& $given $p 'policyPlatform'); ApproverGroupCount = $(if ($read) { & $given $answer.body 'approverGroupIds' { param($x) @(@($x) | Where-Object { $_ }).Count } } else { $script:PostureNotReturned }) }
            })
        & $save $flat '09-intune-approval-policies' $true
        if ($refused.Count -gt 0) { throw "$($refused.Count) of $($policies.Count) multi-admin approval policies could not be read: $($refused[0])" }
    } | Out-Null
    Invoke-PostureStep -Label 'Device management partners' -Folder $Folder -Script {
        # A Mac (or phone) MDM such as Jamf reports compliance to Intune as a compliance management partner (Partner
        # compliance management); the older integration shows as a device management partner. State and heartbeat say
        # whether the link still works.
        $compliance = & $get 'deviceManagement/complianceManagementPartners' 'beta'
        & $save @($compliance | ForEach-Object {
                [ordered]@{
                    Id = $_.id; DisplayName = (& $given $_ 'displayName'); PartnerState = (& $given $_ 'partnerState'); LastHeartbeatDateTime = (& $given $_ 'lastHeartbeatDateTime')
                    MacOsOnboarded = (& $given $_ 'macOsOnboarded'); IosOnboarded = (& $given $_ 'iosOnboarded'); AndroidOnboarded = (& $given $_ 'androidOnboarded'); LinuxOnboarded = (& $given $_ 'linuxOnboarded')
                    MacOsAssignments = @(& $v $_ 'macOsEnrollmentAssignments').Count
                }
            }) '09-intune-compliance-partners' $true
        $legacy = & $get 'deviceManagement/deviceManagementPartners' 'v1.0'
        & $save @($legacy | ForEach-Object {
                [ordered]@{
                    Id = $_.id; DisplayName = (& $given $_ 'displayName'); PartnerState = (& $given $_ 'partnerState'); IsConfigured = (& $given $_ 'isConfigured'); LastHeartbeatDateTime = (& $given $_ 'lastHeartbeatDateTime')
                    PartnerAppType = (& $given $_ 'partnerAppType'); GroupsRequiringPartnerEnrollment = @(& $v $_ 'groupsRequiringPartnerEnrollment').Count
                }
            }) '09-intune-device-management-partners' $true
    } | Out-Null

    Invoke-PostureStep -Label 'Device cleanup rules' -Folder $Folder -Script {
        # managedDeviceCleanupRules (beta) is the per-platform list; managedDeviceCleanupSettings is forbidden for delegated reads (confirmed 2026-10-14).
        $rules = & $get 'deviceManagement/managedDeviceCleanupRules' 'beta'
        $flat = @($rules | ForEach-Object { [ordered]@{ Id = (& $given $_ 'id'); DisplayName = (& $given $_ 'displayName'); PlatformType = (& $given $_ 'deviceCleanupRulePlatformType'); DeviceInactivityBeforeRetirementInDays = (& $given $_ 'deviceInactivityBeforeRetirementInDays') } })
        $days = @($flat | ForEach-Object { & $v $_ 'DeviceInactivityBeforeRetirementInDays' } | Where-Object { $null -ne $_ } | Sort-Object)
        & $saveOne ([ordered]@{ Rules = $flat; Enabled = ($flat.Count -gt 0); DeviceInactivityBeforeRetirementInDays = $(if ($days.Count -gt 0) { $days[0] } else { $null }) }) '09-intune-device-cleanup'
    } | Out-Null

    Invoke-PostureStep -Label 'BitLocker recovery keys' -Folder $Folder -Script {
        # Key presence per device only; the key material is never read. (verify) scope: BitlockerKey.ReadBasic.All
        # Counted per device as the pages arrive: a device has two or three keys, and only how many is kept. (The
        # counter is not called $total: the page reader has a variable of that name, and a block it calls sees its.)
        $byDevice = @{}; $keysSeen = @{ n = 0 }
        $null = Invoke-PostureGraphRequest -Uri 'informationProtection/bitlocker/recoveryKeys?$select=id,deviceId,createdDateTime,volumeType' -ApiVersion 'v1.0' -Label 'BitLocker recovery keys' -OnPage {
            param($page)
            foreach ($k in $page) { $keysSeen.n++; $d = [string](& $v $k 'deviceId'); if ($d) { $byDevice[$d] = 1 + $(if ($byDevice.ContainsKey($d)) { $byDevice[$d] } else { 0 }) } }
        }
        $stream = Open-PostureEvidenceStream -Folder $Folder -Name '08-bitlocker-keys-by-device' -Csv -Confirm:$false
        try {
            foreach ($d in @($byDevice.get_Keys() | Sort-Object)) { Add-PostureEvidenceRow -Stream $stream -Row ([ordered]@{ DeviceId = $d; Keys = $byDevice[$d] }) }
            $files.Add((Close-PostureEvidenceStream -Stream $stream))
        }
        catch { Stop-PostureEvidenceStream -Stream $stream -Confirm:$false; throw }
        & $saveOne ([ordered]@{ Keys = $keysSeen.n; DevicesWithKeys = $byDevice.get_Count() }) '08-bitlocker-keys-summary'
    } | Out-Null

    $errorsPath = Join-Path (Get-PostureRunLayout -Folder $Folder).errors 'errors.txt'
    return @{ files = $files.ToArray(); errors = @(if (Test-Path -LiteralPath $errorsPath) { Get-Content -LiteralPath $errorsPath }); managedDevices = $managed.Count }
}
