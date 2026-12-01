# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Invoke-PostureNetworkAccessCollection {
    <#
    .SYNOPSIS
        The Global Secure Access part of the Entra collection: forwarding profiles, security profiles and what is
        linked to them, the Conditional Access policies that hand them out, web filtering, cloud firewall and TLS
        inspection policies, Private Access applications and the tenant settings. Graph beta, GET only, with
        NetworkAccess.Read.All, and Policy.Read.All for the Conditional Access policies.
    .DESCRIPTION
        Called by Invoke-PostureEntraCollection only where the subscriptions carry Internet Access or Private Access:
        a tenant without either answers these addresses with errors.

        What is saved is settings: names, states, kinds of rule, counts. Not saved: the host names in a filtering
        rule, who is assigned to a profile or an application, a certificate, or any traffic. Who is assigned is read,
        for whether anyone is and for how many of the assigned groups hold another group, and only those two answers
        are kept. A setting that cannot be read is left empty, so a check has no answer for it and never reads it as off.

        The connectors and connector groups of Private Access are not read: Microsoft Graph lists them only with
        Directory.ReadWrite.All, and the app this run signs in to holds read-only permissions only.
    .PARAMETER Licensed
        Which of the two the tenant holds (internetAccess, privateAccess), recorded with the settings.
    .OUTPUTS
        @{ files = <names written> }
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Folder,
        [string[]] $Licensed = @(),
        [datetime] $AsOf = [datetime]::UtcNow
    )

    $ErrorActionPreference = 'Stop'
    $files = [System.Collections.Generic.List[string]]::new()
    $save = { param($Data, [string] $Name, [bool] $Csv = $false) $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data -AsArray -Csv:$Csv)) }
    $saveOne = { param($Data, [string] $Name) $files.Add((Write-PostureEvidence -Folder $Folder -Name $Name -InputObject $Data)) }
    $get = { param([string] $Uri) @(Invoke-PostureGraphRequest -Uri $Uri -ApiVersion beta) }
    $one = { param([string] $Uri) Invoke-PostureGraphRequest -Uri $Uri -ApiVersion beta -Single }
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    # A row property from what Graph sent: left out of the JSON row when the object does not have it, null when it
    # has it with no value (Get-PostureReturnedValue); -Then turns a returned value into what the row holds. In a CSV
    # the column stays and the cell is empty, which the readers take for no value.
    $given = { param($o, [string] $p, [scriptblock] $Then) Get-PostureReturnedValue -Object $o -Path $p -Then $Then }
    # The type of a linked policy is in a property whose name has a dot in it, which a path cannot name.
    $typeOf = { param($o) [string]$(if ($o -is [System.Collections.IDictionary]) { $o['@odata.type'] } elseif ($o) { $o.'@odata.type' }) }
    $utc = { param($x) $(if ($x) { (ConvertTo-PostureUtcDateTime $x).ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }) }
    # One further setting by itself: a read that fails leaves the field empty and the others read.
    $try = { param([string] $What, [scriptblock] $Read) try { & $Read } catch { Write-Verbose "Global Secure Access $What not read: $($_.Exception.Message)"; $null } }
    # What is assigned to a service principal: whether anything is, and which groups, read a page at a time. The people
    # are passed over as their page arrives, and the groups' ids are never written. Unsaid counts the assignments that
    # do not say what they are for, any of which could be a group.
    $assignmentsOf = {
        param([string] $Id)
        $found = @{ any = $false; unsaid = 0; groups = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase) }
        $null = Invoke-PostureGraphRequest -Uri "servicePrincipals/$Id/appRoleAssignedTo?`$select=id,principalId,principalType&`$top=999" -ApiVersion beta -OnPage {
            param($page)
            foreach ($a in @($page | Where-Object { $_ })) {
                $found.any = $true
                $type = [string](& $v $a 'principalType'); $principal = [string](& $v $a 'principalId')
                if (-not $type -or ($type -eq 'Group' -and -not $principal)) { $found.unsaid++ }
                elseif ($type -eq 'Group') { $null = $found.groups.Add($principal) }
            }
        }
        $found
    }
    # Which of these groups hold another group as a direct member, twenty groups to a request: true, false, or null where
    # it could not be read. A group that is gone holds none.
    $nestingOf = {
        param([string[]] $Ids)
        $holds = @{}
        if (@($Ids).Count -eq 0) { return $holds }
        $answers = @(& $try 'groups assigned to it' { Invoke-PostureGraphBatch -Url @($Ids | ForEach-Object { "groups/$_/members/microsoft.graph.group?`$select=id&`$top=999" }) -ApiVersion 'beta' -Label 'Groups assigned in Global Secure Access' } | Where-Object { $_ })
        for ($i = 0; $i -lt @($Ids).Count; $i++) {
            $a = $(if ($i -lt $answers.Count) { $answers[$i] })
            $holds[$Ids[$i]] = $(if ($null -eq $a) { $null } elseif ($a.status -eq 404) { $false } elseif ($a.status -le 0 -or $a.status -ge 400 -or -not (Test-PostureValuePresent $a.body 'value')) { $null } else { @(@(& $v $a.body 'value') | Where-Object { $_ }).Count -gt 0 })
        }
        $holds
    }
    # How many of the groups assigned hold another group: a count, or null where none was seen and one could not be read.
    $nestedCount = {
        param($Assigned, $Holds)
        if ($null -eq $Assigned) { return $null }
        $n = @($Assigned.groups | Where-Object { $Holds[$_] -eq $true }).Count
        if ($n -eq 0 -and ($Assigned.unsaid -gt 0 -or @($Assigned.groups | Where-Object { $null -eq $Holds[$_] }).Count -gt 0)) { return $null }
        $n
    }

    Invoke-PostureStep -Label 'Global Secure Access forwarding profiles' -Folder $Folder -Script {
        # Each profile with whether it is handed to chosen people: its service principal's "assignment required"
        # switch, whether anyone is assigned, and how many of the groups assigned hold another group (NET-026; verify
        # the expansion on a live run; without it the three fields stay empty). Maester finds the same service
        # principals by a display name that holds trafficforwardingprofile (verify that they are the same).
        $fp = $(try { & $get 'networkAccess/forwardingProfiles?$expand=servicePrincipal($select=id,appId)' } catch { Write-Verbose "Forwarding profiles read without their service principals: $($_.Exception.Message)"; & $get 'networkAccess/forwardingProfiles' })
        $read = @($fp | ForEach-Object {
                $item = $_; $spId = [string](& $v $item 'servicePrincipal.id')
                $required = $null; $assigned = $null
                if ($spId) {
                    $required = & $try "assignment switch of $(& $v $item 'name')" { & $v (& $one "servicePrincipals/$($spId)?`$select=id,appRoleAssignmentRequired") 'appRoleAssignmentRequired' }
                    $assigned = & $try "assignments of $(& $v $item 'name')" { & $assignmentsOf $spId }
                }
                @{ item = $item; required = $required; assigned = $assigned }
            })
        $holds = & $nestingOf @($read | Where-Object { $_.assigned } | ForEach-Object { $_.assigned.groups } | Sort-Object -Unique)
        & $save @($read | ForEach-Object { [ordered]@{ Name = (& $given $_.item 'name'); TrafficForwardingType = (& $given $_.item 'trafficForwardingType'); State = (& $given $_.item 'state'); AssignmentRequired = $_.required; Assigned = $(if ($_.assigned) { $_.assigned.any }); NestedGroups = (& $nestedCount $_.assigned $holds) } }) 'gsa-01-forwarding-profiles'
    } | Out-Null
    Invoke-PostureStep -Label 'Global Secure Access filtering' -Folder $Folder -Script {
        $prof = & $get 'networkAccess/filteringProfiles?$expand=policies'
        & $save @($prof | ForEach-Object { [ordered]@{ Name = (& $given $_ 'name'); State = (& $given $_ 'state'); Priority = (& $given $_ 'priority'); Policies = @(& $v $_ 'policies').Count } }) 'gsa-02-filtering-profiles'
    } | Out-Null
    Invoke-PostureStep -Label 'Global Secure Access security profiles' -Folder $Folder -Script {
        # Each security profile with what is linked to it: which kinds of policy (web filtering, threat
        # intelligence, TLS inspection, file, prompt, cloud firewall), whether each link is on, and how many
        # Conditional Access policies hand the profile out. The baseline profile has the fixed priority 65000 and
        # applies to all traffic without Conditional Access.
        $kind = {
            param([string] $Type)
            switch -Regex ($Type) {
                'threatIntelligence' { 'threatIntelligence'; break }
                'tlsInspection' { 'tlsInspection'; break }
                'cloudFirewall' { 'cloudFirewall'; break }
                'filePolicy' { 'file'; break }
                'promptPolicy' { 'prompt'; break }
                'filteringPolicyLink' { 'webFiltering'; break }
                default { 'other' }
            }
        }
        $prof = & $get 'networkAccess/filteringProfiles?$expand=policies($expand=policy),conditionalAccessPolicies'
        & $save @($prof | ForEach-Object {
                $item = $_
                $policies = $(if ([object]::ReferenceEquals((& $given $item 'policies'), $script:PostureNotReturned)) { $script:PostureNotReturned } else {
                        , @(@(& $v $item 'policies') | Where-Object { $_ } | ForEach-Object { [ordered]@{ Kind = (& $kind (& $typeOf $_)); State = (& $given $_ 'state'); Priority = (& $given $_ 'priority'); PolicyId = (& $given $_ 'policy.id'); Policy = (& $given $_ 'policy.name'); Action = (& $given $_ 'policy.action') } })
                    })
                [ordered]@{
                    Id = (& $given $_ 'id'); Name = (& $given $_ 'name'); State = (& $given $_ 'state'); Priority = (& $given $_ 'priority'); Baseline = ([string](& $v $_ 'priority') -eq '65000')
                    ConditionalAccessPolicies = @(@(& $v $_ 'conditionalAccessPolicies') | Where-Object { $_ }).Count
                    Links = $policies
                }
            }) 'gsa-04-security-profiles'
    } | Out-Null
    Invoke-PostureStep -Label 'Security profiles in Conditional Access' -Folder $Folder -Script {
        # Which Conditional Access policies hand out a security profile, and which set continuous access evaluation
        # (NET-019), from Graph beta: v1.0, which policies.json is read from, carries neither session control (verify).
        # HasSecurityProfile is false and ContinuousAccessEvaluation null where Graph sent no control; each is left out
        # where it did not say. The snapshot's other settings are not saved again.
        $ca = & $get 'identity/conditionalAccess/policies?$select=id,displayName,state,sessionControls'
        & $save @($ca | ForEach-Object {
                $session = & $given $_ 'sessionControls'
                $has = $(if ($null -eq $session) { $false } else { & $given $_ 'sessionControls.globalSecureAccessFilteringProfile' { param($x) $null -ne $x } })
                $row = [ordered]@{ Id = (& $given $_ 'id'); Name = (& $given $_ 'displayName'); State = (& $given $_ 'state'); HasSecurityProfile = $has }
                $cae = & $given $_ 'sessionControls.continuousAccessEvaluation'
                $row.ContinuousAccessEvaluation = $(if ($null -eq $session -or $null -eq $cae) { $null } else { & $given $_ 'sessionControls.continuousAccessEvaluation.mode' })
                if ($has -eq $true) { $row.SecurityProfileId = (& $given $_ 'sessionControls.globalSecureAccessFilteringProfile.profileId'); $row.SecurityProfileOn = (& $given $_ 'sessionControls.globalSecureAccessFilteringProfile.isEnabled') }
                $row
            }) 'gsa-08-conditional-access'
    } | Out-Null
    Invoke-PostureStep -Label 'Global Secure Access cloud firewall' -Folder $Folder -Script {
        # Each cloud firewall policy with how many of its rules are on. What a rule matches is not saved. Where the
        # rules could not be read, or a rule does not say whether it is on and none is, RulesOn is empty.
        $fw = & $get 'networkAccess/cloudFirewallPolicies'
        & $save @($fw | ForEach-Object {
                $item = $_
                $rules = & $try "cloud firewall rules of $(& $v $item 'name')" { , @(& $get "networkAccess/cloudFirewallPolicies/$(& $v $item 'id')/policyRules" | Where-Object { $_ }) }
                $states = @($rules | Where-Object { $_ } | ForEach-Object { & $v $_ 'settings.status' })
                $rulesOn = @($states | Where-Object { [string]$_ -eq 'enabled' }).Count
                [ordered]@{ Id = (& $given $item 'id'); Name = (& $given $item 'name'); Rules = $(if ($null -ne $rules) { @($rules).Count }); RulesOn = $(if ($null -eq $rules -or ($rulesOn -eq 0 -and @($states | Where-Object { $null -eq $_ }).Count)) { $null } else { $rulesOn }) }
            }) 'gsa-09-cloud-firewall'
    } | Out-Null
    Invoke-PostureStep -Label 'Global Secure Access filtering policies' -Folder $Folder -Script {
        # Each web content filtering policy: what it does and the kinds of rule it holds, with the web categories
        # its category rules name. Host names in a rule are counted, not saved.
        $pol = & $get 'networkAccess/filteringPolicies?$expand=policyRules'
        & $save @($pol | ForEach-Object {
                $rules = @(@(& $v $_ 'policyRules') | Where-Object { $_ })
                $categories = @($rules | Where-Object { [string](& $v $_ 'ruleType') -eq 'webCategory' } | ForEach-Object { @(& $v $_ 'destinations') } | Where-Object { $_ } | ForEach-Object { [string](& $v $_ 'name') } | Where-Object { $_ } | Sort-Object -Unique)
                [ordered]@{ Id = (& $given $_ 'id'); Name = (& $given $_ 'name'); Action = (& $given $_ 'action'); RuleTypes = @($rules | ForEach-Object { [string](& $v $_ 'ruleType') } | Where-Object { $_ } | Sort-Object -Unique); WebCategories = $(if ([object]::ReferenceEquals((& $given $_ 'policyRules'), $script:PostureNotReturned)) { $script:PostureNotReturned } else { , $categories }); HostRules = @($rules | Where-Object { [string](& $v $_ 'ruleType') -ne 'webCategory' }).Count }
            }) 'gsa-05-filtering-policies'
    } | Out-Null
    Invoke-PostureStep -Label 'Global Secure Access TLS inspection' -Folder $Folder -Script {
        # The TLS inspection policies with their default action, when each was last changed and how many rules of
        # its own bypass inspection (the system rule has the fixed priority 65000), and the certificates inspection
        # signs with: name, status and expiry, never the certificate.
        $tls = & $get 'networkAccess/tlsInspectionPolicies?$expand=policyRules'
        $certs = & $try 'TLS inspection certificates' { , @(& $get 'networkAccess/tls/externalCertificateAuthorityCertificates') }
        & $saveOne ([ordered]@{
                Policies         = @($tls | ForEach-Object {
                        $rules = @(@(& $v $_ 'policyRules') | Where-Object { $_ })
                        [ordered]@{ Id = (& $given $_ 'id'); Name = (& $given $_ 'name'); DefaultAction = (& $given $_ 'settings.defaultAction'); LastModifiedUtc = (& $given $_ 'lastModifiedDateTime' $utc); Rules = $rules.Count; BypassRules = @($rules | Where-Object { [string](& $v $_ 'action') -eq 'bypass' -and [string](& $v $_ 'priority') -ne '65000' }).Count }
                    })
                CertificatesRead = ($null -ne $certs)
                Certificates     = @($certs | Where-Object { $_ } | ForEach-Object { [ordered]@{ Name = (& $given $_ 'name'); Status = (& $given $_ 'status'); ExpiresUtc = (& $given $_ 'validity.endDateTime' $utc) } })
            }) 'gsa-06-tls-inspection'
    } | Out-Null
    Invoke-PostureStep -Label 'Global Secure Access private applications' -Folder $Folder -Script {
        # The applications reached through Private Access, Quick Access among them: whether each is on, whether it
        # asks for an assignment, whether anyone is assigned, and how many of the groups assigned hold another group
        # (NET-027). Who is assigned is not saved. Every application is listed, from two paged reads; who is assigned
        # takes a request per application and is asked for the first 500. Beyond them Assigned and NestedGroups are
        # empty, which is not known, never nobody, and the summary (gsa-07-private-apps-summary: Read is how many were
        # looked up, Total how many there are) says so. Quick Access is also looked for by its own tag, as Maester
        # does, should it not carry the tag of the others (verify).
        $select = "`$select=id,appId,displayName,accountEnabled,appRoleAssignmentRequired,tags"
        $apps = @(& $get "servicePrincipals?`$filter=tags/any(c:c eq 'IsAccessibleViaZTNAClient')&$select")
        $listed = @($apps | ForEach-Object { [string](& $v $_ 'id') })
        $apps += @(& $get "servicePrincipals?`$filter=tags/any(c:c eq 'NetworkAccessQuickAccessApplication')&$select" | Where-Object { [string](& $v $_ 'id') -notin $listed })
        $cut = Limit-PostureList -InputObject $apps -Limit 500
        # The first ones in the list are the ones looked up, by position.
        $place = @{ n = 0; looked = @($cut.Items).Count }
        $read = @($apps | ForEach-Object {
                $item = $_; $looked = $place.n -lt $place.looked; $place.n++
                @{ item = $item; assigned = $(if ($looked) { & $try "assignments of $(& $v $item 'displayName')" { & $assignmentsOf ([string](& $v $item 'id')) } }) }
            })
        $holds = & $nestingOf @($read | Where-Object { $_.assigned } | ForEach-Object { $_.assigned.groups } | Sort-Object -Unique)
        & $save @($read | ForEach-Object {
                $item = $_.item
                [ordered]@{
                    Name = (& $given $item 'displayName'); AppId = (& $given $item 'appId'); QuickAccess = (@(& $v $item 'tags') -contains 'NetworkAccessQuickAccessApplication'); Enabled = (& $given $item 'accountEnabled')
                    AssignmentRequired = (& $given $item 'appRoleAssignmentRequired'); Assigned = $(if ($_.assigned) { $_.assigned.any }); NestedGroups = (& $nestedCount $_.assigned $holds)
                }
            }) 'gsa-07-private-apps' $true
        & $saveOne $cut.Coverage 'gsa-07-private-apps-summary'
    } | Out-Null
    Invoke-PostureStep -Label 'Global Secure Access remote networks and signaling' -Folder $Folder -Script {
        $rn = @(& $get 'networkAccess/connectivity/remoteNetworks')
        $sig = & $try 'signaling setting' { & $one 'networkAccess/settings/conditionalAccess' }
        $since = $AsOf.AddDays(-30)
        # Deployments of the last 30 days: how many, and how many failed.
        $deployments = & $try 'deployments' { , @(& $get 'networkAccess/deployments' | Where-Object { $when = $(if (& $v $_ 'deploymentEndDateTime') { & $v $_ 'deploymentEndDateTime' } else { & $v $_ 'lastModifiedDateTime' }); $when -and (ConvertTo-PostureUtcDateTime $when) -ge $since }) }
        # Devices the service has seen in the last week (verify the function and its field on a live run).
        $stamp = { param([datetime] $d) $d.ToString('yyyy-MM-ddTHH:mm:ssZ') }
        $devices = & $try 'device usage' { & $v (& $one "networkAccess/reports/getDeviceUsageSummary(startDateTime=$(& $stamp $AsOf.AddDays(-7)),endDateTime=$(& $stamp $AsOf),activityPivotDateTime=$(& $stamp $AsOf.AddDays(-1)))") 'totalDeviceCount' }
        & $saveOne ([ordered]@{
                RemoteNetworks            = $rn.Count
                SignalingStatus           = (& $given $sig 'signalingStatus')
                Licensed                  = @($Licensed)
                # Universal tenant restrictions: whether traffic is tagged with the tenant's restrictions policy.
                TenantRestrictionsTagging = (& $try 'tenant restrictions setting' { & $v (& $one 'networkAccess/settings/crossTenantAccess') 'networkPacketTaggingStatus' })
                PrivateNetworks           = (& $try 'private networks' { @(& $get 'networkAccess/privateNetworks').Count })
                DeploymentsRecent         = $(if ($null -ne $deployments) { @($deployments).Count })
                DeploymentsFailed         = $(if ($null -ne $deployments) { @($deployments | Where-Object { [string](& $v $_ 'status.deploymentStage') -eq 'failed' }).Count })
                DevicesSeen               = $devices
                # The built-in "All Compliant Network locations" location Conditional Access can name, when it exists.
                CompliantNetworkLocations = (& $try 'compliant network location' { , @(Invoke-PostureGraphRequest -Uri "identity/conditionalAccess/namedLocations?`$filter=isof('microsoft.graph.compliantNetworkNamedLocation')" -ApiVersion beta | ForEach-Object { [string](& $v $_ 'id') } | Where-Object { $_ }) })
            }) 'gsa-03-settings'
    } | Out-Null
    return @{ files = $files.ToArray() }
}
