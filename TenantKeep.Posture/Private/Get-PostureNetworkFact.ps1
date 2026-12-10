# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureNetworkFact {
    <#
    .SYNOPSIS
        Fact provider for the network domain: Global Secure Access (Entra Internet Access and Private Access). Which
        traffic forwarding profiles are on and who gets them, what the security profiles do to internet traffic
        (web filtering, threat intelligence, TLS inspection, file and prompt policies), how Private Access
        applications are assigned and protected, and what Conditional Access is told about the network.
    .DESCRIPTION
        The Entra collector reads Global Secure Access only where the tenant holds Internet Access or Private Access,
        so a tenant without either has no evidence here; the checks then read as needing the licence, or as covered
        when the profile names another secure web gateway (swg) or ZTNA vendor.

        A security profile applies when it is on and is either the baseline profile, which covers all traffic, or
        handed out by at least one Conditional Access policy that is enabled, with that session control on (Graph's
        beta policies, in gsa-08-conditional-access: v1.0, which policies.json is read from, does not carry the
        control). A policy linked to a profile that applies to nobody protects nobody, so the checks on what is
        filtered look only at links that are on, on profiles that apply.

        A setting the collector could not read is empty in the evidence, and the check that needs it has no answer.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter()] [System.Collections.IDictionary] $OrgProfile = @{},
        [Parameter()] [System.Collections.IDictionary] $Thresholds = @{},
        [datetime] $AsOf = [datetime]::UtcNow
    )

    $ErrorActionPreference = 'Stop'
    $t = @{ tlsCertificateWarningDays = 90; tlsBypassReviewDays = 90 }
    foreach ($k in @($Thresholds.Keys)) { $t[$k] = $Thresholds[$k] }
    $load = { param([string] $Name) Read-PostureEvidenceFile -Folder $Evidence -Name $Name }
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    $fp = & $load 'gsa-01-forwarding-profiles'
    if ($null -eq $fp) { return @{ available = $false; reason = 'Global Secure Access was not read: the tenant holds no Internet Access or Private Access licence, or NetworkAccess.Read.All was not consented.' } }
    $facts = [ordered]@{}; $affected = [ordered]@{}; $notEvaluated = @{}; $notes = @{}
    # Checks judged on part of a list (the engine's partial: a gap found fails, none found is no answer).
    $partial = @{}
    $again = "Collect Entra again with this version ($(Get-PostureResumeCommand -Collector Entra)) and check errors.txt."
    $missing = { param([string[]] $Ids, [string] $File) foreach ($id in $Ids) { $notEvaluated[$id] = "$File.json was not collected. $again" } }
    $unread = { param([string[]] $Ids, [string] $What) foreach ($id in $Ids) { $notEvaluated[$id] = "$What could not be read. $again" } }
    $enabled = { param($o) [string](& $v $o 'State') -eq 'enabled' }
    # True, false, or null for not known: a state the file does not carry is neither on nor off.
    $isOn = { param($o) $s = & $v $o 'State'; $(if ($null -eq $s) { $null } else { [string]$s -eq 'enabled' }) }
    $all = { $unknown = $false; foreach ($x in $args) { if ($x -eq $false) { return $false }; if ($null -eq $x) { $unknown = $true } }; $(if ($unknown) { $null } else { $true }) }
    $any = { $unknown = $false; foreach ($x in $args) { if ($x -eq $true) { return $true }; if ($null -eq $x) { $unknown = $true } }; $(if ($unknown) { $null } else { $false }) }

    # ---- NET-026 and NET-027 (Maester's MT.1189 and MT.1192): no group assigned to a forwarding profile, or to a private
    # application, holds another group. Microsoft gives a profile or an application to a group's direct members only.
    # Every profile and application is judged, on or off, as Maester judges them. NestedGroups is empty where who is
    # assigned, or what a group holds, could not be read, and is not there in a file an earlier version wrote: neither
    # is an answer, and one with a count above 0 fails whatever the others say.
    $nesting = {
        param([string] $Id, [string] $Fact, $Rows, [string] $What, [string] $File)
        $said = @($Rows | Where-Object { $null -ne (& $v $_ 'NestedGroups') })
        $nested = @($said | Where-Object { (Get-PostureNumber $_ 'NestedGroups') -gt 0 })
        $facts[$Fact] = $nested.Count
        $affected[$Fact] = @($nested | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Name'); detail = "$(Format-PostureCount (& $v $_ 'NestedGroups') 'assigned group' 'assigned groups') with another group inside" } })
        if ($said.Count -lt @($Rows).Count) {
            $short = "$(@($Rows).Count - $said.Count) of $(@($Rows).Count) $What do not say whether a group assigned to them holds another group ($File.json)"
            $partial[$Id] = @{ note = "Judged on the others; $short."; noAnswer = "$short. $again" }
        }
    }
    $profileRows = @($fp | Where-Object { $_ })
    if ($profileRows.Count -eq 0) { $notEvaluated['NET-026'] = 'Microsoft returned no traffic forwarding profile.' }
    else { & $nesting 'NET-026' 'forwardingProfilesNestedGroups' $profileRows 'traffic forwarding profiles' 'gsa-01-forwarding-profiles' }

    # ---- Forwarding profiles: which are on (NET-001 to NET-003), and whether one that asks for an assignment has anyone assigned (NET-016) ----
    $profilesOn = @($fp | Where-Object { $_ -and (& $enabled $_) })
    # A profile that does not say whether it is on, or which traffic it forwards, could be the one asked for: with none
    # known to be on, the answer is not known.
    $on = {
        param([string] $type)
        $states = @($fp | Where-Object { $_ -and (& $v $_ 'TrafficForwardingType') -in $type, $null } | ForEach-Object { $s = & $isOn $_; if ($s -eq $true -and $null -eq (& $v $_ 'TrafficForwardingType')) { $null } else { $s } })
        & $any @states
    }
    $facts.microsoftProfileEnabled = & $on 'm365'
    $facts.internetProfileEnabled = & $on 'internet'
    $facts.privateProfileEnabled = & $on 'private'
    # NET-002: the Internet profile is handed to someone: it asks for no assignment, or someone is assigned.
    $reaches = { param($o) $required = & $v $o 'AssignmentRequired'; $assigned = & $v $o 'Assigned'; & $any $(if ($null -eq $required) { $null } else { $required -eq $false }) $(if ($null -eq $assigned) { $null } else { $assigned -eq $true }) }
    $internet = @($profilesOn | Where-Object { [string](& $v $_ 'TrafficForwardingType') -eq 'internet' })
    $reachList = @($internet | ForEach-Object { & $reaches $_ })
    $facts.internetProfileReachesPeople = & $any @reachList
    $affected.internetProfileReachesPeople = @($internet | Where-Object { (& $reaches $_) -eq $false } | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Name'); detail = 'on, with nobody assigned' } })
    if ($profilesOn.Count -eq 0) { $notEvaluated['NET-016'] = 'No traffic forwarding profile is on; NET-001 to NET-003 ask for them.' }
    else {
        $known = @($profilesOn | Where-Object { $null -ne (& $v $_ 'AssignmentRequired') -and $null -ne (& $v $_ 'Assigned') })
        # On, asking for an assignment, and nobody assigned: the profile reaches no one.
        $empty = @($known | Where-Object { (& $v $_ 'AssignmentRequired') -eq $true -and (& $v $_ 'Assigned') -ne $true })
        $facts.forwardingProfilesUnassigned = $(if ($empty.Count -gt 0) { $empty.Count } elseif ($known.Count -lt $profilesOn.Count) { $null } else { 0 })
        $affected.forwardingProfilesUnassigned = @($empty | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Name'); detail = 'on, with nobody assigned' } })
        if ($null -eq $facts.forwardingProfilesUnassigned) { $notEvaluated['NET-016'] = "Who the forwarding profiles are assigned to could not be read. $again" }
    }

    # NET-002's count of web filtering policies is taken from the security profiles below: gsa-02-filtering-profiles
    # counts every kind of link, on profiles that may reach nobody.

    # ---- Tenant settings: signaling (NET-004), tenant restrictions (NET-017), private networks (NET-022), deployments (NET-023) ----
    $st = & $load 'gsa-03-settings'
    if ($null -eq $st -or $null -eq (& $v $st 'SignalingStatus')) { $notEvaluated['NET-004'] = 'The Global Secure Access signaling setting was not read (check errors.txt).' }
    else { $facts.signalingEnabled = [string](& $v $st 'SignalingStatus') -eq 'enabled' }
    $setting = { param([string] $Name) $(if ($null -eq $st) { $null } else { & $v $st $Name }) }
    $tagging = & $setting 'TenantRestrictionsTagging'
    $xtap = & $load '02-cross-tenant-access-defaults'
    if ($null -eq $tagging) { & $unread @('NET-017') 'The universal tenant restrictions setting' }
    elseif ($null -eq $xtap) { & $missing @('NET-017') '02-cross-tenant-access-defaults' }
    else {
        $facts.tenantRestrictionsTagging = [string]$tagging -eq 'enabled'
        # What the tenant restrictions policy says by default about other tenants: blocked for all users and for all
        # applications. A block on a few of either leaves the rest free to sign in elsewhere.
        $blocks = {
            param([string] $Part, [string] $Target)
            $access = & $v $xtap "tenantRestrictions.$Part.accessType"
            $at = Resolve-PostureValuePath -Object $xtap -Path "tenantRestrictions.$Part.targets"
            $names = @(@($at.value) | Where-Object { $_ } | ForEach-Object { & $v $_ 'target' })
            $hit = $(if (-not $at.found -or $null -eq $at.value) { $null } elseif ($names -contains $Target) { $true } elseif (@($names | Where-Object { $null -eq $_ }).Count) { $null } else { $false })
            & $all $(if ($null -eq $access) { $null } else { [string]$access -eq 'blocked' }) $hit
        }
        $facts.tenantRestrictionsBlockByDefault = & $all (& $blocks 'usersAndGroups' 'AllUsers') (& $blocks 'applications' 'AllApplications')
    }
    # A read the collector tried and Graph did not answer says so (NotRead): both addresses are missing from Microsoft's
    # published beta schema (checked 2026-12-04), so collecting again may well give the same answer.
    # Graph's message is quoted as a sentence of its own, so it ends with a full stop (one cut at 300 characters has none).
    $whyNot = { param([string] $Name) $t = $(if ($null -eq $st) { $null } else { ([string](Get-PostureText $st "NotRead.$Name")).TrimEnd() }); $(if (-not $t) { $null } elseif ($t -match '[.!?]$') { $t } else { "$t." }) }
    # $whyNot gives $null for a message that is missing, empty or only spaces, and then the read is reported as not
    # collected ($unread) instead of quoted, so a reason never holds an empty quote. Whether each address is retired is
    # (verify) on a tenant with Global Secure Access; the reasons say "may be retired" in plain words.
    $privateWhy = & $whyNot 'PrivateNetworks'; $deployWhy = & $whyNot 'DeploymentsRecent'
    if ($null -eq (& $setting 'PrivateNetworks')) {
        if ($privateWhy) { $notEvaluated['NET-022'] = "Microsoft Graph did not answer the read of private networks (beta networkAccess/privateNetworks): $privateWhy That address is not in Microsoft's published Graph beta schema, and Microsoft documents no other way to read private networks, so it may be retired or not yet public. Check the private networks in the Global Secure Access admin center." }
        else { & $unread @('NET-022') 'The private networks' }
    }
    else { $facts.privateNetworks = [int](& $setting 'PrivateNetworks') }
    if ($null -eq (& $setting 'DeploymentsRecent')) {
        if ($deployWhy) { $notEvaluated['NET-023'] = "Microsoft Graph did not answer the read of the deployment log (beta networkAccess/deployments): $deployWhy Microsoft's published Graph beta schema marks this read deprecated, with a removal date of 2024-10-10, though its documentation still lists it, so it may be retired. Check recent deployments in the Global Secure Access admin center." }
        else { & $unread @('NET-023') 'The deployment log' }
    }
    else {
        $facts.deploymentsRecent = [int](& $setting 'DeploymentsRecent'); $facts.deploymentsFailed = [int](& $setting 'DeploymentsFailed')
        if ($facts.deploymentsRecent -eq 0) { $notEvaluated['NET-023'] = 'No change to Global Secure Access was deployed in the last 30 days.' }
    }

    # ---- Security profiles and what is linked to them (NET-005 to NET-009, NET-012 to NET-015) ----
    $linked = 'NET-005', 'NET-006', 'NET-007', 'NET-008', 'NET-009', 'NET-012', 'NET-013', 'NET-014', 'NET-015'
    $profiles = & $load 'gsa-04-security-profiles'
    $caRead = & $load 'gsa-08-conditional-access'
    $caRows = @($caRead | Where-Object { $_ })
    $appliedTls = $false
    if ($null -eq $profiles) { & $missing (@('NET-002') + $linked) 'gsa-04-security-profiles' }
    else {
        # What Conditional Access hands out: a policy that is enabled, whose session control for a security profile is
        # on. Report-only and disabled policies hand out nothing.
        $handedOut = {
            param($SecurityProfile)
            if ($null -eq $caRead) { return $null }
            $id = [string](& $v $SecurityProfile 'Id')
            $answers = @($caRows | ForEach-Object {
                    $has = & $v $_ 'HasSecurityProfile'; $named = [string](& $v $_ 'SecurityProfileId'); $turnedOn = & $v $_ 'SecurityProfileOn'
                    $same = $(if ($null -eq $has) { $null } elseif ($has -ne $true) { $false } elseif (-not $id -or -not $named) { $null } else { $named -eq $id })
                    & $all (& $isOn $_) $same $(if ($null -eq $turnedOn -and $has -ne $false) { $null } else { $turnedOn -eq $true })
                })
            & $any @answers
        }
        # Each profile with whether it is the baseline (the fixed priority 65000) and whether it applies.
        $pr = @($profiles | Where-Object { $_ } | ForEach-Object {
                $isBase = $(if ((& $v $_ 'Baseline') -eq $true) { $true } elseif ($null -eq (& $v $_ 'Priority')) { $null } else { $false })
                $stateOn = & $isOn $_
                $handed = $(if ($isBase -eq $true) { $false } else { & $handedOut $_ })
                $linksAt = Resolve-PostureValuePath -Object $_ -Path 'Links'
                @{ row = $_; baseline = (& $all $stateOn $isBase); handed = (& $all $stateOn $(if ($null -eq $isBase) { $null } else { -not $isBase }) $handed); applies = (& $all $stateOn (& $any $isBase $handed)); linksKnown = ($linksAt.found -and $null -ne $linksAt.value); links = @(@($linksAt.value) | Where-Object { $_ }) }
            })
        # A link to the 'All websites' policy Microsoft puts in every tenant lets everything through, so it filters
        # nothing; a link whose policy does not say its name is not known to be another one.
        $allowAll = 'All websites'
        $configured = { param($Link) $name = [string](& $v $Link 'Policy'); $(if (-not $name -or -not [string](& $v $Link 'PolicyId')) { $null } else { $name -ne $allowAll }) }
        # Whether a link of a kind is on, on a profile of the set (applies, baseline).
        $linkedOn = {
            param([string] $Set, [string] $Kind, [scriptblock] $Also)
            $answers = @($pr | ForEach-Object {
                    $p = $_
                    if (-not $p.linksKnown) { & $all $p[$Set] $null }
                    foreach ($l in @($p.links | Where-Object { [string](& $v $_ 'Kind') -eq $Kind })) { & $all $p[$Set] (& $isOn $l) $(if ($Also) { & $Also $l } else { $true }) }
                })
            & $any @answers
        }
        $facts.securityProfiles = $pr.Count
        $facts.webFilteringApplied = & $linkedOn 'applies' 'webFiltering'
        # NET-002: the web filtering policies that reach someone, each counted once however many profiles link it.
        $reaching = @{}; $maybe = $false
        foreach ($p in $pr) {
            if (-not $p.linksKnown -and $p.applies -ne $false) { $maybe = $true }
            foreach ($l in @($p.links | Where-Object { [string](& $v $_ 'Kind') -eq 'webFiltering' })) {
                $answer = & $all $p.applies (& $isOn $l) (& $configured $l)
                if ($answer) { $reaching[[string](& $v $l 'PolicyId')] = $true } elseif ($null -eq $answer) { $maybe = $true }
            }
        }
        $facts.webFilteringPolicies = $(if ($reaching.get_Count() -eq 0 -and $maybe) { $null } else { $reaching.get_Count() })
        $handedSure = @($pr | Where-Object { $_.handed -eq $true }).Count
        $facts.profilesByConditionalAccess = $(if ($handedSure -eq 0 -and @($pr | Where-Object { $null -eq $_.handed }).Count) { $null } else { $handedSure })
        $facts.baselineWebFiltering = & $linkedOn 'baseline' 'webFiltering' $configured
        $facts.tlsInspectionApplied = & $linkedOn 'applies' 'tlsInspection'
        # NET-012 asks for the floor: threat intelligence on the baseline profile, which reaches all traffic. A policy
        # on a profile that Conditional Access hands to some people leaves the rest without it.
        $facts.threatIntelligenceOnBaseline = & $linkedOn 'baseline' 'threatIntelligence'
        $facts.filePolicyApplied = & $linkedOn 'applies' 'file'
        $facts.promptPolicyApplied = & $linkedOn 'applies' 'prompt'
        $facts.cloudFirewallOnBaseline = & $linkedOn 'baseline' 'cloudFirewall'
        # NET-015: a firewall policy with no rule that is on decides nothing.
        $firewalls = & $load 'gsa-09-cloud-firewall'
        $ruleOn = {
            param($Link)
            $id = [string](& $v $Link 'PolicyId')
            $count = $(if ($id) { $row = $firewalls | Where-Object { $_ -and [string](& $v $_ 'Id') -eq $id } | Select-Object -First 1; & $v $row 'RulesOn' } else { $null })
            $(if ($null -eq $count) { $null } else { [int]$count -gt 0 })
        }
        $facts.cloudFirewallRuleOn = & $linkedOn 'baseline' 'cloudFirewall' $ruleOn
        $appliedTls = $facts.tlsInspectionApplied
        # Profiles that are on, hold a link and apply to nobody: neither the baseline nor handed out by a policy.
        $affected.webFilteringApplied = @($pr | Where-Object { (& $isOn $_.row) -eq $true -and $_.applies -eq $false -and $_.links.Count -gt 0 } | ForEach-Object { [ordered]@{ name = [string](& $v $_.row 'Name'); detail = 'on, with policies linked, and no enabled Conditional Access policy hands it out' } })
        if ($null -eq (& $setting 'RemoteNetworks')) { & $unread @('NET-015') 'The remote networks' }
        elseif ([int](& $setting 'RemoteNetworks') -eq 0) { $notEvaluated['NET-015'] = 'No remote network (branch office) is connected to Global Secure Access.' }
        else { $facts.remoteNetworks = [int](& $setting 'RemoteNetworks') }

        # NET-008: the categories a web filtering policy that applies blocks. A category is open when no applied policy
        # blocks it, and also when, on an applied profile, a policy that lets the category through comes before the one
        # that blocks it: the links of a profile are taken in the order of their priority, so the block is never reached.
        $policies = & $load 'gsa-05-filtering-policies'
        if ($null -eq $policies) { & $missing @('NET-008') 'gsa-05-filtering-policies' }
        else {
            $byId = @{}
            foreach ($policy in @($policies | Where-Object { $_ -and (& $v $_ 'Id') })) { $byId[[string](& $v $policy 'Id')] = $policy }
            # One entry per link that may count: its profile, whether it is known to apply and be on, and its policy.
            $filters = @(foreach ($p in $pr) {
                    foreach ($l in @($p.links | Where-Object { [string](& $v $_ 'Kind') -eq 'webFiltering' })) {
                        $live = & $all $p.applies (& $isOn $l)
                        if ($live -eq $false) { continue }
                        $policyId = [string](& $v $l 'PolicyId')
                        $policy = $(if ($policyId) { $byId[$policyId] })
                        # A policy the list of policies does not hold: there is nothing to read its categories from.
                        $categories = $(if ($policy) { Resolve-PostureValuePath -Object $policy -Path 'WebCategories' } else { @{ found = $false; value = $null } })
                        $action = [string]$(if ($null -ne (& $v $l 'Action')) { & $v $l 'Action' } elseif ($policy) { & $v $policy 'Action' })
                        $name = [string]$(if ($policy) { & $v $policy 'Name' })
                        @{ profile = $p; live = $live; order = (& $v $l 'Priority'); action = $action; name = $name; known = ($categories.found -and $null -ne $categories.value); categories = @(@($categories.value) | Where-Object { $_ } | ForEach-Object { [string]$_ }) }
                    }
                })
            # block, allow, none (no link of the profile names the category), or unknown.
            $verdict = {
                param($SecurityProfile, [string] $Category)
                if ($SecurityProfile.applies -eq $false) { return 'none' }
                $here = @($filters | Where-Object { [object]::ReferenceEquals($_.profile, $SecurityProfile) -and (-not $_.known -or $_.categories -contains $Category) })
                # The 'All websites' policy is Microsoft's and blocks nothing: it never counts as a block.
                $here = @($here | Where-Object { -not ($_.name -eq $allowAll -and $_.action -eq 'block') })
                if (-not $SecurityProfile.linksKnown) { return 'unknown' }
                if ($here.Count -eq 0) { return 'none' }
                if (@($here | Where-Object { -not $_.known -or $null -eq $_.live -or -not $_.action -or ($_.action -eq 'block' -and -not $_.name) }).Count) { return 'unknown' }
                $kinds = @($here | ForEach-Object { $_.action -eq 'block' } | Select-Object -Unique)
                if ($kinds.Count -eq 1) { return $(if ($kinds[0]) { 'block' } else { 'allow' }) }
                if (@($here | Where-Object { $null -eq $_.order }).Count) { return 'unknown' }
                $first = ($here | ForEach-Object { [long]$_.order } | Measure-Object -Minimum).Minimum
                $(if (@($here | Where-Object { [long]$_.order -eq $first -and $_.action -ne 'block' }).Count) { 'allow' } else { 'block' })
            }
            $blocked = @($filters | Where-Object { $_.live -eq $true -and $_.action -eq 'block' -and $_.name -and $_.name -ne $allowAll } | ForEach-Object { $_.categories } | Sort-Object -Unique)
            $highRisk = [ordered]@{ CriminalActivity = 'Criminal activity'; Hacking = 'Hacking'; IllegalSoftware = 'Illegal software' }
            $open = [System.Collections.Generic.List[object]]::new(); $unsure = $false
            foreach ($category in @($highRisk.get_Keys())) {
                $said = @($pr | ForEach-Object { @{ profile = [string](& $v $_.row 'Name'); says = (& $verdict $_ $category) } })
                $allowing = @($said | Where-Object { $_.says -eq 'allow' })
                if ($allowing.Count) { $open.Add([ordered]@{ name = [string]$highRisk[$category]; detail = "let through on $(@($allowing | ForEach-Object { $_.profile }) -join ', '), where no block comes before it" }) }
                elseif (@($said | Where-Object { $_.says -eq 'unknown' }).Count) { $unsure = $true }
                elseif (@($said | Where-Object { $_.says -eq 'block' }).Count -eq 0) { $open.Add([ordered]@{ name = [string]$highRisk[$category]; detail = 'no web filtering policy that applies blocks this category' }) }
            }
            $facts.webCategoriesBlocked = $(if ($blocked.Count -eq 0 -and $unsure) { $null } else { $blocked.Count })
            $facts.highRiskCategoriesOpen = $(if ($open.Count -eq 0 -and $unsure) { $null } else { $open.Count })
            $affected.highRiskCategoriesOpen = @($open)
        }
        # What turns on a profile that is not the baseline has no answer without the policies that hand it out.
        if ($null -eq $caRead) {
            $waits = @(
                if ($null -eq $facts.webFilteringPolicies -and $facts.internetProfileEnabled -and $facts.internetProfileReachesPeople -ne $false) { 'NET-002' }
                if ($null -eq $facts.webFilteringApplied) { 'NET-005' }
                if ($null -eq $facts.profilesByConditionalAccess) { 'NET-006' }
                if ($facts.Contains('highRiskCategoriesOpen') -and $null -eq $facts.highRiskCategoriesOpen -and $facts.webCategoriesBlocked -ne 0) { 'NET-008' }
                if ($null -eq $facts.tlsInspectionApplied) { 'NET-009' }
                if ($null -eq $facts.filePolicyApplied) { 'NET-013' }
                if ($null -eq $facts.promptPolicyApplied) { 'NET-014' }
            )
            & $missing $waits 'gsa-08-conditional-access'
        }
    }

    # ---- TLS inspection: the certificates it signs with (NET-010) and its own bypass rules (NET-011) ----
    $tls = & $load 'gsa-06-tls-inspection'
    if ($null -eq $tls) { & $missing @('NET-010', 'NET-011') 'gsa-06-tls-inspection' }
    else {
        $tlsPolicies = @(@(& $v $tls 'Policies') | Where-Object { $_ })
        if ($tlsPolicies.Count -eq 0) { foreach ($id in 'NET-010', 'NET-011') { $notEvaluated[$id] = 'There is no TLS inspection policy; NET-009 asks for one.' } }
        else {
            if ((& $v $tls 'CertificatesRead') -ne $true) { & $unread @('NET-010') 'The TLS inspection certificates' }
            else {
                $certs = @(@(& $v $tls 'Certificates') | Where-Object { $_ })
                $left = { param($c) $e = ConvertTo-PostureUtcDateTime (& $v $c 'ExpiresUtc'); if ($e) { [int][Math]::Floor(($e - $AsOf).TotalDays) } else { $null } }
                $inUse = @($certs | Where-Object { [string](& $v $_ 'Status') -in 'active', 'enabled', 'expiring', 'expired' })
                $soon = @($inUse | Where-Object { $d = & $left $_; [string](& $v $_ 'Status') -in 'expiring', 'expired' -or ($null -ne $d -and $d -le [int]$t.tlsCertificateWarningDays) })
                $facts.tlsCertificates = $inUse.Count
                $facts.tlsCertificatesExpiring = $soon.Count
                $affected.tlsCertificatesExpiring = @($soon | ForEach-Object { $d = & $left $_; [ordered]@{ name = [string](& $v $_ 'Name'); detail = $(if ($null -eq $d) { [string](& $v $_ 'Status') } elseif ($d -lt 0) { "expired $(-$d) days ago" } else { "expires in $d days" }) } })
                if ($inUse.Count -eq 0) { $notEvaluated['NET-010'] = 'No TLS inspection certificate is in use.' }
            }
            # A policy with bypass rules of its own that nobody has changed for a long time: the exceptions were not looked at.
            $withBypass = @($tlsPolicies | Where-Object { [int](& $v $_ 'BypassRules') -gt 0 })
            $age = { param($p) $m = ConvertTo-PostureUtcDateTime (& $v $p 'LastModifiedUtc'); if ($m) { [int][Math]::Floor(($AsOf - $m).TotalDays) } else { $null } }
            $stale = @($withBypass | Where-Object { $d = & $age $_; $null -ne $d -and $d -gt [int]$t.tlsBypassReviewDays })
            $undated = @($withBypass | Where-Object { $null -eq (& $age $_) })
            $facts.tlsBypassRules = [int](@($withBypass | ForEach-Object { [int](& $v $_ 'BypassRules') }) + 0 | Measure-Object -Sum).Sum
            $facts.tlsBypassPoliciesStale = $(if ($stale.Count -gt 0) { $stale.Count } elseif ($undated.Count -gt 0) { $null } else { 0 })
            $affected.tlsBypassPoliciesStale = @($stale | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Name'); detail = "$(Format-PostureCount ([int](& $v $_ 'BypassRules')) 'bypass rule' 'bypass rules'), last changed $(& $age $_) days ago" } })
            if ($withBypass.Count -eq 0) { $notEvaluated['NET-011'] = 'No TLS inspection policy has a bypass rule of its own.' }
            elseif ($null -eq $facts.tlsBypassPoliciesStale) { $notEvaluated['NET-011'] = "When the TLS inspection policies were last changed could not be read. $again" }
        }
    }
    if ($appliedTls -eq $false -and -not $notEvaluated.ContainsKey('NET-010') -and $null -ne $profiles) { $notEvaluated['NET-010'] = 'TLS inspection is not linked to a security profile that applies; NET-009 asks for that first.' }

    # ---- Continuous access evaluation (NET-019): an enabled policy whose session control turns it off. From the beta read: ----
    # v1.0, which policies.json is read from, does not carry the control (verify), so the snapshot cannot say.
    # No control, and any mode but disabled, is on. A policy that does not say, and could be on, is unknown.
    if ($null -eq $caRead) { & $missing @('NET-019') 'gsa-08-conditional-access' }
    else {
        $caeAnswers = @($caRows | ForEach-Object { @{ row = $_; off = (& $all (& $isOn $_) $(if (Test-PostureValuePresent $_ 'ContinuousAccessEvaluation') { [string](& $v $_ 'ContinuousAccessEvaluation') -eq 'disabled' } else { $null })) } })
        $caeOff = @($caeAnswers | Where-Object { $_.off -eq $true } | ForEach-Object { $_.row })
        $caeUnknown = @($caeAnswers | Where-Object { $null -eq $_.off }).Count
        $facts.policiesDisablingCae = $(if ($caeOff.Count -eq 0 -and $caeUnknown -gt 0) { $null } else { $caeOff.Count })
        $affected.policiesDisablingCae = @($caeOff | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Name'); detail = 'turns continuous access evaluation off' } })
        if ($caeOff.Count -eq 0 -and $caeUnknown -gt 0) { $notEvaluated['NET-019'] = "$(Format-PostureCount $caeUnknown 'row of gsa-08-conditional-access.json does' 'rows of gsa-08-conditional-access.json do') not say whether the policy turns continuous access evaluation off. $again" }
    }

    # ---- Conditional Access and the network: the compliant network (NET-018), Private Access applications (NET-021) ----
    $raw = & $load 'policies'
    $caPolicies = $(if ($null -eq $raw) { $null } else { @($(if ($raw -is [System.Collections.IDictionary] -and $raw.Contains('value')) { $raw['value'] } else { $raw }) | Where-Object { $_ -and [string](& $v $_ 'state') -eq 'enabled' }) })
    if ($null -eq $caPolicies) { & $missing @('NET-018', 'NET-021', 'NET-025', 'NET-030') 'policies' }
    else {
        # Read straight from the object: an empty list (the location does not exist) is an answer, and passing it
        # through a script block would turn it into nothing, which here means "not read".
        $compliant = $null; $compliantRead = $false
        if ($st -is [System.Collections.IDictionary]) { if ($st.Contains('CompliantNetworkLocations')) { $compliant = $st['CompliantNetworkLocations'] } }
        elseif ($st -and $st.PSObject.Properties['CompliantNetworkLocations']) { $compliant = (Get-PostureValue $st 'CompliantNetworkLocations') }
        if ($null -ne $compliant) { $compliantRead = $true }
        if (-not $compliantRead) { & $unread @('NET-018') 'The compliant network location' }
        else {
            $ids = @($compliant | Where-Object { $_ } | ForEach-Object { [string]$_ })
            $facts.compliantNetworkLocation = $ids.Count -gt 0
            # A policy that requires the compliant network: it blocks every location except that one. A policy that asks
            # for something else outside it, or that names it as a place to block, lets people in from elsewhere.
            # Null where the list is not in the snapshot; a policy with no location condition or no grant control has
            # an answer, which is no.
            $holds = {
                param($Policy, [string] $Above, [string] $Name, [string[]] $Wanted)
                $up = Resolve-PostureValuePath -Object $Policy -Path $Above
                if ($up.found -and $null -eq $up.value) { return $false }
                $at = Resolve-PostureValuePath -Object $Policy -Path "$Above.$Name"
                if (-not $at.found) { return $null }
                @(@($at.value) | Where-Object { $_ -and [string]$_ -in $Wanted }).Count -gt 0
            }
            $using = @($caPolicies | ForEach-Object { & $all (& $holds $_ 'conditions.locations' 'includeLocations' @('All')) (& $holds $_ 'conditions.locations' 'excludeLocations' $ids) (& $holds $_ 'grantControls' 'builtInControls' @('block')) })
            $requiring = @($using | Where-Object { $_ -eq $true }).Count
            $facts.compliantNetworkPolicies = $(if ($requiring -eq 0 -and @($using | Where-Object { $null -eq $_ }).Count) { $null } else { $requiring })
        }
    }

    # What the enabled policies ask of each application, on every one of the list.
    # Asked of everyone, of this application or of all, at every sign-in (Test-PostureCaAppRequirement). A policy
    # for named people, a platform, a location or one kind of client asks some: whether that is everyone the
    # application is assigned to, from everywhere, is not in the evidence, so it neither passes nor fails.
    $coverage = {
        param([object[]] $List, [string] $Requirement, [string] $Id, [string] $Fact, [string] $Detail, [string] $What)
        $bare = [System.Collections.Generic.List[object]]::new(); $open = [System.Collections.Generic.List[string]]::new(); $why = [System.Collections.Generic.List[string]]::new()
        foreach ($app in $List) {
            $reads = @($caPolicies | ForEach-Object { Test-PostureCaAppRequirement -Policy $_ -AppId ([string](& $v $app 'AppId')) -Requirement $Requirement })
            if (@($reads | Where-Object { $_.answer -eq 'covers' }).Count -gt 0) { continue }
            $some = @($reads | Where-Object { $_.answer -in 'partly', 'unsaid' })
            if ($some.Count -eq 0) { $bare.Add($app); continue }
            $open.Add([string](& $v $app 'Name')); foreach ($x in $some) { foreach ($y in $x.why) { if (-not $why.Contains($y)) { $why.Add($y) } } }
        }
        $facts[$Fact] = $(if ($bare.Count -gt 0 -or $open.Count -eq 0) { $bare.Count } else { $null })
        $affected[$Fact] = @($bare | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Name'); detail = $Detail } })
        if ($open.Count -eq 0) { return }
        $said = "$(Format-PostureCount $open.Count 'application has' 'applications have') only a policy that asks some for $What, or one the snapshot does not settle (by $($why -join ', ')): $(@($open | Select-Object -First 5) -join ', ')$(if ($open.Count -gt 5) { " and $($open.Count - 5) more" })."
        if ($bare.Count -gt 0) { $notes[$Id] = (@($notes[$Id], "Not counted: $said") | Where-Object { $_ }) -join ' ' }
        else { $notEvaluated[$Id] = "$said Whether that covers everyone who reaches them is not in the evidence. A policy for all users settles it." }
    }

    # ---- Private Access applications: assigned to someone (NET-020), and under Conditional Access with strong authentication (NET-021) ----
    $apps = & $load 'gsa-07-private-apps'
    if ($null -eq $apps) { & $missing @('NET-020', 'NET-021', 'NET-025', 'NET-027') 'gsa-07-private-apps' }
    else {
        $listed = @($apps | Where-Object { $_ })
        # NET-020, NET-021 and NET-025 judge the applications that are on: Microsoft's deployment guide for Private Access
        # ends with disabling Quick Access. Whether its "Enable access" box is the accountEnabled read here, or only
        # isAccessibleViaZTNAClient on the application, was not seen (verify); while the two differ, an application
        # turned off with the box counts as on.
        $pa = @($listed | Where-Object { (& $v $_ 'Enabled') -ne $false })
        $facts.privateApps = $pa.Count
        if ($listed.Count -eq 0) { $notEvaluated['NET-027'] = 'No Private Access application is published; NET-003 asks whether private apps are reached this way.' }
        else { & $nesting 'NET-027' 'privateAppsNestedGroups' $listed 'Private Access applications' 'gsa-07-private-apps' }
        # The collector lists every application and looks up who is assigned for the first 500; the summary beside
        # the list says how many it looked up (Read) of how many (Total). A file from before the summary held the
        # first 500 applications and nothing beyond, so one with 500 rows may have stopped there; one with fewer is
        # whole.
        $paSummary = & $load 'gsa-07-private-apps-summary'
        $oldCap = ($null -eq $paSummary -and $listed.Count -ge 500)
        if ($pa.Count -eq 0) { foreach ($id in 'NET-020', 'NET-021', 'NET-025') { $notEvaluated[$id] = 'No Private Access application is published; NET-003 asks whether private apps are reached this way.' } }
        else {
            $known = @($pa | Where-Object { $null -ne (& $v $_ 'Assigned') })
            $nobody = @($known | Where-Object { (& $v $_ 'Assigned') -ne $true })
            $facts.privateAppsUnassigned = $(if ($nobody.Count -gt 0) { $nobody.Count } elseif ($known.Count -lt $pa.Count) { $null } else { 0 })
            $affected.privateAppsUnassigned = @($nobody | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Name'); detail = $(if ((& $v $_ 'QuickAccess') -eq $true) { 'Quick Access, with nobody assigned' } else { 'nobody assigned' }) } })
            # Who is assigned is not known for some: refused, or past the lookups. An application seen with nobody
            # is a finding that says how many were judged; with none seen there is no answer.
            $unknown = $pa.Count - $known.Count
            if ($unknown -gt 0) {
                $lookedUp = $(if ($null -ne $paSummary) { (Get-PostureValue $paSummary 'Read') -as [long] })
                $why = $(if ($null -ne $lookedUp -and $lookedUp -lt $listed.Count) { "TenantKeep looks up who is assigned for the first $lookedUp of the $($listed.Count) applications, and errors.txt names any lookup that was refused" } else { "the lookup was refused; $again" })
                if ($nobody.Count -gt 0) { $notes['NET-020'] = "Judged on $($known.Count) of $($pa.Count) applications: who is assigned to the other $unknown is not known ($why)." }
                else { $notEvaluated['NET-020'] = "No application without an assignment among the $($known.Count) of $($pa.Count) whose assignments are known; who is assigned to the other $unknown is not known ($why), so there is no answer for the tenant yet." }
            }
            if ($null -ne $caPolicies) {
                & $coverage $pa 'mfa' 'NET-021' 'privateAppsWithoutStrongAuth' 'no enabled Conditional Access policy asks for multifactor authentication for it' 'multifactor authentication'
                & $coverage $pa 'managedDevice' 'NET-025' 'privateAppsFromAnyDevice' 'no enabled Conditional Access policy requires a managed device for it' 'a managed device'
            }
            # A file from before the summary, at the old cap: a gap among the applications in it is a finding, and
            # with none there is no answer.
            if ($oldCap) {
                $why = "which was collected before TenantKeep recorded how much it read, so there may be more. Collect Entra again with this version ($(Get-PostureResumeCommand -Collector Entra))."
                foreach ($id in 'NET-020', 'NET-021', 'NET-025') {
                    if ($notEvaluated.ContainsKey($id)) { continue }
                    $gaps = switch ($id) { 'NET-020' { $facts.privateAppsUnassigned } 'NET-021' { $facts.privateAppsWithoutStrongAuth } 'NET-025' { $facts.privateAppsFromAnyDevice } }
                    # Not judged at all (no Conditional Access policies to judge against): the engine says why.
                    if ($null -eq $gaps) { continue }
                    if ($gaps -ge 1) { $notes[$id] = (@("Judged on the $($listed.Count) Private Access applications in the file, $why", $notes[$id]) | Where-Object { $_ }) -join ' ' }
                    else { $notEvaluated[$id] = "Every one of the $($listed.Count) Private Access applications in the file passes, and the file was collected before TenantKeep recorded how much it read, so there may be more and there is no answer for the tenant yet. Collect Entra again with this version ($(Get-PostureResumeCommand -Collector Entra))." }
                }
            }
        }
    }

    # ---- What the Private Access applications publish: nothing broad (NET-028), one application's worth (NET-029), and
    # phishing-resistant sign-in before Remote Desktop to a domain controller (NET-030). The counts are empty where an
    # application was not looked up, was refused, or has a segment that does not say. NET-028 and NET-029 judge every
    # application, on or off, as Maester and Microsoft's Zero Trust Assessment do; NET-030 those that are on.
    # NET-028 and NET-029 keep a finding on a file read in part (evidencePartial). NET-030 does not: the engine allows
    # that for every file a check needs or for none, and NET-030 also needs policies.json. A part of that may lack the
    # policy that covers an application, and would fail a sound tenant. So a refused segments read leaves it no answer.
    $segments = & $load 'gsa-10-private-app-segments'
    if ($null -eq $segments) { & $missing @('NET-028', 'NET-029', 'NET-030') 'gsa-10-private-app-segments' }
    else {
        $segmentRows = @($segments | Where-Object { $_ })
        # What is known of a list of applications: a count above 0 fails whatever the others say, and an application whose
        # count is empty leaves no answer where none is.
        $published = {
            param([string] $Id, [string] $Fact, [object[]] $Rows, [string] $Count, [string] $Kinds, [string] $What)
            $found = @($Rows | Where-Object { (Get-PostureNumber $_ $Count) -gt 0 })
            $silent = @($Rows | Where-Object { $null -eq (& $v $_ $Count) }).Count
            $facts[$Fact] = $found.Count
            $affected[$Fact] = @($found | ForEach-Object { [ordered]@{ name = [string](& $v $_ 'Name'); detail = [string](& $v $_ $Kinds) } })
            if ($silent -gt 0) {
                $short = "What $silent of $($Rows.Count) applications publish is not known ($What; gsa-10-private-app-segments.json). TenantKeep reads it for the first 500 applications. An account that may not read it, or an application that does not say, leaves it empty: Microsoft names Application Administrator and Global Secure Access Administrator as the least roles for it"
                $partial[$Id] = @{ note = "Judged on the others. $short."; noAnswer = "$short. $again" }
            }
        }
        $noApps = 'No Private Access application is published; NET-003 asks whether private apps are reached this way.'
        $perApp = @($segmentRows | Where-Object { (& $v $_ 'QuickAccess') -ne $true })
        $kindUnsaid = @($segmentRows | Where-Object { $null -eq (& $v $_ 'QuickAccess') }).Count
        if ($segmentRows.Count -eq 0) { $notEvaluated['NET-028'] = $noApps }
        elseif (@($segmentRows | Where-Object { (Get-PostureNumber $_ 'Segments') -gt 0 -or $null -eq (& $v $_ 'Segments') }).Count -eq 0) { $notEvaluated['NET-028'] = 'No Private Access application publishes an address.' }
        else { & $published 'NET-028' 'privateAppsBroadSegments' $segmentRows 'BroadSegments' 'BroadKinds' 'its destinations' }
        if ($kindUnsaid -gt 0) { $notEvaluated['NET-029'] = "$kindUnsaid of $($segmentRows.Count) applications do not say whether they are Quick Access, which is not judged here (gsa-10-private-app-segments.json). $again" }
        elseif ($perApp.Count -eq 0) { $notEvaluated['NET-029'] = 'No Private Access application besides Quick Access is published.' }
        elseif (@($perApp | Where-Object { (Get-PostureNumber $_ 'Segments') -gt 0 -or $null -eq (& $v $_ 'Segments') }).Count -eq 0) { $notEvaluated['NET-029'] = 'No Private Access application besides Quick Access publishes an address.' }
        else { & $published 'NET-029' 'privateAppsWideSegments' $perApp 'WideSegments' 'WideKinds' 'its addresses and ports' }
        $onRows = @($segmentRows | Where-Object { (& $v $_ 'Enabled') -ne $false })
        $dcApps = @($onRows | Where-Object { (& $v $_ 'Enabled') -eq $true -and (Get-PostureNumber $_ 'DomainControllerRdp') -gt 0 })
        # Not known: what it takes Remote Desktop to, or whether it is on.
        $dcSilent = @($onRows | Where-Object { $null -eq (& $v $_ 'DomainControllerRdp') -or $null -eq (& $v $_ 'MaybeDomainControllerRdp') -or ($null -eq (& $v $_ 'Enabled') -and (Get-PostureNumber $_ 'DomainControllerRdp') -gt 0) }).Count
        # Remote Desktop to a host published on a run of ports wide enough to hold 88 and 389: a domain controller or not.
        $dcMaybe = @($onRows | Where-Object { (Get-PostureNumber $_ 'DomainControllerRdp') -le 0 -and (Get-PostureNumber $_ 'MaybeDomainControllerRdp') -gt 0 })
        $notTold = @(
            if ($dcMaybe.Count -gt 0) { "$(Format-PostureCount $dcMaybe.Count 'application takes' 'applications take') Remote Desktop to a host that is published on a run of ports that would include a domain controller's (88 and 389), so whether it is one cannot be told: $(@($dcMaybe | Select-Object -First 5 | ForEach-Object { [string](& $v $_ 'Name') }) -join ', ')$(if ($dcMaybe.Count -gt 5) { " and $($dcMaybe.Count - 5) more" }). Publishing only the ports the host uses settles it." }
            if ($dcSilent -gt 0) { "Whether $dcSilent of $($onRows.Count) applications take Remote Desktop to a domain controller is not known (gsa-10-private-app-segments.json). $again" }
        ) -join ' '
        if ($dcApps.Count -eq 0) {
            if ($notTold) { $notEvaluated['NET-030'] = $notTold }
            elseif ($segmentRows.Count -eq 0) { $notEvaluated['NET-030'] = $noApps }
            elseif ($onRows.Count -eq 0) { $notEvaluated['NET-030'] = 'Every Private Access application is turned off.' }
            else { $notEvaluated['NET-030'] = 'No Private Access application that is on takes Remote Desktop to a name, an address or a range that is published under the same name with both Kerberos (88) and LDAP (389). A domain controller published under two names is not recognised.' }
        }
        elseif ($null -ne $caPolicies) {
            & $coverage $dcApps 'phishingResistant' 'NET-030' 'domainControllerRdpWithoutPhishingResistant' 'no enabled Conditional Access policy asks for a phishing-resistant authentication strength for it' 'a phishing-resistant strength'
            if ($notTold -and -not $notEvaluated.ContainsKey('NET-030')) { $partial['NET-030'] = @{ note = "Judged on the others. $notTold"; noAnswer = $notTold } }
        }
    }

    # ---- NET-024: the network access logs leave Entra for a workspace, from the Azure collector's read of the Entra diagnostic settings ----
    $diag = & $load 'az-09-entra-diagnostic-settings'
    if ($null -eq $diag) { $notEvaluated['NET-024'] = "az-09-entra-diagnostic-settings.json was not collected (the Azure collector reads the Entra diagnostic settings; $(Get-PostureResumeCommand -Collector Azure))." }
    else {
        $sent = @(@($diag | Where-Object { $_ -and ((& $v $_ 'WorkspaceId') -or (& $v $_ 'EventHub')) }) | ForEach-Object { @(& $v $_ 'Categories') } | Where-Object { $_ } | ForEach-Object { [string]$_ } | Sort-Object -Unique)
        $wanted = @('NetworkAccessTrafficLogs', 'NetworkAccessAlerts', 'NetworkAccessConnectionEvents', 'NetworkAccessGenerativeAIInsights', 'RemoteNetworkHealthLogs', 'EnrichedOffice365AuditLogs')
        $lost = @($wanted | Where-Object { $_ -notin $sent })
        $facts.networkLogCategoriesMissing = $lost.Count
        $affected.networkLogCategoriesMissing = @($lost | ForEach-Object { [ordered]@{ name = $_; detail = 'not sent to a workspace or an event hub' } })
    }

    return @{ available = $true; facts = $facts; affected = $affected; notEvaluated = $notEvaluated; notes = $notes; partial = $partial; evidence = @('gsa-01-forwarding-profiles.json', 'gsa-02-filtering-profiles.json', 'gsa-03-settings.json', 'gsa-04-security-profiles.json', 'gsa-05-filtering-policies.json', 'gsa-06-tls-inspection.json', 'gsa-07-private-apps.json', 'gsa-08-conditional-access.json', 'gsa-09-cloud-firewall.json', 'gsa-10-private-app-segments.json') }
}
