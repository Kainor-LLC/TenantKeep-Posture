# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-PostureChartData {
    <#
    .SYNOPSIS
        The numbers behind the report's charts, each with a one-line takeaway: header tiles, users by method
        strength (all and administrators), sign-ins through Conditional Access to MFA, sign-ins by device trust,
        managed devices by platform, join type and compliance, and the compliance and antivirus mixes.
    .DESCRIPTION
        Counts only, never names. Read from summaries where the collectors write them; the managed device list is
        the one row-level file, and the evidence cache shares it with the device checks. A chart whose evidence was
        not collected is left out rather than drawn empty.

        A number the evidence does not carry is $null, never 0: the helpers draw it as not read, with the tone unk, and
        a share over a list says how many of the list do not say. Ages are measured from the collection, so a report
        built later says the same. -Threshold holds the limits the checks judged by (the keys of each result's
        thresholds), so a colour here and the check agree. -CheckStatus holds each check's answer by id (status), for
        the charts whose cells are each one check's answer, so a cell is not read where its check has no answer.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [object[]] $Admin = @(),
        [System.Collections.IDictionary] $DomainFacts = @{},
        [System.Collections.IDictionary] $Threshold = @{},
        [System.Collections.IDictionary] $OrgProfile = @{},
        [System.Collections.IDictionary] $CheckStatus = @{}
    )

    $ErrorActionPreference = 'Stop'
    $load = { param([string] $Name) Read-PostureEvidenceFile -Folder $Evidence -Name $Name }
    $v = { param($o, [string] $p) Get-PostureValue $o $p }
    $num = { param($o, [string] $p) Get-PostureNumber $o $p }   # $null when the evidence does not give a number
    # A dictionary made of the tenant's own names: an entry counted, with none counted yet as zero.
    $bump = { param($map, [string] $key, $by = 1) $map[$key] = $by + $(if ($map.Contains($key)) { $map[$key] } else { 0 }) }
    $unk = { param([string] $label, $value) [ordered]@{ label = $label; value = $value; tone = 'unk' } }
    # A point that is $null is drawn without a mark, so its tone is the unknown one.
    $item = { param([string] $label, $value, [string] $tone) [ordered]@{ label = $label; value = $value; tone = $(if ($null -eq $value) { 'unk' } else { $tone }) } }
    $fact = { param($facts, [string] $k) if ($facts -and $facts.Contains($k)) { $facts[$k] } }
    $s = { param([double] $n) if ($n -ne 1) { 's' } else { '' } }
    $pct = { param([double] $n, [double] $d) if ($d -le 0) { 0 } else { [int][Math]::Round(100 * $n / $d) } }
    $pct1 = { param([double] $n, [double] $d) if ($d -le 0) { $null } else { [Math]::Round(100.0 * $n / $d, 1) } }   # as Get-PostureDevicesFact rounds it
    $fmt = { param($x) Format-PostureChartNumber ([double]$x) }
    $out = [ordered]@{}
    # The files a step wrote in part before it failed: nothing found in one is not none.
    $inPart = @(Get-PosturePartialEvidence -Folder $Evidence | ForEach-Object { [string]$_.name })
    # When the evidence was read: the ages below are measured from then, as the collector's own summaries are.
    $collection = & $load 'collection'
    $stamp = $(if ($collection) { & $v $collection 'timestampUtc' } else { & $v (& $load 'metadata') 'timestampUtc' })
    $asOf = $(try { ConvertTo-PostureUtcDateTime $stamp } catch { $null }); if (-not $asOf) { $asOf = [datetime]::UtcNow }

    # A chart another function works out, or the file it waits for, which the page names under the charts.
    $notDrawn = [System.Collections.Generic.List[object]]::new()
    $take = { param([string] $Key, [string] $Title, [hashtable] $Got) if ($null -ne $Got.chart) { $out[$Key] = $Got.chart }; if ($Got.missing) { $notDrawn.Add([ordered]@{ title = $Title; why = $Got.missing }) } }
    & $take 'reportOnly' 'Report-Only Policies' (Get-PostureReportOnlyChart -Evidence $Evidence)
    & $take 'signInsFirst' 'Sign-ins to Look At First' (Get-PostureSignInsFirstChart -Evidence $Evidence)
    & $take 'privilegedAccess' 'Privileged Access' (Get-PosturePrivilegedAccessChart -Evidence $Evidence -IdentityFact $(if ($DomainFacts.Contains('identity')) { $DomainFacts['identity'] } else { @{} }) -Threshold $Threshold -PartName $inPart)
    $factsOf = { param([string] $Domain) if ($DomainFacts.Contains($Domain) -and $DomainFacts[$Domain]) { $DomainFacts[$Domain] } else { @{} } }
    & $take 'intuneCoverage' 'Intune Coverage by Platform' (Get-PostureIntuneCoverageChart -Evidence $Evidence -DeviceFact (& $factsOf 'devices') -EndpointFact (& $factsOf 'endpoint') -OrgProfile $OrgProfile)
    & $take 'appProtection' 'App Protection by Platform' (Get-PostureAppProtectionChart -Evidence $Evidence -EndpointFact (& $factsOf 'endpoint') -OrgProfile $OrgProfile -CheckStatus $CheckStatus)
    & $take 'defenderPlans' 'Defender Plans Against What They Protect' (Get-PostureDefenderPlanChart -Evidence $Evidence -AzureFact (& $factsOf 'azure'))
    & $take 'dataProtection' 'Data Protection by Workload' (Get-PostureDataProtectionChart -Evidence $Evidence -PartName $inPart)
    & $take 'lapses' 'What Lapses Next' (Get-PostureLapseChart -Evidence $Evidence -AsOf $asOf -PartName $inPart)

    # Header tiles.
    $tiles = [System.Collections.Generic.List[object]]::new()
    $users = & $load '06-users-summary'
    if ($users) { $tiles.Add([ordered]@{ label = 'Members'; value = (& $num $users 'Members'); sub = $(if ($null -eq (& $num $users 'Guests')) { 'guests not read' } else { "$(& $fmt (& $num $users 'Guests')) guests" }) }) }
    $joinOs = & $load '08-entra-devices-by-join-os'
    if ($null -ne $joinOs) { $tiles.Add([ordered]@{ label = 'Entra devices'; value = $(if (@($joinOs | Where-Object { $_ -and $null -eq (& $num $_ 'Count') }).Count) { $null } else { [double](@($joinOs | Where-Object { $_ } | ForEach-Object { & $num $_ 'Count' }) | Measure-Object -Sum).Sum }); sub = '' }) }
    # Managed devices: every chart below that reads the list is tallied here, in one pass.
    $joinLabel = @{ azureADJoined = 'Entra joined'; hybridAzureADJoined = 'Hybrid joined'; azureADRegistered = 'Registered (personal)' }
    # The states DEV-001 divides by; every other one, and none at all, is a state nobody knows.
    $compLabel = @{ compliant = 'Compliant'; noncompliant = 'Not compliant'; inGracePeriod = 'In grace, conflict or error'; conflict = 'In grace, conflict or error'; error = 'In grace, conflict or error' }
    $compTone = @{ 'Compliant' = 'ok'; 'Not compliant' = 'err'; 'In grace, conflict or error' = 'warn'; 'Not known' = 'unk' }
    # The one compliance sentence, for the tile, the flow and the mix: the share of the devices with a known state, as
    # the headline and DEV-001 give it, and how many have none.
    # Where the checks gave no share (DEV-001 has no answer, so the headline has none), no chart gives one either.
    $noShare = $DomainFacts.Contains('devices') -and $null -eq (& $fact $DomainFacts['devices'] 'intuneCompliancePct')
    $compWords = {
        param([string] $What, [int] $Compliant, [int] $Known, [int] $All)
        $none = $All - $Known
        if ($noShare) { return "What share of the $(& $fmt $All) $What$(& $s $All) is compliant is not known: DEV-001 has no answer in this run." }
        if ($Known -le 0) { return "No known compliance state for any of the $(& $fmt $All) $What$(& $s $All)." }
        "$(& $pct1 $Compliant $Known)% of the $(& $fmt $Known) $What$(& $s $Known) with a known compliance state $(if ($Known -eq 1) { 'is' } else { 'are' }) compliant$(if ($none -gt 0) { "; $none $(if ($none -eq 1) { 'has' } else { 'have' }) no known state" })."
    }
    $md = @{
        n = 0; known = 0; compliant = 0; encrypted = 0; encryptedSaid = 0; noSync = 0; plat = [ordered]@{}; pj = @{}; jc = @{}; joins = [ordered]@{}; comps = [ordered]@{}
        own = @{ company = 0; personal = 0; other = 0 }; age = [ordered]@{ 'Last 7 days' = 0; '8 to 30 days' = 0; '31 to 90 days' = 0; 'Over 90 days' = 0 }
    }
    # The year 1 is Graph's word for never, not a date.
    $when = { param($value) $d = $(try { ConvertTo-PostureUtcDateTime $value } catch { $null }); if ($d -and $d.Year -gt 1) { $d } }
    $haveManaged = Read-PostureEvidenceRow -Folder $Evidence -Name '09-intune-managed-devices' -OnRow {
        param($d)
        $md.n++
        $state = [string](& $v $d 'ComplianceState')
        if ($state -eq 'compliant') { $md.compliant++ }
        if ($compLabel.ContainsKey($state)) { $md.known++ }
        $encrypted = Get-PostureFlag $d 'IsEncrypted'
        if ($null -ne $encrypted) { $md.encryptedSaid++; if ($encrypted) { $md.encrypted++ } }
        $os = [string](& $v $d 'OperatingSystem'); if (-not $os) { $os = 'Platform not reported' }
        $j = [string](& $v $d 'JoinType'); $j = $(if ($joinLabel.ContainsKey($j)) { $joinLabel[$j] } else { 'Join type not reported' })
        $cs = $(if ($compLabel.ContainsKey($state)) { $compLabel[$state] } else { 'Not known' })
        & $bump $md.plat $os; $md.joins[$j] = $true; $md.comps[$cs] = $true
        & $bump $md.pj "$os|$j"
        & $bump $md.jc "$j|$cs"
        $o = [string](& $v $d 'ManagedDeviceOwnerType'); if ($md.own.ContainsKey($o)) { $md.own[$o]++ } else { $md.own.other++ }
        $t = & $when (& $v $d 'LastSyncDateTime')
        if (-not $t) { $md.noSync++ }
        else { $days = ($asOf - $t).TotalDays; $md.age[$(if ($days -le 7) { 'Last 7 days' } elseif ($days -le 30) { '8 to 30 days' } elseif ($days -le 90) { '31 to 90 days' } else { 'Over 90 days' })]++ }
    }
    if ($haveManaged) { $tiles.Add([ordered]@{ label = 'Managed devices'; value = [double]$md.n; sub = $(if ($md.known -and -not $noShare) { "$(& $pct1 $md.compliant $md.known)% compliant" } else { 'compliance not known' }) }) }
    $signins = & $load '06-signins-summary'
    if ($signins) { $tiles.Add([ordered]@{ label = 'Sign-ins read'; value = (& $num $signins 'SignIns'); sub = $(if ($null -ne (& $num $signins 'Days')) { "last $(& $num $signins 'Days') days" } else { '' }) }) }
    # The window, where the summary says it.
    $window = $(if ($signins -and $null -ne (& $num $signins 'Days')) { "Over the last $(& $num $signins 'Days') days" } else { 'In the sign-ins read' })
    $out.tiles = @($tiles)

    # Users by their strongest registered method.
    $reg = & $load '05-auth-registration-summary'
    $sm = $(if ($reg) { & $v $reg 'StrongestMethod' } else { $null })
    if ($sm) {
        $pr = & $num $sm 'PhishingResistant'; $pl = & $num $sm 'Passwordless'; $au = & $num $sm 'Authenticator'; $ph = & $num $sm 'PhoneOnly'; $no = & $num $sm 'None'
        $unsaid = @($(if ($null -eq $pr) { 'are phishing-resistant' }), $(if ($null -eq $pl) { 'sign in with the Authenticator phone sign-in' }), $(if ($null -eq $au) { 'use an Authenticator push or code' }), $(if ($null -eq $ph) { 'use a phone' }), $(if ($null -eq $no) { 'have nothing registered' })) | Where-Object { $_ }
        $all = [double]$pr + [double]$pl + [double]$au + [double]$ph + [double]$no
        $phishing = $(if ($null -in $pl, $au, $ph) { $null } else { $pl + $au + $ph })
        if ($all -gt 0) {
            $out.authUsers = [ordered]@{
                column   = @(, @(@{ id = 'all'; label = 'Members'; tone = 'c1' }), @(@{ id = 'pr'; label = 'Phishing-resistant'; tone = 'ok' }, @{ id = 'ph'; label = 'Phishable'; tone = 'warn' }, @{ id = 'no'; label = 'No MFA'; tone = 'err' }), @(@{ id = 'm-pr'; label = 'Passkey, key or Windows Hello'; tone = 'ok' }, @{ id = 'm-pl'; label = 'Authenticator phone sign-in'; tone = 'warn' }, @{ id = 'm-au'; label = 'Authenticator push or code'; tone = 'warn' }, @{ id = 'm-ph'; label = 'Phone (SMS or call)'; tone = 'warn' }, @{ id = 'm-no'; label = 'Nothing registered'; tone = 'err' }))
                flow     = @(@{ from = 'all'; to = 'pr'; value = $pr }, @{ from = 'all'; to = 'ph'; value = $phishing }, @{ from = 'all'; to = 'no'; value = $no }, @{ from = 'pr'; to = 'm-pr'; value = $pr }, @{ from = 'ph'; to = 'm-pl'; value = $pl }, @{ from = 'ph'; to = 'm-au'; value = $au }, @{ from = 'ph'; to = 'm-ph'; value = $ph }, @{ from = 'no'; to = 'm-no'; value = $no })
                takeaway = $(if (@($unsaid).Count) { "How members sign in is known in part: the registration summary does not say how many $(@($unsaid) -join ', or ')." } else { "$(& $pct $pr $all)% of the $(& $fmt $all) members in the registration report have a phishing-resistant method; $(& $pct $no $all)% have no MFA method at all." })
            }
        }
    }
    # Administrators by their strongest method, from the report's admin table.
    $people = @($Admin | Where-Object { $_ -and [string]$_.type -eq 'user' })
    if ($people.Count -gt 0) {
        $bucket = { param([string] $m) switch ($m) { 'Phishing-resistant' { 'pr' } 'Windows Hello for Business' { 'pr' } 'Synced passkey' { 'sy' } 'None' { 'no' } 'Unknown' { 'un' } default { 'ph' } } }
        $count = @{ pr = 0; sy = 0; ph = 0; no = 0; un = 0 }
        foreach ($p in $people) { $count[(& $bucket ([string]$p.strongestMethod))]++ }
        $out.authAdmins = [ordered]@{
            segment  = @(@{ label = 'Device-bound phishing-resistant'; value = $count.pr; tone = 'ok' }, @{ label = 'Synced passkey only'; value = $count.sy; tone = 'c1' }, @{ label = 'Phishable'; value = $count.ph; tone = 'warn' }, @{ label = 'No MFA method'; value = $count.no; tone = 'err' }, @{ label = 'Not known'; value = $count.un; tone = 'unk' })
            takeaway = "$($count.pr) of $($people.Count) administrators have a device-bound phishing-resistant method$(if ($count.sy) { "; $($count.sy) more $(if ($count.sy -eq 1) { 'has' } else { 'have' }) only a synced passkey" })$(if ($count.un) { "; the method of $($count.un) is not known" })."
        }
    }

    # Sign-ins that got in: through Conditional Access or not, then MFA or single factor.
    $caTally = $(if ($signins) { & $v $signins 'CaByMfa' } else { $null })
    # A tally holds an entry for what was seen: a key that is not there is none. One that is there without a number is
    # unknown, and the flow is left out.
    $tallyRead = { param($map) $map -and @($map.get_Keys()).Count -gt 0 -and @($map.get_Values() | Where-Object { $null -eq $_ }).Count -eq 0 }
    $tally = { param($map, [string] $k) [double]$(if ($map.Contains($k)) { $map[$k] } else { 0 }) }
    if (& $tallyRead $caTally) {
        $c = { param([string] $k) & $tally $caTally $k }
        $inCaMfa = & $c 'caApplied|mfa'; $inCaSingle = & $c 'caApplied|singleFactor'; $noCaMfa = & $c 'noCa|mfa'; $noCaSingle = & $c 'noCa|singleFactor'
        $tot = $inCaMfa + $inCaSingle + $noCaMfa + $noCaSingle
        $out.signInCa = [ordered]@{
            column   = @(, @(@{ id = 's'; label = 'Sign-ins'; tone = 'c1' }), @(@{ id = 'ca'; label = 'Conditional Access applied'; tone = 'c3' }, @{ id = 'noca'; label = 'No policy applied'; tone = 'na' }), @(@{ id = 'mfa'; label = 'MFA'; tone = 'ok' }, @{ id = 'sf'; label = 'Single factor'; tone = 'err' }))
            flow     = @(@{ from = 's'; to = 'ca'; value = $inCaMfa + $inCaSingle }, @{ from = 's'; to = 'noca'; value = $noCaMfa + $noCaSingle }, @{ from = 'ca'; to = 'mfa'; value = $inCaMfa }, @{ from = 'ca'; to = 'sf'; value = $inCaSingle }, @{ from = 'noca'; to = 'mfa'; value = $noCaMfa }, @{ from = 'noca'; to = 'sf'; value = $noCaSingle })
            takeaway = "$window, $(& $pct $inCaMfa $tot)% of successful sign-ins went through Conditional Access with MFA; $(& $pct $noCaSingle $tot)% had neither."
        }
    }
    $dt = $(if ($signins) { & $v $signins 'DeviceTrust' } else { $null })
    if (& $tallyRead $dt) {
        # The collector counts as unmanaged every sign-in whose device is not said to be managed, the ones with no device
        # detail among them, and as not compliant every managed device not said to be: neither is an answer of no.
        $mc = & $tally $dt 'managedCompliant'; $mn = & $tally $dt 'managedNoncompliant'; $un = & $tally $dt 'unmanaged'; $tot = $mc + $mn + $un
        $out.signInDevice = [ordered]@{
            column   = @(, @(@{ id = 's'; label = 'Sign-ins'; tone = 'c1' }), @(@{ id = 'm'; label = 'Managed device'; tone = 'c3' }, @{ id = 'u'; label = 'Not known to be managed'; tone = 'unk' }), @(@{ id = 'mc'; label = 'Compliant'; tone = 'ok' }, @{ id = 'mn'; label = 'Not known to be compliant'; tone = 'warn' }, @{ id = 'uu'; label = 'Compliance not known'; tone = 'unk' }))
            flow     = @(@{ from = 's'; to = 'm'; value = $mc + $mn }, @{ from = 's'; to = 'u'; value = $un }, @{ from = 'm'; to = 'mc'; value = $mc }, @{ from = 'm'; to = 'mn'; value = $mn }, @{ from = 'u'; to = 'uu'; value = $un })
            takeaway = "$(& $pct $mc $tot)% of successful sign-ins came from a managed, compliant device; $(& $pct $un $tot)% from a device not known to be managed: one the organisation does not manage, or one the sign-in says nothing about."
        }
    }

    # Managed devices: platform, then join type, then compliance.
    if ($md.n -gt 0) {
        $plat = $md.plat; $pj = $md.pj; $jc = $md.jc; $joins = $md.joins; $comps = $md.comps
        # Five platforms at most, each with its own fixed slot; the rest fold into Other.
        $slot = @{ Windows = 'c1'; macOS = 'c2'; iOS = 'c3'; Android = 'c4'; Linux = 'c5' }
        $platNodes = @($plat.get_Keys() | Sort-Object { - $plat[$_] } | ForEach-Object { @{ id = "p-$_"; label = $_; tone = $(if ($slot.ContainsKey($_)) { $slot[$_] } else { 'na' }) } })
        # Largest flow first, equal ones by name. The tallies are plain hashtables, whose own order changes from one
        # PowerShell process to the next: the same evidence drew its bands and listed its rows in a different order
        # on every render (seen 2026-11-24, when a second build of the sample report differed from the first).
        $flows = @(@($pj.get_Keys() | Sort-Object { - $pj[$_] }, { [string]$_ } | ForEach-Object { $a, $b = $_ -split '\|', 2; @{ from = "p-$a"; to = "j-$b"; value = $pj[$_] } }) + @($jc.get_Keys() | Sort-Object { - $jc[$_] }, { [string]$_ } | ForEach-Object { $a, $b = $_ -split '\|', 2; @{ from = "j-$a"; to = "c-$b"; value = $jc[$_] } }))
        $own = $md.own
        $out.devices = [ordered]@{
            column   = @($platNodes, @($joins.get_Keys() | ForEach-Object { @{ id = "j-$_"; label = $_; tone = 'c1' } }), @($comps.get_Keys() | ForEach-Object { @{ id = "c-$_"; label = $_; tone = $compTone[$_] } }))
            flow     = $flows
            takeaway = "$(& $compWords 'managed device' $md.compliant $md.known $md.n) $(if ($own.personal + $own.company -eq 0) { 'Who owns them is not reported.' } else { "$($own.personal) $(if ($own.personal -eq 1) { 'is' } else { 'are' }) personally owned$(if ($own.other) { "; $($own.other) $(if ($own.other -eq 1) { 'does' } else { 'do' }) not say who owns $(if ($own.other -eq 1) { 'it' } else { 'them' })" })." })"
        }
    }
    $comp = & $load '09-intune-summary-compliance'
    if ($null -ne $comp -and @($comp | Where-Object { $_ }).Count -gt 0) {
        $t = [ordered]@{ 'Compliant' = 0; 'Not compliant' = 0; 'In grace, conflict or error' = 0; 'Not known' = 0 }; $unsaid = 0
        foreach ($r in @($comp | Where-Object { $_ })) {
            $st = @(([string](& $v $r 'Name')) -split ',\s*', 2)[-1]; $n = & $num $r 'Count'
            if ($null -eq $n) { $unsaid++ } else { $t[$(if ($compLabel.ContainsKey($st)) { $compLabel[$st] } else { 'Not known' })] += [int]$n }
        }
        $known = $t['Compliant'] + $t['Not compliant'] + $t['In grace, conflict or error']; $all = $known + $t['Not known']
        $rest = $known - $t['Compliant']
        $out.compliance = [ordered]@{
            segment  = @($t.get_Keys() | ForEach-Object { @{ label = $_; value = $t[$_]; tone = $compTone[$_] } })
            takeaway = $(
                if ($noShare -or $known -le 0) { & $compWords 'device' 0 0 $all }
                else { "$(& $pct1 $t['Compliant'] $known)% of the $(& $fmt $known) device$(& $s $known) with a known compliance state $(if ($known -eq 1) { 'is' } else { 'are' }) compliant; $rest $(if ($rest -eq 1) { 'is' } else { 'are' }) not.$(if ($t['Not known']) { " $($t['Not known']) $(if ($t['Not known'] -eq 1) { 'has' } else { 'have' }) no known state." })$(if ($unsaid) { " $(Format-PostureCount $unsaid 'row of the summary does' 'rows of the summary do') not say how many." })" }
            )
        }
    }
    # Defender Antivirus mode from advanced hunting: 0 active, 1 passive, 2 disabled, 4 EDR in block mode (verify the
    # codes); empty for a device that did not report one. As EP-021 reads them.
    $av = & $load 'def-02-av-state-summary'
    $modes = @(if ($av) { @(& $v $av 'ByMode' | Where-Object { $_ }) })
    if ($modes.Count -gt 0) {
        $t = @{ active = 0; passive = 0; block = 0; off = 0; other = 0; none = 0 }
        $short = (Get-PostureFlag $av 'Truncated') -eq $true
        foreach ($m in $modes) { $n = & $num $m 'Count'; if ($null -eq $n) { $short = $true; continue }; switch ([string](& $v $m 'Name')) { '0' { $t.active += $n } '1' { $t.passive += $n } '2' { $t.off += $n } '4' { $t.block += $n } '' { $t.none += $n } default { $t.other += $n } } }
        $said = $t.active + $t.passive + $t.block + $t.off + $t.other
        $days = & $num $av 'WindowDays'
        $out.antivirus = [ordered]@{
            segment  = @(
                @{ label = 'Active'; value = $t.active; tone = 'ok' }, @{ label = 'Passive'; value = $t.passive; tone = 'warn' }, @{ label = 'EDR in block mode'; value = $t.block; tone = 'c1' }, @{ label = 'Disabled'; value = $t.off; tone = 'err' }
                if ($t.other) { @{ label = 'Another mode'; value = $t.other; tone = 'na' } }
                @{ label = 'Not reported'; value = $t.none; tone = 'unk' }
            )
            takeaway = $(
                $(if ($said -eq 0) { "No device reported its Defender Antivirus mode$(if ($null -ne $days) { " in the last $days days" })." }
                    else { "Defender Antivirus is active on $(& $pct $t.active $said)% of the $(& $fmt $said) device$(& $s $said) that reported a mode$(if ($null -ne $days) { " in the last $days days" })$(if ($t.none) { "; $(& $fmt $t.none) did not" })." }) +
                $(if ($short) { ' The list was cut short, so every count is at least this.' })
            )
        }
    }
    # Detail charts for the Domains view: counts only, each left out when its evidence is missing.
    $topOf = { param($map, [int] $n) @(@($map.get_Keys()) | Sort-Object { - [double]$map[$_] }, { [string]$_ } | Select-Object -First $n | ForEach-Object { [ordered]@{ label = [string]$_; value = [double]$map[$_] } }) }
    $toDay = { param($k) $d = [datetime]::MinValue; foreach ($f in 'yyyy-MM-dd', 'M/d/yyyy', 'MM/dd/yyyy') { if ([datetime]::TryParseExact([string]$k, $f, [cultureinfo]::InvariantCulture, 'None', [ref]$d)) { return $d } }; $null }
    if ($signins) {
        $byDay = & $v $signins 'ByDay'
        if ($byDay -and @($byDay.get_Keys()).Count -ge 2) {
            $seen = @{}; foreach ($k in @($byDay.get_Keys())) { $d = & $toDay $k; if ($d) { $seen[$d.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)] = $(if ($null -eq $byDay[$k]) { $null } else { [double]$byDay[$k] }) } }
            # Every day from the first with a sign-in to the last, with zero where nobody signed in, so the line does not
            # skip quiet days. A day that is there without a number is a gap.
            $days = @($seen.get_Keys() | Sort-Object)
            $pts = @(if ($days.Count) { for ($d = [datetime]::ParseExact($days[0], 'yyyy-MM-dd', [cultureinfo]::InvariantCulture); $d -le [datetime]::ParseExact($days[-1], 'yyyy-MM-dd', [cultureinfo]::InvariantCulture); $d = $d.AddDays(1)) { $key = $d.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture); [ordered]@{ day = $d; label = $d.ToString('MM-dd', [cultureinfo]::InvariantCulture); value = $(if ($seen.ContainsKey($key)) { $seen[$key] } else { 0 }) } } })
            # The busiest of the days the log gave a number for: a filled-in zero is not one.
            $peak = $pts | Where-Object { $null -ne $_.value -and $seen.ContainsKey($_.day.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)) } | Sort-Object { - $_.value } | Select-Object -First 1
            # The window starts and ends at an hour of the day, so the days at its ends were read in part.
            $from = & $when (& $v $signins 'WindowStartUtc'); $to = & $when (& $v $signins 'WindowEndUtc'); $partDays = ''
            if ($from -and $to -and $pts.Count) {
                $atStart = $from.TimeOfDay -ne [timespan]::Zero -and $pts[0].day.Date -eq $from.Date; $atEnd = $pts[-1].day.Date -eq $to.Date
                if ($atStart -or $atEnd) { $partDays = " $(if ($atStart -and $atEnd) { 'The first and last days are part days' } elseif ($atStart) { 'The first day is a part day' } else { 'The last day is a part day' }): the window is from $($from.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)) to $($to.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)) UTC." }
            }
            $lostDays = @($pts | Where-Object { $null -eq $_.value }).Count
            $out.signInsByDay = [ordered]@{ point = @($pts | ForEach-Object { [ordered]@{ label = $_.label; value = $_.value } }); takeaway = $(if ($peak) { "Busiest day$(if ($lostDays) { ' read' }) $($peak.label) with $(& $fmt $peak.value) sign-ins.$partDays" } else { 'The sign-ins by day were not read.' }) }
        }
        $byCountry = & $v $signins 'ByCountry'
        if (& $tallyRead $byCountry) {
            # (none) is a sign-in without a country: not one of the countries.
            $places = @{}; foreach ($k in @($byCountry.get_Keys())) { if ($k -ne '(none)') { $places[$k] = $byCountry[$k] } }
            $nowhere = & $tally $byCountry '(none)'
            $top = @(& $topOf $places 10 | ForEach-Object { & $item $_.label $_.value 'c1' })
            $countries = $places.get_Count()
            $out.signInCountries = [ordered]@{
                item     = @($top) + @(if ($nowhere) { & $unk 'Not known' $nowhere })
                takeaway = "$(if ($countries -eq 0) { 'No sign-in has a country.' } else { "$countries countr$(if ($countries -eq 1) { 'y' } else { 'ies' }); most sign-ins from $($top[0].label)." })$(if ($nowhere -and $countries) { " $(& $fmt $nowhere) sign-in$(& $s $nowhere) $(if ($nowhere -eq 1) { 'has' } else { 'have' }) no country." })"
            }
        }
        $codes = & $v $signins 'FailuresByErrorCode'
        if (& $tallyRead $codes) {
            $failed = & $num $signins 'Failures'
            # The codes people meet most, in words (Entra sign-in error codes).
            $meaning = @{ '50126' = 'wrong password'; '50053' = 'account locked'; '50074' = 'MFA required'; '50076' = 'MFA required'; '500121' = 'MFA not completed'; '50140' = 'stay signed in prompt'; '65001' = 'consent needed'; '53003' = 'blocked by Conditional Access'; '50158' = 'external challenge'; '50058' = 'not signed in yet'; '50072' = 'MFA registration needed'; '50079' = 'MFA registration needed'; '50057' = 'account disabled'; '50055' = 'password expired'; '530032' = 'blocked by security defaults' }
            # Asked to stay signed in, to sign in at all, or sent on to another page: Microsoft's page calls these an
            # expected part of signing in (reference-error-codes, read 2026-12-01). 50072, 50076 and 50079 ask for MFA or
            # its registration, which is a step too (verify). 50074 is an MFA challenge that was not passed: a failure.
            $step = '50140', '50058', '50158', '50072', '50076', '50079'
            $steps = [double](@($step | ForEach-Object { & $tally $codes $_ }) | Measure-Object -Sum).Sum
            $out.signInFailures = [ordered]@{ item = @(& $topOf $codes 10 | ForEach-Object { [ordered]@{ label = "$($_.label)$(if ($meaning.ContainsKey($_.label)) { " $($meaning[$_.label])" })"; value = $_.value; tone = $(if ($_.label -in $step) { 'na' } else { 'err' }) } }); legend = @([ordered]@{ label = 'Failed'; tone = 'err' }, [ordered]@{ label = 'A step of a sign-in'; tone = 'na' }); takeaway = "$(if ($null -eq $failed) { 'How many sign-ins failed was not read' } else { "$(& $fmt $failed) failed sign-ins" }); the commonest error is $(@(& $topOf $codes 1)[0].label).$(if ($steps) { " $(& $fmt $steps) $(if ($steps -eq 1) { 'is' } else { 'are' }) a step of a sign-in rather than a failure." })" }
        }
    }
    $builds = & $load '09-intune-summary-windows-builds'
    if ($null -ne $builds -and @($builds | Where-Object { $_ }).Count) {
        $bmap = @{}; $noBuild = 0.0; $vague = $false
        foreach ($b in @($builds | Where-Object { $_ })) { $n = & $num $b 'Count'; $name = [string](& $v $b 'Name'); if ($null -eq $n) { $vague = $true } elseif ($name) { $bmap[$name] = [double]$n } else { $noBuild += $n } }
        $known = $bmap.get_Count()
        # By the release each build belongs to, the newest first.
        $byRelease = @{}
        foreach ($b in @($bmap.get_Keys())) { $rel = Get-PostureWindowsRelease -Build $b; if (-not $byRelease.ContainsKey($rel.label)) { $byRelease[$rel.label] = [ordered]@{ label = $rel.label; rank = $rel.rank; value = 0.0 } }; $byRelease[$rel.label].value += $bmap[$b] }
        $releases = @($byRelease.get_Values() | Sort-Object { $_.rank }, { $_.label })
        $shown = @($releases | Select-Object -First 8)
        $others = [double](@($releases | Select-Object -Skip 8 | ForEach-Object { $_.value }) + 0 | Measure-Object -Sum).Sum
        $out.windowsBuilds = [ordered]@{
            item     = @($shown | ForEach-Object { & $item $_.label $_.value 'c1' }) + @(if ($others) { & $item 'Other builds' $others 'c1' }) + @(if ($vague -and -not $noBuild) { & $unk 'Not reported' $null } elseif ($noBuild) { & $unk 'Not reported' $noBuild })
            takeaway = "$($releases.Count) Windows release$(& $s $releases.Count) in the fleet, on $known build$(& $s $known)$(if ($noBuild) { "; $(& $fmt $noBuild) device$(& $s $noBuild) $(if ($noBuild -eq 1) { 'does' } else { 'do' }) not say" })$(if ($vague) { '; how many devices run some of them was not read' })."
        }
    }
    if ($md.n) {
        $enc = $md.encrypted; $said = $md.encryptedSaid; $quiet = $md.n - $said
        $out.encryption = [ordered]@{
            segment  = @(@{ label = 'Encrypted'; value = $enc; tone = 'ok' }, @{ label = 'Not encrypted'; value = $said - $enc; tone = 'err' }, @{ label = 'Not reported'; value = $quiet; tone = 'unk' })
            takeaway = $(if ($said -eq 0) { 'No managed device says whether its disk is encrypted.' } else { "$(& $pct $enc $said)% of the $(& $fmt $said) managed device$(& $s $said) that say$(if ($said -eq 1) { 's is' } else { ' are' }) encrypted$(if ($quiet) { "; $(& $fmt $quiet) $(if ($quiet -eq 1) { 'does' } else { 'do' }) not say" })." })
        }
        $age = $md.age
        $out.checkIn = [ordered]@{
            item     = @($age.get_Keys() | ForEach-Object { & $item $_ $age[$_] $(if ($_ -eq 'Over 90 days') { 'err' } elseif ($_ -eq '31 to 90 days') { 'warn' } else { 'c1' }) }) + @(if ($md.noSync) { & $unk 'Not reported' $md.noSync })
            takeaway = "$(Format-PostureCount ($age['Over 90 days'] + $age['31 to 90 days']) 'managed device had not checked in for a month or more when it was' 'managed devices had not checked in for a month or more when they were') read$(if ($md.noSync) { "; $($md.noSync) did not say" })."
        }
    }
    # Microsoft Secure Score: where the points are by category, and the actions worth most (Microsoft's links).
    $controls = & $load 'def-06-secure-score-controls'
    if ($null -ne $controls) {
        $live = @(@($controls) | Where-Object { $_ -and [string](& $v $_ 'State') -notin 'Ignored', 'ThirdParty' -and $null -ne (& $v $_ 'Score') -and [double](& $v $_ 'MaxScore') -gt 0 })
        # An action without a score, or without its points, is left out, and the sentence says how many.
        $noScore = @(@($controls) | Where-Object { $_ -and [string](& $v $_ 'State') -notin 'Ignored', 'ThirdParty' -and ($null -eq (& $num $_ 'Score') -or $null -eq (& $num $_ 'MaxScore')) }).Count
        if ($live.Count) {
            $cats = [ordered]@{}
            foreach ($c in $live) { $k = [string](& $v $c 'Category'); if (-not $cats.Contains($k)) { $cats[$k] = @{ earned = 0.0; max = 0.0 } }; $cats[$k].earned += [double](& $v $c 'Score'); $cats[$k].max += [double](& $v $c 'MaxScore') }
            $out.secureScoreCategories = [ordered]@{ rows = @($cats.get_Keys() | ForEach-Object { [ordered]@{ label = $_; earned = [Math]::Round($cats[$_].earned, 1); available = [Math]::Round($cats[$_].max - $cats[$_].earned, 1) } }); takeaway = "Points earned and still available, per Secure Score category.$(if ($noScore) { " $noScore action$(& $s $noScore) without a score $(if ($noScore -eq 1) { 'is' } else { 'are' }) left out." })" }
            # Every action with points still to earn, the most points first. The card shows ten; the list under it has
            # them all, under Microsoft's product (the Service a later collection saves; the category when it is not there).
            $open = @($live | Sort-Object { - ([double](& $v $_ 'MaxScore') - [double](& $v $_ 'Score')) }, { [string](& $v $_ 'Title') } | Where-Object { ([double](& $v $_ 'MaxScore') - [double](& $v $_ 'Score')) -gt 0 })
            $all = @($open | ForEach-Object {
                    [ordered]@{
                        id = [string](& $v $_ 'Id'); title = [string](& $v $_ 'Title'); category = [string](& $v $_ 'Category')
                        product = (Get-PostureSecureScoreProduct -Service ([string](& $v $_ 'Service')) -Category ([string](& $v $_ 'Category')))
                        points = [Math]::Round([double](& $v $_ 'MaxScore') - [double](& $v $_ 'Score'), 1); cost = [string](& $v $_ 'ImplementationCost'); userImpact = [string](& $v $_ 'UserImpact'); url = [string](& $v $_ 'ActionUrl')
                    }
                })
            $top = @($all | Select-Object -First 10)
            $out.secureScoreActions = [ordered]@{
                rows = $top
                all = $all
                takeaway = "The $(@($top).Count) improvement actions worth the most points, as Microsoft scores them."
            }
        }
    }
    # Defender for Cloud: secure score per subscription and open recommendations (the Azure collector).
    $azScores = & $load 'az-02-secure-scores'
    if ($null -ne $azScores -and @($azScores | Where-Object { $_ }).Count) {
        $subscriptions = & $load 'az-01-subscriptions'
        $names = @{}; foreach ($sx in @($subscriptions | Where-Object { $_ })) { $names[[string](& $v $sx 'SubscriptionId')] = [string](& $v $sx 'Name') }
        $noAzScore = @(@($azScores) | Where-Object { $_ -and $null -eq (& $num $_ 'Percentage') }).Count
        $out.azureSecureScore = [ordered]@{
            # The lowest first, since they are the ones to look at; one nobody read is last.
            item     = @(@($azScores) | Where-Object { $_ } | ForEach-Object { $p = & $num $_ 'Percentage'; if ($null -ne $p -and $p -le 1) { $p = $p * 100 }; $sid = [string](& $v $_ 'SubscriptionId'); & $item $(if ($names.ContainsKey($sid) -and $names[$sid]) { $names[$sid] } else { $sid }) $(if ($null -ne $p) { [Math]::Round($p) }) 'c1' } | Sort-Object { if ($null -eq $_.value) { 1 } else { 0 } }, { $_.value }, { $_.label })
            takeaway = "Defender for Cloud secure score per subscription, the lowest first$(if (@($azScores | Where-Object { $_ }).Count -gt 10) { ": ten of $(@($azScores | Where-Object { $_ }).Count)" }).$(if ($noAzScore) { " The score of $noAzScore was not read." })"
        }
    }
    $azSummary = & $load 'az-02-assessments-summary'
    if ($null -ne $azSummary) {
        $sev = [ordered]@{ High = 0; Medium = 0; Low = 0; 'Severity not said' = 0 }
        foreach ($r in @($azSummary) | Where-Object { $_ -and [string](& $v $_ 'Status') -eq 'Unhealthy' }) {
            $k = [string](& $v $r 'Severity'); if ($k -notin 'High', 'Medium', 'Low') { $k = 'Severity not said' }
            $n = & $num $r 'Count'
            if ($null -eq $n -or $null -eq $sev[$k]) { $sev[$k] = $null } else { $sev[$k] += [int]$n }
        }
        $noStatus = @(@($azSummary) | Where-Object { $_ -and -not [string](& $v $_ 'Status') }).Count
        $segments = @($(& $item 'High' $sev.High 'err'), $(& $item 'Medium' $sev.Medium 'warn'), $(& $item 'Low' $sev.Low 'c1')) + @(if ($sev['Severity not said'] -or $null -eq $sev['Severity not said']) { & $unk 'Severity not said' $sev['Severity not said'] })
        $out.azureRecommendations = [ordered]@{ segment = $segments; takeaway = "$(if ($null -eq $sev.High) { 'How many high-severity recommendations are open in Defender for Cloud was not read' } else { "$(Format-PostureCount $sev.High 'high-severity recommendation' 'high-severity recommendations') open in Defender for Cloud" })$(if ($noStatus) { "; $(Format-PostureCount $noStatus 'row does' 'rows do') not say whether the recommendation is open" })." }
    }
    $azTop = & $load 'az-02-assessments-top'
    if ($null -ne $azTop -and @($azTop | Where-Object { $_ }).Count) { $out.azureTopRecommendations = [ordered]@{ rows = @(@($azTop) | Where-Object { $_ } | Select-Object -First 10 | ForEach-Object { [ordered]@{ title = [string](& $v $_ 'Recommendation'); severity = [string](& $v $_ 'Severity'); affected = (& $num $_ 'Affected') } }) } }

    # Global Secure Access: which traffic goes through it (NET-001 to NET-004).
    $nw = $(if ($DomainFacts.Contains('network')) { $DomainFacts['network'] } else { $null })
    if ($nw -and ($nw.Contains('microsoftProfileEnabled') -or $nw.Contains('internetProfileEnabled') -or $nw.Contains('privateProfileEnabled'))) {
        $flag = { param([string] $k) Get-PostureFlag $nw $k }
        $web = & $fact $nw 'webFilteringPolicies'
        $on = @('microsoftProfileEnabled', 'internetProfileEnabled', 'privateProfileEnabled' | ForEach-Object { "$(& $flag $_)" })
        $notRead = @($on | Where-Object { $_ -eq '' }).Count
        $out.networkProfiles = [ordered]@{
            rows     = @(
                [ordered]@{ label = 'Microsoft 365 traffic'; on = (& $flag 'microsoftProfileEnabled'); detail = 'compliant network check and tenant restrictions' }
                [ordered]@{ label = 'Internet traffic'; on = (& $flag 'internetProfileEnabled'); detail = $(if ($null -eq $web) { 'web filtering policies not read' } else { Format-PostureCount ([int]$web) 'web filtering policy' 'web filtering policies' }) }
                [ordered]@{ label = 'Private apps'; on = (& $flag 'privateProfileEnabled'); detail = 'Private Access in place of a VPN' }
                [ordered]@{ label = 'Original source address'; on = (& $flag 'signalingEnabled'); detail = 'Conditional Access sees the real IP' }
            )
            takeaway = "$(@($on | Where-Object { $_ -eq 'True' }).Count) of 3 traffic profiles are forwarding through Global Secure Access$(if ($notRead) { "; $notRead could not be read" })."
        }
    }
    # Hybrid identity: privileged group sizes, key ages and the AD weaknesses attackers look for first.
    $hy2 = $(if ($DomainFacts.Contains('hybrid')) { $DomainFacts['hybrid'] } else { $null })
    $priv = & $load 'ad-03-privileged-groups'
    if ($null -ne $priv -and @($priv | Where-Object { $_ }).Count) {
        $byGroup = [ordered]@{}; foreach ($r in @($priv) | Where-Object { $_ }) { $g = [string](& $v $r 'Group'); & $bump $byGroup $(if ($g) { $g } else { 'Group not said' }) }
        $out.privilegedGroups = [ordered]@{ item = @($byGroup.get_Keys() | ForEach-Object { & $item $_ $byGroup[$_] $(if ($_ -eq 'Group not said') { 'unk' } else { 'c1' }) } | Sort-Object { - $_.value }); takeaway = "Members of AD's privileged groups, counted through nested groups." }
    }
    # The limits are the ones HY-014 and HY-028 judged by; without them an age is neither good nor bad.
    $limit = @{ krbtgt = (Get-PostureNumber $Threshold 'maxKrbtgtAgeDays'); sso = (Get-PostureNumber $Threshold 'maxSsoKeyAgeDays') }
    $ageTone = { param($days, $max) if ($null -eq $max) { 'c1' } elseif ($days -gt $max) { 'err' } else { 'ok' } }
    $ages = @(
        if ($hy2 -and $hy2.Contains('krbtgtPasswordAgeDays')) { $d = Get-PostureNumber $hy2 'krbtgtPasswordAgeDays'; & $item 'krbtgt password' $d (& $ageTone $d $limit.krbtgt) }
        # A tenant without Seamless SSO has no key to age. One that may have it, with no age, has an age nobody read.
        if ($hy2 -and $hy2.Contains('seamlessSsoKeyAgeDays')) {
            $d = Get-PostureNumber $hy2 'seamlessSsoKeyAgeDays'
            if ($null -ne $d -or (Get-PostureFlag $hy2 'seamlessSsoPresent') -ne $false) { & $item 'Seamless SSO key' $d (& $ageTone $d $limit.sso) }
        }
    )
    if ($ages.Count) {
        $allows = @($(if ($null -ne $limit.krbtgt) { "HY-014 allows $($limit.krbtgt) days for krbtgt" }), $(if ($null -ne $limit.sso -and 'Seamless SSO key' -in @($ages | ForEach-Object { $_.label })) { "HY-028 allows $($limit.sso) for the Seamless SSO key" })) | Where-Object { $_ }
        $out.keyAges = [ordered]@{ item = $ages; takeaway = "Days since each key was last changed.$(if (@($allows).Count) { " $(@($allows) -join '; ')." })" }
    }
    $risk = { param([string] $label, [string] $k, [string] $why) if ($hy2 -and $hy2.Contains($k)) { [ordered]@{ label = $label; value = (Get-PostureNumber $hy2 $k); detail = $why } } }
    $exposure = @(
        & $risk 'Kerberoastable accounts' 'kerberoastableAccounts' 'service tickets crackable offline'
        & $risk 'AS-REP roastable accounts' 'asrepRoastableAccounts' 'no pre-authentication'
        & $risk 'Unconstrained delegation' 'unconstrainedDelegationNonDc' 'computers that can impersonate anyone'
        & $risk 'GPOs holding passwords' 'gposWithCpassword' 'readable by every user'
        & $risk 'Stale enabled users' 'staleEnabledUsers' 'accounts nobody watches'
        & $risk 'Operator group members' 'operatorGroupMembers' 'backup and server operators'
    ) | Where-Object { $_ }
    if (@($exposure).Count) {
        $blank = @($exposure | Where-Object { $null -eq $_.value }).Count
        $out.adExposure = [ordered]@{ rows = @($exposure); takeaway = "What attackers look for first in Active Directory; anything above zero is worth a look.$(if ($blank) { " $blank count$(& $s $blank) $(if ($blank -eq 1) { 'was' } else { 'were' }) not read." })" }
    }

    # Who manages the Windows fleet, and how far co-management has gone (DEV-019 to DEV-021).
    $dv = $(if ($DomainFacts.Contains('devices')) { $DomainFacts['devices'] } else { $null })
    if ($dv -and $dv.Contains('windowsIntuneOnly')) {
        # Not counted (DEV-020 has no answer) is not none. Without Active Directory's own list it is a floor, which is
        # worth saying where a device is joined to it.
        $adOnly = Get-PostureNumber $dv 'adOnlyWindowsDevices'
        $floor = $null -ne $adOnly -and $dv.Contains('adWorkstationsNotInEntra') -and $null -eq $dv['adWorkstationsNotInEntra'] -and ($adOnly -gt 0 -or [int](Get-PostureNumber $dv 'hybridWindowsInUse') -gt 0)
        $agents = [ordered]@{ windowsIntuneOnly = $null; windowsCoManaged = $null; windowsConfigMgrOnly = $null; windowsSecuritySettingsOnly = $null }
        foreach ($k in @($agents.get_Keys())) { $agents[$k] = Get-PostureNumber $dv $k }
        $seg = @(
            (& $item 'Intune alone' $agents.windowsIntuneOnly 'c1')
            (& $item 'Co-managed with Configuration Manager' $agents.windowsCoManaged 'c2')
            (& $item 'Configuration Manager alone' $agents.windowsConfigMgrOnly 'c3')
            (& $item 'Group Policy only (no cloud management)' $adOnly 'c4')
            (& $item 'Defender security settings only' $agents.windowsSecuritySettingsOnly 'c5')
        )
        # Every Windows device Intune lists is in the whole, the ones managed by something else or by nothing named too.
        $listed = Get-PostureNumber $dv 'windowsManagedDevices'
        $other = $(if ($null -ne $listed -and $null -notin @($agents.get_Values())) { $listed - ($agents.get_Values() | Measure-Object -Sum).Sum } else { 0 })
        if ($other -gt 0) { $seg += & $unk 'Managed another way, or not said' $other }
        $total = [int]((@($seg | Where-Object { $null -ne $_.value } | ForEach-Object { $_.value }) + 0 | Measure-Object -Sum).Sum)
        if ($total -gt 0) {
            $cloud = $(if ($null -in $agents.windowsIntuneOnly, $agents.windowsCoManaged) { $null } else { $agents.windowsIntuneOnly + $agents.windowsCoManaged })
            $out.deviceManagement = [ordered]@{
                segment  = $seg
                takeaway = "$(if ($null -eq $cloud) { 'How many Windows devices Intune manages was not read.' } else { "$(& $pct $cloud $total)% of $(& $fmt $total) Windows devices are managed by Intune, alone or with Configuration Manager." })$(if ($null -eq $adOnly) { ' Devices with no cloud management were not counted.' } elseif ($floor) { " At least $(& $fmt $adOnly) $(if ($adOnly -eq 1) { 'has' } else { 'have' }) no cloud management: there may be more, as Active Directory's own list was not read." })"
            }
        }
        if ($dv.Contains('coManagementWorkloads') -and [int](Get-PostureNumber $dv 'coManagedDevices') -gt 0) {
            $n = [int]$dv['coManagedDevices']
            $label = @{ compliancePolicy = 'Compliance policies'; deviceConfiguration = 'Device configuration'; windowsUpdateForBusiness = 'Windows Update policies'; endpointProtection = 'Endpoint protection'; resourceAccess = 'Resource access'; modernApps = 'Client apps'; officeApps = 'Office Click-to-Run'; inventory = 'Inventory' }
            $out.coManagement = [ordered]@{
                devices  = $n
                rows     = @(@($dv['coManagementWorkloads']) | Where-Object { $label.ContainsKey([string]$_['name']) } | ForEach-Object { $onIntune = Get-PostureNumber $_ 'onIntune'; [ordered]@{ label = $label[[string]$_['name']]; onIntune = $onIntune; onConfigMgr = $(if ($null -ne $onIntune) { [Math]::Max(0, $n - $onIntune) }) } })
                takeaway = "Workloads moved to Intune across $(& $fmt $n) co-managed devices."
            }
        }
    }
    # Where users and groups are managed: AD, Entra after leaving AD, or created in Entra (HY-032, HY-033).
    $hy = $(if ($DomainFacts.Contains('hybrid')) { $DomainFacts['hybrid'] } else { $null })
    # Only where something comes from AD: a cloud-only tenant has nothing to show here.
    $fromAdCount = 0; foreach ($k in 'syncedUsers', 'syncedGroups', 'usersManagedInEntraFromAd', 'groupsManagedInEntraFromAd') { $fromAdCount += [int](Get-PostureNumber $hy $k) }
    if ($hy -and $fromAdCount -gt 0) {
        $rowsOut = [System.Collections.Generic.List[object]]::new()
        if ($hy.Contains('syncedUsers')) {
            $synced = Get-PostureNumber $hy 'syncedUsers'; $fromAd = Get-PostureNumber $hy 'usersManagedInEntraFromAd'; $cloudOnly = Get-PostureNumber $hy 'cloudOnlyMembers'
            # A run that did not write how many left AD for Entra has them among the members not in AD, unsplit.
            $rest = $(if ($null -eq $fromAd) { @(, (& $unk 'Managed in Entra, created there or moved from AD' $cloudOnly)) } else { @((& $item 'Moved from AD to Entra' $fromAd 'c2'), (& $item 'Created in Entra' $(if ($null -ne $cloudOnly) { [Math]::Max(0, $cloudOnly - $fromAd) }) 'c1')) })
            $rowsOut.Add([ordered]@{ label = 'Users'; segment = @(, (& $item 'Managed in AD' $synced 'c3')) + @($rest) })
        }
        if ($hy.Contains('syncedGroups') -and $hy.Contains('groupsManagedInEntraFromAd')) {
            $rowsOut.Add([ordered]@{ label = 'Groups that came from AD'; segment = @((& $item 'Managed in AD' (Get-PostureNumber $hy 'syncedGroups') 'c3'), (& $item 'Moved from AD to Entra' (Get-PostureNumber $hy 'groupsManagedInEntraFromAd') 'c2')) })
        }
        $inAd = Get-PostureNumber $hy 'syncedGroups'; $access = Get-PostureNumber $hy 'syncedAccessGroups'
        $out.identitySource = [ordered]@{ rows = @($rowsOut); takeaway = $(if ($access -gt 0) { "$(Format-PostureCount $access 'group still managed in AD decides' 'groups still managed in AD decide') cloud access." } elseif ($null -eq $inAd) { 'How many groups are still managed in AD was not read.' } else { "$(Format-PostureCount $inAd 'group is' 'groups are') still managed in AD." }) }
    }
    # Macs a partner MDM manages, as Entra sees them (DEV-022, DEV-023).
    if ($dv -and $dv.Contains('macPartnerExpected') -and $dv['macPartnerExpected'] -and [int](Get-PostureNumber $dv 'macsInEntra') -gt 0) {
        $okMacs = Get-PostureNumber $dv 'macsCompliantInEntra'; $allMacs = Get-PostureNumber $dv 'macsInEntra'
        $who = $(if (@($dv['macPartners']).Count) { @($dv['macPartners']) -join ', ' } else { 'the Mac MDM' })
        $out.macCompliance = [ordered]@{
            # As DEV-023 judges them: a Mac nothing reports as compliant is not, whoever was to report it.
            segment  = @((& $item 'Compliant' $okMacs 'ok'), (& $item 'Not reported as compliant' $(if ($null -ne $okMacs) { $allMacs - $okMacs }) 'warn'))
            takeaway = $(if ($null -eq $okMacs) { "How many of the $allMacs Macs in use are compliant in Entra was not read." } else { "$okMacs of $allMacs Macs in use are compliant in Entra, as reported by $who." })
        }
    }
    $ep = $(if ($DomainFacts.Contains('endpoint')) { $DomainFacts['endpoint'] } else { $null })
    if ($ep -and $ep.Contains('asrRulesBlock')) {
        $rule = @{}; foreach ($k in 'Block', 'Audit', 'Off', 'NotConfigured') { $rule[$k] = Get-PostureNumber $ep "asrRules$k" }
        # A rule whose state is not certain (policies that disagree, or a value not read) is a segment of its own since
        # 2026-12-08, never under Block. EP-008 then leaves asrRulesNotConfigured with no answer when no rule is unset,
        # so that count is worked out from the others. Facts from before have no asrRulesUncertain.
        # A rule in warn is a segment of its own since 2026-12-09, in the warn tone, never under Block: a user can go on
        # past it. Facts from before have no asrRulesWarn, and count warn under Block as they did.
        $hasWarn = $ep.Contains('asrRulesWarn')
        $warned = $(if ($hasWarn) { Get-PostureNumber $ep 'asrRulesWarn' } else { 0 })
        $segment = @(, (& $item 'Block' $rule.Block 'ok'))
        if ($hasWarn) { $segment += , (& $item 'Warn' $warned 'warn') }
        $segment += @((& $item 'Audit' $rule.Audit 'warn'), (& $item 'Off' $rule.Off 'err'))
        $unsure = 0
        if ($ep.Contains('asrRulesUncertain')) {
            $unsure = Get-PostureNumber $ep 'asrRulesUncertain'
            $total = Get-PostureNumber $ep 'asrRulesKnown'
            if ($null -eq $rule.NotConfigured -and $null -notin @($total, $unsure, $warned, $rule.Block, $rule.Audit, $rule.Off)) { $rule.NotConfigured = [Math]::Max(0, $total - $unsure - $warned - $rule.Block - $rule.Audit - $rule.Off) }
            $segment += , (& $unk 'Not certain' $unsure)
        }
        $segment += , (& $item 'Not configured' $rule.NotConfigured 'na')
        $out.asr = [ordered]@{
            segment  = $segment
            takeaway = $(if ($null -in @($rule.get_Values()) -or $null -eq $unsure -or $null -eq $warned) { 'How the attack surface reduction rules are set was read in part.' } else { "$($rule.Block) attack surface reduction rules block; $(if ($warned -gt 0) { "$warned only $(if ($warned -eq 1) { 'warns' } else { 'warn' }), which a user can click past; $($rule.Audit + $rule.Off + $rule.NotConfigured) do neither." } else { "$($rule.Audit + $rule.Off + $rule.NotConfigured) do not." })$(if ($unsure -gt 0) { " $unsure more $(if ($unsure -eq 1) { 'is' } else { 'are' }) set by policies that disagree, or to a value TenantKeep does not read." })" })
        }
    }
    $vul = & $load 'def-04-vulnerabilities-summary'
    if ($vul) {
        $old = & $num $vul 'CriticalCvesOver30d'
        $out.vulnerabilities = [ordered]@{
            item     = @((& $item 'Critical CVEs open' (& $num $vul 'CriticalCves') 'err'), (& $item 'Open over 30 days' $old 'err'), (& $item 'Devices affected' (& $num $vul 'DevicesWithCriticalCves') 'warn'))
            takeaway = $(if ($null -eq $old) { 'How many critical vulnerabilities have been open for more than 30 days was not read.' } else { "$(& $fmt $old) critical vulnerabilities have been open for more than 30 days." })
        }
    }
    & $take 'secureScore' 'Secure Score Over 90 Days' (Get-PostureSecureScoreChart -Evidence $Evidence)
    if ($out.Contains('vulnerabilities')) {
        # The ones on the most devices. The collector's list is the fifty at the top, not every one.
        $topCves = & $load 'def-04-vulnerabilities-top'
        if ($null -ne $topCves) { $out.vulnerabilities.top = @(@($topCves) | Where-Object { $_ } | ForEach-Object { & $item "$(& $v $_ 'CveId') $(& $v $_ 'SoftwareVendor') $(& $v $_ 'SoftwareName')".Trim() (& $num $_ 'Devices') 'err' } | Sort-Object { if ($null -eq $_.value) { 1 } else { 0 } }, { if ($null -eq $_.value) { 0 } else { - $_.value } }, { $_.label } | Select-Object -First 10) }
    }
    $g = [ordered]@{ 'Last 30 days' = 0; '31 to 90 days' = 0; 'Over 90 days' = 0; 'Never signed in' = 0 }
    # No date means never only where sign-in activity was read at all (it takes Entra ID P1): the summary says, as it
    # does for ID-012. A row without the column was not read either.
    $activity = $users -and (Get-PostureFlag $users 'SignInActivityAvailable') -eq $true
    $guestCount = @{ n = 0; unread = 0 }
    $null = Read-PostureEvidenceRow -Folder $Evidence -Name '06-users-guests' -OnRow {
        param($u)
        $guestCount.n++
        if (-not $activity -or -not (Test-PostureValuePresent $u 'LastInteractiveSignIn')) { $guestCount.unread++; return }
        $t = & $when (& $v $u 'LastInteractiveSignIn')
        if (-not $t) { $g['Never signed in']++; return }
        $days = ($asOf - $t).TotalDays
        $g[$(if ($days -le 30) { 'Last 30 days' } elseif ($days -le 90) { '31 to 90 days' } else { 'Over 90 days' })]++
    }
    if ($guestCount.n) {
        $readGuests = $guestCount.n - $guestCount.unread
        # ID-012 asks another question (its own number of days, a sign-in that succeeded, time for a guest invited
        # lately), so its number is named beside this one.
        $inactive = Get-PostureNumber $(if ($DomainFacts.Contains('identity')) { $DomainFacts['identity'] }) 'inactiveGuests'
        $out.guestAge = [ordered]@{
            item     = @(if ($readGuests) { $g.get_Keys() | ForEach-Object { & $item $_ $g[$_] $(if ($_ -in 'Over 90 days', 'Never signed in') { 'warn' } else { 'c1' }) } }) + @(if ($guestCount.unread) { & $unk 'Not read' $guestCount.unread })
            takeaway = $(
                if (-not $readGuests) { "When the $($guestCount.n) guest$(& $s $guestCount.n) last signed in was not read, so how many are inactive is not known." }
                else { "$($old = $g['Over 90 days'] + $g['Never signed in']; $old) of $(if ($readGuests -ne 1) { 'the ' })$readGuests guest$(& $s $readGuests)$(if ($guestCount.unread) { ' whose sign-ins were read' }) $(if ($old -eq 1) { 'has' } else { 'have' }) no interactive sign-in in 90 days, or ever$(if ($guestCount.unread) { "; $($guestCount.unread) could not be read" }).$(if ($null -ne $inactive) { " ID-012 counts $inactive as inactive: it gives a guest invited lately time, and asks for a sign-in that succeeded." })" }
            )
        }
    }
    $rl = @{ high = 0; medium = 0; low = 0; other = 0 }
    $riskRead = Read-PostureEvidenceRow -Folder $Evidence -Name '11-risky-users' -OnRow { param($u) $k = [string](& $v $u 'RiskLevel'); $rl[$(if ($k -in 'high', 'medium', 'low') { $k.ToLowerInvariant() } else { 'other' })]++ }
    if ($riskRead) {
        # Read and empty is none at risk, which is an answer; a list that was not read draws nothing.
        # One read in part gives counts that are a floor, and no count of none.
        $partRisk = '11-risky-users' -in $inPart
        $seen = { param($n) if ($partRisk -and -not $n) { $null } else { $n } }
        $anyRisk = $rl.high + $rl.medium + $rl.low + $rl.other
        $out.riskyUsers = [ordered]@{
            item     = @((& $item 'high' (& $seen $rl.high) 'err'), (& $item 'medium' (& $seen $rl.medium) 'warn'), (& $item 'low' (& $seen $rl.low) 'c1')) + @(if ($rl.other) { & $unk 'level not said' $rl.other })
            takeaway = $(if ($partRisk -and -not $rl.high) { 'The list of risky users was read in part, and nobody in that part is at high risk.' } elseif ($partRisk) { "At least $(Format-PostureCount $rl.high 'user' 'users') at high risk in Identity Protection: the list was read in part." } elseif (-not $anyRisk) { 'No user is at risk in Identity Protection.' } else { "$(Format-PostureCount $rl.high 'user' 'users') at high risk in Identity Protection.$(if ($rl.other) { " The level of $($rl.other) is not said." })" })
        }
    }
    # Sites, a row at a time: sharing level per site, and label against sharing level for the grid further down.
    $sharingLabel = @{ Disabled = 'Only people in the organisation'; ExistingExternalUserSharingOnly = 'Existing guests'; ExternalUserSharingOnly = 'New and existing guests'; ExternalUserAndGuestSharing = 'Anyone' }
    # Read into a variable first: the reader hands a list back as one object, and piped on as it came it counted as one
    # label, so a tenant with several saw ids where their names belong.
    $labels = & $load 'pv-01-sensitivity-labels'
    $labelName = @{}; foreach ($l in @($labels | Where-Object { $_ })) { $labelName[[string](& $v $l 'Guid')] = [string]$(if (& $v $l 'DisplayName') { & $v $l 'DisplayName' } else { & $v $l 'Name' }) }
    $sc = @{}; $cells = @{}; $rowsSeen = [ordered]@{}; $siteCount = @{ n = 0 }
    $null = Read-PostureEvidenceRow -Folder $Evidence -Name 'spo-sites' -OnRow {
        param($st)
        $siteCount.n++
        if (Test-PostureTrue (& $v $st 'IsOneDrive')) { return }
        $capability = [string](& $v $st 'SharingCapability')
        $k = $(if ($sharingLabel.ContainsKey($capability)) { $sharingLabel[$capability] } elseif ($capability) { $capability } else { 'Not read' })
        & $bump $sc $k
        $lev = $sharingLabel[$capability]; if (-not $lev) { return }
        $lab = [string](& $v $st 'SensitivityLabel'); $lab = $(if (-not $lab) { 'No label' } elseif ($labelName.ContainsKey($lab)) { $labelName[$lab] } else { 'Label ' + $lab.Substring(0, [Math]::Min(8, $lab.Length)) })
        $rowsSeen[$lab] = $true; & $bump $cells "$lab|$lev"
    }
    # A site with no sharing level was not read on its own (Get-SpoBaseline -SkipSiteDetails, or a site that could not
    # be read): the count of Anyone sites is then unknown, or only a floor, never a plain 0.
    $anyone = $(if ($sc.ContainsKey('Anyone')) { $sc['Anyone'] } else { 0 })
    $unread = $(if ($sc.ContainsKey('Not read')) { $sc['Not read'] } else { 0 })
    # So it is when the list itself was read in part.
    $partSites = 'spo-sites' -in $inPart
    $sharingTakeaway = $(
        if ($partSites -and $anyone) { "At least $(Format-PostureCount $anyone 'site allows' 'sites allow') Anyone links; the site list was read in part." }
        elseif ($partSites) { 'The site list was read in part, and no site in that part is known to allow Anyone links.' }
        elseif (-not $unread) { "$(Format-PostureCount $anyone 'site allows' 'sites allow') Anyone links." }
        elseif ($unread -eq ($sc.get_Values() | Measure-Object -Sum).Sum) { 'The sharing level of the sites was not read, so how many allow Anyone links is not known.' }
        else { "At least $(Format-PostureCount $anyone 'site allows' 'sites allow') Anyone links; the sharing level of $(Format-PostureCount $unread 'site' 'sites') was not read." }
    )
    # OneDrive sites are left out of the counts: a list of nothing else says nothing about sites.
    if ($sc.get_Count()) {
        $order = @('Anyone', 'New and existing guests', 'Existing guests', 'Only people in the organisation')
        $out.siteSharing = [ordered]@{
            item = @(@($order | Where-Object { $sc.ContainsKey($_) }) + @($sc.get_Keys() | Where-Object { $_ -notin $order } | Sort-Object) | ForEach-Object { & $item $_ $sc[$_] $(if ($_ -eq 'Anyone') { 'err' } elseif ($_ -eq 'New and existing guests') { 'warn' } elseif ($_ -in $order) { 'c1' } else { 'unk' }) })
            takeaway = $sharingTakeaway
            # The headline: how many allow Anyone links, in words when some sites were not read.
            anyone = $(if (-not $unread -and -not $partSites) { "$anyone" } elseif (-not $anyone) { 'not read' } else { "at least $anyone" })
        }
    }
    $iw = & $load 'def-05-incidents-weekly'
    if ($iw -and @(& $v $iw 'Weeks').Count -ge 2) {
        $wk = @(& $v $iw 'Weeks' | Where-Object { $_ })
        $weekValue = { param($w, [string] $k) Get-PostureNumber $w $k }
        $lost = @($wk | Where-Object { $null -eq (& $weekValue $_ 'Total') }).Count; $noHigh = @($wk | Where-Object { $null -eq (& $weekValue $_ 'High') }).Count
        $high = [int](@($wk | ForEach-Object { [int](& $weekValue $_ 'High') }) | Measure-Object -Sum).Sum
        $incidents = & $num $iw 'Incidents'
        $out.incidentsWeekly = [ordered]@{
            point    = @($wk | ForEach-Object { $start = [string](& $v $_ 'WeekStart'); [ordered]@{ label = $(if ($start.Length -gt 5) { $start.Substring(5) } else { $start }); value = (& $weekValue $_ 'Total'); second = (& $weekValue $_ 'High') } })
            takeaway = $(if ($null -eq $incidents) { "Incidents created in the last 90 days, by week$(if ($lost) { "; $lost week$(& $s $lost) $(if ($lost -eq 1) { 'was' } else { 'were' }) not read, so there is no total" })." } else { "$(Format-PostureCount $incidents 'incident' 'incidents') in the last 90 days, $(if ($noHigh) { 'at least ' })$high of them high severity." })
        }
    }
    # Sensitivity against exposure: sites by label (rows) and sharing level (columns). Labelled content open to
    # Anyone is the corner to look at first.
    if ($siteCount.n) {
        $levels = @('Only people in the organisation', 'Existing guests', 'New and existing guests', 'Anyone')
        if ($rowsSeen.get_Count()) {
            $labelledAnyone = [int](@($rowsSeen.get_Keys() | Where-Object { $_ -ne 'No label' } | ForEach-Object { if ($cells.ContainsKey("$_|Anyone")) { $cells["$_|Anyone"] } else { 0 } }) + 0 | Measure-Object -Sum).Sum
            $unlabelled = [int](@($levels | ForEach-Object { if ($cells.ContainsKey("No label|$_")) { $cells["No label|$_"] } else { 0 } }) | Measure-Object -Sum).Sum
            $out.sensitivityExposure = [ordered]@{ rows = @(@($rowsSeen.get_Keys() | Where-Object { $_ -ne 'No label' } | Sort-Object) + @($(if ($rowsSeen.Contains('No label')) { 'No label' }))); columns = $levels; cells = $cells; takeaway = "$(Format-PostureCount $labelledAnyone 'labelled site allows' 'labelled sites allow') Anyone links; $(Format-PostureCount $unlabelled 'site carries' 'sites carry') no label.$(if ($unread) { ' Sites whose sharing level was not read are left out.' })" }
        }
    }
    # The most exposed sites, from the SharePoint Advanced Management report when one has been imported.
    $dag = & $load 'spo-dag-site-permissions'
    if ($dag -and @(& $v $dag 'top').Count) {
        $out.topExposed = [ordered]@{ sites = @(& $v $dag 'top' | Where-Object { $_ } | Select-Object -First 15 | ForEach-Object { [ordered]@{ name = [string]$(if (& $v $_ 'name') { & $v $_ 'name' } else { & $v $_ 'url' }); anyone = (& $num $_ 'anyone'); org = (& $num $_ 'org'); eeeu = (& $num $_ 'eeeu'); everyone = (& $num $_ 'everyone') } }); takeaway = "$(if ($null -eq (& $num $dag 'exposedSites')) { 'Sites' } else { Format-PostureCount (& $num $dag 'exposedSites') 'site' 'sites' }) shared with Anyone links, organisation-wide links or Everyone; the most exposed first." }
    }
    if ($notDrawn.Count) { $out.notDrawn = $notDrawn.ToArray() }
    return $out
}
