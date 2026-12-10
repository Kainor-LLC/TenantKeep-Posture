# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# ai-brief.md: the questions it asks from what the run does not know, from the demo tenant altered one way at a time.
# Split from AiBrief.Tests.ps1, which says what else it holds the brief to, so that the gate can run them at once.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'AiBriefSetup.ps1')
    # Whether the Azure collection's row waits for the very checks the Azure question names.
    $script:AzureIdsAlike = {
        param($Model, $Row)
        $req = @($Model.briefFacts.requires | Where-Object { $_.state -eq 'unknown' -and $_.kind -eq 'service' -and ($_.profileSaysNone -or [string]$_.name -eq 'An Azure subscription') })[0]
        (@($Row.checkIds | ForEach-Object { [string]$_ } | Sort-Object -Unique -Culture '') -join ',') -ceq (@($req.checks | ForEach-Object { [string]$_ } | Sort-Object -Unique -Culture '') -join ',')
    }
}

AfterAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null } }

Describe 'The questions, from what the run does not know' {
    It 'asks for every licence the work waits on when the subscriptions were not read' {
        $run = & $script:Copy
        Remove-Item -LiteralPath (Join-Path $run.Evidence '01-subscribed-skus.json')
        $brief = & $script:Report -Evidence $run.Evidence -Client $run.Client
        $q = @(& $script:Questions $brief.Text)
        foreach ($name in @($brief.Findings.plan.stages.projects.requires | Where-Object { $_.kind -eq 'license' } | ForEach-Object { $_.name } | Select-Object -Unique)) { @($q | Where-Object { $_.Contains("Is $name held", [System.StringComparison]::Ordinal) -and $_ -match 'not read whole; the profile (lists|does not list) it.* Waiting: PJ-\d{3}' }).Count | Should -Be 1 -Because $name }
        (& $script:Section $brief.Text 2) | Should -Not -Match '(?m)^\| Licence:'
        (& $script:Section $brief.Text 3) | Should -Match 'Not known: the subscriptions were not read\.'
        (& $script:Section $brief.Text 5) | Should -Match 'Requires licence Microsoft Entra ID P1, to confirm: '
    }

    It 'says the subscriptions file is empty when it is' {
        $run = & $script:Copy
        [System.IO.File]::WriteAllText((Join-Path $run.Evidence '01-subscribed-skus.json'), '[]')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $brief = & $script:Report -Evidence $run.Evidence -Client $run.Client
        @(& $script:Questions $brief.Text | Where-Object { $_ -match 'Is Microsoft Entra ID P1 held, .*01-subscribed-skus\.json is empty; the profile lists it' }).Count | Should -Be 1
        (& $script:Section $brief.Text 3) | Should -Match 'Not known: 01-subscribed-skus\.json is empty, and every tenant has a subscription\.'
        $brief.Text | Should -Not -Match 'skus\.json was not read whole|the subscriptions were not read'
    }

    It 'has no state for a licence when a subscription does not list its service plans, and "held" for one another subscription brings' {
        $run = & $script:Copy
        $f = Join-Path $run.Evidence '01-subscribed-skus.json'
        $skus = @(Get-Content -Raw -LiteralPath $f | ConvertFrom-Json -AsHashtable -Depth 10) + @{ skuPartNumber = 'SOMETHING_NEW'; capabilityStatus = 'Enabled'; consumedUnits = 1; prepaidUnits = @{ enabled = 1 } }
        ConvertTo-Json -InputObject $skus -Depth 10 | Set-Content -LiteralPath $f
        $two = & $script:Section (& $script:Report -Evidence $run.Evidence -Client $run.Client).Text 2
        $two | Should -Match 'Is Microsoft Entra Workload ID held, .*does not list its service plans'
        $two | Should -Match '(?m)^\| Licence: Microsoft Entra ID P1 \| held \|'
        # Since 2026-12-09 the table can hold a service the profile answers (the demo's Azure subscription); no licence is missing.
        $two | Should -Not -Match '\| Licence: [^|\n]*\| missing \|'
    }

    It 'asks for each profile answer left empty, and for one the evidence contradicts' {
        $run = & $script:Copy
        & $script:EditProfile $run.Client { param($p) $p['byod'] = $null; $p['copilot'] = 'none'; $p['thirdParty'].Remove('edr'); $p['breakGlass'] = @(); $p['licenses'] = @() }
        $q = @(& $script:Questions (& $script:Report -Evidence $run.Evidence -Client $run.Client).Text)
        @($q | Where-Object { $_ -match 'Do people use their own phones.*The profile does not say; the evidence reads as mam' }).Count | Should -Be 1
        @($q | Where-Object { $_ -match 'The profile says none; the evidence reads as pilot\. Which is right\?' }).Count | Should -Be 1
        @($q | Where-Object { $_ -match 'for any of these, and which: Endpoint detection and response\?' }).Count | Should -Be 1
        @($q | Where-Object { $_ -match 'Which accounts are the emergency access accounts\?' }).Count | Should -Be 1
        @($q | Where-Object { $_ -match 'Which licences does the organisation hold\?.*The profile does not say' }).Count | Should -Be 1
        @(& $script:Questions $script:Demo.Text | Where-Object { $_ -match 'Do people use their own phones|emergency access accounts' }) | Should -BeNullOrEmpty -Because 'the demo''s profile answers those'
    }

    It 'does not call an answer contradicted on a file that is not there or does not say' {
        $run = & $script:Copy
        & $script:EditProfile $run.Client { param($p) $p['externalCollaboration'] = 'open'; $p['copilot'] = 'deployed'; $p['identityModel'] = 'hybrid-connect' }
        foreach ($n in '06-users-summary', '01-organization') {
            $f = Join-Path $run.Evidence "$n.json"; $o = Get-Content -Raw -LiteralPath $f | ConvertFrom-Json -AsHashtable -Depth 10
            foreach ($k in 'Guests', 'Members', 'onPremisesSyncEnabled') { @($o)[0].Remove($k) }
            ConvertTo-Json -InputObject $o -Depth 10 | Set-Content -LiteralPath $f
        }
        $brief = & $script:Report -Evidence $run.Evidence -Client $run.Client
        @(& $script:Questions $brief.Text | Where-Object { $_ -match 'evidence reads as' -and $_ -notmatch 'Which licences' }) | Should -BeNullOrEmpty
        (& $script:Section $brief.Text 3) | Should -Match '(?m)^\| Guests \| not known \| not known \|$'
    }

    It 'asks for a read that was refused, with what would grant it, and names the projects that wait' {
        $run = & $script:Copy
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $run.Evidence } {
            $script:PostureCurrentCollector = 'Intune'
            try { $null = Invoke-PostureStep -Label 'Autopilot devices made up' -Folder $Ev -Script { throw 'Forbidden: Authorization_RequestDenied 403. Insufficient privileges to complete the operation.' } 3>$null 6>$null } finally { $script:PostureCurrentCollector = $null }
        }
        $brief = & $script:Report -Evidence $run.Evidence -Client $run.Client
        $q = @(& $script:Questions $brief.Text | Where-Object { $_ -match 'Intune: Autopilot devices made up' })
        $q.Count | Should -Be 1
        $q[0] | Should -Match 'can this read be made and collected again'
        $q[0] | Should -Match 'neither a pass nor a fail'
        (& $script:Section $brief.Text 3) | Should -Match '- 1 read failed: section 2'
    }

    It 'asks whether an earlier project is done when nothing in it could be judged' {
        # Every check of the project for the emergency accounts has no answer, and the sign-in policies still wait on it.
        $real = Invoke-PostureChecks -Evidence $script:Made.Evidence -ProfilePath (Join-Path $script:Made.Client 'profile.json') -OutputPath (Join-Path $TestDrive 'dark') -PassThru
        $first = @((Get-Content -Raw (Join-Path $PSScriptRoot '..' 'checks' 'projects.json') | ConvertFrom-Json -AsHashtable -Depth 10).projects | Where-Object { $_.id -eq 'PJ-001' })[0].checks
        foreach ($x in $real.results) { if ($x.id -in $first) { $x.status = 'notEvaluated'; $x.reason = 'Not read.' } }
        Mock -ModuleName TenantKeep.Posture Invoke-PostureCheckEvaluation { $real }.GetNewClosure()
        $brief = & $script:Report
        $q = @(& $script:Questions $brief.Text | Where-Object { $_ -match 'Is PJ-001 \(Break-glass accounts\) already done\?' })
        $q.Count | Should -Be 1
        $q[0] | Should -Match 'Waiting: .*PJ-002'
        (& $script:Section $brief.Text 5) | Should -Match '- Needs PJ-001 \(Break-glass accounts\), no answer, see section 2'
    }

    It 'uses the goals the profile ticks' {
        $run = & $script:Copy
        & $script:EditProfile $run.Client { param($p) $p['goals'] = @('lifecycle') }
        $brief = & $script:Report -Evidence $run.Evidence -Client $run.Client
        $brief.Model.licenseAdvice.advice.goalSource | Should -Be 'profile'
        (& $script:Section $brief.Text 3) | Should -Match '(?m)^\| Goals ticked \| lifecycle \| said by the customer \|$'
        @(& $script:Questions $brief.Text | Where-Object { $_ -match 'Which security goals' }) | Should -BeNullOrEmpty
    }

    It 'never says a goal it does not know is covered: a question names it, and the core goals are used when none is left' {
        $run = & $script:Copy
        & $script:EditProfile $run.Client { param($p) $p['goals'] = @('zq-made-up') }
        $brief = & $script:Report -Evidence $run.Evidence -Client $run.Client -More @{ Redact = $true }
        $brief.Model.licenseAdvice.advice.goalSource | Should -Be 'core'
        $brief.Model.licenseAdvice.advice.goals | Should -Be $script:Demo.Model.licenseAdvice.advice.goals
        @($brief.Model.licenseAdvice.page.goalIds).Count | Should -Be 0
        @(& $script:Questions $brief.Text | Where-Object { $_ -match 'Which goals are meant by zq-made-up in the profile\?' }).Count | Should -Be 1
        $three = & $script:Section $brief.Text 3
        $three | Should -Match '\| Goals ticked \| not known \|'
        $three | Should -Match 'the core goals, as the profile names none this report knows'
        $share = [System.IO.File]::ReadAllText((Join-Path $brief.Out 'share' 'ai-brief.md'))
        $share | Should -Not -Match 'zq-made-up'
        $share | Should -Match 'Which goals are meant by 1 goal id in the profile\?'
        $html = InModuleScope TenantKeep.Posture -Parameters @{ M = $brief.Model } { param($M) ConvertTo-PostureReportHtml -Report $M }
        $html | Should -Match '<p class="hint">One goal in the profile is not one this report knows, and nothing is said of it here\.</p>'
        $html | Should -Match 'id="advice-for">For the core goals '
        $html | Should -Not -Match 'zq-made-up'
        $md = InModuleScope TenantKeep.Posture -Parameters @{ M = $brief.Model } { param($M) ConvertTo-PostureReportMarkdown -Report $M }
        $md | Should -Match 'For the core goals: '
        $md | Should -Match 'One goal in the profile is not one this report knows, and nothing is said of it here\.'
        $md | Should -Not -Match 'zq-made-up'
        # Beside one it knows, that one alone is used.
        & $script:EditProfile $run.Client { param($p) $p['goals'] = @('zq-made-up', 'Lifecycle') }
        $brief = & $script:Report -Evidence $run.Evidence -Client $run.Client
        $brief.Model.licenseAdvice.advice.goals | Should -Be @('lifecycle')
        (& $script:Section $brief.Text 3) | Should -Match '(?m)^\| Goals ticked \| lifecycle \| said by the customer \|$'
    }

    It 'asks for a target nobody set' {
        $run = & $script:Copy
        & $script:EditProfile $run.Client { param($p) $p['thresholds'].Remove('minCompliancePct') }
        $q = @(& $script:Questions (& $script:Report -Evidence $run.Evidence -Client $run.Client).Text | Where-Object { $_ -match 'What is the target for DEV-001 \(' })
        $q.Count | Should -Be 1
        $q[0] | Should -Match 'Waiting: PJ-0'
        @(& $script:Questions $script:Demo.Text | Where-Object { $_ -match 'What is the target for' }) | Should -BeNullOrEmpty
    }

    It 'says the evidence shows more where the profile''s licences are part of it, and asks which is right where they differ' {
        @(& $script:Questions $script:Demo.Text | Where-Object { $_ -match 'Which licences .* and the evidence shows more: [^.]*AuditPremium' -and $_ -notmatch 'Which is right' }).Count | Should -Be 1
        $run = & $script:Copy
        & $script:EditProfile $run.Client { param($p) $p['licenses'] += 'WorkloadID' }
        @(& $script:Questions (& $script:Report -Evidence $run.Evidence -Client $run.Client).Text | Where-Object { $_ -match 'Which licences .*WorkloadID.*Which is right\?' }).Count | Should -Be 1
    }

    It 'does not list every project as waiting for a failed read that names no step' {
        $m = [ordered]@{}; foreach ($k in $script:Demo.Model.get_Keys()) { $m[$k] = $script:Demo.Model[$k] }
        $rh = [ordered]@{}; foreach ($k in $m['runHealth'].get_Keys()) { $rh[$k] = $m['runHealth'][$k] }
        $rh['failures'] = @([ordered]@{ collector = 'Entra'; step = ''; cause = 'unknown'; causeLabel = 'Not recognised'; advice = 'Look.' })
        $m['runHealth'] = $rh
        $text = InModuleScope TenantKeep.Posture -Parameters @{ M = $m } { param($M) ConvertTo-PostureAiBrief -Report $M }
        $q = @(& $script:Questions $text | Where-Object { $_ -match 'Not recognised: can this read be made and collected again: Entra\?' })
        $q.Count | Should -Be 1
        $q[0] | Should -Not -Match 'Waiting:'
    }

    It 'says in section 3 that the licences were read in part, and takes no state from them' {
        Mock -ModuleName TenantKeep.Posture Get-PosturePartialEvidence { @([ordered]@{ name = '01-subscribed-skus'; step = 's'; why = 'w'; collector = 'Entra' }) }
        $brief = & $script:Report
        (& $script:Section $brief.Text 3) | Should -Match 'Read in part \(01-subscribed-skus\.json\)'
        (& $script:Section $brief.Text 3) | Should -Not -Match 'Known from evidence \(01-subscribed-skus'
        (& $script:Section $brief.Text 2) | Should -Not -Match '(?m)^\| Licence:'
        @(& $script:Questions $brief.Text | Where-Object { $_ -match 'Is Microsoft Entra ID P1 held, .*the profile lists it\. \d+ checks wait' }).Count | Should -Be 1
    }

    It 'says once that the licences are not known, with the fix, and puts the checks that wait on them under that one cause' {
        $run = & $script:Copy
        Remove-Item -LiteralPath (Join-Path $run.Evidence '01-subscribed-skus.json')
        & $script:EditProfile $run.Client { param($p) $p['licenses'] = @() }
        $brief = & $script:Report -Evidence $run.Evidence -Client $run.Client
        $say = InModuleScope TenantKeep.Posture -Parameters @{ T = $brief.Model.runHealth.licencesUnknown.say } { param($T) ConvertTo-PostureMarkdownText $T -As Cell }
        $waiting = @($brief.Model.results | Where-Object { $_.status -eq 'notEvaluated' -and $_.cause -eq 'licencesUnknown' })
        $waiting.Count | Should -BeGreaterThan 1
        @($waiting | ForEach-Object { $_.reason } | Select-Object -Unique).Count | Should -BeGreaterThan 1 -Because 'each names the licence it needs'
        [regex]::Matches($brief.Text, [regex]::Escape($say)).Count | Should -Be 1
        (& $script:Section $brief.Text 3) | Should -Match ('Cannot say which checks apply: ' + [regex]::Escape($say))
        $brief.Text | Should -Not -Match 'Licences not known: this check needs'
        (& $script:Section $brief.Text 1) | Should -Match '(?m)^- The licences are not known \(Q\d+\): no check that needs a licence has an answer'
        @(& $script:Questions $brief.Text | Where-Object { $_ -match "Which licences does the organisation hold\? Why: $($waiting.Count) checks that need a licence have no answer until the licences are known" }).Count | Should -Be 1 -Because 'they have no answer, and are not ruled out'
        $five = & $script:Section $brief.Text 5
        [regex]::Matches($five, '(?m)^- \*\*The licences are not known\.\*\* ').Count | Should -Be 1
        $group = [regex]::Match($five, '(?ms)^- \*\*The licences are not known\.\*\* [^\n]*\n((?:  - [^\n]*\n)+)').Groups[1].Value
        foreach ($x in $waiting) { $group | Should -Match "(?m)^  - $($x.id) [^\n]*: needs " -Because $x.id }
        @((& $script:Json $brief.Text).noAnswerCauses.licencesUnknown | Sort-Object) | Should -Be @($waiting.id | Sort-Object)
    }

    It 'asks whom the policies reach when that is why checks have no answer, and groups them under one cause with each check''s own detail' {
        $m = [ordered]@{}; foreach ($k in $script:Demo.Model.get_Keys()) { $m[$k] = $script:Demo.Model[$k] }
        $two = @($m.results | Where-Object { $_.status -eq 'notEvaluated' -and -not $_.cause } | Select-Object -First 2)
        $two.Count | Should -Be 2
        $why = @{
            ([string]$two[0].id) = '1 settings catalog policy in 09-intune-config-profiles-settings-catalog.json does not say whom it reaches, in the count of assignments or the kinds of targets (Policy zq-north), and the answer turns on whether it reaches anybody.'
            ([string]$two[1].id) = '1 settings catalog policy in 09-intune-config-profiles-settings-catalog.json does not say whom it reaches, in the count of assignments or the kinds of targets (Policy zq-south), and the answer turns on whether it reaches anybody.'
        }
        $m.results = @(foreach ($x in $m.results) { if ($why.ContainsKey([string]$x.id)) { $c = [ordered]@{}; foreach ($k in $x.get_Keys()) { $c[$k] = $x[$k] }; $c.reason = $why[[string]$x.id]; $c.cause = 'unknownReach'; $c } else { $x } })
        $text = InModuleScope TenantKeep.Posture -Parameters @{ M = $m } { param($M) ConvertTo-PostureAiBrief -Report $M }
        $q = @(& $script:Questions $text | Where-Object { $_ -match 'Whom do the Intune policies named in section 5 under "Whom an Intune policy reaches is not known" reach' })
        $q.Count | Should -Be 1
        foreach ($x in $two) { $q[0] | Should -Match "$($x.id)\b" }
        $q[0] | Should -Match 'only Configuration Manager collections'
        (& $script:Section $text 1) | Should -Match '(?m)^- Whom an Intune policy reaches is not known \(Q\d+\): .*Configuration Manager collections'
        $five = & $script:Section $text 5
        [regex]::Matches($five, '(?m)^- \*\*Whom an Intune policy reaches is not known\.\*\* ').Count | Should -Be 1
        $group = [regex]::Match($five, '(?ms)^- \*\*Whom an Intune policy reaches is not known\.\*\* [^\n]*\n((?:  - [^\n]*\n)+)').Groups[1].Value
        $group | Should -Match "(?m)^  - $($two[0].id) [^\n]*Policy zq-north"
        $group | Should -Match "(?m)^  - $($two[1].id) [^\n]*Policy zq-south"
        # The demo's own EP-009 (since 2026-12-09) is under the same cause.
        @((& $script:Json $text).noAnswerCauses.unknownReach | Sort-Object) | Should -Be @(@($two.id) + 'EP-009' | Sort-Object)
        # Since 2026-12-09 the demo has one such policy of its own, which leaves EP-009 with no answer, and none of the
        # other causes.
        @(& $script:Questions $script:Demo.Text | Where-Object { $_ -match 'Whom do the Intune policies named' -and $_ -match 'EP-009' }).Count | Should -Be 1
        @(& $script:Questions $script:Demo.Text | Where-Object { $_ -match 'attack surface reduction rules named|mobile threat defense connector' }) | Should -BeNullOrEmpty
        (& $script:Json $script:Demo.Text).noAnswerCauses.unknownReach | Should -Be @('EP-009')
    }

    It 'asks about attack surface reduction rules the policies set differently and a mobile threat defense connector that is not known to report' {
        $m = [ordered]@{}; foreach ($k in $script:Demo.Model.get_Keys()) { $m[$k] = $script:Demo.Model[$k] }
        $two = @($m.results | Where-Object { $_.status -eq 'notEvaluated' } | Select-Object -First 2)
        $cause = @{ ([string]$two[0].id) = 'asrSettings'; ([string]$two[1].id) = 'mtdConnector' }
        $m.results = @(foreach ($x in $m.results) { if ($cause.ContainsKey([string]$x.id)) { $c = [ordered]@{}; foreach ($k in $x.get_Keys()) { $c[$k] = $x[$k] }; $c.cause = $cause[[string]$x.id]; $c } else { $x } })
        $text = InModuleScope TenantKeep.Posture -Parameters @{ M = $m } { param($M) ConvertTo-PostureAiBrief -Report $M }
        $q = @(& $script:Questions $text)
        @($q | Where-Object { $_ -match "attack surface reduction rules named in section 5 .*$($two[0].id)\b" }).Count | Should -Be 1
        @($q | Where-Object { $_ -match "Is the mobile threat defense connector on, .*last report.*$($two[1].id)\b" }).Count | Should -Be 1
        $one = & $script:Section $text 1
        $one | Should -Match 'Intune applies none of them, so plan to make the policies agree'
        $one | Should -Match 'gone quiet or never reported'
    }

    It 'asks a licence question whose why reads on its own, and says that other projects need the licence for reasons of their own' {
        $run = & $script:Copy
        Remove-Item -LiteralPath (Join-Path $run.Evidence '01-subscribed-skus.json')
        & $script:EditProfile $run.Client { param($p) $p['licenses'] = @() }
        $brief = & $script:Report -Evidence $run.Evidence -Client $run.Client
        $p1 = @(& $script:Questions $brief.Text | Where-Object { $_.Contains('Is Microsoft Entra ID P1 held', [System.StringComparison]::Ordinal) })
        $p1.Count | Should -Be 1
        $p1[0] | Should -Match 'Why: Leaving the emergency access accounts out of every sign-in policy needs Conditional Access, which comes with Microsoft Entra ID P1\.'
        $p1[0] | Should -Match 'Other projects need it for reasons of their own, which section 5 gives under each\.'
        # A requirement only one project names keeps its why alone.
        $one = @(& $script:Questions $brief.Text | Where-Object { $_.Contains('Is Microsoft Defender for Cloud Apps held', [System.StringComparison]::Ordinal) })
        $one.Count | Should -Be 1
        $one[0] | Should -Not -Match 'Other projects need it'
    }

    It 'asks whether the profile''s azure: none is right, which is also its default, in one question with the Azure collection' {
        # The demo's profile says azure: none and the run did not collect Azure.
        $check = {
            param($Brief)
            $Text = $Brief.Text
            $q = @(& $script:Questions $Text)
            $q | Should -Not -Match 'Is this in place, or can it be: An Azure subscription\?'
            $merged = @($q | Where-Object { $_ -match 'The profile says Azure is not used, which is also what it holds before anyone is asked\. Is that right\? If Azure is used, is An Azure subscription in place for this work, and should Azure be collected as well\?' -and $_ -match 'To collect it: ' -and $_ -match 'Resume-PostureRun' })
            $merged.Count | Should -Be 1
            # Everything the collection's own question says: how many checks wait for it, its note, who and how.
            # The count is said once where the collection waits for the very checks the question names; other checks
            # (one that needs an Azure file and no subscription) make it say both.
            $row = @($Brief.Model.completion | Where-Object { $_.id -eq 'azure' })[0]
            $named = [int][regex]::Match($merged[0], '\b(\d+) checks? waits?: ').Groups[1].Value
            $named | Should -BeGreaterThan 0
            $same = (& $script:AzureIdsAlike $Brief.Model $row)
            [regex]::Matches($merged[0], '\b\d+ checks? waits?\b').Count | Should -Be $(if ($same) { 1 } else { 2 }) -Because 'the count is said once when the checks are the same'
            if (-not $same) { $merged[0] | Should -Match "To collect it: $($row.checks) checks? waits? for the Azure collection\. " }
            # Under the profile's none the Azure checks are not applicable, so more would apply once it names Azure.
            $gated = @($Brief.Model.results | Where-Object { $_.status -eq 'notApplicable' -and [string]$_.reason -like 'Profile: azure is *' }).Count
            $gated | Should -BeGreaterThan 0
            $merged[0] | Should -Match "To collect it: (\d+ checks wait for the Azure collection\. )?Up to $gated more checks apply once the profile names Azure\. "
            # The demo's plan skipped Azure, and its evidence holds az-11-m365-backup.json all the same.
            $merged[0] | Should -Match 'The run plan says Azure was skipped when the run started \(not part of the demo tenant\), yet az-11-m365-backup\.json is in the evidence\. '
            $merged[0] | Should -Match 'Who: '
            @($q | Where-Object { $_ -match 'Azure be collected as well\?' }).Count | Should -Be 1 -Because 'the collection is asked in the same question, not apart'
            (& $script:Section $Text 2) | Should -Not -Match '\| Service: An Azure subscription \| missing'
        }
        & $check $script:Demo
        # A profile nobody answered: New-PostureProfile writes azure: none as its default.
        $run = & $script:Copy
        $default = Join-Path $TestDrive "client-default-$(($script:N++))"
        $null = New-Item -ItemType Directory -Path $default
        New-PostureProfile -Evidence $run.Evidence -NonInteractive -ClientName Fernquill -Path (Join-Path $default 'profile.json') 6>$null 3>$null | Out-Null
        (Get-Content -Raw -LiteralPath (Join-Path $default 'profile.json') | ConvertFrom-Json -AsHashtable)['azure'] | Should -Be 'none'
        & $check (& $script:Report -Evidence $run.Evidence -Client $default)
        # Azure collected and no subscription seen (an account with no role on one): nothing to collect, and nothing asked to be.
        $run = & $script:Copy
        [System.IO.File]::WriteAllText((Join-Path $run.Evidence 'az-01-subscriptions.json'), '[]')
        $log = Join-Path $run.Path 'logs' 'run.json'
        $plan = Get-Content -Raw -LiteralPath $log | ConvertFrom-Json -AsHashtable
        $plan['skipped'].Remove('Azure')
        ConvertTo-Json -InputObject $plan -Depth 10 | Set-Content -LiteralPath $log
        $text = (& $script:Report -Evidence $run.Evidence -Client $run.Client).Text
        $q = @(& $script:Questions $text | Where-Object { $_ -match 'The profile says Azure is not used' })
        $q.Count | Should -Be 1
        $q[0] | Should -Match 'Is that right\? If Azure is used, is An Azure subscription in place for this work\? Why: .*az-01-subscriptions\.json lists no subscription the account could see\.'
        @(& $script:Questions $text | Where-Object { $_ -match 'collected as well' }) | Should -BeNullOrEmpty
        # With the profile silent, the question is the plain one.
        $run = & $script:Copy
        & $script:EditProfile $run.Client { param($p) $p.Remove('azure') }
        (& $script:Section (& $script:Report -Evidence $run.Evidence -Client $run.Client).Text 2) | Should -Match 'Is this in place, or can it be: An Azure subscription\?'
    }

    It 'asks one Azure question, saying the subscription list was read, when the run plan skipped Azure and az-01-subscriptions.json is there all the same (<Case>)' -ForEach @(
        @{ Case = 'no subscription in it'; Rows = '[]'; Skip = $null; Lead = 'The profile says Azure is not used, which is also what it holds before anyone is asked\. Is that right\? If Azure is used, is An Azure subscription in place for this work, and should Azure be collected as well\?'; Read = 'az-01-subscriptions\.json lists no subscription the account could see\.' }
        @{ Case = 'an enabled subscription in it'; Rows = '[{"SubscriptionId":"s1","Name":"zq","State":"Enabled"}]'; Skip = $null; Lead = 'The profile says none; the evidence reads as 1 enabled subscription\. Which is right\? If Azure is used, should it be collected as well\?'; Read = 'Evidence: az-01-subscriptions\.json\.' }
        @{ Case = 'a subscription in it not said to be enabled'; Rows = '[{"SubscriptionId":"s1","Name":"zq","State":"Disabled"}]'; Skip = $null; Lead = 'Is this in place, or can it be: An Azure subscription\? Should Azure be collected as well\?'; Read = 'az-01-subscriptions\.json: 1 listed, and none of them is said to be enabled\.' }
        @{ Case = 'skipped for the profile''s none'; Rows = '[]'; Skip = 'The profile says azure: none.'; Lead = 'should Azure be collected as well\?'; Read = 'az-01-subscriptions\.json lists no subscription the account could see\.' }
        # The profile at platform: the list was read and is empty, which is not "not in what was collected".
        @{ Case = 'no subscription in it, with the profile at platform'; Rows = '[]'; Skip = $null; Azure = 'platform'; Lead = 'Is this in place, or can it be: An Azure subscription\? Should Azure be collected as well\?'; Read = 'Why: .*az-01-subscriptions\.json lists no subscription the account could see\.' }
    ) {
        # A partial or hand-made run: the plan says Azure was skipped when the run started, and the file is there.
        $run = & $script:Copy
        if ($_.ContainsKey('Azure')) { & $script:EditProfile $run.Client { param($p) $p['azure'] = 'platform' } }
        [System.IO.File]::WriteAllText((Join-Path $run.Evidence 'az-01-subscriptions.json'), $Rows)
        if ($Skip) {
            $log = Join-Path $run.Path 'logs' 'run.json'
            $plan = Get-Content -Raw -LiteralPath $log | ConvertFrom-Json -AsHashtable
            $plan['skipped']['Azure'] = $Skip
            ConvertTo-Json -InputObject $plan -Depth 10 | Set-Content -LiteralPath $log
        }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $brief = & $script:Report -Evidence $run.Evidence -Client $run.Client
        $q = @(& $script:Questions $brief.Text | Where-Object { $_ -match 'Azure be collected|it be collected|Azure is not used|An Azure subscription\?|Is Azure not used' })
        $q.Count | Should -Be 1 -Because "one question for Azure, not one for the subscription and one for the collection: $($q -join ' || ')"
        $q[0] | Should -Match $Lead
        $q[0] | Should -Match $Read
        $q[0] | Should -Match $(if ($Skip) { 'To collect it: .*The run plan says Azure was skipped as the profile says azure: none, yet az-01-subscriptions\.json is in the evidence and was read, and az-11-m365-backup\.json is in the evidence\. If the tenant has Azure, ' } else { 'To collect it: .*The run plan says Azure was skipped when the run started \(not part of the demo tenant\), yet az-01-subscriptions\.json is in the evidence and was read, and az-11-m365-backup\.json is in the evidence\. Who: ' })
        $q[0] | Should -Not -MatchExactly 'Skipped when the run started|so Azure was not read'
        $q[0] | Should -Not -Match 'Not in what was collected' -Because 'the subscription list was read'
        $q[0] | Should -Match 'Resume-PostureRun'
        # The count is said once where the collection waits for the very checks the question names. A check that
        # waits for an Azure file and no subscription is counted by the collection alone, and the count stays, as the
        # test above allows: since 2026-12-09 ID-088 is one, with the subscription list there, which shows Azure was
        # collected, and no managed identity file.
        if ($Case -notlike 'an enabled*') {
            $row = @($brief.Model.completion | Where-Object { $_.id -eq 'azure' })[0]
            $named = [int][regex]::Match($q[0], '\b(\d+) checks? waits?: ').Groups[1].Value
            $named | Should -BeGreaterThan 0
            $same = (& $script:AzureIdsAlike $brief.Model $row)
            [regex]::Matches($q[0], '\b\d+ checks? waits?\b').Count | Should -Be $(if ($same) { 1 } else { 2 }) -Because 'the count is said once when the checks are the same'
            if (-not $same) { $q[0] | Should -Match "To collect it: $($row.checks) checks? waits? for the Azure collection\. " }
        }
    }

    # Before 2026-12-09 the count was left out whenever the two numbers were equal, whichever checks they counted.
    It 'says the collection''s count beside the question''s when it waits for as many checks, but not the same ones' {
        $req = @($script:Demo.Model.briefFacts.requires | Where-Object { $_.state -eq 'unknown' -and $_.kind -eq 'service' -and ($_.profileSaysNone -or [string]$_.name -eq 'An Azure subscription') })[0]
        $ids = @($req.checks | ForEach-Object { [string]$_ })
        $ids.Count | Should -BeGreaterThan 1
        $brief = {
            param([string[]] $Waiting)
            $m = [ordered]@{}; foreach ($k in $script:Demo.Model.get_Keys()) { $m[$k] = $script:Demo.Model[$k] }
            $m.completion = @(foreach ($t in @($m.completion)) { if ([string]$t.id -eq 'azure') { $c = [ordered]@{}; foreach ($k in $t.get_Keys()) { $c[$k] = $t[$k] }; $c.checks = $Waiting.Count; $c.checkIds = @($Waiting); $c } else { $t } })
            $text = InModuleScope TenantKeep.Posture -Parameters @{ M = $m } { param($M) ConvertTo-PostureAiBrief -Report $M }
            @(& $script:Questions $text | Where-Object { $_ -match 'To collect it: ' })[0]
        }
        (& $brief $ids) | Should -Not -Match 'for the Azure collection' -Because 'the question already named these checks'
        $other = @($ids | Select-Object -Skip 1) + 'ZZ-999'
        (& $brief $other) | Should -Match "To collect it: $($ids.Count) checks wait for the Azure collection\. " -Because 'the same count of other checks is not the same checks'

    }

    It 'asks about a Conditional Access policy and a subscription in a state TenantKeep does not know, under a cause of each' {
        $m = [ordered]@{}; foreach ($k in $script:Demo.Model.get_Keys()) { $m[$k] = $script:Demo.Model[$k] }
        $two = @($m.results | Where-Object { $_.status -eq 'notEvaluated' } | Select-Object -First 2)
        $cause = @{ ([string]$two[0].id) = 'caPolicyState'; ([string]$two[1].id) = 'subscriptionState' }
        $m.results = @(foreach ($x in $m.results) { if ($cause.ContainsKey([string]$x.id)) { $c = [ordered]@{}; foreach ($k in $x.get_Keys()) { $c[$k] = $x[$k] }; $c.cause = $cause[[string]$x.id]; $c } else { $x } })
        $text = InModuleScope TenantKeep.Posture -Parameters @{ M = $m } { param($M) ConvertTo-PostureAiBrief -Report $M }
        $q = @(& $script:Questions $text)
        @($q | Where-Object { $_ -match "Is each Conditional Access policy named in section 5 under ""A Conditional Access policy in a state TenantKeep does not know"" on, off or report-only.*$($two[0].id)\b" }).Count | Should -Be 1
        @($q | Where-Object { $_ -match "Is each subscription named in section 5 under ""An Azure subscription in a state TenantKeep does not know"" in use.*$($two[1].id)\b" }).Count | Should -Be 1
        $one = & $script:Section $text 1
        $one | Should -Match '(?m)^- A Conditional Access policy in a state TenantKeep does not know \(Q\d+\): .*Entra admin center'
        $one | Should -Match '(?m)^- An Azure subscription in a state TenantKeep does not know \(Q\d+\): .*Azure portal'
        $five = & $script:Section $text 5
        [regex]::Matches($five, '(?m)^- \*\*A Conditional Access policy in a state TenantKeep does not know\.\*\* ').Count | Should -Be 1
        (& $script:Json $text).noAnswerCauses.caPolicyState | Should -Be @($two[0].id)
        (& $script:Json $text).noAnswerCauses.subscriptionState | Should -Be @($two[1].id)
    }

    It 'tells the person to collect Intune again first where a check under an Intune cause says so, rather than sending them only to the admin center' {
        $m = [ordered]@{}; foreach ($k in $script:Demo.Model.get_Keys()) { $m[$k] = $script:Demo.Model[$k] }
        $two = @($m.results | Where-Object { $_.status -eq 'notEvaluated' -and -not $_.cause } | Select-Object -First 2)
        $cause = @{ ([string]$two[0].id) = 'unknownReach'; ([string]$two[1].id) = 'mtdConnector' }
        $m.results = @(foreach ($x in $m.results) { if ($cause.ContainsKey([string]$x.id)) { $c = [ordered]@{}; foreach ($k in $x.get_Keys()) { $c[$k] = $x[$k] }; $c.cause = $cause[[string]$x.id]; $c } else { $x } })
        $text = InModuleScope TenantKeep.Posture -Parameters @{ M = $m } { param($M) ConvertTo-PostureAiBrief -Report $M }
        $q = @(& $script:Questions $text)
        foreach ($pattern in 'Whom do the Intune policies named', 'Is the mobile threat defense connector on') {
            @($q | Where-Object { $_ -match $pattern -and $_ -match 'Where a check''s own reason in section 5 says to collect Intune again, do that first' }).Count | Should -Be 1 -Because $pattern
        }
        $one = & $script:Section $text 1
        foreach ($title in 'Whom an Intune policy reaches is not known', 'A mobile threat defense connector that does not say it is on, used and reporting') {
            $one | Should -Match ("(?m)^- $([regex]::Escape($title)) \(Q\d+\): [^\n]*Where a check's own reason says to collect Intune again, plan that first") -Because $title
        }
    }

    It 'names no subscription it does not know in the shared copy' {
        $run = & $script:Copy
        $f = Join-Path $run.Evidence '01-subscribed-skus.json'
        $rows = @(Get-Content -Raw -LiteralPath $f | ConvertFrom-Json -AsHashtable -Depth 10) + @{ skuPartNumber = 'ZQ_UNHEARD_OF'; capabilityStatus = 'Enabled'; consumedUnits = 1; prepaidUnits = @{ enabled = 5 }; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }
        ConvertTo-Json -InputObject $rows -Depth 10 | Set-Content -LiteralPath $f
        $brief = & $script:Report -Evidence $run.Evidence -Client $run.Client -More @{ Redact = $true }
        $brief.Text | Should -Match 'ZQ.{1,2}UNHEARD'
        $share = [System.IO.File]::ReadAllText((Join-Path $brief.Out 'share' 'ai-brief.md'))
        $share | Should -Not -Match 'UNHEARD'
        $share | Should -Match '\| A subscription this report does not know \| 5 \| 1 \| Enabled \|'
    }
}
