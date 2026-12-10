# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function ConvertTo-PostureReportMarkdown {
    <#
    .SYNOPSIS
        Renders the report model as Markdown: cover, executive summary, scorecards, admins, recommendations, CA, appendix.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Report
    )

    $ErrorActionPreference = 'Stop'
    $sb = [System.Text.StringBuilder]::new()
    $line = { param([string] $Text = '') $null = $sb.AppendLine($Text) }
    # Every value from the model is written through one of these, which ConvertTo-PostureMarkdownText says in
    # full. Names, descriptions and error messages come from the tenant (a guest chooses their own display name), so
    # each shows as the text it is: no tag, link, image, struck-through text or code is ever made of it, and the
    # operator's home folder is written as ~. $enc is text; $esc also keeps a value on one line and inside its table
    # cell; $code writes a command or a file name as code, and as text when code would show it wrongly; $url writes an
    # address the module made itself, with its & as it is, so it works copied from the file.
    $enc = { param([object] $Text) ConvertTo-PostureMarkdownText $Text }
    $esc = { param([object] $Text) ConvertTo-PostureMarkdownText $Text -As Cell }
    $code = { param([object] $Text) ConvertTo-PostureMarkdownText $Text -As Code }
    # A step or a narrative of the catalog, with the commands and patterns its check lists written as code.
    $step = { param([object] $Text, [object] $Card) ConvertTo-PostureMarkdownStep -Text ([string]$Text) -Code @($(if ($Card.Contains('code')) { $Card['code'] })) }
    $url = { param([object] $Text) ConvertTo-PostureMarkdownText $Text -As Url }
    $effortWord = @{ S = 'quick fix'; M = 'planned change'; L = 'project' }
    $fmtDate = { param($Value) $u = ConvertTo-PostureUtcDateTime $Value; if ($u) { $u.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) + ' UTC' } else { 'unknown' } }
    $table = {
        param([string[]] $Headers, [object[]] $Rows)
        & $line "| $(@($Headers | ForEach-Object { & $esc $_ }) -join ' | ') |"
        & $line "|$(@($Headers | ForEach-Object { '---' }) -join '|')|"
        foreach ($r in $Rows) { & $line "| $(@($r | ForEach-Object { & $esc $_ }) -join ' | ') |" }
        & $line
    }
    $statusLabel = @{ pass = 'Pass'; fail = 'Fail'; notEvaluated = 'Not evaluated'; notApplicable = 'Not applicable'; acceptedRisk = 'Accepted risk'; coveredBy = 'Covered by' }
    $num = { param($x, [string] $suffix = '') if ($null -eq $x) { 'not collected yet' } else { "$x$suffix" } }
    $r = $Report; $b = $r.brand; $exec = ($r.template -eq 'Executive')

    & $line "# $(& $esc $r.title)"
    & $line
    $prepared = & $esc $b.preparedBy.name
    if ($b.client.name) { $prepared += " for $(& $esc $b.client.name)" }
    & $line "Prepared by $prepared. Tenant $(if ($r.tenantName) { "$(& $esc $r.tenantName) " })$(& $code $r.tenantId). Evidence collected $(& $fmtDate $r.collectedUtc). Report generated $(& $fmtDate $r.generatedUtc) with TenantKeep.Posture $(& $esc $r.appendix.moduleVersion), catalog $(& $esc $r.appendix.catalogVersion), baseline $(& $esc $r.appendix.baseline). $(& $esc $r.template) template.$(if ($r.licence -and $r.licence.licensed) { " Licensed to $(& $esc $r.licence.customer), $(& $esc $r.licence.tier) tier, until $(& $fmtDate $r.licence.expiresUtc)." })$(if ($r.build) { " $(& $esc $r.build.detail)" })"
    if ($r.licence -and -not ($r.licence.licensed -and $r.licence.tier -eq 'full')) { & $line ''; & $line "**Licence:** $(if ($r.licence.reason) { & $esc $r.licence.reason } else { 'not licensed' })" }
    if ($b.confidentiality) { & $line; & $line "*$(& $enc $b.confidentiality)*" }
    & $line

    # The ranked list first: a person or a model reading only the top of the file gets what to do, in order.
    if ($r.Contains('findings') -and $r.findings -and @($r.findings.findings).Count -gt 0) {
        & $line '## What to fix first'
        & $line
        & $line 'Every failing check, most important first: severity, then effort (quick fixes first), then how many objects it affects. The full detail is in findings.json beside this file.'
        & $line
        foreach ($f in @($r.findings.findings)) {
            & $line "$($f.rank). **$(& $esc $f.id) $(& $esc $f.title)** ($(& $esc $f.severity)$(if ($f.effort) { ", $($effortWord[[string]$f.effort])" })$(if ($f.category -eq 'improve') { ', improvement' })$(if ($f.affectedCount -gt 0) { ", $($f.affectedCount) affected" })). $(& $esc $f.howToFix)"
        }
        & $line
    }
    & $line '## Executive summary'
    & $line
    # Every score with its coverage, and below the threshold the partial label (Get-PostureScoreCoverage).
    & $line "**$(& $esc (Format-PostureScoreLine -Name 'Posture score' -Value "$(& $num $r.score.value) ($($r.score.grade))" -Coverage $r.score.coverage)).** $(& $esc $r.score.method)"
    & $line
    # The licence tier changed between the runs the trend compares: the change in score is not the tenant's alone.
    if ($r.trend -and $r.trend.Contains('tierChanged') -and $r.trend['tierChanged']) { & $line 'The licence tier changed since the last run; see Trend.'; & $line }
    if ($r.score.coverage.partial) { & $line "**$(& $esc (Format-PosturePartialScore -Coverage $r.score.coverage))**"; & $line }
    $h = $r.headline
    & $table @('MFA registered', 'Admins on phishing-resistant auth', 'Permanent Global Admins', 'Intune compliance', 'Sites allowing Anyone links', 'Copilot readiness') @(, @((& $num $h.mfaRegisteredPct '%'), (& $num $h.adminsPhishingResistantPct '%'), (& $num $h.permanentGlobalAdmins), (& $num $h.intuneCompliancePct '%'), (& $num $h.externalExposure), $(if ($h.copilotBlocked) { 'Blocked' } else { & $num $h.copilotReadinessPct '%' })))
    $c = $r.counts
    & $line "Checks: $($c.pass) pass, $($c.fail) fail, $($c.acceptedRisk) accepted risk, $($c.coveredBy) covered by a third party, $($c.notEvaluated) not evaluated, $($c.notApplicable) not applicable."
    & $line
    if ($r.copilot -and $r.copilot.present) {
        $cp = $r.copilot
        & $line '### Copilot readiness'
        & $line
        if ($cp.blocked) { & $line "**Blocked.** $(Format-PostureCount @($cp.blockedBy).Count 'hard gate' 'hard gates') not passed: $(@($cp.blockedBy | ForEach-Object { "$(& $esc $_.code) $(& $esc $_.title) ($(& $esc $_.status))" }) -join '; ')." }
        else { & $line "**Readiness $(& $esc (& $num $cp.readinessPct '%')).** $(& $esc $cp.standing)" }
        & $line
        & $table @('Gate', 'Hard', 'Status', 'Title') @($cp.gates | ForEach-Object { , @($_.code, $(if ($_.hard) { 'yes' } else { '' }), $_.status, $_.title) })
        if (@($cp.notEvaluated).Count -gt 0) { & $line "Not evaluated: $(@($cp.notEvaluated | ForEach-Object { "$(& $esc $_.code) ($(& $esc $_.reason))" }) -join '; ')."; & $line }
        & $line (& $esc $cp.narrative)
        & $line
    }
    & $line '### Top risks'
    & $line
    if (@($r.topRisks).Count -eq 0) { & $line 'No failed checks.'; & $line }
    else { $i = 0; foreach ($t in $r.topRisks) { $i++; & $line "$i. **$(& $esc $t.id) $(& $esc $t.title)** ($(& $esc $t.severity)$(if ($t.affectedCount -gt 0) { ", $($t.affectedCount) affected" })). $(& $esc $t.narrative)"; & $line } }
    & $line '### What we recommend this quarter'
    & $line
    foreach ($bucket in $r.recommendations.Keys) {
        $items = @($r.recommendations[$bucket])
        if ($items.Count -eq 0) { continue }
        & $line "- **$(& $esc $bucket)**: $(@($items | ForEach-Object { "$(& $esc $_.id) $(& $esc $_.title)" }) -join '; ')"
    }
    & $line

    if ($r.trend) {
        $tr = $r.trend
        & $line "## Trend since $(& $fmtDate $tr.previousCheckedUtc)"
        & $line
        $signed = { param($d) if ($null -eq $d) { 'n/a' } elseif ($d -ge 0) { "+$d" } else { "$d" } }
        & $line "Score $(& $esc (& $num $tr.scoreBefore)) to $(& $esc (& $num $tr.scoreAfter)) ($(& $esc (& $signed $tr.scoreDelta))); checks judged: $(& $esc $tr.coverageBefore.text) before, $(& $esc $tr.coverageAfter.text) now. $(Format-PostureCount @($tr.newFailures).Count 'check' 'checks') started failing, $(@($tr.resolved).Count) resolved, $(@($tr.affectedMoved).Count) moved."
        & $line
        if ($tr.Contains('tierNote') -and $tr.tierNote) { & $line (& $esc $tr.tierNote); & $line }
        if ($tr.catalogChanged) { & $line "The check catalog changed between these runs ($(& $esc $tr.catalogBefore) to $(& $esc $tr.catalogAfter)), so the two scores are not measured the same way. $(& $esc (@($tr.catalogNotes) -join ' '))"; & $line }
        if (@($tr.logicChanged).Count -gt 0) { & $line ('**Changed with the catalog, not in the tenant:** ' + (@($tr.logicChanged | ForEach-Object { "$(& $esc $_.id) $(& $esc $_.title) ($(& $esc $_.before) to $(& $esc $_.after): $(& $esc $_.detail))" }) -join '; ')); & $line }
        if (@($tr.lostAnswer).Count -gt 0) { & $line ('**No answer in this run (neither a fix nor a failure):** ' + (@($tr.lostAnswer | ForEach-Object { "$(& $esc $_.id) $(& $esc $_.title) (was $(& $esc $_.was))" }) -join '; ')); & $line }
        if (@($tr.newFailures).Count -gt 0) { & $line ('**Started failing:** ' + (@($tr.newFailures | ForEach-Object { "$(& $esc $_.id) $(& $esc $_.title) ($(& $esc $_.detail))" }) -join '; ')); & $line }
        if (@($tr.resolved).Count -gt 0) { & $line ('**Resolved:** ' + (@($tr.resolved | ForEach-Object { "$(& $esc $_.id) $(& $esc $_.title)" }) -join '; ')); & $line }
        if (@($tr.affectedMoved).Count -gt 0) { & $line ('**Affected counts moved:** ' + (@($tr.affectedMoved | ForEach-Object { "$(& $esc $_.id) $(& $esc $_.before) to $(& $esc $_.after)" }) -join '; ')); & $line }
        & $table @('Domain', 'Before', 'After', 'Delta', 'Checks judged before', 'Checks judged now') @($tr.domains | ForEach-Object { , @($_.label, (& $num $_.before), (& $num $_.after), (& $signed $_.delta), $_.coverageBefore.text, "$($_.coverageAfter.text)$(if ($_.coverageAfter.partial) { ', partial' })") })
    }
    if ($r.Contains('completion') -and @($r.completion).Count -gt 0) {
        & $line '## To complete this assessment'
        & $line
        & $line "$(@($r.completion).Count) piece$(if (@($r.completion).Count -ne 1) { 's are' } else { ' is' }) not in this run. The checks that wait for each say not evaluated."
        & $line
        # A command is written as code; the sentences beside them (Save the CSV in ...) as text.
        $todoCell = { param([string] $Text) ConvertTo-PostureMarkdownText $Text -As $(if ($Text -match '^[A-Z][a-z]+-Posture[A-Za-z]+ -') { 'TableCommand' } else { 'Cell' }) }
        & $line '| What is missing | Checks waiting | Who | Where | Command | Then |'
        & $line '|---|---|---|---|---|---|'
        foreach ($t in $r.completion) { & $line "| $(& $esc $(if ($t.note) { "$($t.title) ($($t.note))" } else { $t.title })) | $(if ($null -ne $t.checks) { & $esc $t.checks }) | $(& $esc $t.who) | $(& $esc $t.where) | $(& $todoCell $t.get) | $(& $todoCell $t.bring) |" }
        & $line
    }
    & $line '## Domain scorecards'
    & $line
    foreach ($d in $r.domains) {
        & $line "### $(& $esc $d.label)"
        & $line
        if ($d.Contains('evidenceNote') -and $d.evidenceNote) { & $line (& $esc $d.evidenceNote); & $line }
        if ($d.coverage.partial) { & $line "**$(& $esc (Format-PosturePartialScore -Coverage $d.coverage))**"; & $line }
        & $line "$(& $esc (Format-PostureScoreLine -Value (& $num $d.score) -Coverage $d.coverage)). $(& $esc $d.narrative) Pass $($d.counts.pass), fail $($d.counts.fail), accepted risk $($d.counts.acceptedRisk), covered $($d.counts.coveredBy), not evaluated $($d.counts.notEvaluated), not applicable $($d.counts.notApplicable)."
        & $line
        $rows = @(foreach ($x in $d.checks) {
                $detail = if ($x.affectedCount -gt 0) { (@($x.affected | Select-Object -First 5 | ForEach-Object { $_.name }) -join ', ') + $(if ($x.affectedCount -gt 5) { " and $($x.affectedCount - 5) more" }) } elseif ($x.reason) { $x.reason } else { '' }
                if ($exec) { , @($x.id, $x.title, $statusLabel[$x.status], $x.severity) } else { , @($x.id, $x.title, $statusLabel[$x.status], $x.severity, (@($r.catalogText[$x.id].license) -join ', '), $detail) }
            })
        if ($exec) { & $table @('Check', 'Title', 'Status', 'Severity') @($rows) } else { & $table @('Check', 'Title', 'Status', 'Severity', 'License', 'Detail') @($rows) }
    }
    if (@($r.domainsNotCollected).Count -gt 0) {
        & $line "Not collected yet: $(@($r.domainsNotCollected | ForEach-Object { & $esc $_.label }) -join ', ')."
        & $line
    }

    & $line '## Who are your admins'
    & $line
    if (@($r.admins).Count -eq 0) { & $line 'Role assignments were not collected.'; & $line }
    else {
        & $table @('Name', 'Type', 'Permanent roles', 'Eligible roles', 'Strongest MFA method', 'Last sign-in', 'Synced from AD', 'Licenses') @($r.admins | ForEach-Object { , @($_.name, $_.type, ($_.permanent -join ', '), ($_.eligible -join ', '), $_.strongestMethod, $(if ($_.lastSignIn) { $_.lastSignIn } else { 'unknown' }), $(if ($_.synced) { 'yes' } else { 'no' }), $(if ($null -ne $_.licenses) { $_.licenses } else { '' })) })
    }

    # The tables of the charts a reader acts on row by row.
    $ch = $(if ($r.Contains('charts') -and $r.charts) { $r.charts } else { [ordered]@{} })
    if (-not $exec) {
        if ($ch.Contains('privilegedAccess') -and @($ch.privilegedAccess.rows).Count) {
            $pa = $ch.privilegedAccess
            & $line '### Privileged access'
            & $line
            & $line (& $esc "$($pa.takeaway) $(if ($pa.share) { "Global Administrators are $($pa.share.percent)% of the people who hold a role Entra marks privileged." } else { $pa.shareNote }) $($pa.note)")
            & $line
            $said = { param($c) if ($c.state -eq 'unread' -or -not $c.text) { 'not read' } else { $c.text } }
            & $table @('Role', 'Privileged by', 'For good', 'When needed', 'Applications', 'MFA', 'Approval', 'Justification', 'Alerts', 'Longest activation') @($pa.rows | ForEach-Object { , @($_.role, $_.tag, $_.standing, $_.needed, $_.apps, (& $said $_.cells.MFA), (& $said $_.cells.Approval), (& $said $_.cells.Justification), (& $said $_.cells.Alerts), (& $said $_.cells.Longest)) })
            if ($pa.more) { & $line "$($pa.more) more not shown."; & $line }
        }
        if ($ch.Contains('reportOnly')) {
            & $line '### Report-only policies'
            & $line
            & $line (& $esc $ch.reportOnly.takeaway)
            & $line
            if (@($ch.reportOnly.rows).Count) { & $table @('Policy', 'Would block', 'Would interrupt', 'Would let through', 'People') @(Get-PostureReportOnlyRow -Chart $ch.reportOnly) }
            if ($ch.reportOnly.more) { & $line "$($ch.reportOnly.more) more not shown."; & $line }
        }
        if ($ch.Contains('signInsFirst')) {
            & $line '### Sign-ins to look at first'
            & $line
            & $line (& $esc $ch.signInsFirst.takeaway)
            & $line
            & $table @('What', 'How many', 'What it counts') @($ch.signInsFirst.tiles | ForEach-Object { , @($_.label, $_.value, $_.text) })
        }
        if ($ch.Contains('secureScore') -and $ch.secureScore.takeaway) { & $line '### Microsoft Secure Score'; & $line; & $line (& $esc $ch.secureScore.takeaway); & $line }
        # A cell's words, where it has any: a blank cell, and others, can come without a text.
        $said = { param($c) $words = $(if ($c -is [System.Collections.IDictionary] -and $c.Contains('text')) { [string]$c['text'] } else { '' }); if ($c.state -eq 'blank') { '' } elseif ($c.state -eq 'unread' -or -not $words) { 'not read' } else { $words } }
        if ($ch.Contains('intuneCoverage')) {
            & $line '### Intune coverage by platform'; & $line; & $line (& $esc $ch.intuneCoverage.takeaway); & $line
            & $table @('Platform', 'Devices', 'Compliant', 'Compliance policy', 'Device risk', 'Wi-Fi', 'Updates', 'Enrolment') @($ch.intuneCoverage.rows | ForEach-Object { $x = $_.cells; , @($_.label, (& $said $x.Devices), (& $said $x.Compliance), (& $said $x.Policy), (& $said $x.Risk), (& $said $x.WiFi), (& $said $x.Updates), (& $said $x.Enrolment)) })
        }
        if ($ch.Contains('appProtection')) {
            & $line '### App protection by platform'; & $line; & $line (& $esc $ch.appProtection.takeaway); & $line
            & $table @('Platform', 'PIN', 'Data', 'Launch', 'Threat level', 'MTD connector', 'Play Integrity') @($ch.appProtection.rows | ForEach-Object { $x = $_.cells; , @($_.label, (& $said $x.Pin), (& $said $x.Data), (& $said $x.Launch), (& $said $x.Threat), (& $said $x.Mtd), (& $said $x.PlayIntegrity)) })
        }
        if ($ch.Contains('defenderPlans')) {
            & $line '### Defender plans'; & $line; & $line (& $esc "$($ch.defenderPlans.takeaway) $($ch.defenderPlans.note)"); & $line
            & $table @('Plan', 'On', 'Off with something to protect', 'Off, nothing to protect', 'Not read') @($ch.defenderPlans.rows | ForEach-Object { , (@($_.label) + @($_.segment | ForEach-Object { $_.value })) })
            if (@($ch.defenderPlans.worst).Count) { & $table @('Subscription', 'Gaps', 'Plans') @($ch.defenderPlans.worst | ForEach-Object { , @($_.name, $_.gaps, $_.plans) }) }
        }
        if ($ch.Contains('dataProtection')) {
            & $line '### Data protection by workload'; & $line; & $line (& $esc $ch.dataProtection.takeaway); & $line
            & $table @('Workload', 'DLP', 'Automatic labelling', 'Retention') @($ch.dataProtection.rows | ForEach-Object { , @($_.label, (& $said $_.cells.DLP), (& $said $_.cells.AutoLabelling), (& $said $_.cells.Retention)) })
        }
        if ($ch.Contains('lapses')) {
            & $line '### What lapses next'; & $line; & $line (& $esc "$($ch.lapses.takeaway) $(Get-PostureLapseNote -Chart $ch.lapses)"); & $line
            $lapseRows = @(Get-PostureLapseRow -Chart $ch.lapses)
            if ($lapseRows.Count) { & $table @('Date', 'Days', 'What', 'Kind', 'Note') $lapseRows }
        }
        if ($ch.Contains('references')) {
            & $line '### Where this run stands against public references'; & $line
            & $line 'Each item is judged by the TenantKeep checks that name it. This is not the reference''s own result.'; & $line
            & $table (@('Reference', 'Group') + @(@($ch.references)[0].groups[0].segment | ForEach-Object { $_.label })) @($ch.references | ForEach-Object { $ref = $_; $ref.groups | ForEach-Object { , (@("$($ref.title) $($ref.version)", $_.label) + @($_.segment | ForEach-Object { $_.value })) } })
        }
        if ($ch.Contains('notDrawn')) { & $line (& $esc "Charts not drawn. $(@($ch.notDrawn | ForEach-Object { "$($_.title): $($_.why)" }) -join ' ')"); & $line }
    }

    & $line '## Recommendations'
    & $line
    if ($r.Contains('doToday') -and @($r.doToday).Count -gt 0) {
        & $line '### Do today'
        & $line
        & $line 'Quick fixes that users will not notice or will barely notice.'
        & $line
        foreach ($d in $r.doToday) { & $line "- **$(& $esc $d.id) $(& $esc $d.title)** ($(& $esc $d.severity)): $(& $esc $d.userImpact['text'])" }
        & $line
    }
    if ($r.Contains('plan') -and $r.plan -and @($r.plan.columns).Count -gt 0) {
        & $line '### Remediation plan'
        & $line
        & $line 'Projects in the order they can start. Projects under one heading do not wait on each other. The order is a recommendation.'
        & $line
        $planEntry = {
            param($p)
            $waits = @($p.waitsOn | ForEach-Object { $(if ($_.kind -eq 'needs') { 'needs ' } else { 'better after ' }) + $_.name + $(if ($_.state -eq 'done') { ' (done or covered)' } elseif ($_.state -eq 'unknown') { ' (not judged, check it first)' }) }) -join '; '
            $requires = @($p.requires | ForEach-Object { $(switch ([string]$_.kind) { 'license' { 'licence' } default { [string]$_ } }) + ': ' + $_.name }) -join '; '
            "- **$(& $esc $p.name)**$(if ($p.risk -and -not $p.improvementsOnly) { " ($(& $esc $p.risk))" }): $(& $esc $p.toFix) to $(if ($p.improvementsOnly) { 'do' } else { 'fix' }) ($(@($p.checks | ForEach-Object { & $esc $_.id }) -join ', '))$(if ($waits) { '; ' + (& $esc $waits) })$(if ($requires) { '; ' + (& $esc $requires) })"
        }
        foreach ($col in $r.plan.columns) {
            if ($col.key -eq 'inPlace') { continue }
            & $line "**$(& $esc $col.title)**"
            & $line
            foreach ($p in $col.projects) { & $line (& $planEntry $p) }
            & $line
        }
        if (@($r.plan.whenever).Count -gt 0) {
            & $line '**Also ready to start** (nothing waits on these)'
            & $line
            foreach ($p in $r.plan.whenever) { & $line (& $planEntry $p) }
            & $line
        }
    }
    if ($r.Contains('chains') -and @($r.chains).Count -gt 0) {
        & $line '### Control chains'
        & $line
        & $line 'Controls that protect only together. A chain breaks at its first failing link.'
        & $line
        foreach ($ch in $r.chains) {
            $state = $(switch ($ch.status) { 'pass' { 'holds' } 'broken' { "broken at $(& $esc $ch.brokenAt)" } default { 'incomplete' } })
            & $line "- **$(& $esc $ch.name)** ($state): $(@($ch.links | ForEach-Object { "$(& $esc $_.check) $(& $esc $_.status)" }) -join ' > ')"
        }
        & $line
    }
    foreach ($bucket in $r.recommendations.Keys) {
        $items = @($r.recommendations[$bucket])
        & $line "### $(& $esc $bucket)"
        & $line
        if ($items.Count -eq 0) { & $line 'Nothing in this bucket.'; & $line; continue }
        foreach ($x in $items) {
            & $line "#### $(& $esc $x.id) $(& $esc $x.title)"
            & $line
            & $line "$(& $esc $x.severity)$(if ($x.effort) { ", $($effortWord[[string]$x.effort])" })$(if ($x.category -eq 'improve') { ', improvement' }), $(& $esc $x.domain)$(if ($x.license.Count -gt 0) { ", needs $(& $esc ($x.license -join ' or '))" })$(if ($x.affectedCount -gt 0) { ", $($x.affectedCount) affected" })."
            & $line
            $lf = $(if ($r.Contains('labels') -and $r.labels) { $r.labels } else { @{ facts = @{}; thresholds = @{} } })
            $found = @(@($x.observed.Keys | ForEach-Object { "$(if ($lf.facts.Contains($_)) { $lf.facts[$_] } else { $_ }): $(if ($x.observed[$_] -is [bool]) { if ($x.observed[$_]) { 'yes' } else { 'no' } } else { $x.observed[$_] })" }) + @($(if ($x.thresholds) { $x.thresholds.Keys | ForEach-Object { "$(if ($lf.thresholds.Contains($_)) { $lf.thresholds[$_] } else { "threshold $_" }): $(if ($null -eq $x.thresholds[$_]) { 'not set' } else { $x.thresholds[$_] })" } })))
            if ($x.reason) { & $line "Found: $(& $esc $x.reason)"; & $line }
            if ($found.Count) { & $line "Values: $(& $esc ($found -join '; '))"; & $line }
            & $line "Why it matters: $(& $step $x.why $x)"
            & $line
            if (@($x.steps).Count -gt 1) { $n = 0; foreach ($st in $x.steps) { $n++; & $line "$n. $(& $step $st $x)" } }
            else { & $line (& $step $x.remediation $x) }
            & $line
            if ($x.userImpact) { & $line "What users notice ($(& $esc $x.userImpact['level'])): $(& $esc $x.userImpact['text'])"; & $line }
            if ($x.Contains('attack') -and @($x.attack).Count) { & $line "MITRE ATT&CK: $(@($x.attack | ForEach-Object { "[$(& $esc $_.id)]($(& $url $_.url)) $(& $esc $_.name)" }) -join '; ')"; & $line }
            & $line "[Learn]($(& $url $x.learn))$(if ($x.deepLink) { " [Portal]($(& $url $x.deepLink))" })"
            & $line
        }
    }

    if ($r.Contains('inventory') -and @($r.inventory).Count) {
        & $line '## Inventory'
        & $line
        & $line 'What the tenant has, read from the evidence. No pass or fail here.'
        & $line
        foreach ($s in $r.inventory) {
            & $line "### $(& $esc $s.title) ($($s.total))"
            & $line
            if ($s.note) { & $line (& $esc $s.note); & $line }
            if (@($s.rows).Count) { & $table @($s.columns) @($s.rows | Select-Object -First 50 | ForEach-Object { $row = $_; , @($s.columns | ForEach-Object { [string]$row[$_] }) }) }
            if ($s.total -gt 50) { & $line "The first 50 of $($s.total); report.html has up to 500."; & $line }
        }
    }

    if ($r.Contains('licenseAdvice') -and $r.licenseAdvice) {
        $ad = $r.licenseAdvice.advice
        & $line '## Licensing'
        & $line
        & $line "For the $(if ($ad.goalSource -eq 'profile') { 'goals in the profile' } else { 'core goals' }): $(if ($ad.met) { 'covered by the licences held.' } else { "missing $(& $esc (@($ad.missing | ForEach-Object { @($_) -join ' or ' }) -join '; '))." })"
        & $line
        if ($ad.Contains('goalsNotKnown') -and $ad.goalsNotKnown) { & $line "$(if ($ad.goalsNotKnown -eq 1) { 'One goal in the profile is not one this report knows, and nothing is' } else { "$($ad.goalsNotKnown) goals in the profile are not ones this report knows, and nothing is" }) said of it here."; & $line }
        if (-not $ad.met) {
            $rec = $ad.recommended
            if (-not $rec) { & $line 'No combination of the licences this report knows covers these goals together.' }
            else {
                & $line "Recommended: $(& $esc $rec.title)."
                & $line
                foreach ($l in @($rec.licences)) {
                    & $line "- $(& $esc $l.name)$(if (@($l.covers).Count) { ": covers $(& $esc (@($l.covers) -join '; '))" })$(if (@($l.neededBy).Count) { "; needed first by $(& $esc (@($l.neededBy) -join ', '))" })$(if (@($l.brings).Count) { "; brings $(& $esc (@($l.brings) -join ', '))" })."
                }
                if (@($rec.replaces).Count) { & $line "- Takes the place of $(& $esc (@($rec.replaces | ForEach-Object { $_.name }) -join ', '))." }
                if (@($rec.keeps).Count) { & $line "- Stays as it is: $(& $esc (@($rec.keeps) -join ', '))." }
                if (@($rec.noLonger).Count) { & $line "- No longer included after the move: $(& $esc (@($rec.noLonger) -join ', '))." }
                if (@($rec.redundant).Count) { & $line "- Overlaps with a product in use: $(& $esc (@($rec.redundant | ForEach-Object { "$($_.name) ($($_.vendor))" }) -join ', '))." }
                if (@($rec.alsoIncludes).Count) { & $line "- Also includes $(& $esc (@($rec.alsoIncludes) -join ', '))." }
                # The other combinations that cover the same goals, to take to a partner beside the recommended one.
                $others = @($(if ($ad.Contains('alternatives')) { $ad.alternatives }) | Where-Object { $_ })
                if ($others.Count) {
                    & $line
                    & $line 'Other ways to cover the same goals, to compare with your Microsoft partner:'
                    & $line
                    foreach ($o in $others) { & $line "- $(& $esc $o.title): $(& $esc (@($o.licences | ForEach-Object { $_.name }) -join ', '))$(if (@($o.replaces).Count) { "; takes the place of $(& $esc (@($o.replaces | ForEach-Object { $_.name }) -join ', '))" })." }
                }
            }
            & $line
            & $line "For $(& $esc $ad.seats) licensed users. Eligibility and terms are your Microsoft partner's to confirm."
            & $line
        }
        foreach ($ho in @($ad.heldOverlap)) { & $line "Held today and overlapping: everything in $(& $esc $ho.licence) is also in $(& $esc $ho.includedIn)."; & $line }
        $open = @($r.licenseAdvice.goals | Where-Object { -not $_.met })
        if ($open.Count) { & $line "Goals not covered: $(& $esc (@($open | ForEach-Object { $_.name }) -join '; '))."; & $line }
        & $line (& $esc $ad.note)
        & $line
    }

    & $line '## Conditional Access'
    & $line
    $caMissing = @($(if ($r.Contains('caMissing')) { $r.caMissing }))
    if (-not $r.ca -and $caMissing.Count) { & $line "The Conditional Access snapshot in this run is incomplete: $(& $esc ($caMissing -join ', ')) $(if ($caMissing.Count -eq 1) { 'is' } else { 'are' }) missing, so its pages are left out. Run Health says which read failed; $(& $code $(if ($r.Contains('caResume')) { $r.caResume } else { Get-PostureResumeCommand -Collector Entra })) takes the snapshot again."; & $line }
    elseif (-not $r.ca) { & $line 'No Conditional Access snapshot in the evidence folder.'; & $line }
    else {
        & $line "$(Format-PostureCount @($r.ca.policies).Count 'policy' 'policies'), $(Format-PostureCount $r.ca.flagCount 'health flag' 'health flags'). The full documentation is in ca-document.html next to the snapshot."
        & $line
        $cols = @($r.ca.matrix.columns)
        & $table (@('Policy') + @($cols | ForEach-Object { $_.label })) @($r.ca.matrix.rows | ForEach-Object { $row = $_; , (@($row.name) + @($cols | ForEach-Object { $row.cells[$_.key] })) })
        if (-not $exec) {
            foreach ($p in $r.ca.policies) { & $line "- **$(& $esc $p.name)** [$(& $esc $p.stateLabel)]: $(& $esc $p.summary)$(if (@($p.healthFlags).Count -gt 0) { " Flags: $(@($p.healthFlags | ForEach-Object { & $esc $_.code }) -join ', ')." })" }
            & $line
        }
    }

    if ($r.crosswalk) {
        & $line "## Framework crosswalk: $(& $esc $r.crosswalk.baseline) ($(& $esc $r.crosswalk.framework))"
        & $line
        & $line 'Reference numbers only; the framework text is not reproduced. Each row lists the checks that map to the group or control, with their results. The crosswalk is not the result of the framework''s own assessment, and some checks hold a lighter bar than the control they map to.'
        & $line
        foreach ($e in $r.crosswalk.entries) {
            & $line "### $(& $esc $e.name) ($($e.pass) pass, $($e.covered) covered by another product, $($e.accepted) accepted, $($e.fail) fail)"
            & $line
            if (@($e.checks).Count -eq 0) { & $line 'No check maps here yet.'; & $line; continue }
            & $table @('Reference', 'Check', 'Status', 'Severity') @($e.checks | ForEach-Object { , @($_.reference, "$($_.id) $($_.title)", $_.status, $_.severity) })
        }
    }
    & $line '## Appendix'
    & $line
    $a = $r.appendix
    & $table @('Field', 'Value') @(@('Catalog version', $a.catalogVersion), @('Baseline', $a.baseline), @('Profile', $a.profile), @('Evidence folder', $a.evidence), @('Collectors', ($r.collectors -join ', ')), @('Scopes', ($a.scopes -join ', ')), @('Graph API versions', ($a.graphApiVersions -join ', ')), @('Module version', $a.moduleVersion), @('Build', $a.build), @('Licence', $a.licence))
    if ($a.profileAnswers) {
        & $line '### Profile'
        & $line
        & $table @('Answer', 'Value') @($a.profileAnswers.Keys | ForEach-Object { $k = $_; $val = $a.profileAnswers[$k]; , @($k, $(if ($val -is [System.Collections.IDictionary]) { (@($val.Keys | ForEach-Object { "$_=$($val[$_])" }) -join '; ') } elseif ($val -is [array]) { $val -join ', ' } else { [string]$val })) })
    }
    & $line '### Exceptions'
    & $line
    if (@($a.exceptions).Count -eq 0) { & $line 'None.'; & $line }
    else { & $table @('Check', 'Object', 'Justification', 'Owner', 'Approver', 'Expires', 'Expired') @($a.exceptions | ForEach-Object { , @($_.check, $_.object, $_.justification, $_.owner, $_.approver, $(if ($_.expires) { $_.expires.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture) } else { '' }), $(if ($_.expired) { 'yes' } else { 'no' })) }) }
    & $line '### Checks not evaluated'
    & $line
    if (@($a.notEvaluated).Count -eq 0) { & $line 'None.'; & $line }
    else { & $table @('Check', 'Title', 'Status', 'Why') @($a.notEvaluated | ForEach-Object { , @($_.id, $_.title, $statusLabel[$_.status], $_.reason) }) }
    & $line '### Evidence index'
    & $line
    & $line (@($a.evidenceFiles | ForEach-Object { & $code $_ }) -join ', ')
    & $line
    $rh = $r.runHealth
    if ($rh -and $rh.Contains('sources') -and @($rh.sources).Count -gt 0) {
        $sourceLabel = @{ collected = 'Collected'; notCollected = 'Not collected'; notNeeded = 'Not needed here' }
        & $line '### Where this run''s evidence comes from'
        & $line
        & $table @('Source', 'In this run', 'Detail') @($rh.sources | ForEach-Object { , @($_.title, $sourceLabel[[string]$_.state], $_.detail) })
    }
    if ($rh -and @($rh.failures).Count -gt 0) {
        & $line '### Run health'
        & $line
        if (@($rh.failures | Where-Object { [string]$_.cause -in 'permission', 'token', 'throttled', 'network', 'module', 'unknown' }).Count -gt 0) { & $line "$(Format-PostureCount @($rh.failures).Count 'step' 'steps') could not be read. After granting a role, collect only what failed: $(& $code $rh.resume)" }
        elseif (@($rh.failures | Where-Object { $_.Contains('otherWay') -and $_.otherWay }).Count -gt 0) { & $line "$(Format-PostureCount @($rh.failures).Count 'step' 'steps') could not be read. $(if (@($rh.failures).Count -eq 1) { 'It is not fixed by collecting again the same way: it waits' } else { 'None of them is fixed by collecting again the same way: each waits' }) for a licence the tenant does not have, or for a read Microsoft does not give this sign-in. A row that can be read another way says how." }
        else { & $line "$(Format-PostureCount @($rh.failures).Count 'step' 'steps') could not be read. $(if (@($rh.failures).Count -eq 1) { 'It is not fixed by collecting again: it waits' } else { 'None of them is fixed by collecting again: each waits' }) for a licence the tenant does not have, or for a read Microsoft does not give this sign-in." }
        & $line
        & $table @('Domain', 'Step', 'Why', 'What to do') @($rh.failures | ForEach-Object { , @($_.collector, $_.step, $_.causeLabel, $_.advice) })
        $approve = @($rh.failures | Where-Object { $_.Contains('approve') -and $_.approve } | ForEach-Object { [string]$_.approve } | Select-Object -Unique)
        if ($approve.Count -gt 0) { & $line; & $line "A Global Administrator approves the TenantKeep app again here: $(& $url $approve[0])" }
        if ($rh.Contains('notAttemptedAfterFailure') -and @($rh.notAttemptedAfterFailure).Count) {
            & $line; & $line "$(Format-PostureCount @($rh.notAttemptedAfterFailure).Count 'step was not attempted, because a step it reads from failed. It is' 'steps were not attempted, because a step they read from failed. They are') read when it is."; & $line
            & $table @('Domain', 'Step not attempted', 'Why') @(foreach ($x in $rh.notAttemptedAfterFailure) { , @($x.collector, $x.step, $x.reason) })
        }
    }
    if ($rh -and $rh.Contains('registrationGaps') -and @($rh.registrationGaps).Count -gt 0) {
        & $line '### Permissions your registration lacks'
        & $line
        & $line 'This run signed in through your own app registration, and its sign-in did not carry what this release asks for. Add each permission to your registration and grant admin consent, or run deploy/setup/New-PostureOwnApp.ps1 again, which does both.'
        & $line
        & $table @('Registration', 'API', 'Permission', 'Needed by') @($rh.registrationGaps | ForEach-Object { , @($_.registration, $_.label, $_.scope, $(if ($_.neededBy) { $_.neededBy } else { 'No collection step names it yet' })) })
        foreach ($c in @($(if ($rh.Contains('registrationConsent')) { $rh.registrationConsent }))) { & $line; & $line "For $(& $enc $c.registration): $(& $enc $c.step)" }
    }
    if ($rh -and $rh.Contains('profileLicences') -and $rh.profileLicences) { & $line '### Profile to update'; & $line; & $line ([string]$rh.profileLicences.say); & $line }
    if ($rh -and $rh.Contains('licencesUnknown') -and $rh.licencesUnknown) { & $line '### Licences not known'; & $line; & $line (& $enc ([string]$rh.licencesUnknown.say)); & $line }
    if ($rh -and $rh.Contains('notFinished') -and (@($rh.notFinished).Count + @($rh.stoppedIn).Count + @($rh.stale).Count + @($rh.cutShort).Count) -gt 0) {
        & $line '### Where the collection stopped'
        & $line
        if (@($rh.notFinished).Count) { & $line "Did not finish: $(& $esc (@($rh.notFinished) -join ', ')). Collect only what is missing, into the same run: $(& $code $rh.resume)"; & $line }
        if (@($rh.stoppedIn).Count) { & $table @('Domain', 'Step that started and never finished') @(foreach ($x in $rh.stoppedIn) { , @($x.collector, $x.step) }) }
        if ($rh.Contains('notAttempted') -and @($rh.notAttempted).Count) { & $line "Not attempted, because the sign-in had ended: $(Format-PostureCount @($rh.notAttempted).Count 'step' 'steps')."; & $line; & $table @('Domain', 'Step not attempted') @(foreach ($x in $rh.notAttempted) { , @($x.collector, $x.step) }) }
        if (@($rh.stale).Count) { & $line 'Files left from an earlier attempt, not read:'; & $line; & $table @('File', 'Domain', 'Step') @(foreach ($x in $rh.stale) { , @($x.file, $x.collector, $x.step) }) }
        if (@($rh.cutShort).Count) { $names = @($rh.cutShort | ForEach-Object { & $code $_ }) -join ', '; & $line "Files that were not finished, never read: $names"; & $line }
    }
    if ($rh -and $rh.Contains('keptEarlier') -and @($rh.keptEarlier).Count) {
        & $line '### Kept from an earlier read'
        & $line
        & $line "$(Format-PostureCount @($rh.keptEarlier).Count 'step was' 'steps were') tried again with a sign-in that cannot read $(if (@($rh.keptEarlier).Count -eq 1) { 'it' } else { 'them' }). The read made earlier in this run is kept, and the checks are judged on it."
        & $line
        & $table @('Domain', 'Step', 'Read', 'Tried again', 'Why not read again') @(foreach ($x in $rh.keptEarlier) { , @($x.collector, $x.step, (& $fmtDate $x.readUtc), (& $fmtDate $x.triedUtc), $x.message) })
    }
    if ($rh -and $rh.Contains('serviceHealth') -and @($rh.serviceHealth).Count -gt 0) {
        & $line '### Microsoft service health when this run was made'
        & $line
        & $table @('Service', 'Kind', 'What', 'Status') @(foreach ($x in $rh.serviceHealth) { , @($x.service, $(if ($x.kind -eq 'incident') { 'Incident' } else { 'Advisory' }), "$($x.id) $($x.title)", $x.status) })
    }
    if ($rh -and $rh.Contains('judgedOnPart') -and @($rh.judgedOnPart).Count) {
        & $line '### Judged on part of the data'
        & $line
        & $table @('Check', 'Title', 'Status', 'How much was read') @(foreach ($x in $rh.judgedOnPart) { , @($x.id, $x.title, $statusLabel[$x.status], $x.note) })
    }
    if ($rh -and $rh.Contains('passReasons') -and @($rh.passReasons).Count) {
        & $line '### Passed, with a reason'
        & $line
        & $line "$(Format-PostureCount @($rh.passReasons).Count 'check passes and says something about how it was' 'checks pass and say something about how they were') judged. Read it before relying on the pass."
        & $line
        & $table @('Check', 'Title', 'Why') @(foreach ($x in $rh.passReasons) { , @($x.id, $x.title, $x.reason) })
    }
    if (@($a.errors).Count -gt 0) { & $line '### Collection errors'; & $line; foreach ($e in $a.errors) { & $line "- $(& $esc $e)" }; & $line }
    if ($b.footer) { & $line '---'; & $line; & $line (& $enc $b.footer) }
    return $sb.ToString()
}
