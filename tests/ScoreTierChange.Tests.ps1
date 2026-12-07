# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A licence that lapses, or a tier that drops, narrows the domains a run is scored over: below the full tier the
# checks outside the licensed domains come back not evaluated (Limit-PostureResultsToEntitlement) and leave the score.
# An earlier run scored on the full tier counted every domain. Decided 2026-12-04: below the full tier the earlier
# runs are scored over the current licence's domains too, in the trend, the score history and the outcome
# sparklines, so a score moves because the tenant did and not because the scope did. The trend says when the tier
# changed, or that the earlier score was recounted when its record does not say its tier. The full tier is as before.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    $script:Made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive 'fernquill')
    # The visible text of a page: comments, scripts and tags gone, entities decoded, white space as one space.
    $script:Text = { param([string] $Html) [System.Net.WebUtility]::HtmlDecode(([regex]::Replace(([regex]::Replace(([regex]::Replace($Html, '(?s)<!--.*?-->', ' ')), '(?s)<(script|style)\b.*?</\1>', ' ')), '<[^>]+>', ' '))) -replace '\s+', ' ' }

    # The same demo run on the full tier, for its results, and without a licence, which assesses Conditional Access only.
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
    $script:Full = (New-PostureReport -Evidence $script:Made.Evidence -Client $script:Made.Client -Format Markdown -OutputPath (Join-Path $TestDrive 'full') -PassThru 6>$null 3>$null).Report
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }

    # An earlier record: the current results, with every check outside Conditional Access judged as given.
    $script:Previous = {
        param([string] $Name, [string] $OutsideStatus, [AllowNull()] [string] $Tier, [object[]] $From)
        $results = @(foreach ($x in $From) {
                $y = [ordered]@{}; foreach ($k in $x.Keys) { $y[$k] = $x[$k] }
                if ([string]$y.domain -ne 'ca' -and $OutsideStatus) { $y.status = $OutsideStatus; $y.reason = $null; $y.affected = @(); $y.affectedCount = 0 }
                $y
            })
        $doc = [ordered]@{ checkedUtc = '2026-11-01T00:00:00Z'; results = $results }
        if ($Tier) { $doc.entitlement = [ordered]@{ licensed = ($Tier -ne 'none'); tier = $Tier } }
        $path = Join-Path $TestDrive "$Name-checks.json"
        ConvertTo-Json -InputObject $doc -Depth 30 | Set-Content -LiteralPath $path
        $path
    }
    $script:Report = {
        param([string] $Name, [string] $PreviousPath)
        $out = Join-Path $TestDrive $Name
        $r = New-PostureReport -Evidence $script:Made.Evidence -Client $script:Made.Client -Previous $PreviousPath -Format Html, Markdown -OutputPath $out -PassThru 6>$null 3>$null
        [pscustomobject]@{ Model = $r.Report; Html = [System.IO.File]::ReadAllText((Join-Path $out 'report.html')); Md = [System.IO.File]::ReadAllText((Join-Path $out 'report.md')) }
    }
}

AfterAll {
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'The trend after the tier drops' {
    BeforeAll {
        $script:SavedLicence = $env:TENANTKEEP_LICENSE
        $env:TENANTKEEP_LICENSE = $null
        $noHome = Join-Path $TestDrive 'no-licence-home'
        New-Item -ItemType Directory -Path $noHome -Force | Out-Null
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $noHome }.GetNewClosure()
        Mock -ModuleName TenantKeep.Posture Get-PostureScoreHistory { @() }
    }

    AfterAll { $env:TENANTKEEP_LICENSE = $script:SavedLicence }

    It 'scores the earlier full-tier run over Conditional Access only, so identical Conditional Access results give no change' {
        # Every check outside Conditional Access failed in the earlier run: on the full tier that pulled its score down.
        $prev = & $script:Previous 'lapsed' 'fail' 'full' @($script:Full.results)
        $r = & $script:Report 'lapsed' $prev
        $tr = $r.Model.trend
        $r.Model.licence.licensed | Should -BeFalse
        $tr.scoreAfter | Should -Not -BeNullOrEmpty
        $tr.scoreBefore | Should -Be $tr.scoreAfter -Because 'the Conditional Access results are the same in both runs'
        $tr.scoreDelta | Should -Be 0
        @($tr.domains | ForEach-Object { $_.key }) | Should -Be @('ca')
        @($tr.domains)[0].delta | Should -Be 0
        @($tr.newFailures) | Should -BeNullOrEmpty
        @($tr.resolved) | Should -BeNullOrEmpty -Because 'a check the tier leaves out now is not a fix'
        @($tr.lostAnswer) | Should -BeNullOrEmpty -Because 'nor an answer lost: the tier note says why it is not compared'
        @($tr.affectedMoved) | Should -BeNullOrEmpty
        $tr.tierNote | Should -Be 'The licence tier changed since the earlier run, from Full to unlicensed; both scores count only the domains the current tier assesses: Conditional Access.'
        $tr.tierNote | Should -Not -Match ([string][char]0x2014)
        (& $script:Text $r.Html) | Should -Match ([regex]::Escape($tr.tierNote))
        $r.Md | Should -Match ([regex]::Escape($tr.tierNote))
    }

    It 'says the earlier score was recounted when the earlier record does not say its tier' {
        $prev = & $script:Previous 'no-tier' 'fail' $null @($script:Full.results)
        $tr = (& $script:Report 'no-tier' $prev).Model.trend
        $tr.scoreDelta | Should -Be 0
        $tr.tierNote | Should -Be 'The earlier score was recounted over the domains the current tier assesses (Conditional Access), because the earlier run judged checks outside them.'
    }

    It 'says nothing of the tier when it did not change and the earlier run judged nothing outside it' {
        $prev = & $script:Previous 'same-tier' 'notEvaluated' 'none' @($script:Full.results)
        $tr = (& $script:Report 'same-tier' $prev).Model.trend
        $tr.scoreDelta | Should -Be 0
        $tr.tierNote | Should -BeNullOrEmpty
    }

    It 'passes the licensed domains to the score history' {
        $prev = & $script:Previous 'history' 'fail' 'full' @($script:Full.results)
        $null = & $script:Report 'history' $prev
        Should -Invoke Get-PostureScoreHistory -ModuleName TenantKeep.Posture -ParameterFilter { @($Domain) -contains 'ca' -and @($Domain).Count -eq 1 }
    }
}

Describe 'The trend on the full tier' {
    BeforeAll {
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
        Mock -ModuleName TenantKeep.Posture Get-PostureScoreHistory { @() }
    }
    AfterAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null } }

    It 'still scores the earlier run over every domain, and says nothing of the tier' {
        $prev = & $script:Previous 'full-same' $null 'full' @($script:Full.results)
        $same = & $script:Report 'full-same' $prev
        $same.Model.trend.scoreDelta | Should -Be 0
        $same.Model.trend.tierNote | Should -BeNullOrEmpty
        $same.Md | Should -Not -Match 'licence tier changed|recounted'

        $prev = & $script:Previous 'full-worse' 'fail' 'full' @($script:Full.results)
        $worse = (& $script:Report 'full-worse' $prev).Model.trend
        $worse.scoreBefore | Should -BeLessThan $worse.scoreAfter -Because 'on the full tier the failures outside Conditional Access count'
        $worse.tierNote | Should -BeNullOrEmpty
        Should -Invoke Get-PostureScoreHistory -ModuleName TenantKeep.Posture -ParameterFilter { $null -eq $Domain }
    }
}

# The other direction, decided 2026-12-05: the earlier run was on a lower tier (CA, or no licence) and the current one
# is Full. The earlier run judged Conditional Access only and left the rest not evaluated, so the trend says the
# earlier score counted fewer domains, and a check outside them is not a new failure: it was never judged before.
# Both scores stay as they are: the current one is the headline score, which the trend repeats.
Describe 'The trend after the tier goes up' {
    BeforeAll {
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
        Mock -ModuleName TenantKeep.Posture Get-PostureScoreHistory { @() }
        # The demo's failures outside Conditional Access, which only the full tier assesses.
        $script:OutsideFailures = @($script:Full.results | Where-Object { $_.domain -ne 'ca' -and $_.status -eq 'fail' } | ForEach-Object { [string]$_.id })
    }
    AfterAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null } }

    It 'says the earlier CA-tier score counted only Conditional Access, and does not list the newly assessed failures as started failing' {
        $script:OutsideFailures.Count | Should -BeGreaterThan 0 -Because 'the test needs a failing check outside Conditional Access'
        # The earlier run as the CA tier left it: every check outside Conditional Access not evaluated.
        $prev = & $script:Previous 'tier-up' 'notEvaluated' 'ca' @($script:Full.results)
        $r = & $script:Report 'tier-up' $prev
        $tr = $r.Model.trend
        @($tr.newFailures | ForEach-Object { [string]$_.id } | Where-Object { $_ -in $script:OutsideFailures }) | Should -BeNullOrEmpty -Because 'a check the earlier tier never judged has not started failing'
        @($tr.newFailures) | Should -BeNullOrEmpty -Because 'the Conditional Access results are the same in both runs'
        $tr.tierNote | Should -Be 'The licence tier changed since the earlier run, from CA to Full; the earlier score counted only the domains its tier assessed (Conditional Access), so the change in score includes the domains assessed for the first time.'
        $tr.tierNote | Should -Not -Match ([string][char]0x2014)
        @($tr.resolved) | Should -BeNullOrEmpty
        @($tr.lostAnswer) | Should -BeNullOrEmpty
        $tr.scoreAfter | Should -Be $r.Model.score.value -Because 'the trend repeats the headline score and does not recount it'
        (& $script:Text $r.Html) | Should -Match ([regex]::Escape($tr.tierNote))
        $r.Md | Should -Match ([regex]::Escape($tr.tierNote))
    }

    It 'says the same from no licence, naming the earlier tier as unlicensed' {
        $prev = & $script:Previous 'tier-up-none' 'notEvaluated' 'none' @($script:Full.results)
        $tr = (& $script:Report 'tier-up-none' $prev).Model.trend
        $tr.tierNote | Should -Be 'The licence tier changed since the earlier run, from unlicensed to Full; the earlier score counted only the domains its tier assessed (Conditional Access), so the change in score includes the domains assessed for the first time.'
        @($tr.newFailures) | Should -BeNullOrEmpty
    }

    It 'writes nothing new when the earlier record does not say its tier' {
        $prev = & $script:Previous 'tier-up-unknown' 'notEvaluated' $null @($script:Full.results)
        $tr = (& $script:Report 'tier-up-unknown' $prev).Model.trend
        $tr.tierNote | Should -BeNullOrEmpty
        @($tr.newFailures | ForEach-Object { [string]$_.id } | Where-Object { $_ -in $script:OutsideFailures }) | Should -Not -BeNullOrEmpty -Because 'without a recorded tier the comparison is the ordinary one'
    }
}

Describe 'The score history' {
    It 'scores each earlier run over the given domains only, leaves out a run with nothing judged in them, and over every domain without them' {
        $root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-tier-history-$([guid]::NewGuid().ToString('n'))"
        try {
            InModuleScope TenantKeep.Posture -Parameters @{ Root = $root } {
                param($Root)
                $mk = {
                    param([string] $Name, [string] $Started, [object[]] $Result)
                    $l = New-PostureRunFolder -OutRoot $Root -Name $Name -Confirm:$false
                    @{ tenantId = 't1'; startedUtc = $Started } | ConvertTo-Json | Set-Content (Join-Path $l.logs 'run.json')
                    @{ results = @($Result) } | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $l.logs 'checks.json')
                    $l
                }
                $null = & $mk 'a' '2026-09-01T00:00:00Z' @(@{ id = 'CA-001'; domain = 'ca'; status = 'pass'; severity = 'High' }, @{ id = 'ID-001'; domain = 'identity'; status = 'fail'; severity = 'High' })
                $null = & $mk 'b' '2026-10-01T00:00:00Z' @(@{ id = 'ID-001'; domain = 'identity'; status = 'fail'; severity = 'High' })
                $now = & $mk 'c' '2026-11-20T00:00:00Z' @(@{ id = 'CA-001'; domain = 'ca'; status = 'pass'; severity = 'High' })
                $all = @(Get-PostureScoreHistory -Run $now.root)
                @($all.value) | Should -Be @(50, 0) -Because 'without -Domain every domain counts, as before'
                $all = @(Get-PostureScoreHistory -Run $now.root -Domain $null)
                @($all.value) | Should -Be @(50, 0) -Because 'a null domain list is the full tier'
                $ca = @(Get-PostureScoreHistory -Run $now.root -Domain 'ca')
                @($ca.label) | Should -Be @('2026-09-01') -Because 'the October run judged nothing in Conditional Access'
                @($ca.value) | Should -Be @(100)
                $ca[0].results.get_Keys() | Should -Contain 'ID-001' -Because 'the results ride along whole; the coverage applies the domains itself'
            }
        }
        finally { if (Test-Path $root) { Remove-Item -LiteralPath $root -Recurse -Force } }
    }
}

Describe 'Outcome sparklines' {
    It 'leaves an earlier run''s checks outside -Domain out of its outcome score' {
        InModuleScope TenantKeep.Posture {
            $cat = Import-PostureCheckCatalog
            # EP-005 (endpoint) is outside the tier now and comes back not evaluated; CA-002 passes in both runs.
            $res = @(@{ id = 'EP-005'; domain = 'endpoint'; status = 'notEvaluated'; severity = 'High'; title = 'AV' }, @{ id = 'CA-002'; domain = 'ca'; status = 'pass'; severity = 'Critical'; title = 'MFA' })
            $hist = @(@{ label = '2026-10-01'; value = 40; results = @{ 'EP-005' = @{ status = 'fail'; severity = 'High'; domain = 'endpoint' }; 'CA-002' = @{ status = 'pass'; severity = 'Critical'; domain = 'ca' } } })
            $whole = @(Get-PostureOutcomeResult -Catalog $cat -Result $res -History $hist) | Where-Object id -EQ 'OC-001'
            @($whole.trend) | Should -Be @(57, 100) -Because 'without -Domain the earlier run counts every check, as before'
            $scoped = @(Get-PostureOutcomeResult -Catalog $cat -Result $res -History $hist -Domain 'ca') | Where-Object id -EQ 'OC-001'
            @($scoped.trend) | Should -Be @(100, 100)
            $scoped.score | Should -Be $whole.score -Because 'the current run is already scoped by the licence'
        }
    }
}

# One place says which domains a tier assesses (decided 2026-12-07): Get-PostureTierDomain. The entitlement, its
# re-verification, the free-tier fallbacks and the trend after the tier goes up all ask it.
Describe 'The domains a tier assesses' {
    It 'answers every domain for the full tier and Conditional Access alone for any other' {
        InModuleScope TenantKeep.Posture {
            $full = Get-PostureTierDomain -Tier 'full'
            $full | Should -BeOfType [string]
            $full | Should -Be '*'
            foreach ($t in 'ca', 'none', '', 'something new') {
                $d = Get-PostureTierDomain -Tier $t
                , $d | Should -BeOfType [object[]] -Because "'$t' gives a list, as the entitlement has always carried"
                @($d) | Should -Be @('ca')
            }
        }
    }

    It 'is the one place the mapping is written' {
        $ent = Get-Content -Raw (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private' 'Get-PostureEntitlement.ps1')
        $body = [regex]::Match($ent, '(?s)function Get-PostureTierDomain \{.*?\n\}').Value
        $body | Should -Not -BeNullOrEmpty
        $rest = $ent.Replace($body, '')
        $rest | Should -Not -Match "domains = @\('ca'\)" -Because 'the free-tier fallbacks ask the helper'
        $rest | Should -Not -Match "-eq 'full'\) \{ '\*' \}" -Because 'the licensed tiers ask the helper'
        $model = Get-Content -Raw (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private' 'ConvertTo-PostureReportModel.ps1')
        $model | Should -Not -Match "\[string\[\]\]@\('ca'\)" -Because 'the trend after the tier goes up asks the helper'
        $model | Should -Match 'Get-PostureTierDomain'
    }
}

# Decided 2026-12-07: the headline score card says when the tier changed, since the change beside the score is then
# not the tenant's alone. The reason is in the Trend view; the card points there.
Describe 'The headline score card after a tier change' {
    BeforeAll {
        $script:CardLine = 'The licence tier changed since the last run; see Trend.'
        # The Posture Score card of the page, and the executive summary of the Markdown.
        $script:Card = { param([string] $Html) [regex]::Match($Html, '(?s)<h4>Posture Score</h4>.*?</figure>').Value }
        $script:Summary = { param([string] $Md) [regex]::Match($Md, '(?s)## Executive summary.*?### Top risks').Value }
        # The words of a card with its tags taken out and nothing put in their place, so a link inside a sentence
        # leaves the sentence whole.
        $script:Plain = { param([string] $Html) [System.Net.WebUtility]::HtmlDecode(($Html -replace '<[^>]+>', '')) -replace '\s+', ' ' }
        $script:Shows = {
            param($R)
            $card = & $script:Card $R.Html
            $card | Should -Not -BeNullOrEmpty
            (& $script:Plain $card) | Should -Match ([regex]::Escape($script:CardLine))
            (& $script:Text $R.Html) | Should -Match 'The licence tier changed since the last run' -Because 'the check that the line is absent elsewhere reads the page the same way'
            $card | Should -Match '<a href="#trend">Trend</a>'
            (& $script:Summary $R.Md) | Should -Match ([regex]::Escape($script:CardLine))
            ([regex]::Matches($R.Html, 'class="hint tier-change"')).Count | Should -Be 1 -Because 'the line is on the headline card only'
        }
        $script:ShowsNot = {
            param($R)
            (& $script:Text $R.Html) | Should -Not -Match 'The licence tier changed since the last run'
            $R.Html | Should -Not -Match 'tier-change'
            $R.Md | Should -Not -Match ([regex]::Escape($script:CardLine))
        }
        Mock -ModuleName TenantKeep.Posture Get-PostureScoreHistory { @() }
    }

    Context 'below the full tier' {
        BeforeAll {
            $script:SavedLicence = $env:TENANTKEEP_LICENSE
            $env:TENANTKEEP_LICENSE = $null
            $noHome = Join-Path $TestDrive 'no-licence-home-card'
            New-Item -ItemType Directory -Path $noHome -Force | Out-Null
            Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $noHome }.GetNewClosure()
        }
        AfterAll { $env:TENANTKEEP_LICENSE = $script:SavedLicence }

        It 'shows the line when the licence lapsed since a full-tier run' {
            & $script:Shows (& $script:Report 'card-lapsed' (& $script:Previous 'card-lapsed' 'fail' 'full' @($script:Full.results)))
        }

        It 'shows nothing when the tier did not change' {
            & $script:ShowsNot (& $script:Report 'card-same' (& $script:Previous 'card-same' 'notEvaluated' 'none' @($script:Full.results)))
        }

        It 'shows nothing when the earlier record does not say its tier, though its score was recounted' {
            $r = & $script:Report 'card-recount' (& $script:Previous 'card-recount' 'fail' $null @($script:Full.results))
            $r.Model.trend.tierNote | Should -Not -BeNullOrEmpty -Because 'the Trend view still says the earlier score was recounted'
            & $script:ShowsNot $r
        }
    }

    Context 'on the full tier' {
        BeforeAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } } }
        AfterAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null } }

        It 'shows the line when the tier went up from <Was>' -ForEach @(@{ Was = 'ca' }, @{ Was = 'none' }) {
            & $script:Shows (& $script:Report "card-up-$Was" (& $script:Previous "card-up-$Was" 'notEvaluated' $Was @($script:Full.results)))
        }

        It 'shows nothing when the earlier run was full too, or does not say its tier' {
            & $script:ShowsNot (& $script:Report 'card-full' (& $script:Previous 'card-full' $null 'full' @($script:Full.results)))
            & $script:ShowsNot (& $script:Report 'card-full-unknown' (& $script:Previous 'card-full-unknown' 'notEvaluated' $null @($script:Full.results)))
        }

        It 'shows nothing on a first run' {
            $out = Join-Path $TestDrive 'card-first'
            $null = New-PostureReport -Evidence $script:Made.Evidence -Client $script:Made.Client -Format Html, Markdown -OutputPath $out -PassThru 6>$null 3>$null
            & $script:ShowsNot ([pscustomobject]@{ Html = [System.IO.File]::ReadAllText((Join-Path $out 'report.html')); Md = [System.IO.File]::ReadAllText((Join-Path $out 'report.md')) })
        }
    }

    It 'keeps what the line needs in the copy made to share' {
        InModuleScope TenantKeep.Posture {
            $copy = (ConvertTo-PostureRedactedReport -Report ([ordered]@{ tenantId = '11111111-2222-3333-4444-555555555555'; trend = [ordered]@{ tierChanged = $true; tierNote = 'The licence tier changed since the earlier run, from CA to Full.' }; story = [ordered]@{ history = @([ordered]@{ label = 'now'; value = 70; tier = 'full'; tierMark = 'Licence tier CA to Full' }) } })).report
            $copy.trend.tierChanged | Should -BeTrue
            $copy.trend.tierNote | Should -Be 'The licence tier changed since the earlier run, from CA to Full.'
            @($copy.story.history)[0].tierMark | Should -Be 'Licence tier CA to Full'
        }
    }
}

# Decided 2026-12-07: after a tier change the score history and the outcome sparklines put runs scored over different
# domains side by side. No point is recounted; where two runs in a row recorded different tiers, the chart marks the
# boundary, names both tiers, and says so in its text alternative and in a caption.
Describe 'Tier changes on the score history' {
    It 'records each earlier run''s tier, and none for a record that does not say it' {
        $root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-tier-mark-$([guid]::NewGuid().ToString('n'))"
        try {
            InModuleScope TenantKeep.Posture -Parameters @{ Root = $root } {
                param($Root)
                foreach ($x in @('a', '2026-09-01', 'ca'), @('b', '2026-10-01', $null)) {
                    $l = New-PostureRunFolder -OutRoot $Root -Name $x[0] -Confirm:$false
                    @{ tenantId = 't1'; startedUtc = "$($x[1])T00:00:00Z" } | ConvertTo-Json | Set-Content (Join-Path $l.logs 'run.json')
                    $doc = @{ results = @(@{ id = 'CA-001'; domain = 'ca'; status = 'pass'; severity = 'High' }) }; if ($x[2]) { $doc.entitlement = @{ licensed = $true; tier = $x[2] } }
                    $doc | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $l.logs 'checks.json')
                }
                $now = New-PostureRunFolder -OutRoot $Root -Name 'c' -Confirm:$false
                @{ tenantId = 't1'; startedUtc = '2026-11-01T00:00:00Z' } | ConvertTo-Json | Set-Content (Join-Path $now.logs 'run.json')
                @(Get-PostureScoreHistory -Run $now.root | ForEach-Object { $_.tier }) | Should -Be @('ca', $null)
            }
        }
        finally { if (Test-Path $root) { Remove-Item -LiteralPath $root -Recurse -Force } }
    }

    It 'marks the run after a change of tier, and only where both runs say their tier' {
        InModuleScope TenantKeep.Posture {
            $h = Get-PostureScoreMark -Point @([ordered]@{ label = 'a'; tier = 'ca' }, [ordered]@{ label = 'b'; tier = 'ca' }, [ordered]@{ label = 'c'; tier = 'full' })
            @($h.tierMark) | Should -Be @($null, $null, 'Licence tier CA to Full')
            $h = Get-PostureScoreMark -Point @([ordered]@{ label = 'a' }, [ordered]@{ label = 'b' }, [ordered]@{ label = 'c' })
            @($h | Where-Object { $_.tierMark }) | Should -BeNullOrEmpty
            $h = Get-PostureScoreMark -Point @([ordered]@{ label = 'a'; tier = 'ca' }, [ordered]@{ label = 'b'; tier = $null }, [ordered]@{ label = 'c'; tier = 'full' })
            @($h | Where-Object { $_.tierMark }) | Should -BeNullOrEmpty -Because 'a run with no tier is neither the same nor another'
            $h = Get-PostureScoreMark -Point @([ordered]@{ label = 'a'; tier = 'full' }, [ordered]@{ label = 'b'; tier = 'none' })
            @($h.tierMark) | Should -Be @($null, 'Licence tier Full to unlicensed')
        }
    }

    It 'draws one marker between the second and third points of ca, ca, full, and names it in the text alternative' {
        InModuleScope TenantKeep.Posture {
            $pts = @(Get-PostureScoreMark -Point @([ordered]@{ label = '2026-09-01'; value = 90; tier = 'ca' }, [ordered]@{ label = '2026-10-01'; value = 92; tier = 'ca' }, [ordered]@{ label = 'now'; value = 61; tier = 'full' }))
            $svg = ConvertTo-PostureLineChart -Name 'Posture score by run' -Percent -Point $pts
            $marks = [regex]::Matches($svg, '<line class="mark tier" x1="([\d.]+)"[^>]*><title>([^<]*)</title></line>')
            $marks.Count | Should -Be 1
            $marks[0].Groups[2].Value | Should -Be 'Licence tier CA to Full'
            $dots = @([regex]::Matches($svg, '<circle class="dot[^"]*" cx="([\d.]+)"') | ForEach-Object { [double]$_.Groups[1].Value })
            $x = [double]$marks[0].Groups[1].Value
            $x | Should -BeGreaterThan $dots[1]
            $x | Should -BeLessThan $dots[2]
            $svg | Should -Match 'aria-label="[^"]*Licence tier CA to Full'
            $svg | Should -Match '<td>now</td><td>61 \(Licence tier CA to Full\)</td>'
            @(90, 92, 61) | Should -Be @($pts.value) -Because 'no point is recounted'
        }
    }

    It 'draws no marker when no run recorded a tier' {
        InModuleScope TenantKeep.Posture {
            $pts = @(Get-PostureScoreMark -Point @([ordered]@{ label = 'a'; value = 90 }, [ordered]@{ label = 'b'; value = 92 }, [ordered]@{ label = 'now'; value = 61 }))
            $svg = ConvertTo-PostureLineChart -Percent -Point $pts
            $svg | Should -Not -Match 'class="mark tier"'
            $svg | Should -Not -Match 'Licence tier'
        }
    }

    It 'marks an outcome sparkline the same way, and only where both runs say their tier' {
        InModuleScope TenantKeep.Posture {
            $svg = ConvertTo-PostureSparkline -Name 'Phishing' -Value 90, 92, 61 -Tier 'ca', 'ca', 'full'
            $marks = [regex]::Matches($svg, '<line class="tier" x1="([\d.]+)"[^>]*><title>([^<]*)</title></line>')
            $marks.Count | Should -Be 1
            $marks[0].Groups[2].Value | Should -Be 'Licence tier CA to Full'
            $d = [regex]::Match($svg, '<path d="([^"]+)"').Groups[1].Value
            $xs = @([regex]::Matches($d, '[ML]([\d.]+),') | ForEach-Object { [double]$_.Groups[1].Value })
            [double]$marks[0].Groups[1].Value | Should -BeGreaterThan $xs[1]
            [double]$marks[0].Groups[1].Value | Should -BeLessThan $xs[2]
            $svg | Should -Match 'aria-label="[^"]*Licence tier CA to Full before the last run'
            foreach ($tiers in @(, @($null, $null, $null)), @(, @('ca', $null, 'full')), @(, @())) {
                $plain = ConvertTo-PostureSparkline -Name 'Phishing' -Value 90, 92, 61 -Tier $tiers[0]
                $plain | Should -Not -Match 'class="tier"'
                $plain | Should -Not -Match 'Licence tier'
            }
            ConvertTo-PostureSparkline -Name 'Phishing' -Value 90, 92, 61 | Should -Not -Match 'class="tier"'
        }
    }

    It 'gives each outcome the tier of each point of its trend' {
        InModuleScope TenantKeep.Posture {
            $cat = Import-PostureCheckCatalog
            $res = @(@{ id = 'CA-002'; domain = 'ca'; status = 'pass'; severity = 'Critical'; title = 'MFA' })
            $hist = @(
                @{ label = '2026-09-01'; value = 40; tier = 'ca'; results = @{ 'CA-002' = @{ status = 'fail'; severity = 'Critical'; domain = 'ca' } } }
                @{ label = '2026-09-15'; value = 40; tier = 'ca'; results = @{ 'ID-001' = @{ status = 'fail'; severity = 'High'; domain = 'identity' } } }
                @{ label = '2026-10-01'; value = 40; results = @{ 'CA-002' = @{ status = 'pass'; severity = 'Critical'; domain = 'ca' } } }
            )
            $o = @(Get-PostureOutcomeResult -Catalog $cat -Result $res -History $hist -Tier 'full') | Where-Object id -EQ 'OC-001'
            @($o.trend) | Should -Be @(0, 100, 100) -Because 'the run with nothing judged in the outcome has no point'
            @($o.tiers) | Should -Be @('ca', $null, 'full') -Because 'each tier stays with its point'
        }
    }

    It 'shows the marker and a caption on the report''s score history and outcomes, and leaves every value as it was' {
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
        try {
            $slim = @{}; foreach ($x in @($script:Full.results)) { $slim[[string]$x.id] = @{ status = $(if ($x.domain -eq 'ca') { [string]$x.status } else { 'notEvaluated' }); severity = [string]$x.severity; domain = [string]$x.domain } }
            $hist = @(
                [ordered]@{ label = '2026-09-01'; value = 88; catalog = $null; tier = 'ca'; results = $slim }
                [ordered]@{ label = '2026-10-01'; value = 89; catalog = $null; tier = 'ca'; results = $slim }
            )
            Mock -ModuleName TenantKeep.Posture Get-PostureScoreHistory { $hist }.GetNewClosure()
            $out = Join-Path $TestDrive 'history-marked'
            $r = (New-PostureReport -Evidence $script:Made.Evidence -Client $script:Made.Client -Format Html -OutputPath $out -PassThru 6>$null 3>$null).Report
            $html = [System.IO.File]::ReadAllText((Join-Path $out 'report.html'))
            @($r.story.history.value)[0..1] | Should -Be @(88, 89) -Because 'no earlier point is recounted'
            @($r.story.history.tier) | Should -Be @('ca', 'ca', 'full')
            $card = [regex]::Match($html, '(?s)<h4>Score Over Time</h4>.*?</figure>').Value
            ([regex]::Matches($card, 'class="mark tier"')).Count | Should -Be 1
            (& $script:Text $card) | Should -Match 'The licence tier changed from CA to Full between 2026-10-01 and now\.'
            $outcomes = [regex]::Match($html, '(?s)<h3>Outcomes</h3>.*').Value
            $outcomes | Should -Match '<line class="tier"'
            (& $script:Text $outcomes) | Should -Match 'A dotted upright line on a sparkline is where the licence tier changed'
        }
        finally { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null } }
    }

    It 'shows no marker or caption when the earlier runs recorded no tier' {
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'demo tenant, made-up data' } }
        try {
            $slim = @{}; foreach ($x in @($script:Full.results)) { $slim[[string]$x.id] = @{ status = [string]$x.status; severity = [string]$x.severity; domain = [string]$x.domain } }
            $hist = @([ordered]@{ label = '2026-09-01'; value = 60; catalog = $null; results = $slim }, [ordered]@{ label = '2026-10-01'; value = 61; catalog = $null; results = $slim })
            Mock -ModuleName TenantKeep.Posture Get-PostureScoreHistory { $hist }.GetNewClosure()
            $out = Join-Path $TestDrive 'history-plain'
            $null = New-PostureReport -Evidence $script:Made.Evidence -Client $script:Made.Client -Format Html -OutputPath $out -PassThru 6>$null 3>$null
            $html = [System.IO.File]::ReadAllText((Join-Path $out 'report.html'))
            $html | Should -Match '<h4>Score Over Time</h4>'
            $html | Should -Not -Match 'class="mark tier"|<line class="tier"'
            (& $script:Text $html) | Should -Not -Match 'licence tier changed from|where the licence tier changed'
        }
        finally { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null } }
    }
}
