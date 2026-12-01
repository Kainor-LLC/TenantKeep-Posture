# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    # A catalog of made-up checks in a temporary folder, with the projects file a test writes.
    $script:NewCatalog = {
        param([string] $Dir, [string[]] $Checks, [object[]] $Projects)
        New-Item -ItemType Directory -Path $Dir -Force | Out-Null
        @{ description = 'made up'; projects = @($Projects) } | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $Dir 'projects.json')
        @{ path = $Dir; checks = @($Checks | ForEach-Object { [ordered]@{ id = $_; title = "Title of $_"; effort = 'M'; category = 'fix' } }) }
    }
    $script:P = { param([string] $Id, [string] $Name, [string[]] $Checks, [object[]] $Needs = @(), [object[]] $After = @()) [ordered]@{ id = $Id; name = $Name; what = "What $Name is."; checks = @($Checks); needs = @($Needs); after = @($After) } }
    $script:E = { param([string] $Project, [string] $Why = 'A reason.') [ordered]@{ project = $Project; why = $Why } }
}

Describe 'Projects: the checks grouped into pieces of work' {
    It 'puts every shipped check in exactly one project, each dependency with its reason' {
        InModuleScope TenantKeep.Posture {
            $catalog = Import-PostureCheckCatalog
            $projects = @(Import-PostureProject -Catalog $catalog)
            $projects.Count | Should -BeGreaterThan 30
            @($projects | ForEach-Object { $_.checks }).Count | Should -Be @($catalog.checks).Count -Because 'the import refuses a check in two projects or in none'
            foreach ($p in $projects) { foreach ($e in @($p.needs) + @($p.after)) { ([string]$e.why).Length | Should -BeGreaterThan 20 -Because "$($p.id) says why it waits on $($e.Values -join ', ')" } }
            Get-Content -Raw (Join-Path $catalog.path 'projects.json') | Should -Not -Match ([char]0x2014) -Because 'no em dashes in text a customer reads'
        }
    }

    It 'names in needs every licence a check of the project is gated on, and no licence that none is' {
        InModuleScope TenantKeep.Posture {
            $catalog = Import-PostureCheckCatalog
            $tokens = @{}; foreach ($c in $catalog.checks) { $tokens[[string]$c.id] = (@($c.license) | Sort-Object) -join ' or ' }
            $wrong = [System.Collections.Generic.List[string]]::new()
            $nameOf = @{}
            foreach ($p in @(Import-PostureProject -Catalog $catalog)) {
                $named = @($p.needs | Where-Object { $_.Contains('license') } | ForEach-Object { (@($_.license) | Sort-Object) -join ' or ' })
                foreach ($c in @($p.checks)) { if ($tokens[[string]$c] -and $tokens[[string]$c] -notin $named) { $wrong.Add("$($p.id) holds $c, which requires $($tokens[[string]$c]), and needs does not name it") } }
                $held = @($p.checks | ForEach-Object { $tokens[[string]$_] })
                foreach ($n in $named) { if ($n -notin $held) { $wrong.Add("$($p.id) names $n and none of its checks requires it") } }
                foreach ($e in @($p.needs | Where-Object { $_.Contains('license') })) {
                    $key = (@($e.license) | Sort-Object) -join ' or '
                    if ($nameOf.ContainsKey($key) -and $nameOf[$key] -cne [string]$e.name) { $wrong.Add("$($p.id) calls $key '$($e.name)', another project '$($nameOf[$key])'") }
                    $nameOf[$key] = [string]$e.name
                    # The tokens are any one of them, so the name never asks for all.
                    if (@($e.license).Count -gt 1 -and [string]$e.name -match '(?i)\band\b') { $wrong.Add("$($p.id) calls $key '$($e.name)', which asks for all of them") }
                }
            }
            $wrong | Should -BeNullOrEmpty
        }
    }

    It 'holds privileged devices back for Defender for Endpoint only where a check reads what it sees' {
        $waits = InModuleScope TenantKeep.Posture {
            $catalog = Import-PostureCheckCatalog
            foreach ($id in 'EP-043', 'EP-042', 'EP-056', 'EP-057') {
                $result = foreach ($c in 'EP-005', $id) { [pscustomobject]@{ id = $c; title = $c; severity = 'Medium'; status = 'fail' } }
                $plan = Get-PosturePlan -Catalog $catalog -Result @($result)
                $project = @(@($plan.columns | ForEach-Object { $_.projects }) + @($plan.whenever) | Where-Object { $_ -and $_.id -eq 'PJ-046' })[0]
                "$id $(@($project.waitsOn | ForEach-Object { $_.id }) -contains 'PJ-020')"
            }
        }
        $waits | Should -Be @('EP-043 False', 'EP-042 True', 'EP-056 True', 'EP-057 True') -Because 'Defender for Identity alone can classify critical assets'
    }

    It 'keeps in step with the catalog: every id is a check, every after a project, and nothing waits in a circle' {
        # What Import-PostureProject refuses, read here from the file itself, so a loader that stopped refusing shows.
        $doc = Get-Content -Raw (Join-Path $PSScriptRoot '..' 'checks' 'projects.json') | ConvertFrom-Json -AsHashtable -Depth 10
        $ids = @(Get-PostureCheckCatalog | ForEach-Object Id)
        $by = @{}; foreach ($p in $doc.projects) { $by[$p.id] = $p }
        @($doc.projects.checks | Where-Object { $_ -notin $ids }) | Should -BeNullOrEmpty
        @($ids | Where-Object { $_ -notin @($doc.projects.checks) }) | Should -BeNullOrEmpty
        @($doc.projects | ForEach-Object { @($_.needs) + @($_.after) } | Where-Object { $_ -and $_.Contains('project') -and -not $by.ContainsKey($_.project) }) | Should -BeNullOrEmpty
        # Take away, again and again, every project whose prerequisites are gone already; a circle is what is left.
        $left = [System.Collections.Generic.HashSet[string]]::new([string[]]@($by.get_Keys()))
        do { $free = @($left | Where-Object { $id = $_; -not @(@($by[$id].needs) + @($by[$id].after) | Where-Object { $_ -and $_.Contains('project') -and $left.Contains($_.project) }).Count }); foreach ($f in $free) { $null = $left.Remove($f) } } while ($free.Count)
        @($left) | Should -BeNullOrEmpty
    }

    It 'says for what it moved which project holds it now' {
        $doc = Get-Content -Raw (Join-Path $PSScriptRoot '..' 'checks' 'projects.json') | ConvertFrom-Json -AsHashtable -Depth 10
        $by = @{}; foreach ($p in $doc.projects) { $by[$p.id] = $p }
        $by['PJ-046'].checks | Should -Be @('EP-043', 'EP-042', 'EP-056', 'EP-057') -Because 'where privileged accounts may sign in is not what onboards a device'
        $by['PJ-047'].checks | Should -Be @('EP-025', 'EP-037', 'EP-038', 'EP-052', 'EP-053', 'EP-054') -Because 'an alert on an account or a message waits on nobody enrolling a device'
        $by['PJ-011'].checks | Should -Contain 'ID-082' -Because 'the other accounts of somebody who left are leaver work'
        @($by['PJ-047'].needs | Where-Object { $_.Contains('project') }) | Should -BeNullOrEmpty
    }

    It 'refuses <Case>' -ForEach @(
        @{ Case = 'a check in no project'; Checks = 'AA-001', 'AA-002'; Message = '*no project holds AA-002*'; Build = { @((& $P 'PJ-001' 'One' 'AA-001')) } }
        @{ Case = 'a check in two projects'; Checks = 'AA-001', 'AA-002'; Message = '*AA-001 is in PJ-001 and in PJ-002*'; Build = { @((& $P 'PJ-001' 'One' 'AA-001'), (& $P 'PJ-002' 'Two' 'AA-001', 'AA-002')) } }
        @{ Case = 'a check the catalog lacks'; Checks = 'AA-001'; Message = "*names 'ZZ-999'*"; Build = { @((& $P 'PJ-001' 'One' 'AA-001', 'ZZ-999')) } }
        @{ Case = 'an id that is not a project id'; Checks = 'AA-001'; Message = "*'P1' is not a project id*"; Build = { @((& $P 'P1' 'One' 'AA-001')) } }
        @{ Case = 'a project that waits on itself'; Checks = 'AA-001'; Message = '*PJ-001 needs itself*'; Build = { @((& $P 'PJ-001' 'One' 'AA-001' @((& $E 'PJ-001')))) } }
        @{ Case = 'a dependency without a reason'; Checks = 'AA-001', 'AA-002'; Message = '*PJ-002 needs PJ-001 without saying why*'; Build = { @((& $P 'PJ-001' 'One' 'AA-001'), (& $P 'PJ-002' 'Two' 'AA-002' @((& $E 'PJ-001' ' ')))) } }
        @{ Case = 'a dependency on a project that is not there'; Checks = 'AA-001'; Message = "*PJ-001 after 'PJ-009'*"; Build = { @((& $P 'PJ-001' 'One' 'AA-001' @() @((& $E 'PJ-009')))) } }
        @{ Case = 'the same project under needs and after'; Checks = 'AA-001', 'AA-002'; Message = '*PJ-002 names PJ-001 twice*'; Build = { @((& $P 'PJ-001' 'One' 'AA-001'), (& $P 'PJ-002' 'Two' 'AA-002' @((& $E 'PJ-001')) @((& $E 'PJ-001')))) } }
        @{ Case = 'a requirement of no known kind'; Checks = 'AA-001'; Message = '*PJ-001 needs something that is not one project, license, role, permission or service*'; Build = { @((& $P 'PJ-001' 'One' 'AA-001' @([ordered]@{ budget = 'x'; why = 'A reason.' }))) } }
        @{ Case = 'a requirement of two kinds'; Checks = 'AA-001'; Message = '*PJ-001 needs something that is not one project, license, role, permission or service*'; Build = { @((& $P 'PJ-001' 'One' 'AA-001' @([ordered]@{ role = 'x'; service = 'y'; why = 'A reason.' }))) } }
        @{ Case = 'a requirement without a reason'; Checks = 'AA-001'; Message = '*PJ-001 needs A role without saying why*'; Build = { @((& $P 'PJ-001' 'One' 'AA-001' @([ordered]@{ role = 'A role'; why = '' }))) } }
        @{ Case = 'a licence without a name'; Checks = 'AA-001'; Message = '*PJ-001 needs P1 without a name*'; Build = { @((& $P 'PJ-001' 'One' 'AA-001' @([ordered]@{ license = @('P1'); why = 'A reason.' }))) } }
        @{ Case = 'a licence that lists checks'; Checks = 'AA-001'; Message = '*PJ-001 lists checks for P1*'; Build = { @((& $P 'PJ-001' 'One' 'AA-001' @([ordered]@{ license = @('P1'); name = 'Entra ID P1'; checks = @('AA-001'); why = 'A reason.' }))) } }
        @{ Case = 'a requirement for a check the project does not hold'; Checks = 'AA-001', 'AA-002'; Message = '*PJ-001 needs A role for AA-002, which it does not hold*'; Build = { @((& $P 'PJ-001' 'One' 'AA-001' @([ordered]@{ role = 'A role'; checks = @('AA-002'); why = 'A reason.' })), (& $P 'PJ-002' 'Two' 'AA-002')) } }
        @{ Case = 'a licence under after'; Checks = 'AA-001'; Message = '*PJ-001 after names something that is not a project*'; Build = { @((& $P 'PJ-001' 'One' 'AA-001' @() @([ordered]@{ license = @('P1'); name = 'Entra ID P1'; why = 'A reason.' }))) } }
        @{ Case = 'a loop'; Checks = 'AA-001', 'AA-002'; Message = '*a loop*'; Build = { @((& $P 'PJ-001' 'One' 'AA-001' @((& $E 'PJ-002'))), (& $P 'PJ-002' 'Two' 'AA-002' @() @((& $E 'PJ-001')))) } }
    ) {
        $P = $script:P; $E = $script:E
        $catalog = & $script:NewCatalog (Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))) $Checks (& $Build)
        InModuleScope TenantKeep.Posture -Parameters @{ Catalog = $catalog; Message = $Message } { { Import-PostureProject -Catalog $Catalog } | Should -Throw $Message }
    }

    It 'gives an empty list for a catalog folder without the file' {
        InModuleScope TenantKeep.Posture -Parameters @{ Dir = $TestDrive } {
            @(Import-PostureProject -Catalog @{ path = (Join-Path $Dir 'nothing-here'); checks = @() }).Count | Should -Be 0
            Get-PosturePlan -Catalog @{ path = (Join-Path $Dir 'nothing-here'); checks = @() } -Result @() | Should -BeNullOrEmpty
        }
    }
}

Describe 'The remediation plan for one run' {
    BeforeAll {
        $P = $script:P; $E = $script:E
        # Base (done) <- Mfa (needed) <- Strong (needed) <- Final (needed, also better after Mail)
        # Mail (needed, nothing waits on it but Final), Side (needed, alone), Dark (not judged) <- Wait (needed), Off (no answers) <- Free (needed)
        $projects = @(
            (& $P 'PJ-001' 'Base' 'AA-001'), (& $P 'PJ-002' 'Mfa' 'AA-002', 'AA-003' @((& $E 'PJ-001' 'Lockout otherwise.'))), (& $P 'PJ-003' 'Strong' 'AA-004' @((& $E 'PJ-002'))),
            (& $P 'PJ-004' 'Mail' 'AA-005'), (& $P 'PJ-005' 'Final' 'AA-006' @((& $E 'PJ-003'), (& $E 'PJ-001')) @((& $E 'PJ-004'))), (& $P 'PJ-006' 'Side' 'AA-007'),
            (& $P 'PJ-007' 'Dark' 'AA-008'), (& $P 'PJ-008' 'Wait' 'AA-009' @((& $E 'PJ-007'))), (& $P 'PJ-009' 'Off' 'AA-010'), (& $P 'PJ-010' 'Free' 'AA-011' @((& $E 'PJ-009'))),
            (& $P 'PJ-011' 'Tidy' 'AA-012')
        )
        $script:Catalog = & $script:NewCatalog (Join-Path $TestDrive 'plan') @(1..12 | ForEach-Object { 'AA-{0:d3}' -f $_ }) $projects
        $script:Catalog.checks[11].category = 'improve'
        $r = { param($id, $status, $severity = 'High') [ordered]@{ id = $id; title = "Title of $id"; status = $status; severity = $severity } }
        $script:Results = @(
            (& $r 'AA-001' 'pass'), (& $r 'AA-002' 'fail' 'Critical'), (& $r 'AA-003' 'fail' 'Medium'), (& $r 'AA-004' 'fail'), (& $r 'AA-005' 'fail' 'Medium'), (& $r 'AA-006' 'fail'),
            (& $r 'AA-007' 'fail' 'Low'), (& $r 'AA-008' 'notEvaluated'), (& $r 'AA-009' 'fail'), (& $r 'AA-011' 'fail' 'Medium'), (& $r 'AA-012' 'fail' 'Low')
        )
    }

    It 'judges each project, orders the needed ones and says what could not be judged' {
        InModuleScope TenantKeep.Posture -Parameters @{ Catalog = $script:Catalog; Results = $script:Results } {
            $plan = Get-PosturePlan -Catalog $Catalog -Result $Results
            $plan.counts.needed | Should -Be 8
            $plan.counts.done | Should -Be 1
            $plan.counts.unknown | Should -Be 1
            $plan.counts.notApplicable | Should -Be 1
            @($plan.columns.key) | Should -Be @('inPlace', 'start', 'then', 'after')
            $col = @{}; foreach ($c in $plan.columns) { $col[$c.key] = @($c.projects.name) }
            $col.inPlace | Should -Be @('Base')
            $col.start | Should -Be @('Mfa', 'Wait', 'Free', 'Mail', 'Side', 'Tidy') -Because 'highest risk first, then the points to earn, then the name'
            $col.then | Should -Be @('Strong')
            $col.after | Should -Be @('Final') -Because 'one column after the last needed project it waits on, a recommended order included'
            $mfa = @($plan.columns[1].projects)[0]
            $mfa.risk | Should -Be 'Critical'
            $mfa.toFix | Should -Be 2
            @($mfa.checks.id) | Should -Be @('AA-002', 'AA-003')
            @($mfa.waitsOn)[0].state | Should -Be 'done'
            $wait = @($plan.columns[1].projects | Where-Object name -eq 'Wait')[0]
            @($wait.checkFirst) | Should -Be @('Dark') -Because 'a prerequisite that could not be judged does not hold a project back, and is not read as done'
            @(@($plan.columns[1].projects | Where-Object name -eq 'Free')[0].waitsOn).Count | Should -Be 0 -Because 'a prerequisite with no answers in this run is left out'
            @($plan.columns[1].projects | Where-Object name -eq 'Tidy')[0].improvementsOnly | Should -BeTrue
            @($plan.notJudged.name) | Should -Be @('Dark')
            @($plan.edges | ForEach-Object { "$($_.from)>$($_.to):$($_.kind)" }) | Should -Be @('PJ-001>PJ-002:needs', 'PJ-002>PJ-003:needs', 'PJ-003>PJ-005:needs') -Because 'arrows join neighbouring columns only'
            @($plan.whenever).Count | Should -Be 0
        }
    }

    It 'keeps what unlocks other work in the first column and lists the rest as ready' {
        InModuleScope TenantKeep.Posture -Parameters @{ Catalog = $script:Catalog; Results = $script:Results } {
            $plan = Get-PosturePlan -Catalog $Catalog -Result $Results -StartLimit 2
            @(@($plan.columns | Where-Object key -eq 'start')[0].projects.name) | Should -Be @('Mfa', 'Mail') -Because 'Mfa and Mail have projects waiting on them; the limit only cuts the ones nothing waits on'
            @($plan.whenever.name) | Should -Be @('Wait', 'Free', 'Side', 'Tidy')
        }
    }

    It 'draws the chart, the same plan in words, and nothing when there is nothing to plan' {
        InModuleScope TenantKeep.Posture -Parameters @{ Catalog = $script:Catalog; Results = $script:Results } {
            $html = ConvertTo-PosturePlanHtml -Plan (Get-PosturePlan -Catalog $Catalog -Result $Results)
            foreach ($t in 'Already done or covered', 'Start now', 'These 6 can run side by side', 'Then', 'After that') { $html | Should -Match ([regex]::Escape($t)) }
            [regex]::Matches($html, '<path class="plan-edge needs"').Count | Should -Be 3
            $html | Should -Match '<a class="plan-node start r-critical" href="#plan-PJ-002">'
            $html | Should -Match '<g class="plan-node done">' -Because 'a finished project is not a link: it has nothing to fix'
            $html | Should -Match 'class="plan-node start r-high flag"' -Because 'a project told to check something first is marked'
            $html | Should -Match '\+2 earlier' -Because 'Final also waits on Base and Mail, further left than an arrow reaches'
            $html | Should -Match '<li id="plan-PJ-005" class="plan-item r-high">'
            $html | Should -Match 'Needs <strong>Strong</strong> \(in this plan\)\. A reason\.'
            $html | Should -Match 'Better after <strong>Mail</strong>'
            $html | Should -Match 'Needs <strong>Dark</strong> \(could not be judged in this run, so check it first\)'
            $html | Should -Match 'data-check="AA-006"'
            $html | Should -Match '8 projects have something to fix and 1 has nothing to fix\. Not judged in this run: Dark\.'
            $html | Should -Match 'data-plan-risk'
            $html | Should -Not -Match '(?i)in place' -Because 'a project whose only answer is another product is not in place'
            $html | Should -Match '>Done or covered<'
            # A project that is done with one check, or several, that had no answer says they are checks.
            foreach ($n in 1, 3) {
                $plan = Get-PosturePlan -Catalog $Catalog -Result $Results
                foreach ($p in @($plan.columns | ForEach-Object { $_.projects } | Where-Object { $_.state -eq 'done' })) { $p.notJudged = $n }
                ConvertTo-PosturePlanHtml -Plan $plan | Should -Match ">Done or covered, $(@{ 1 = '1 check'; 3 = '3 checks' }[$n]) not judged<"
            }
            $allGood = @($Results | ForEach-Object { $x = [ordered]@{}; foreach ($k in $_.Keys) { $x[$k] = $_[$k] }; if ($x.status -eq 'fail') { $x.status = 'pass' }; $x })
            ConvertTo-PosturePlanHtml -Plan (Get-PosturePlan -Catalog $Catalog -Result $allGood) | Should -Be ''
            ConvertTo-PosturePlanHtml -Plan $null | Should -Be ''
        }
    }
}

Describe 'What a project waits on besides other projects' {
    BeforeAll {
        $P = $script:P; $E = $script:E
        $side = [ordered]@{ project = 'PJ-001'; checks = @('AA-003'); why = 'Only that one.' }
        $projects = @(
            (& $P 'PJ-001' 'Base' 'AA-001')
            (& $P 'PJ-002' 'Work' @('AA-002', 'AA-003', 'AA-004') @(
                [ordered]@{ license = @('P2', 'P1'); name = 'Entra ID P1 or P2'; why = 'The policy needs it.' }
                [ordered]@{ license = @('MDI'); name = 'Defender for Identity'; why = 'For the other one.' }
                [ordered]@{ role = 'Global <Reader> Administrator'; why = 'For all of it.' }
                [ordered]@{ permission = 'Write access to the settings'; checks = @('AA-004'); why = 'For the last one.' }
                [ordered]@{ service = 'An Azure subscription'; checks = @('AA-002'); why = 'The logs go there.' }
            ) @($side))
        )
        $script:Catalog = & $script:NewCatalog (Join-Path $TestDrive 'requires') @('AA-001', 'AA-002', 'AA-003', 'AA-004') $projects
        $script:Catalog.checks[1].license = @('P1', 'P2')
        $script:Catalog.checks[2].license = @('MDI')
        $script:Plan = { param([string[]] $Failing)
            $results = @('AA-001', 'AA-002', 'AA-003', 'AA-004' | ForEach-Object { [ordered]@{ id = $_; title = "Title of $_"; status = $(if ($_ -in $Failing) { 'fail' } else { 'pass' }); severity = 'High' } })
            InModuleScope TenantKeep.Posture -Parameters @{ Catalog = $script:Catalog; Results = $results } { Get-PosturePlan -Catalog $Catalog -Result $Results }
        }
        $script:Work = { param($Plan) @($Plan.columns.projects) + @($Plan.whenever) | Where-Object { $_.id -eq 'PJ-002' } }
    }

    It 'says what the failing checks wait on, and nothing the others do' {
        $work = & $script:Work (& $script:Plan @('AA-002'))
        @($work.requires | ForEach-Object { "$($_.kind): $($_.name)" }) | Should -Be @('license: Entra ID P1 or P2', 'role: Global <Reader> Administrator', 'service: An Azure subscription')
        $work = & $script:Work (& $script:Plan @('AA-004'))
        @($work.requires | ForEach-Object { $_.kind }) | Should -Be @('role', 'permission') -Because 'a check with no licence gate brings no licence'
    }

    It 'waits on another project only for the checks that do' {
        $plan = & $script:Plan @('AA-001', 'AA-002')
        @($plan.columns.key) | Should -Be @('start') -Because 'AA-003 is what Work waits on Base for, and it passes'
        @((& $script:Work $plan).waitsOn).Count | Should -Be 0
        $plan = & $script:Plan @('AA-001', 'AA-003')
        @($plan.columns.key) | Should -Be @('start', 'then')
        @((& $script:Work $plan).waitsOn.id) | Should -Be @('PJ-001')
    }

    It 'writes them in the page, encoded' {
        $html = InModuleScope TenantKeep.Posture -Parameters @{ Plan = (& $script:Plan @('AA-002')) } { ConvertTo-PosturePlanHtml -Plan $Plan }
        $html | Should -Match '<li>Licence: <strong>Entra ID P1 or P2</strong>\. The policy needs it\.</li>'
        $html | Should -Match '<li>Role: <strong>Global &lt;Reader&gt; Administrator</strong>\. For all of it\.</li>'
        $html | Should -Match '<li>Service: <strong>An Azure subscription</strong>\. The logs go there\.</li>'
        $html | Should -Not -Match 'Defender for Identity'
    }
}

Describe 'The plan of the demo and of a made-up run, with the checks added since 0.4.0-alpha' {
    BeforeAll {
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'made-up data' } }
        $made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive 'fernquill')
        $script:Report = {
            param([string] $Out)
            $r = New-PostureReport -Evidence $made.Evidence -Client $made.Client -OutputPath (Join-Path $TestDrive $Out) -PassThru 6>$null
            @{
                Html = Get-Content -Raw (@($r.Files) -like '*report.html')[0]
                Md = Get-Content -Raw (@($r.Files) -like '*report.md')[0]
                Findings = Get-Content -Raw (@($r.Files) -like '*findings.json')[0] | ConvertFrom-Json -AsHashtable -Depth 30
                Model = $r.Report
            }
        }
        $script:Demo = & $script:Report 'demo'
        # The same run with checks added since 0.4.0-alpha failing: those the plan moved, or that wait on something of
        # their own.
        $script:Failing = @('EP-042', 'EP-043', 'EP-056', 'EP-057', 'EP-052', 'EP-053', 'EP-054', 'ID-082', 'AZ-051', 'AZ-054', 'DEV-046', 'DEV-048', 'CA-040', 'ID-087', 'NET-030', 'PV-026', 'GV-021', 'AZ-057', 'AU-003')
        $script:Altered = Invoke-PostureChecks -Evidence $made.Evidence -ProfilePath (Join-Path $made.Client 'profile.json') -Exceptions (Join-Path $made.Client 'exceptions.json') -OutputPath (Join-Path $TestDrive 'altered') -PassThru
        foreach ($x in $script:Altered.results) { if ($x.id -in $script:Failing) { $x.status = 'fail'; $x.reason = 'Made up.' } }
        Mock -ModuleName TenantKeep.Posture Invoke-PostureCheckEvaluation { $script:Altered }
        $script:Made = & $script:Report 'madeup'
        $script:AllOf = { param($F) @($F.plan.stages | ForEach-Object { $_.projects }) + @($F.plan.alsoReady) }
        $script:ProjectOf = @{}
        foreach ($p in (Get-Content -Raw (Join-Path $PSScriptRoot '..' 'checks' 'projects.json') | ConvertFrom-Json -AsHashtable -Depth 10).projects) { foreach ($c in $p.checks) { $script:ProjectOf[$c] = $p } }
    }

    AfterAll { InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null } }

    It 'puts every failing check of the <Run> under its own project, in all three' -ForEach @(@{ Run = 'Demo' }, @{ Run = 'Made' }) {
        $it = Get-Variable -Scope Script -Name $Run -ValueOnly
        $failing = @($it.Model.results | Where-Object { $_.status -eq 'fail' } | ForEach-Object { [string]$_.id })
        $failing.Count | Should -BeGreaterThan 20
        $all = @(& $script:AllOf $it.Findings)
        foreach ($id in $failing) {
            $project = $script:ProjectOf[$id]
            $entry = @($all | Where-Object { $id -in $_.checks })
            $entry.Count | Should -Be 1 -Because "$id is in the plan once"
            $entry[0].id | Should -Be $project.id
            $it.Md | Should -Match ('(?m)^- \*\*' + [regex]::Escape($project.name) + '\*\*.*\b' + $id + '\b')
            $it.Html | Should -Match ('(?s)<li id="plan-' + $project.id + '"(?:(?!<li id="plan-).)*data-check="' + $id + '"')
        }
    }

    It 'names the licence of every failing check that is gated on one, in all three' -ForEach @(@{ Run = 'Demo' }, @{ Run = 'Made' }) {
        $it = Get-Variable -Scope Script -Name $Run -ValueOnly
        $gate = @{}; Get-PostureCheckCatalog | ForEach-Object { $gate[$_.Id] = (@($_.License) | Sort-Object) -join '/' }
        $seen = 0
        foreach ($p in & $script:AllOf $it.Findings) {
            foreach ($id in @($p.checks | Where-Object { $gate[$_] })) {
                $want = @($script:ProjectOf[$id].needs | Where-Object { $_.Contains('license') -and ((@($_.license) | Sort-Object) -join '/') -eq $gate[$id] })[0]
                @($p.requires | Where-Object { $_.kind -eq 'license' -and $_.name -eq $want.name }).Count | Should -Be 1 -Because "$id is gated on $($gate[$id])"
                $it.Md | Should -Match ('(?m)^- \*\*' + [regex]::Escape($p.name) + '\*\*.*licence: ' + [regex]::Escape($want.name))
                $it.Html | Should -Match ('(?s)<li id="plan-' + $p.id + '"(?:(?!<li id="plan-).)*<li>Licence: <strong>' + [regex]::Escape([System.Net.WebUtility]::HtmlEncode($want.name)))
                $seen++
            }
        }
        $seen | Should -BeGreaterThan 5
    }

    It 'reads correctly for the ones that were moved or wait on something of their own' {
        $by = @{}; foreach ($p in & $script:AllOf $script:Made.Findings) { $by[$p.id] = $p }
        @($script:Made.Model.results | Where-Object { $_.status -eq 'fail' -and $_.id -in $script:Failing }).Count | Should -Be $script:Failing.Count
        $by['PJ-046'].checks | Sort-Object | Should -Be @('EP-042', 'EP-043', 'EP-056', 'EP-057')
        @($by['PJ-046'].waitsOn.id) | Should -Contain 'PJ-020' -Because 'the devices have to be onboarded first'
        $by['PJ-047'].checks | Should -Contain 'EP-054'
        $by['PJ-011'].checks | Should -Contain 'ID-082'
        @($by['PJ-011'].requires.name) | Should -Contain 'Microsoft Defender for Identity'
        @($by['PJ-038'].requires | Where-Object kind -eq 'service').name | Should -Contain 'Defender CSPM plan'
        @($by['PJ-036'].requires | Where-Object kind -eq 'role').name | Should -Contain 'Hierarchy Settings Administrator'
        @($by['PJ-015'].requires | Where-Object kind -eq 'role').name | Should -Contain 'Global Administrator'
        @($by['PJ-012'].requires | Where-Object kind -eq 'service').name | Should -Contain 'An Azure subscription'
        @($by['PJ-039'].waitsOn.id) | Should -Contain 'PJ-004' -Because 'NET-030 asks for phishing-resistant sign-in'
        $script:Made.Md | Should -Match '(?m)^- \*\*Azure foundations\*\*.*role: Hierarchy Settings Administrator'
        $script:Made.Html | Should -Match '<li>Service: <strong>Defender CSPM plan</strong>\. '
    }

    It 'does not wait for MFA when only a risky application is left, nor for enrolment when only an alert is' {
        InModuleScope TenantKeep.Posture {
            $catalog = Import-PostureCheckCatalog
            $result = { param([string[]] $Id) @($Id | ForEach-Object { [ordered]@{ id = $_; title = $_; status = 'fail'; severity = 'High' } }) }
            $of = { param($Plan, $Id) @(@($Plan.columns | ForEach-Object { $_.projects }) + @($Plan.whenever) | Where-Object { $_.id -eq $Id })[0] }
            $plan = Get-PosturePlan -Catalog $catalog -Result (& $result @('ID-087', 'AU-006', 'EP-054', 'EP-005', 'DEV-003'))
            @((& $of $plan 'PJ-005').waitsOn).Count | Should -Be 0 -Because 'a risky application has no second factor to register'
            @((& $of $plan 'PJ-047').waitsOn).Count | Should -Be 0 -Because 'a mail incident waits on no device'
            @((& $of $plan 'PJ-020').waitsOn.id) | Should -Be @('PJ-015')
            $plan = Get-PosturePlan -Catalog $catalog -Result (& $result @('CA-004', 'AU-006'))
            @((& $of $plan 'PJ-005').waitsOn.id) | Should -Be @('PJ-002')
        }
    }
}
