# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# No word about money in what a customer reads (decided 2026-11-24): the catalog's text, and the text the report,
# the Conditional Access document and diff, Run Health and the trial notice are built from. Microsoft's own product,
# SKU and portal names stay as Microsoft writes them, and the budget checks name where a budget is made; those are
# the allow list below, each with its reason.
#
# "free" is a cost word only in the sense of price. The test does not guess at the sense: every "free" fails unless
# it is part of a phrase on the allow list, and the allow list holds the non-price phrases the text really uses
# (free-text names, free and busy time) and the plain facts decided on 2026-11-30 (a free licence).
# "freely" and "free-text" are told apart by whole words: "freely" is not the
# word "free" at all, and "free-text" has to be allowed by name. A phrase nobody uses any more fails too, so the
# list cannot keep an exception the text no longer needs.

BeforeAll {
    $script:Repo = Join-Path $PSScriptRoot '..'
    $script:CostWord = '(?i)\b(cost|costs|costing|costly|cheap|cheaper|cheapest|cheaply|price|prices|priced|pricing|saving|savings|discount|discounts|discounted|margin|margins|expensive|inexpensive|money|fee|fees|afford|affordable|free)\b'
    $script:Allowed = @(
        @{ Phrase = 'free licence'; Why = 'a plain fact about a licence nobody pays for, in the seats sentence (2026-11-30)' }
        @{ Phrase = 'in this page without prices'; Why = 'the one line the page shows when it works a recommendation out again without the price file the report was built with (2026-11-30)' }
        @{ Phrase = 'Cost Management'; Why = "Microsoft's product name: the budget checks (AZ-023, AZ-025) say a budget is made there, and the Azure read needs its Cost Management Reader role" }
        @{ Phrase = 'Usage and estimated costs'; Why = 'the name of the Log Analytics workspace page where retention is set (AZ-045)' }
        @{ Phrase = 'Microsoft Fabric (Free)'; Why = "Microsoft's name for the licence that lets an administrator open Power BI" }
        @{ Phrase = 'free and busy'; Why = 'calendar availability, the Exchange sharing setting EM-033 judges; not a price' }
        @{ Phrase = 'free or busy'; Why = 'calendar availability, as in EM-033; not a price' }
        @{ Phrase = 'free-text'; Why = 'text typed freely: CA-015 says names with no pattern are the finding; not a price' }
        @{ Phrase = 'free text'; Why = 'the same, in the CA provider''s row for a policy name with no pattern; not a price' }
        @{ Phrase = 'Microsoft Entra ID Free'; Why = "Microsoft's name for the Entra edition with no sign-in log to read" }
    )
    # Strings that are a name in the evidence, not words anyone reads: the whole string, where it is.
    $script:Names = @(
        @{ Where = 'ConvertTo-PostureReportHtml.ps1'; Text = 'free'; Why = 'the kind of a licence nobody pays for, in the seats table, a plain fact (2026-11-30)' }
        @{ Where = 'Get-PostureAzureFact.ps1'; Text = 'Cost'; Why = 'the column the Cost Management query returns, read from az-10-m365-payg' }
    )
    # Keys that hold names, addresses or expressions, not sentences.
    $script:NotText = 'id', 'domain', 'evidence', 'evidenceOptional', 'evidenceAnyOf', 'learn', 'deepLink', 'pass', 'affected', 'applicableWhen', 'frameworks', 'references', 'attack', 'severityDefault', 'effort', 'category', 'level', 'checks', 'gate'

    # What is left of a text once addresses and allowed phrases are taken out, and the cost words in it.
    $script:Strip = {
        param([string] $Text)
        $t = $Text -replace 'https?://[^\s"''<>)`]+', ' '
        foreach ($a in $script:Allowed) { $t = $t -replace [regex]::Escape($a.Phrase), ' ' }
        $t
    }
    $script:Hits = {
        param([object[]] $Texts)
        foreach ($x in $Texts) {
            if (@($script:Names | Where-Object { $x.Where -like "$($_.Where):*" -and $x.Text -ceq $_.Text }).Count) { continue }
            foreach ($m in [regex]::Matches((& $script:Strip $x.Text), $script:CostWord)) { "$($x.Where): '$($m.Value)' in: $($x.Text)" }
        }
    }

    # Every sentence in a catalog file, with where it is. Recurses into objects and lists; skips the keys above.
    $script:JsonText = {
        param($Node, [string] $Where)
        if ($Node -is [System.Collections.IDictionary]) {
            foreach ($k in @($Node.get_Keys())) { if ([string]$k -notin $script:NotText) { & $script:JsonText $Node[$k] "$Where.$k" } }
        }
        elseif ($Node -is [System.Collections.IList]) { for ($i = 0; $i -lt $Node.get_Count(); $i++) { & $script:JsonText $Node[$i] "$Where[$i]" } }
        elseif ($Node -is [string]) { [pscustomobject]@{ Where = $Where; Text = $Node } }
    }
    $script:CatalogText = @(
        Get-ChildItem -LiteralPath (Join-Path $script:Repo 'checks') -Filter '*.json' | Where-Object Name -NE 'attack.json' | ForEach-Object {
            $doc = Get-Content -Raw -LiteralPath $_.FullName | ConvertFrom-Json -AsHashtable -Depth 20
            if ($doc -is [System.Collections.IDictionary] -and $doc.Contains('checks') -and $doc['checks'] -is [System.Collections.IList]) {
                foreach ($c in $doc['checks']) { & $script:JsonText $c "$($_.Name) $($c['id'])" }
                $rest = [ordered]@{}; foreach ($k in @($doc.get_Keys())) { if ($k -ne 'checks') { $rest[$k] = $doc[$k] } }
                & $script:JsonText $rest $_.Name
            }
            else { & $script:JsonText $doc $_.Name }
        })

    # The words in a PowerShell file's strings: what it can write into a page, never its comments or variable names.
    # A string with $(...) or $name in it keeps only its own words; the code inside is read as code.
    $script:PsText = {
        param([string] $Path)
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        $leaf = Split-Path -Leaf $Path
        $ast.FindAll({
                param($n)
                ($n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.StringConstantType -ne 'BareWord') -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst]
            }, $true) | ForEach-Object {
            $text = [string]$_.Value
            if ($_ -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
                $text = $_.Extent.Text
                $start = $_.Extent.StartOffset
                foreach ($n in @($_.NestedExpressions | Sort-Object { $_.Extent.StartOffset } -Descending)) { $text = $text.Remove($n.Extent.StartOffset - $start, $n.Extent.Text.Length).Insert($n.Extent.StartOffset - $start, ' ') }
            }
            [pscustomobject]@{ Where = "${leaf}:$($_.Extent.StartLineNumber)"; Text = $text }
        }
    }
    # The page scripts: everything but their comments.
    $script:JsText = {
        param([string] $Path)
        $code = (Get-Content -Raw -LiteralPath $Path) -replace '(?s)/\*.*?\*/', ' ' -replace '(?m)^\s*//.*$', ' ' -replace '(?m)\s//\s.*$', ' '
        $leaf = Split-Path -Leaf $Path
        $n = 0
        foreach ($line in $code -split "`n") { $n++; if ($line.Trim()) { [pscustomobject]@{ Where = "${leaf}:$n"; Text = $line } } }
    }
    $private = Join-Path $script:Repo 'TenantKeep.Posture' 'Private'
    $public = Join-Path $script:Repo 'TenantKeep.Posture' 'Public'
    # Where the report's own words come from, each for its reason.
    $script:ReportFiles = @(
        # The report, findings.json, the CA document and diff, the support text, the model they read.
        @(Get-ChildItem -LiteralPath $private -Filter 'ConvertTo-Posture*.ps1' | ForEach-Object FullName)
        # Run Health's "what to do".
        (Join-Path $private 'Get-PostureFailureCause.ps1')
        # The sentences the charts are captioned with.
        (Join-Path $private 'Get-PostureChartData.ps1')
        # What Run Health says when Power BI refuses an account without a licence.
        (Join-Path $private 'Get-PosturePowerBILicenceAdvice.ps1')
        (Join-Path $private 'Invoke-PosturePowerCollection.ps1')
        # The fact providers: a result's reason, its note on how much was read, and each affected object's detail.
        @(Get-ChildItem -LiteralPath $private -Filter 'Get-Posture*Fact.ps1' | ForEach-Object FullName)
        # The trial notice at the console, the same as the report's banner.
        (Join-Path $public 'Start-PostureRun.ps1')
        (Join-Path $public 'Initialize-PostureClient.ps1')
    )
    $script:ReportText = @(
        foreach ($f in $script:ReportFiles) { & $script:PsText $f }
        # What a step needs, which Run Health's "what to do" and Get-PostureRequirement are written from.
        $req = Get-Content -Raw -LiteralPath (Join-Path $script:Repo 'TenantKeep.Posture' 'requirements.json') | ConvertFrom-Json -AsHashtable -Depth 20
        foreach ($group in 'collectors', 'steps') {
            $entries = $req[$group]
            $named = $(if ($entries -is [System.Collections.IDictionary]) { @($entries.get_Keys() | ForEach-Object { @{ Name = [string]$_; Entry = $entries[$_] } }) } else { $i = 0; @($entries | ForEach-Object { @{ Name = "[$i] $($_['match'])"; Entry = $_ }; $i++ }) })
            foreach ($n in $named) {
                foreach ($k in 'licence', 'note') { if ($n.Entry -is [System.Collections.IDictionary] -and $n.Entry.Contains($k) -and $n.Entry[$k]) { [pscustomobject]@{ Where = "requirements.json $group $($n.Name).$k"; Text = [string]$n.Entry[$k] } } }
            }
        }
        foreach ($f in 'report.js', 'licensing.js') { & $script:JsText (Join-Path $script:Repo 'templates' $f) }
    )
}

Describe 'Notes to ourselves' {
    It 'leaves (verify) out of the catalog and the baselines: a customer reads a sentence that is true without it' {
        # The points still to verify are in checks/README.md and in code comments. The reference files' notes keep the
        # tag: they say what a test of someone else's is taken to do.
        $baselines = Get-ChildItem -LiteralPath (Join-Path $script:Repo 'baselines') -Filter '*.json' | ForEach-Object { & $script:JsonText (Get-Content -Raw -LiteralPath $_.FullName | ConvertFrom-Json -AsHashtable -Depth 20) $_.Name }
        @(@($script:CatalogText) + @($baselines) | Where-Object { $_.Text -match '(?i)\(verify' } | ForEach-Object { "$($_.Where): $($_.Text)" }) | Should -BeNullOrEmpty
    }

    It 'leaves it out of the report''s own words, the reasons and the chart captions' {
        # requirements.json's notes on roles and licences are not held to it yet.
        @($script:ReportText | Where-Object { $_.Where -notlike 'requirements.json *' -and $_.Text -match '(?i)\(verify' } | ForEach-Object { "$($_.Where): $($_.Text)" }) | Should -BeNullOrEmpty
    }

    It 'names no step of a planning document, such as (see C3): a reader outside cannot look it up' {
        # A short letter-and-number id in brackets is how the planning documents number their steps and findings. A
        # licence plan written the same way (P1, E5) is a name a reader knows, and is left alone.
        $internal = '\((see |per )?(?![EPAGF]\d\))[A-Z]{1,2}\d{1,3}\)'
        @(@($script:CatalogText) + @($script:ReportText) | Where-Object { $_.Text -cmatch $internal } | ForEach-Object { "$($_.Where): $($_.Text)" }) | Should -BeNullOrEmpty
    }
}

Describe 'Words about money' {
    It 'reads the catalog and the report''s own text' {
        $script:CatalogText.Count | Should -BeGreaterThan 2000 -Because 'every title, narrative, remediation step and user impact text in the catalog'
        @($script:CatalogText | Where-Object { $_.Where -match '^azure\.json AZ-023\.title$' }).Count | Should -Be 1
        @($script:CatalogText | Where-Object { $_.Where -match '\.remediation(\[0\])?$' }).Count | Should -BeGreaterThan 400
        @($script:CatalogText | Where-Object { $_.Where -match '\.userImpact\.text$' }).Count | Should -BeGreaterThan 400
        @($script:ReportText | Where-Object { $_.Where -like 'ConvertTo-PostureReportHtml.ps1:*' }).Count | Should -BeGreaterThan 100
        @($script:ReportText | Where-Object { $_.Where -like 'Get-PostureEmailFact.ps1:*' }).Count | Should -BeGreaterThan 50 -Because 'a provider''s reasons and affected text are printed in the report'
        @($script:ReportText | Where-Object { $_.Where -match '^requirements\.json steps .*Power BI.*\.licence$' }).Count | Should -Be 1 -Because 'Run Health says what a step needs from its licence text'
        @($script:ReportText | Where-Object { $_.Where -match '^requirements\.json collectors \w+\.note$' }).Count | Should -BeGreaterThan 3
        # The scanner sees words in strings, and not in comments or variable names.
        $probe = Join-Path $TestDrive 'probe.ps1'
        Set-Content -LiteralPath $probe -Value @(
            '# a comment about price'
            '$cost = 1; $h = @{ free = 1 }; $h.free'
            '$a = "$cost seats, $($h.free) left"'
            '$b = ''Every domain for 30 days, free'''
        )
        $found = @(& $script:Hits @(& $script:PsText $probe))
        $found.Count | Should -Be 1
        $found[0] | Should -Match "^probe\.ps1:4: 'free'"
    }

    It 'has none in the catalog outside the allow list' {
        @(& $script:Hits $script:CatalogText) | Should -BeNullOrEmpty
    }

    It 'has none in the text the report, the CA document, Run Health and the trial notice are built from' {
        @(& $script:Hits $script:ReportText) | Should -BeNullOrEmpty
    }

    It 'heads Microsoft''s implementation cost Effort in the Secure Score table' {
        $html = Get-Content -Raw -LiteralPath (Join-Path $script:Repo 'TenantKeep.Posture' 'Private' 'ConvertTo-PostureReportHtml.ps1')
        $html.Contains('<th>Points</th><th>Effort</th><th>User Impact</th>') | Should -BeTrue -Because 'the column shows implementationCost, the effort Microsoft puts on the action'
    }

    It 'keeps each allowed phrase only while some text uses it' {
        $all = @($script:CatalogText) + @($script:ReportText)
        foreach ($a in $script:Allowed) {
            $a.Why | Should -Not -BeNullOrEmpty
            @($all | Where-Object { $_.Text -match [regex]::Escape($a.Phrase) }).Count | Should -BeGreaterThan 0 -Because "'$($a.Phrase)' is allowed as $($a.Why), and nothing says it any more"
        }
        foreach ($n in $script:Names) {
            @($all | Where-Object { $_.Where -like "$($n.Where):*" -and $_.Text -ceq $n.Text }).Count | Should -BeGreaterThan 0 -Because "'$($n.Text)' in $($n.Where) is excused as $($n.Why), and is no longer there"
        }
    }
}

Describe 'The sign-in''s registration in a check''s words' {
    # A run can sign in through the organisation's own registration (New-PostureOwnApp.ps1), so a reason, narrative
    # or remediation that says a permission is approved on the shipped app is wrong for that run. The words name the
    # sign-in's app registration instead. Run Health's advice and the consent warnings do name the shipped app, but
    # only on the branch where the run signed in through it, so they are not held to this. Nor is catalog.json's
    # change history: each entry says what the shipped app held on its date.
    It 'names no TenantKeep app in a fact provider''s reasons or in the catalog' {
        $texts = @(@($script:CatalogText | Where-Object { $_.Where -notlike 'catalog.json.changes*' }) + @($script:ReportText | Where-Object { $_.Where -like 'Get-Posture*Fact.ps1:*' }))
        @($texts | Where-Object { $_.Text -match '(?i)\bTenantKeep(''s)?\s+(sign-in\s+)?app\b' } | ForEach-Object { "$($_.Where): $($_.Text)" }) | Should -BeNullOrEmpty
    }

    It 'reads the fact providers'' strings' {
        @($script:ReportText | Where-Object { $_.Where -like 'Get-PostureEndpointFact.ps1:*' -and $_.Text -match 'SecurityAlert\.Read\.All' }).Count | Should -BeGreaterThan 0
    }
}
