# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A report is handed to a customer, and a path under the operator's home folder names the operator's account. The
# page and the Markdown write the home folder as ~, which the module's cmdlets read back as the home folder, so a
# command copied from the report still runs. Only the home folder itself: a folder whose name starts with the same
# letters is not under it.
BeforeAll {
    Set-StrictMode -Version Latest
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-home-$([guid]::NewGuid().ToString('n'))"
    # A made-up home folder for the run, and beside it a folder whose name starts with the same letters.
    $script:FakeHome = Join-Path $script:Root 'operator'
    $script:Sibling = Join-Path $script:Root 'operator2'
    Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $script:FakeHome }
    $script:Ev = Initialize-CollectionFixture -Root (Join-Path $script:FakeHome 'tenantkeep' 'evidence' 'run-01')
    @{ tenantId = 'tenant-guid'; account = 'reader@contoso.example'; collectors = @('Entra'); timestampUtc = '2026-10-14T01:00:00Z' } | ConvertTo-Json | Set-Content (Join-Path $script:Ev 'collection.json')
    New-Item -ItemType Directory -Path $script:Sibling -Force | Out-Null
    $script:ProfilePath = Join-Path $script:Sibling 'profile.json'
    $null = New-PostureProfile -Path $script:ProfilePath -NonInteractive -Licenses P1 -Platforms windows
    # A step that failed with a path under the home folder and one beside it in its message: Run Health then gives a
    # command, and a block for support.
    $sep = [System.IO.Path]::DirectorySeparatorChar
    $script:Mine = Join-Path $script:FakeHome 'tenantkeep' 'x.json'
    $script:Beside = Join-Path $script:Sibling 'x.json'
    InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Ev; Message = "Could not read $($script:Mine); $($script:Beside) was left as it was" } {
        $null = Invoke-PostureStep -Label 'Directory settings' -Folder $Ev -Script { throw $Message } 3>$null
    }
    # A second run, whose failed steps name the home folder in forms where it starts no path the report would
    # recognise. Its page's own message line keeps the report's rule, so it has a run of its own. Three steps, as a
    # recorded message is cut at 600 characters and a temporary folder's path is long.
    $script:Ev2 = Initialize-CollectionFixture -Root (Join-Path $script:FakeHome 'tenantkeep' 'evidence' 'run-02')
    Copy-Item -LiteralPath (Join-Path $script:Ev 'collection.json') -Destination $script:Ev2
    $h = $script:FakeHome
    $forms = @(
        "Could not load file or assembly file://$h/.local/share/x.dll; the folder $h was not found; access to $h, or to ($h): denied."
        "PS $h> Start-PostureRun; $($h): denied; cd $h; ls."
        "HOME=$h PATH=/usr/bin; /Volumes/Backup$h/tenantkeep; it ends at $h."
    )
    InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Ev2; Forms = $forms } {
        $n = 0
        foreach ($m in $Forms) { $n++; $null = Invoke-PostureStep -Label "Group settings $n" -Folder $Ev -Script { throw $m } 3>$null }
    }
    $r = New-PostureReport -Evidence $script:Ev -ProfilePath $script:ProfilePath -OutputPath (Join-Path $script:Root 'out') -PassThru
    $r2 = New-PostureReport -Evidence $script:Ev2 -Format Html -OutputPath (Join-Path $script:Root 'out2') -PassThru
    $script:Report = $r.Report
    $script:Html = Get-Content -Raw -LiteralPath (@($r.Files) -like '*report.html')[0]
    $script:FormsHtml = Get-Content -Raw -LiteralPath (@($r2.Files) -like '*report.html')[0]
    $script:Md = Get-Content -Raw -LiteralPath (@($r.Files) -like '*report.md')[0]
    $script:Shown = Join-Path '~' 'tenantkeep' 'evidence' 'run-01'
    # The home folder as a path starts with it, and as the page's JSON writes it on Windows (each backslash doubled).
    $script:Leaks = @("$($script:FakeHome)$sep", "$($script:FakeHome)$sep".Replace('\', '\\')) | Select-Object -Unique
}

AfterAll {
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'Paths in the report' {
    It 'shows the evidence folder under the home folder as ~ in the page, and the home folder nowhere' {
        $script:Html | Should -Match ([regex]::Escape("<tr><th>Evidence Folder</th><td>$($script:Shown)</td></tr>"))
        foreach ($leak in $script:Leaks) { $script:Html | Should -Not -Match ([regex]::Escape($leak)) }
    }

    It 'shows it as ~ in the Markdown, written \~ there in text, and the home folder nowhere' {
        $script:Md | Should -Match ([regex]::Escape("| Evidence folder | \$($script:Shown) |"))
        foreach ($leak in $script:Leaks) { $script:Md | Should -Not -Match ([regex]::Escape($leak)) }
    }

    It 'writes the command that collects a failed step again in the Markdown as code, with ~ in it as it runs' {
        $script:Md | Should -Match ([regex]::Escape("collect only what failed: ``Resume-PostureRun -Path '$($script:Shown)'``"))
    }

    It 'takes the home folder out of every block for support, wherever it is, as the diagnostics zip does' {
        # A block is made to be copied and sent, so it takes out too much rather than too little: the folder beside
        # the home folder loses its first letters too. The page's own rows and commands keep the report's rule.
        $blocks = @{}
        foreach ($page in @{ name = 'the first run'; html = $script:Html; ids = @('support-all', 'support-1') }, @{ name = 'the second run'; html = $script:FormsHtml; ids = @('support-all', 'support-1', 'support-2', 'support-3') }) {
            $found = @([regex]::Matches($page.html, '(?s)<pre class="support-text" id="([^"]+)"[^>]*>(.*?)</pre>'))
            @($found | ForEach-Object { $_.Groups[1].Value }) | Should -Be $page.ids -Because "a block for each failed step in $($page.name), and one with them all"
            foreach ($b in $found) { $b.Groups[2].Value | Should -Not -Match ([regex]::Escape($script:FakeHome)) -Because "$($b.Groups[1].Value) in $($page.name) is copied for support" }
            $blocks[$page.name] = $found[0].Groups[2].Value
        }
        # The folders between the home folder and the run are written by what they are, as in the diagnostics zip and
        # the copy made to share (M138b): ~/tenantkeep here.
        $sep = [System.IO.Path]::DirectorySeparatorChar
        $blocks['the first run'] | Should -Match ([regex]::Escape("Could not read &lt;a folder of this machine&gt;$($sep)x.json; ~2$($sep)x.json was left as it was"))
        foreach ($shown in 'Could not load file or assembly file://~/.local/share/x.dll; the folder ~ was not found; access to ~, or to (~): denied.', 'PS ~&gt; Start-PostureRun; ~: denied; cd ~; ls.', "HOME=~ PATH=/usr/bin; /Volumes/Backup&lt;a folder of this machine&gt;; it ends at ~.") {
            $blocks['the second run'] | Should -Match ([regex]::Escape("Message: $shown"))
        }
    }

    It 'shows a path outside the home folder as it is, here a folder whose name starts with the same letters' {
        $script:Html | Should -Match ([regex]::Escape("<tr><th>Profile</th><td>$($script:ProfilePath)</td></tr>"))
        $script:Md | Should -Match ([regex]::Escape("| Profile | $($script:ProfilePath) |"))
    }
}

Describe 'The home folder in every file a report is handed on as' {
    # The same report made by an operator whose home folder is <Name>: the page, the Markdown, findings.json and the
    # redacted copies of all three. A quote in the folder is doubled inside a command's quotes, and that spelling
    # names the operator's account as well as the folder's own does. In the run: checks with no answer, whose reasons
    # name the command that collects again, and a step whose own message names it as {run}.
    BeforeDiscovery {
        $script:Homes = @(
            @{ Name = 'operator-a' }
            @{ Name = "o'brien" }
            @{ Name = "o$([char]0x2019)brien" }
        )
    }
    Context 'a home folder named <Name>' -ForEach $script:Homes {
        BeforeAll {
            $script:OwnHome = Join-Path $script:Root 'homes' $Name
            Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $script:OwnHome }
            $run = Join-Path $script:OwnHome 'tenantkeep' 'evidence' 'run-03'
            foreach ($p in 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $p) -Force | Out-Null }
            $ev = Initialize-CollectionFixture -Root (Join-Path $run 'evidence')
            # As the collectors record it: the failure lines as errors.txt has them, in collection.json too.
            InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } {
                $script:PostureCurrentCollector = 'PowerBI'
                try { $null = Invoke-PostureStep -Label 'Power BI tenant settings' -Folder $Ev -Script { throw "Power BI refused the account. Sign in there once, and run $(Get-PostureResumeCommand -Collector PowerBI). Power BI answered 401 to GET v1/admin/tenantsettings: UserNotLicensed: User is not licensed" } 3>$null }
                finally { $script:PostureCurrentCollector = $null }
            }
            @{ tenantId = 'tenant-guid'; account = 'reader@contoso.example'; collectors = @('Entra'); timestampUtc = '2026-10-14T01:00:00Z'; errors = @(Get-Content -LiteralPath (Join-Path $run 'errors' 'errors.txt')) } | ConvertTo-Json | Set-Content (Join-Path $ev 'collection.json')
            $out = Join-Path $script:Root "out-home-$([guid]::NewGuid().ToString('n'))"
            $null = New-PostureReport -Evidence $ev -Redact -OutputPath $out
            $script:Out = @{}
            foreach ($f in 'report.html', 'report.md', 'ai-brief.md', 'findings.json') { $script:Out[$f] = Get-Content -Raw -LiteralPath (Join-Path $out $f); $script:Out["share/$f"] = Get-Content -Raw -LiteralPath (Join-Path $out 'share' $f) }
            # Every way the folder is written: as it is, in a command's quotes, and each of them in HTML and in JSON.
            $quoted = [regex]::Replace($script:OwnHome, "['$([char]0x2019)]", '$0$0')
            $script:Spelled = @(foreach ($s in $script:OwnHome, $quoted) {
                    $s; [System.Net.WebUtility]::HtmlEncode($s)
                    foreach ($how in 'Default', 'EscapeHtml') { (ConvertTo-Json -InputObject $s -Compress -EscapeHandling $how).Trim('"') }
                }) | Select-Object -Unique
        }

        It 'is ~ in <File>, with the command that collects again in it' -ForEach @(
            @{ File = 'report.html' }, @{ File = 'report.md' }, @{ File = 'ai-brief.md' }, @{ File = 'findings.json' }
            @{ File = 'share/report.html' }, @{ File = 'share/report.md' }, @{ File = 'share/ai-brief.md' }, @{ File = 'share/findings.json' }
        ) {
            foreach ($s in $script:Spelled) { $script:Out[$File].Contains($s) | Should -BeFalse -Because "$s in $File names the operator's account" }
            # The copy made to share names no folder of this machine: the command says <run folder> there (M135).
            if ($File -like 'share/*') { ($script:Out[$File] -match 'Resume-PostureRun -Path (<|&lt;|\\u003c)run folder(>|&gt;|\\u003e)') | Should -BeTrue -Because 'the command is there, with <run folder> for the folder' }
            else { ($script:Out[$File] -match 'Resume-PostureRun -Path (''|&#39;|\\u0027)\\?~[/\\]') | Should -BeTrue -Because 'the command is there, with the folder as ~' }
        }

        It 'is no {run} and no home folder in the block for support, the message or the collection errors' {
            foreach ($f in 'report.html', 'report.md') { ($script:Out[$f] -match 'Resume-PostureRun -Path (\{|&#123;|\\\{)run') | Should -BeFalse -Because "a reader of $f cannot run it" }
            $block = [regex]::Match($script:Out['report.html'], '(?s)<pre class="support-text" id="support-1"[^>]*>(.*?)</pre>').Groups[1].Value
            $block | Should -Match ([regex]::Escape('Resume-PostureRun -Path &lt;run folder&gt; -Collector PowerBI')) -Because 'the block is sent to support, where the path is of no use'
            $block | Should -Match 'Run: run-03 '
            $block | Should -Not -Match 'tenantkeep[\\/]evidence'
        }

        It 'leaves findings.json a document that reads as JSON, as it was but for the folder' {
            foreach ($f in 'findings.json', 'share/findings.json') {
                $doc = $script:Out[$f] | ConvertFrom-Json -AsHashtable -Depth 30
                @($doc['notEvaluated']).Count | Should -BeGreaterThan 0
                $command = $(if ($f -like 'share/*') { 'Resume-PostureRun -Path <run folder>' } else { "Resume-PostureRun -Path '$(Join-Path '~' 'tenantkeep' 'evidence' 'run-03')'" })
                @($doc['notEvaluated'] | Where-Object { [string]$_['reason'] -like "*$command*" }).Count | Should -BeGreaterThan 0 -Because "$f says $command"
            }
        }
    }
}

Describe 'A run collected under another home folder' {
    # The run is collected by another operator, under that operator's home folder, then copied here and reported on.
    # What it recorded may hold the folder it had: a run recorded with the command filled in, in collection.json, in
    # errors.jsonl and errors.txt, and in the journal of a step that wrote a file and then failed. The report names
    # the folder the run is in now, and neither the old folder nor the other home folder anywhere.
    BeforeAll {
        $script:OtherHome = Join-Path $script:Root 'elsewhere' "alice's"
        $script:NewHome = Join-Path $script:Root 'elsewhere' 'bob'
        $old = Join-Path $script:OtherHome 'tenantkeep' 'evidence' 'run-05'
        $script:Old = $old
        foreach ($p in 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $old $p) -Force | Out-Null }
        $ev = Initialize-CollectionFixture -Root (Join-Path $old 'evidence')
        $errors = Join-Path $old 'errors'
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev; Old = $old } {
            $script:PostureJournalFolder = $Ev
            try {
                $script:PostureCurrentCollector = 'PowerBI'
                $null = Invoke-PostureStep -Label 'Power BI tenant settings' -Folder $Ev -Script { throw "Power BI refused the account. Sign in there once, and run $(Get-PostureResumeCommand -Collector PowerBI). Power BI answered 401 to GET v1/admin/tenantsettings: UserNotLicensed: User is not licensed" } 3>$null
                # The sign-in ended inside this one: the message is thrown with the folder, as Restore-PostureSignIn does.
                $script:PostureCurrentCollector = 'Entra'
                $null = Invoke-PostureStep -Label 'Users' -Folder $Ev -Script {
                    $null = Write-PostureEvidence -Folder $Ev -Name '10-app-registrations' -InputObject @(@{ DisplayName = 'App'; AppId = 'a1' }) -AsArray -Quiet
                    throw "The sign-in ended at 14:02 UTC and could not be renewed: there is no one to ask in this run. $(Get-PostureResumeCommand -Folder $Ev) carries on after a new sign-in."
                } 3>$null
                # One that was cut inside the folder.
                $null = Invoke-PostureStep -Label 'Groups' -Folder $Ev -Script { throw "$('x' * 500) $(Get-PostureResumeCommand -Folder $Ev) carries on." } 3>$null
            }
            finally { $script:PostureJournalFolder = $null; $script:PostureCurrentCollector = $null }
            # Two failures stored with the folder, whatever stores {run} now, the second cut inside the folder.
            $command = Get-PostureResumeCommand -Folder $Old
            $cut = $command.Substring(0, $command.Length - 12) + '...'
            foreach ($m in @{ s = 'Steps not attempted'; m = "The sign-in ended at 14:02 UTC: there is no one to ask. 4 step(s) of Entra were not attempted. $command carries on after a new sign-in." }, @{ s = 'Devices'; m = "Cut short: $cut" }) {
                [ordered]@{ collector = 'Entra'; step = $m.s; cause = 'token'; roles = @(); scopes = @(); licence = ''; message = $m.m; timeUtc = '2026-10-14T01:00:00Z'; moduleVersion = 'x'; powershell = 'x'; os = 'x'; request = ''; where = @() } | ConvertTo-Json -Compress | Add-Content -LiteralPath (Join-Path $Old 'errors' 'errors.jsonl')
                Add-Content -LiteralPath (Join-Path $Old 'errors' 'errors.txt') -Value "$($m.s) :: $($m.m)"
            }
            # The journal as a run that stored the folder there left it.
            $journal = Join-Path $Old 'logs' 'journal.jsonl'
            $text = (Get-Content -Raw -LiteralPath $journal).Replace('Resume-PostureRun -Path {run}', (ConvertTo-Json -InputObject $command -Compress).Trim('"'))
            [System.IO.File]::WriteAllText($journal, $text)
        }
        # Every line collection.json copied from errors.txt, and a piece skipped for the same reason in the run's plan.
        @{ tenantId = 'tenant-guid'; account = 'reader@contoso.example'; collectors = @('Entra'); timestampUtc = '2026-10-14T01:00:00Z'; errors = @(Get-Content -LiteralPath (Join-Path $errors 'errors.txt')) } | ConvertTo-Json | Set-Content (Join-Path $ev 'collection.json')
        $skip = "Azure not read: the sign-in ended. $(InModuleScope TenantKeep.Posture -Parameters @{ F = $old } { param($F) Get-PostureResumeCommand -Folder $F }) carries on."
        @{ tenantId = 'tenant-guid'; planned = @('Entra'); skipped = @{ Azure = $skip } } | ConvertTo-Json | Set-Content (Join-Path $old 'logs' 'run.json')

        $script:New = Join-Path $script:NewHome 'copied' 'run-05'
        New-Item -ItemType Directory -Path (Split-Path $script:New -Parent) -Force | Out-Null
        Copy-Item -LiteralPath $old -Destination $script:New -Recurse
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $script:NewHome }
        $out = Join-Path $script:Root "out-moved-$([guid]::NewGuid().ToString('n'))"
        $null = New-PostureReport -Evidence (Join-Path $script:New 'evidence') -Redact -OutputPath $out
        $script:Out = @{}
        foreach ($f in 'report.html', 'report.md', 'ai-brief.md', 'findings.json') { $script:Out[$f] = Get-Content -Raw -LiteralPath (Join-Path $out $f); $script:Out["share/$f"] = Get-Content -Raw -LiteralPath (Join-Path $out 'share' $f) }
    }

    It 'names neither the other home folder nor the folder the run had in <File>' -ForEach @(
        @{ File = 'report.html' }, @{ File = 'report.md' }, @{ File = 'ai-brief.md' }, @{ File = 'findings.json' }
        @{ File = 'share/report.html' }, @{ File = 'share/report.md' }, @{ File = 'share/ai-brief.md' }, @{ File = 'share/findings.json' }
    ) {
        # alice, in any spelling of her folder, whole or cut short; and the old run folder's parent.
        [regex]::Match($script:Out[$File], '.{0,80}elsewhere[\\/]+alice.{0,80}').Value | Should -BeNullOrEmpty
        [regex]::Match($script:Out[$File], '.{0,80}tenantkeep[\\/]+evidence[\\/]+run-05.{0,40}').Value | Should -BeNullOrEmpty
        ($script:Out[$File] -match 'Resume-PostureRun -Path (\{|&#123;|\\\{)run') | Should -BeFalse -Because 'no command is left unfilled'
        # The private copy names the folder the run is in; the copy made to share names none of this machine's (M135).
        if ($File -like 'share/*') { ($script:Out[$File] -match 'Resume-PostureRun -Path (<|&lt;|\\u003c)run folder(>|&gt;|\\u003e)') | Should -BeTrue -Because 'the command says <run folder>' }
        else { ($script:Out[$File] -match "copied[\\/]+run-05") | Should -BeTrue -Because 'the command names the folder the run is in' }
    }

    It 'points the collection errors, a reason on part of the data and the skipped piece at the folder the run is in' {
        $now = "Resume-PostureRun -Path &#39;$(Join-Path '~' 'copied' 'run-05')&#39;"
        ($script:Out['report.html'] -match ('(?s)<h3>Collection Errors</h3><ul>.*?Users ::[^<]*' + [regex]::Escape($now))) | Should -BeTrue
        ($script:Out['report.html'] -match ('Skipped when the run started: Azure not read[^<]*' + [regex]::Escape($now))) | Should -BeTrue
        $doc = $script:Out['findings.json'] | ConvertFrom-Json -AsHashtable -Depth 30
        @($doc['notEvaluated'] | Where-Object { [string]$_['reason'] -like "*10-app-registrations*could not be renewed*Resume-PostureRun -Path '$(Join-Path '~' 'copied' 'run-05')'*" }).Count | Should -BeGreaterThan 0
    }

    It 'counts each failure once, where errors.txt and errors.jsonl spell its command differently' {
        $n = InModuleScope TenantKeep.Posture -Parameters @{ F = $script:New } { param($F) @(Read-PostureRunFailure -Folder $F).Count }
        $n | Should -Be 5
    }
}

Describe 'A failed step''s message cut at 600 characters' {
    # The recorded message is cut at 600 characters. A cut inside the home folder, or just after it, leaves a path
    # the report cannot write as ~ (it starts no path that goes on from the home folder), and what is left of the
    # folder names the operator's account.
    It 'is never cut inside the home folder or between it and its separator (<Where>)' -ForEach @(
        @{ Where = 'the 600th character inside the folder'; Into = 3 }
        @{ Where = 'the folder ending at the 600th character'; Into = 0 }
    ) {
        $ev = Initialize-CollectionFixture -Root (Join-Path $script:FakeHome 'tenantkeep' 'evidence' "run-cut-$Into")
        Copy-Item -LiteralPath (Join-Path $script:Ev 'collection.json') -Destination $ev
        $h = $script:FakeHome
        $sep = [System.IO.Path]::DirectorySeparatorChar
        # The folder ends $Into characters after the 600th.
        $message = ('x' * (600 - $h.Length + $Into)) + "$h$($sep)tenantkeep$($sep)x.json could not be read. " + ('y' * 80)
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev; Message = $message } {
            $null = Invoke-PostureStep -Label 'Long message' -Folder $Ev -Script { throw $Message } 3>$null
        }
        $errors = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } { Join-Path (Get-PostureRunLayout -Folder $Ev).errors 'errors.txt' }
        $recorded = @(Get-Content -LiteralPath $errors | Where-Object { $_ -like 'Long message :: *' })
        $recorded.Count | Should -Be 1
        $recorded[0] | Should -BeLike 'Long message :: xxx*...' -Because 'the message is still cut, and says so'
        $recorded[0].Length | Should -BeLessOrEqual ('Long message :: '.Length + 603)
        # What is left of the folder: all of it but its last four characters is enough to name the account.
        $part = [regex]::Escape($h.Substring(0, $h.Length - 4))
        $recorded[0] | Should -Not -Match $part
        $page = Get-Content -Raw -LiteralPath (@((New-PostureReport -Evidence $ev -Format Html -OutputPath (Join-Path $script:Root "out-cut-$Into") -PassThru).Files) -like '*report.html')[0]
        $page | Should -Not -Match $part -Because 'the page and its blocks for support show the message'
    }

    It 'finds a Windows home folder however the message spells it (<Spelled>)' -ForEach @(
        @{ Spelled = 'C:\Users\Fern' }
        @{ Spelled = 'C:\\Users\\Fern' }
        @{ Spelled = 'c:/users/fern' }
    ) {
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { 'C:\Users\Fern' }
        $ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'windows-cut' ([guid]::NewGuid().ToString('n')))
        Copy-Item -LiteralPath (Join-Path $script:Ev 'collection.json') -Destination $ev
        # The 600th character falls on the second-to-last letter of the folder.
        $message = ('x' * (600 - $Spelled.Length + 2)) + $Spelled + '\tenantkeep\x.json could not be read. ' + ('y' * 80)
        InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev; Message = $message } {
            $null = Invoke-PostureStep -Label 'Long message' -Folder $Ev -Script { throw $Message } 3>$null
        }
        $errors = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } { Join-Path (Get-PostureRunLayout -Folder $Ev).errors 'errors.txt' }
        $recorded = @(Get-Content -LiteralPath $errors | Where-Object { $_ -like 'Long message :: *' })
        $recorded.Count | Should -Be 1
        $recorded[0] | Should -BeLike 'Long message :: xxx*...'
        $recorded[0] | Should -Not -Match '(?i)C:(?:\\\\|\\|/)Users(?:\\\\|\\|/)F'
    }
}

Describe 'ConvertTo-PostureTildePath' {
    It 'writes <Text> as <Shown> under <Folder>' -ForEach @(
        @{ Folder = '/Users/alex'; Text = '/Users/alex/tenantkeep/evidence/run'; Shown = '~/tenantkeep/evidence/run' }
        @{ Folder = '/Users/alex/'; Text = "Resume-PostureRun -Path '/Users/alex/tenantkeep/run'"; Shown = "Resume-PostureRun -Path '~/tenantkeep/run'" }
        @{ Folder = '/Users/alex'; Text = 'looked for /Users/alex/a.lic, /Users/alex/tenantkeep/tenantkeep.lic'; Shown = 'looked for ~/a.lic, ~/tenantkeep/tenantkeep.lic' }
        @{ Folder = '/Users/alex'; Text = '<td>/Users/alex</td>'; Shown = '<td>~</td>' }
        @{ Folder = '/Users/alex'; Text = '"-Path \u0027/Users/alex/run\u0027"'; Shown = '"-Path \u0027~/run\u0027"' }
        @{ Folder = 'C:\Users\Alex'; Text = 'C:\Users\Alex\tenantkeep\run'; Shown = '~\tenantkeep\run' }
        @{ Folder = 'C:\Users\Alex'; Text = 'c:\users\alex\tenantkeep\run'; Shown = '~\tenantkeep\run' }
        @{ Folder = 'C:\Users\Alex'; Text = 'C:/Users/Alex/tenantkeep/run'; Shown = '~/tenantkeep/run' }
        @{ Folder = 'C:\Users\Alex'; Text = '{"evidence":"C:\\Users\\Alex\\tenantkeep\\run"}'; Shown = '{"evidence":"~\\tenantkeep\\run"}' }
        @{ Folder = "C:\Users\O'Brien"; Text = 'C:\Users\O&#39;Brien\run, C:\\Users\\O\u0027Brien\\run'; Shown = '~\run, ~\\run' }
        @{ Folder = "C:\Users\O'Brien"; Text = "-Path 'C:\Users\O''Brien\run', -Path &#39;C:\Users\O&#39;&#39;Brien\run&#39;"; Shown = "-Path '~\run', -Path &#39;~\run&#39;" }
        @{ Folder = "C:\Users\O'Brien"; Text = '{"a":"C:\\Users\\O''Brien\\run","b":"-Path ''C:\\Users\\O''''Brien\\run''","c":"-Path \u0027C:\\Users\\O\u0027\u0027Brien\\run\u0027"}'; Shown = '{"a":"~\\run","b":"-Path ''~\\run''","c":"-Path \u0027~\\run\u0027"}' }
        @{ Folder = "/Users/o'"; Text = "/Users/o'/run -Path '/Users/o''/run'"; Shown = "~/run -Path '~/run'" }
        @{ Folder = "/Users/o$([char]0x2019)brien"; Text = "-Path '/Users/o$([char]0x2019)$([char]0x2019)brien/run'"; Shown = "-Path '~/run'" }
        @{ Folder = '/Users/alex'; Text = '{"m":"Run this:\n/Users/alex/tenantkeep/x"}'; Shown = '{"m":"Run this:\n~/tenantkeep/x"}' }
        @{ Folder = '/Users/alex'; Text = '{"m":"a\t/Users/alex/tenantkeep/x"}'; Shown = '{"m":"a\t~/tenantkeep/x"}' }
        @{ Folder = 'C:\Users\Alex'; Text = '{"m":"line\nC:\\Users\\Alex\\x"}'; Shown = '{"m":"line\n~\\x"}' }
        @{ Folder = '/Users/alex'; Text = "-Path '/Users/alex' and ``/Users/alex`` and <code>-Path &#39;/Users/alex&#39;</code> and `"\u0027/Users/alex\u0027`""; Shown = "-Path '~' and ``~`` and <code>-Path &#39;~&#39;</code> and `"\u0027~\u0027`"" }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ F = $Folder; T = $Text } { ConvertTo-PostureTildePath -Text $T -HomeFolder $F } | Should -Be $Shown
    }

    It 'leaves <Why> as it is' -ForEach @(
        @{ Why = 'folders whose names start with the same letters'; Folder = '/Users/alex'; Text = '/Users/alex2/run /Users/alex.old/run /Users/alex-backup/run' }
        @{ Why = 'folders whose names go on with an ampersand, a quote or a backtick'; Folder = '/Users/alex'; Text = "/Users/alex&co/run /Users/alex's/run /Users/alex``x/run" }
        @{ Why = 'the same folders encoded for the page and its JSON'; Folder = '/Users/alex'; Text = '/Users/alex&amp;co/run /Users/alex&#39;s/run /Users/alex\u0027s/run /Users/alex\u0026co/run' }
        @{ Why = 'another Windows account whose name starts with the same word'; Folder = 'C:\Users\Alex'; Text = 'C:\Users\Alex Smith\run' }
        @{ Why = 'a path with the home folder further in'; Folder = '/Users/alex'; Text = '/Volumes/Backup/Users/alex/run' }
        @{ Why = 'the same folders on another drive'; Folder = 'C:\Users\Alex'; Text = 'D:\Users\Alex\run' }
        @{ Why = 'another case on macOS and Linux'; Folder = '/Users/alex'; Text = '/Users/Alex/run' }
        @{ Why = 'a path outside the home folder'; Folder = '/Users/alex'; Text = '/srv/tenantkeep/evidence/run' }
        @{ Why = 'everything, when the home folder is a root'; Folder = '/'; Text = '/Users/alex/run' }
        @{ Why = 'everything, when the home folder is a drive'; Folder = 'C:\'; Text = 'C:\Users\Alex\run' }
        @{ Why = 'everything, when there is no home folder'; Folder = ''; Text = '/Users/alex/run' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ F = $Folder; T = $Text } { ConvertTo-PostureTildePath -Text $T -HomeFolder $F } | Should -Be $Text
    }

    It 'writes \~ where the Markdown report asks, and leaves a tilde that was already there' {
        InModuleScope TenantKeep.Posture { ConvertTo-PostureTildePath -Text "-Run '/Users/alex/run' -Client '/Users/alex/clients/a' https://example.com/~/x" -HomeFolder '/Users/alex' -Replacement '\~' } |
            Should -Be "-Run '\~/run' -Client '\~/clients/a' https://example.com/~/x"
    }

    It 'takes the home root when no folder is given' {
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { '/Users/made-up' }
        InModuleScope TenantKeep.Posture { ConvertTo-PostureTildePath -Text '/Users/made-up/tenantkeep' } | Should -Be '~/tenantkeep'
        Should -Invoke -ModuleName TenantKeep.Posture Get-PostureHomeRoot -Scope It
    }
}
