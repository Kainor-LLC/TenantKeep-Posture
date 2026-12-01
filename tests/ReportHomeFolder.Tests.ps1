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
        $blocks['the first run'] | Should -Match ([regex]::Escape("Could not read $(Join-Path '~' 'tenantkeep' 'x.json'); $('~2' + [System.IO.Path]::DirectorySeparatorChar + 'x.json') was left as it was"))
        foreach ($shown in 'Could not load file or assembly file://~/.local/share/x.dll; the folder ~ was not found; access to ~, or to (~): denied.', 'PS ~&gt; Start-PostureRun; ~: denied; cd ~; ls.', 'HOME=~ PATH=/usr/bin; /Volumes/Backup~/tenantkeep; it ends at ~.') {
            $blocks['the second run'] | Should -Match ([regex]::Escape("Message: $shown"))
        }
    }

    It 'shows a path outside the home folder as it is, here a folder whose name starts with the same letters' {
        $script:Html | Should -Match ([regex]::Escape("<tr><th>Profile</th><td>$($script:ProfilePath)</td></tr>"))
        $script:Md | Should -Match ([regex]::Escape("| Profile | $($script:ProfilePath) |"))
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
        @{ Folder = '/Users/connor'; Text = '/Users/connor/tenantkeep/evidence/run'; Shown = '~/tenantkeep/evidence/run' }
        @{ Folder = '/Users/connor/'; Text = "Resume-PostureRun -Path '/Users/connor/tenantkeep/run'"; Shown = "Resume-PostureRun -Path '~/tenantkeep/run'" }
        @{ Folder = '/Users/connor'; Text = 'looked for /Users/connor/a.lic, /Users/connor/tenantkeep/tenantkeep.lic'; Shown = 'looked for ~/a.lic, ~/tenantkeep/tenantkeep.lic' }
        @{ Folder = '/Users/connor'; Text = '<td>/Users/connor</td>'; Shown = '<td>~</td>' }
        @{ Folder = '/Users/connor'; Text = '"-Path \u0027/Users/connor/run\u0027"'; Shown = '"-Path \u0027~/run\u0027"' }
        @{ Folder = 'C:\Users\Connor'; Text = 'C:\Users\Connor\tenantkeep\run'; Shown = '~\tenantkeep\run' }
        @{ Folder = 'C:\Users\Connor'; Text = 'c:\users\connor\tenantkeep\run'; Shown = '~\tenantkeep\run' }
        @{ Folder = 'C:\Users\Connor'; Text = 'C:/Users/Connor/tenantkeep/run'; Shown = '~/tenantkeep/run' }
        @{ Folder = 'C:\Users\Connor'; Text = '{"evidence":"C:\\Users\\Connor\\tenantkeep\\run"}'; Shown = '{"evidence":"~\\tenantkeep\\run"}' }
        @{ Folder = "C:\Users\O'Brien"; Text = 'C:\Users\O&#39;Brien\run, C:\\Users\\O\u0027Brien\\run'; Shown = '~\run, ~\\run' }
        @{ Folder = '/Users/connor'; Text = '{"m":"Run this:\n/Users/connor/tenantkeep/x"}'; Shown = '{"m":"Run this:\n~/tenantkeep/x"}' }
        @{ Folder = '/Users/connor'; Text = '{"m":"a\t/Users/connor/tenantkeep/x"}'; Shown = '{"m":"a\t~/tenantkeep/x"}' }
        @{ Folder = 'C:\Users\Connor'; Text = '{"m":"line\nC:\\Users\\Connor\\x"}'; Shown = '{"m":"line\n~\\x"}' }
        @{ Folder = '/Users/connor'; Text = "-Path '/Users/connor' and ``/Users/connor`` and <code>-Path &#39;/Users/connor&#39;</code> and `"\u0027/Users/connor\u0027`""; Shown = "-Path '~' and ``~`` and <code>-Path &#39;~&#39;</code> and `"\u0027~\u0027`"" }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ F = $Folder; T = $Text } { ConvertTo-PostureTildePath -Text $T -HomeFolder $F } | Should -Be $Shown
    }

    It 'leaves <Why> as it is' -ForEach @(
        @{ Why = 'folders whose names start with the same letters'; Folder = '/Users/connor'; Text = '/Users/connor2/run /Users/connor.old/run /Users/connor-backup/run' }
        @{ Why = 'folders whose names go on with an ampersand, a quote or a backtick'; Folder = '/Users/connor'; Text = "/Users/connor&co/run /Users/connor's/run /Users/connor``x/run" }
        @{ Why = 'the same folders encoded for the page and its JSON'; Folder = '/Users/connor'; Text = '/Users/connor&amp;co/run /Users/connor&#39;s/run /Users/connor\u0027s/run /Users/connor\u0026co/run' }
        @{ Why = 'another Windows account whose name starts with the same word'; Folder = 'C:\Users\Connor'; Text = 'C:\Users\Connor Smith\run' }
        @{ Why = 'a path with the home folder further in'; Folder = '/Users/connor'; Text = '/Volumes/Backup/Users/connor/run' }
        @{ Why = 'the same folders on another drive'; Folder = 'C:\Users\Connor'; Text = 'D:\Users\Connor\run' }
        @{ Why = 'another case on macOS and Linux'; Folder = '/Users/connor'; Text = '/Users/Connor/run' }
        @{ Why = 'a path outside the home folder'; Folder = '/Users/connor'; Text = '/srv/tenantkeep/evidence/run' }
        @{ Why = 'everything, when the home folder is a root'; Folder = '/'; Text = '/Users/connor/run' }
        @{ Why = 'everything, when the home folder is a drive'; Folder = 'C:\'; Text = 'C:\Users\Connor\run' }
        @{ Why = 'everything, when there is no home folder'; Folder = ''; Text = '/Users/connor/run' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ F = $Folder; T = $Text } { ConvertTo-PostureTildePath -Text $T -HomeFolder $F } | Should -Be $Text
    }

    It 'writes \~ where the Markdown report asks, and leaves a tilde that was already there' {
        InModuleScope TenantKeep.Posture { ConvertTo-PostureTildePath -Text "-Run '/Users/connor/run' -Client '/Users/connor/clients/a' https://example.com/~/x" -HomeFolder '/Users/connor' -Replacement '\~' } |
            Should -Be "-Run '\~/run' -Client '\~/clients/a' https://example.com/~/x"
    }

    It 'takes the home root when no folder is given' {
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { '/Users/made-up' }
        InModuleScope TenantKeep.Posture { ConvertTo-PostureTildePath -Text '/Users/made-up/tenantkeep' } | Should -Be '~/tenantkeep'
        Should -Invoke -ModuleName TenantKeep.Posture Get-PostureHomeRoot -Scope It
    }
}
