# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A copy made to share leaves the customer, and a run folder outside the home folder keeps its whole path: the folders
# above it name this machine and can name the account (/private/tmp/claude-502/-Users-<account>-Developer-...). In
# every file of the copy the run's folder is written <run folder> and the client's <the client folder>, so a command
# copied from it still says what to fill in, and an id-shaped folder name above the run is not hidden as an id in
# the middle of the command.
BeforeAll {
    Set-StrictMode -Version Latest
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-sharepath-$([guid]::NewGuid().ToString('n'))"
    # The account's name in a folder of a tool's own, outside the home folder, and an id-shaped folder below it.
    $script:Account = 'qzvowner'
    $script:Folder = '3f2b9c1e-7a4d-4e8b-9c2f-1d6e5a7b8c90'
    $script:Above = Join-Path $script:Root "-Users-$($script:Account)-Developer-tenantkeep" $script:Folder
    $script:RunRoot = Join-Path $script:Above 'run-07'
    $script:FakeHome = Join-Path $script:Root 'home' 'operator'
    New-Item -ItemType Directory -Path $script:FakeHome -Force | Out-Null
    Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $script:FakeHome }
    foreach ($p in 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $script:RunRoot $p) -Force | Out-Null }
    $ev = Initialize-CollectionFixture -Root (Join-Path $script:RunRoot 'evidence')
    InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } {
        $script:PostureCurrentCollector = 'PowerBI'
        try { $null = Invoke-PostureStep -Label 'Power BI tenant settings' -Folder $Ev -Script { throw "Power BI refused the account. Sign in there once, and run $(Get-PostureResumeCommand -Collector PowerBI). Power BI answered 401 to GET v1/admin/tenantsettings: UserNotLicensed: User is not licensed" } 3>$null }
        finally { $script:PostureCurrentCollector = $null }
        # M135 review R1-1: a message that names a file under the run, whose support block takes the id-shaped folder
        # above the run out first.
        $script:PostureCurrentCollector = 'Entra'
        try { $null = Invoke-PostureStep -Label 'Organization' -Folder $Ev -Script { throw "Could not read $(Join-Path (Split-Path $Ev -Parent) 'evidence' '01-organization.json')" } 3>$null }
        finally { $script:PostureCurrentCollector = $null }
    }
    # M135 review R2-1 and R2-2: a message cut at 600 characters inside the id-shaped folder, which the support block
    # follows with its Where: lines, and one that quotes the path as JSON writes it.
    InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev; Above = $script:Above; Folder = $script:Folder } {
        param($Ev, $Above, $Folder)
        $sep = [System.IO.Path]::DirectorySeparatorChar
        $pad = 600 - 1 - $Above.Length + $Folder.Length - 10
        $long = ('x' * $pad) + ' ' + $Above + $sep + 'run-07' + $sep + 'evidence' + $sep + 'x.json was not read'
        $json = '{"path":"' + ((ConvertTo-Json -InputObject (Join-Path (Split-Path $Ev -Parent) 'evidence' 'x.json') -Compress).Trim('"')).Replace('/', '\/') + '"}'
        $script:PostureCurrentCollector = 'Entra'
        try {
            $null = Invoke-PostureStep -Label 'Directory roles' -Folder $Ev -Script { throw $long } 3>$null
            $null = Invoke-PostureStep -Label 'Group settings' -Folder $Ev -Script { throw "Graph answered 400: $json" } 3>$null
        }
        finally { $script:PostureCurrentCollector = $null }
    }
    @{ tenantId = 'tenant-guid'; account = 'reader@contoso.example'; collectors = @('Entra'); timestampUtc = '2026-10-14T01:00:00Z'; errors = @(Get-Content -LiteralPath (Join-Path $script:RunRoot 'errors' 'errors.txt')) } | ConvertTo-Json | Set-Content (Join-Path $ev 'collection.json')
    # A client folder outside the home folder too, beside the run, with the profile in it.
    $script:Client = Join-Path $script:Above 'clients' 'zqkclient'
    New-Item -ItemType Directory -Path $script:Client -Force | Out-Null
    $null = New-PostureProfile -Path (Join-Path $script:Client 'profile.json') -NonInteractive -Licenses P1 -Platforms windows
    $script:Out = Join-Path $script:Root 'out'
    $null = New-PostureReport -Evidence $ev -Client $script:Client -Redact -OutputPath $script:Out
    $script:Files = 'report.html', 'report.md', 'ai-brief.md', 'findings.json'
    $script:Text = @{}
    foreach ($f in $script:Files) { $script:Text[$f] = [System.IO.File]::ReadAllText((Join-Path $script:Out $f)); $script:Text["share/$f"] = [System.IO.File]::ReadAllText((Join-Path $script:Out 'share' $f)) }
}

AfterAll {
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'The run''s folder outside the home folder, in a copy made to share' {
    It 'is named whole in the private report, which stays on this machine' {
        $script:Text['report.md'] | Should -Match ([regex]::Escape($script:Account)) -Because 'the private report shows the path as it is, and the test needs it there'
    }

    It 'names neither the account nor any folder above the run in share/<_>' -ForEach 'report.html', 'report.md', 'ai-brief.md', 'findings.json' {
        $said = $script:Text["share/$_"]
        foreach ($part in $script:Account, $script:Folder, [System.IO.Path]::GetTempPath().TrimEnd('/', '\'), 'tkp-sharepath-') {
            [regex]::Match($said, ".{0,60}$([regex]::Escape($part)).{0,60}", 'IgnoreCase').Value | Should -BeNullOrEmpty -Because "$part is a folder of this machine's"
        }
    }

    It 'writes the command that collects again with the run folder''s placeholder, in share/<_>' -ForEach 'report.html', 'report.md', 'findings.json' {
        $said = $script:Text["share/$_"]
        $said | Should -Match 'Resume-PostureRun -Path (<|&lt;|\\u003c)run folder(>|&gt;|\\u003e) -Collector PowerBI' -Because 'the reader still sees which command to run and what to fill in'
    }

    It 'hides no part of the command as an id, in share/<_>' -ForEach 'report.html', 'report.md', 'ai-brief.md', 'findings.json' {
        [regex]::Match($script:Text["share/$_"], 'Resume-PostureRun -Path [^\r\n]{0,80}').Value | Should -Not -Match '(?<![\p{L}\p{N}-])id-\d{3}(?![\p{L}\p{N}-])'
    }

    It 'writes the run''s folder in the block for support by its placeholder, in share/report.html' {
        $blocks = @([regex]::Matches($script:Text['share/report.html'], '(?s)<pre class="support-text" id="[^"]+"[^>]*>(.*?)</pre>') | ForEach-Object { $_.Groups[1].Value })
        $blocks.Count | Should -BeGreaterThan 1
        ($blocks -join "`n") | Should -Match ([regex]::Escape("Message: Could not read &lt;run folder&gt;$([System.IO.Path]::DirectorySeparatorChar)evidence")) -Because 'the file the message names is under the run'
        foreach ($b in $blocks) { $b | Should -Not -Match '\{id\}|\{name\}|\{client\}' -Because 'no folder above the run is left standing in part' }
    }

    It 'writes the profile in the client folder by the client folder''s placeholder, in share/<_>' -ForEach 'report.html', 'report.md' {
        $said = $script:Text["share/$_"]
        $said | Should -Match '(<|&lt;)the client folder(>|&gt;)[\\/]profile\.json'
        $said | Should -Not -Match 'zqkclient'
    }
}

Describe 'A local path in the redactor' {
    It 'is written by its placeholder in <Where>, the folder above it left out' -ForEach @(
        @{ Where = 'a sentence'; Text = 'Read {root}/evidence/x.json again.'; Shown = 'Read <run folder>/evidence/x.json again.' }
        @{ Where = 'a command of the completion table'; Text = "Import-PostureEvidence -Path '{root}'"; Shown = 'Import-PostureEvidence -Path <run folder>' }
        @{ Where = 'a command that collects again, cut short'; Text = "Resume-PostureRun -Path '{root}/evi..."; Shown = 'Resume-PostureRun -Path <run folder>' }
        @{ Where = 'the client folder'; Text = '{client}/imports'; Shown = '<the client folder>/imports' }
        @{ Where = 'the end of a sentence'; Text = 'It is {root}.'; Shown = 'It is <run folder>.' }
        @{ Where = 'a file address, as .NET writes it'; Text = 'Could not load file or assembly file://{root}/evidence/x.dll.'; Shown = 'Could not load file or assembly file://<run folder>/evidence/x.dll.' }
        @{ Where = 'the folder above it'; Text = 'The folder {parent} is full.'; Shown = 'The folder <a folder of this machine> is full.' }
        @{ Where = 'a folder beside it'; Text = 'Read {parent}/other/y.json.'; Shown = 'Read <a folder of this machine>/other/y.json.' }
        @{ Where = 'the folder two above it'; Text = 'The folder /work/-Users-qzvowner-x is full.'; Shown = 'The folder <a folder of this machine> is full.' }
        @{ Where = 'a message cut short inside the folder above it'; Text = 'Could not read /work/-Users-qzvowner-x/3f2b9c...'; Shown = 'Could not read <a folder of this machine>' }
        @{ Where = 'a message cut short inside the account''s folder'; Text = 'Could not read /work/-Users-qzv...'; Shown = 'Could not read <a folder of this machine>' }
    ) {
        $root = '/work/-Users-qzvowner-x/3f2b9c1e-7a4d-4e8b-9c2f-1d6e5a7b8c90/run-08'
        $made = InModuleScope TenantKeep.Posture -Parameters @{ Said = $Text.Replace('{root}', $root).Replace('{parent}', (Split-Path $root -Parent).Replace('\', '/')).Replace('{client}', '/work/qzvowner/clients/zqk'); Root = $root } {
            param($Said, $Root)
            ConvertTo-PostureRedactedReport -ClientFolder '/work/qzvowner/clients/zqk' -Report ([ordered]@{
                    charts = $null; results = @(); catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null
                    appendix = @{ evidence = $Root }
                    runHealth = @{ said = $Said }
                    story = @{ said = $Said }
                })
        }
        $made.report['runHealth']['said'] | Should -BeExactly $Shown
        $made.report['story']['said'] | Should -BeExactly $Shown -Because 'a part the walk leaves as it is is searched for the folders too'
        $made.report['appendix']['evidence'] | Should -BeExactly '<run folder>'
    }

    It 'leaves a folder whose name starts with the run folder''s as it is' {
        $made = InModuleScope TenantKeep.Posture {
            ConvertTo-PostureRedactedReport -Report ([ordered]@{ charts = $null; results = @(); catalogText = @{}; admins = @(); appendix = @{ evidence = '/work/run-08' }; runHealth = @{ said = 'Not /work/run-080/x nor /work/run-08.old/x.' } })
        }
        $made.report['runHealth']['said'] | Should -BeExactly 'Not /work/run-080/x nor /work/run-08.old/x.'
    }
}

Describe 'Hide-PostureLocalFolder' {
    BeforeAll {
        $script:Hide = {
            param([string] $Text, [string] $Run, [string] $HomeFolder)
            InModuleScope TenantKeep.Posture -Parameters @{ T = $Text; R = $Run; H = $HomeFolder } { param($T, $R, $H) Hide-PostureLocalFolder -Text $T -Folder @{ $R = '<run folder>' } -Above $R -HomeFolder $H }
        }
        $script:WinRun = 'C:\Users\qzv\AppData\Local\Temp\3f2b9c1e-7a4d-4e8b-9c2f-1d6e5a7b8c90\run-08'
    }

    It 'finds a Windows run folder in <Why>' -ForEach @(
        @{ Why = 'its own spelling'; Text = 'Could not read C:\Users\qzv\AppData\Local\Temp\3f2b9c1e-7a4d-4e8b-9c2f-1d6e5a7b8c90\run-08\evidence\x.json'; Shown = 'Could not read <run folder>\evidence\x.json' }
        @{ Why = 'another case and forward slashes'; Text = 'Could not read c:/users/QZV/appdata/local/temp/3F2B9C1E-7A4D-4E8B-9C2F-1D6E5A7B8C90/run-08/evidence/x.json'; Shown = 'Could not read <run folder>/evidence/x.json' }
        @{ Why = 'a command''s quotes'; Text = "Import-PostureEvidence -Path 'C:\Users\qzv\AppData\Local\Temp\3f2b9c1e-7a4d-4e8b-9c2f-1d6e5a7b8c90\run-08'"; Shown = 'Import-PostureEvidence -Path <run folder>' }
        @{ Why = 'a folder above it'; Text = 'The folder C:\Users\qzv\AppData\Local\Temp is full.'; Shown = 'The folder <a folder of this machine> is full.' }
        @{ Why = 'a message cut short'; Text = 'Could not read C:\Users\qzv\AppData\Local\Te...'; Shown = 'Could not read <a folder of this machine>' }
        @{ Why = 'JSON, with each backslash doubled'; Text = 'Body {"path":"C:\\Users\\qzv\\AppData\\Local\\Temp\\3f2b9c1e-7a4d-4e8b-9c2f-1d6e5a7b8c90\\run-08\\evidence\\x.json"}'; Shown = 'Body {"path":"<run folder>\\evidence\\x.json"}' }
    ) {
        & $script:Hide $Text $script:WinRun 'C:\Users\qzv' | Should -BeExactly $Shown
    }

    It 'finds a folder JSON writes with \/, and a line cut short inside a folder above the run with more lines after it' {
        & $script:Hide '{"path":"\/work\/-Users-qzvowner-x\/3f2b9c1e-7a4d-4e8b-9c2f-1d6e5a7b8c90\/run-08\/evidence\/x.json"}' '/work/-Users-qzvowner-x/3f2b9c1e-7a4d-4e8b-9c2f-1d6e5a7b8c90/run-08' '/home/op' |
            Should -BeExactly '{"path":"<run folder>\/evidence\/x.json"}'
        & $script:Hide "read /work/tool/-Users-qzv...`nWhere:`n  at x" '/work/tool/-Users-qzvowner-x/g/run-08' '/home/op' | Should -BeExactly "read <a folder of this machine>`nWhere:`n  at x"
    }

    It 'leaves nothing of the account''s folder in a block for support whose message was cut short inside it' {
        $block = InModuleScope TenantKeep.Posture {
            Get-PostureSupportDetail -Failure @{ message = 'read /work/tool/-Users-qzv...'; step = 's'; where = @('at Get-Thing, <module>/x.ps1: line 1') } -RunName 'run-08' -RunFolder '/work/tool/-Users-qzvowner-x/g/run-08'
        }
        $block | Should -Match '(?m)^Message: read <a folder of this machine>$'
        $block | Should -Not -Match 'qzv'
    }

    It 'leaves the home folder and the folders above it to the ~ rule, and hides those between it and the run' {
        & $script:Hide 'In /home/op/x and /home/op/tenantkeep/y and /home/op/tenantkeep/evidence/run-09/z.' '/home/op/tenantkeep/evidence/run-09' '/home/op' |
            Should -BeExactly 'In /home/op/x and <a folder of this machine>/y and <run folder>/z.'
        & $script:Hide 'In C:\Users\qzv\x.' $script:WinRun 'C:\Users\qzv' | Should -BeExactly 'In C:\Users\qzv\x.'
    }

    It 'leaves a folder whose name starts with one of them, and one it does not know, as they are' {
        & $script:Hide 'Not /work/run-080/x, /work/run-08.old/x or /opt/tool/x.' '/work/a/run-08' '/home/op' | Should -BeExactly 'Not /work/run-080/x, /work/run-08.old/x or /opt/tool/x.'
    }
}
