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
    # M138b R1-2: the run plan names the client folder, and a step's message names a file in it.
    @{ client = $script:Client } | ConvertTo-Json | Set-Content (Join-Path $script:RunRoot 'logs' 'run.json')
    InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev; Client = $script:Client } {
        param($Ev, $Client)
        $script:PostureCurrentCollector = 'Entra'
        try { $null = Invoke-PostureStep -Label 'Client profile' -Folder $Ev -Script { throw "Could not read $(Join-Path $Client 'profile.json')" } 3>$null }
        finally { $script:PostureCurrentCollector = $null }
    }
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

    It 'names neither the account nor any folder above the run in the private report''s blocks for support, which are pasted to support too' {
        # M138b: the private report stays on this machine, but its Copy for Support blocks are made to be sent.
        $blocks = @([regex]::Matches($script:Text['report.html'], '(?s)<pre class="support-text" id="[^"]+"[^>]*>(.*?)</pre>') | ForEach-Object { $_.Groups[1].Value })
        $blocks.Count | Should -BeGreaterThan 1
        foreach ($b in $blocks) {
            foreach ($part in $script:Account, $script:Folder, [System.IO.Path]::GetTempPath().TrimEnd('/', '\'), 'tkp-sharepath-') {
                [regex]::Match($b, ".{0,60}$([regex]::Escape($part)).{0,60}", 'IgnoreCase').Value | Should -BeNullOrEmpty -Because "$part is a folder of this machine's"
            }
            $b | Should -Not -Match '\{id\}|\{name\}|\{client\}' -Because 'no folder above the run is left standing in part'
        }
        ($blocks -join "`n") | Should -Match ([regex]::Escape("Message: Could not read &lt;run folder&gt;$([System.IO.Path]::DirectorySeparatorChar)evidence")) -Because 'the block reads as the copy made to share does'
        # M138b R1-2: the client folder the run plan names, by its placeholder.
        ($blocks -join "`n") | Should -Match ([regex]::Escape("Message: Could not read &lt;the client folder&gt;$([System.IO.Path]::DirectorySeparatorChar)profile.json"))
        ($blocks -join "`n") | Should -Not -Match 'zqkclient'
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

    It 'writes a script outside the module in a block''s Where: lines by <Why>' -ForEach @(
        @{ Why = 'its file name, in a folder of its own'; Frame = 'at Get-Thing, /opt/qzvowner-tools/sub/Get-Thing.ps1: line 4'; Shown = 'at Get-Thing, Get-Thing.ps1: line 4' }
        @{ Why = 'its file name, with a space in its folder'; Frame = 'at <ScriptBlock>, /opt/qzv owner/My Scripts/Run It.psm1: line 9'; Shown = 'at <ScriptBlock>, Run It.psm1: line 9' }
        @{ Why = 'its file name, on Windows'; Frame = 'at Get-Thing, C:\Tools\qzvowner\Get-Thing.ps1: line 4'; Shown = 'at Get-Thing, Get-Thing.ps1: line 4' }
        @{ Why = 'its file name, on a share'; Frame = 'at Get-Thing, \\fileserver\qzvowner\Get-Thing.ps1: line 4'; Shown = 'at Get-Thing, Get-Thing.ps1: line 4' }
        @{ Why = 'the folder above the run it is in'; Frame = 'at Get-Thing, /work/tool/-Users-qzvowner-x/Get-Thing.ps1: line 4'; Shown = 'at Get-Thing, <a folder of this machine>/Get-Thing.ps1: line 4' }
        @{ Why = 'the folder above the run it is under, the folders between left out'; Frame = 'at Get-Thing, /work/tool/qzvowner-scripts/Get-Thing.ps1: line 4'; Shown = 'at Get-Thing, <a folder of this machine>/Get-Thing.ps1: line 4' }
        @{ Why = 'the run folder it is in'; Frame = 'at Get-Thing, /work/tool/-Users-qzvowner-x/g/run-08/Get-Thing.ps1: line 4'; Shown = 'at Get-Thing, <run folder>/Get-Thing.ps1: line 4' }
        @{ Why = 'the module''s placeholder, as it was'; Frame = 'at Get-Thing, <module>/Private/Get-Thing.ps1: line 4'; Shown = 'at Get-Thing, <module>/Private/Get-Thing.ps1: line 4' }
        @{ Why = '~, under the home folder'; Frame = 'at Get-Thing, /home/op/scripts/Get-Thing.ps1: line 4'; Shown = 'at Get-Thing, ~/scripts/Get-Thing.ps1: line 4' }
    ) {
        # M135 review R2-5: only the module's own folder was written <module>, so a script anywhere else kept its path.
        $block = InModuleScope TenantKeep.Posture -Parameters @{ Frame = $Frame } {
            param($Frame)
            Mock Get-PostureHomeRoot { '/home/op' }
            Get-PostureSupportDetail -Failure @{ message = 'm'; step = 's'; where = @($Frame) } -RunName 'run-08' -RunFolder '/work/tool/-Users-qzvowner-x/g/run-08'
        }
        $block | Should -Match "(?m)^  $([regex]::Escape($Shown))$"
    }

    It 'writes a script path a message names by its file name, as the Where: lines do' {
        InModuleScope TenantKeep.Posture {
            Mock Get-PostureHomeRoot { '/home/op' }
            ConvertTo-PostureSupportText -Text 'Could not load /opt/qzvowner/x/Get-Thing.psm1, ~/a/b.ps1 or https://example.test/x/Get-It.ps1.'
        } | Should -BeExactly 'Could not load Get-Thing.psm1, ~/a/b.ps1 or https://example.test/x/Get-It.ps1.'
    }

    It 'writes a script path a message names <Why>' -ForEach @(
        @{ Why = 'under a folder above the run by that folder and its file name, the folders between left out (M138b R1-3)'; Text = 'Could not load /work/tool/qzvowner-scripts/Get-Thing.ps1 today'; Shown = 'Could not load <a folder of this machine>/Get-Thing.ps1 today' }
        @{ Why = 'as a file address by its file name (M138b R1-4)'; Text = 'Could not load file:///opt/qzvowner/b.ps1 today'; Shown = 'Could not load b.ps1 today' }
        @{ Why = 'as a Windows file address by its file name (M138b R1-4)'; Text = 'Could not load file:///C:/qzvowner/b.psm1 today'; Shown = 'Could not load b.psm1 today' }
        @{ Why = 'as a web address as it is'; Text = 'See https://example.test/qzv/b.ps1 and http://example.test/c.ps1'; Shown = 'See https://example.test/qzv/b.ps1 and http://example.test/c.ps1' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ T = $Text } {
            param($T)
            Mock Get-PostureHomeRoot { '/home/op' }
            ConvertTo-PostureSupportText -Text $T -RunFolder '/work/tool/-Users-qzvowner-x/g/run-08'
        } | Should -BeExactly $Shown
    }

    It 'writes the client folder by its placeholder in a block for support, and the folders above it by what they are (M138b R1-2)' {
        $block = InModuleScope TenantKeep.Posture {
            Mock Get-PostureHomeRoot { '/home/op' }
            Get-PostureSupportDetail -Failure @{ message = 'Could not read /opt/qzvowner-data/clients/acme-co/profile.json or /opt/qzvowner-data/clients/x.json'; step = 's'; where = @() } -RunName 'run-08' -RunFolder '/work/tool/g/run-08' -ClientFolder '/opt/qzvowner-data/clients/acme-co'
        }
        $block | Should -Match '(?m)^Message: Could not read <the client folder>/profile\.json or <a folder of this machine>/x\.json$'
    }

    It 'takes a client folder that is <Why> as no folder, and still hides the run''s (M138b R2-1)' -ForEach @(
        @{ Why = 'a drive'; Client = 'K:\' }
        @{ Why = 'a drive without its backslash'; Client = 'D:' }
        @{ Why = 'the root'; Client = '/' }
        @{ Why = 'a bare name'; Client = 'acme-co' }
    ) {
        $block = InModuleScope TenantKeep.Posture -Parameters @{ Client = $Client } {
            param($Client)
            Mock Get-PostureHomeRoot { '/home/op' }
            Get-PostureSupportDetail -Failure @{ message = 'Could not read /work/tool/-Users-qzvowner-x/g/run-08/x.json; acme-co and . stay'; step = 's'; where = @() } -RunName 'run-08' -RunFolder '/work/tool/-Users-qzvowner-x/g/run-08' -ClientFolder $Client
        }
        $block | Should -Match '(?m)^Message: Could not read <run folder>/x\.json; acme-co and \. stay$' -Because 'a name with no separator in it is a word of the text, not a folder (M138b R3-3)'
    }

    It 'leaves a word that is a -Folder key with no separator in it as it is (M138b R3-3)' {
        InModuleScope TenantKeep.Posture { Hide-PostureLocalFolder -Text 'acme-co in /x/y and . there' -Folder @{ 'acme-co' = '<the client folder>'; '.' = '<run folder>' } -HomeFolder '/home/op' } |
            Should -BeExactly 'acme-co in /x/y and . there'
    }

    It 'takes this process''s account and machine out of a block for support, outside a path too (M138b R3-1)' {
        $names = InModuleScope TenantKeep.Posture { Get-PostureLocalAccountName }
        $said = @($names.get_Keys())
        $block = InModuleScope TenantKeep.Posture -Parameters @{ Said = ($said -join ' and ') } {
            param($Said)
            Mock Get-PostureHomeRoot { '/home/op' }
            Get-PostureSupportDetail -Failure @{ message = "Could not read /work/tool/g/run-08/x.json as $Said"; step = 's'; where = @() } -RunName 'run-08' -RunFolder '/work/tool/g/run-08'
        }
        foreach ($n in $said) { $block | Should -Not -Match "(?<![\p{L}\p{N}])$([regex]::Escape($n))(?![\p{L}\p{N}])" -Because "$n names this machine or its account" }
        $block | Should -Match '(?m)^Message: Could not read <run folder>/x\.json as '
    }

    It 'hides a line cut short with a space before its ellipsis, as PowerShell''s error view writes it (M138b R2-4)' {
        & $script:Hide "Could not read /work/tool/-Users-qzv $([char]0x2026)" '/work/tool/-Users-qzvowner-x/g/run-08' '/home/op' | Should -BeExactly 'Could not read <a folder of this machine>'
        & $script:Hide 'Could not read /work/tool/-Users-qzv ...' '/work/tool/-Users-qzvowner-x/g/run-08' '/home/op' | Should -BeExactly 'Could not read <a folder of this machine>'
    }

    It 'counts a share''s server and name as its root, so a line cut short is not taken for a folder of the run' {
        # M135 review R3-2: \\server was counted as a folder, so the start of the run folder to look for was \\f.
        # \\fileserver\share is the root, as C:\ is: \\fileserver\share\tool is one step below it and names nobody.
        $unc = '\\fileserver\share\tool\-Users-qzvowner-x\3f2b9c1e-7a4d-4e8b-9c2f-1d6e5a7b8c90\run-08'
        & $script:Hide 'See https://fileserver/x' $unc 'C:\Users\op' | Should -BeExactly 'See https://fileserver/x'
        & $script:Hide 'Saved on \\fileserver' $unc 'C:\Users\op' | Should -BeExactly 'Saved on \\fileserver'
        & $script:Hide 'Not in \\fileserver\share\tool\other.' $unc 'C:\Users\op' | Should -BeExactly 'Not in \\fileserver\share\tool\other.'
        & $script:Hide 'Could not read \\fileserver\share\tool\-Users-qzv...' $unc 'C:\Users\op' | Should -BeExactly 'Could not read <a folder of this machine>'
        & $script:Hide 'The folder \\fileserver\share\tool\-Users-qzvowner-x is full.' $unc 'C:\Users\op' | Should -BeExactly 'The folder <a folder of this machine> is full.'
        & $script:Hide 'Read \\fileserver\share\tool\-Users-qzvowner-x\3f2b9c1e-7a4d-4e8b-9c2f-1d6e5a7b8c90\run-08\x.json' $unc 'C:\Users\op' | Should -BeExactly 'Read <run folder>\x.json'
    }

    It 'leaves a line that ends at the home folder to the ~ rule, and hides one cut short inside its name' {
        # M135 review R3-1: the home folder ending a line read <a folder of this machine>, where the help leaves it to
        # the ~ rule. A part of its name cut short is still hidden: the ~ rule cannot find it, and it names the account.
        $run = '/home/op/tenantkeep/evidence/run-09'
        & $script:Hide 'It ends at /home/op' $run '/home/op' | Should -BeExactly 'It ends at /home/op'
        & $script:Hide "It ends at /home/op...`nWhere:" $run '/home/op' | Should -BeExactly "It ends at /home/op...`nWhere:"
        & $script:Hide 'Could not read /home/o...' $run '/home/op' | Should -BeExactly 'Could not read <a folder of this machine>'
        & $script:Hide 'Could not read /home/op/tenantk...' $run '/home/op' | Should -BeExactly 'Could not read <a folder of this machine>'
        $block = InModuleScope TenantKeep.Posture -Parameters @{ Run = $run } {
            param($Run)
            Mock Get-PostureHomeRoot { '/home/op' }
            Get-PostureSupportDetail -Failure @{ message = 'The folder /home/op'; step = 's'; where = @() } -RunName 'run-09' -RunFolder $Run
        }
        $block | Should -Match '(?m)^Message: The folder ~$'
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
