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
    # M145 items 1 and 2: scripts and data files outside the home, run and module folders, whose folders name the
    # account, and an Azure resource id with a spaced part that goes on with a slash.
    InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } {
        param($Ev)
        $script:PostureCurrentCollector = 'Entra'
        try { $null = Invoke-PostureStep -Label 'Local tools' -Folder $Ev -Script { throw "Could not load /opt/qzvowner/Get-Thing.ps1, /opt/qzv owner/My Scripts/Get-Other.ps1 and /opt/qzvowner-data/x.json; '/opt/qzv owner/x y.json' and /subscriptions/123/resourceGroups/rg/providers/Microsoft.Web/sites/qzvgroup Payroll/x.ps1 too" } 3>$null }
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

    It 'names no folder of a path outside the home, run and module folders, nor a part of an Azure resource id, in any file of share/ (M145)' {
        $files = @(Get-ChildItem -LiteralPath (Join-Path $script:Out 'share') -Recurse -File)
        $files.Count | Should -BeGreaterThan 3
        foreach ($f in $files) {
            $said = [System.IO.File]::ReadAllText($f.FullName)
            foreach ($part in $script:Account, 'qzv owner', 'My Scripts', 'qzvgroup', 'Payroll/x.ps1') {
                [regex]::Match($said, ".{0,60}$([regex]::Escape($part)).{0,60}", 'IgnoreCase').Value | Should -BeNullOrEmpty -Because "$part is a folder of this machine's or a part of a resource id, in share/$($f.Name)"
            }
        }
        # The file names stay, which is what support and the reader need.
        $script:Text['share/report.html'] | Should -Match 'Could not load Get-Thing\.ps1, Get-Other\.ps1 and x\.json; (&#39;|'')x y\.json(&#39;|'') and resource-\d{3} too'
    }

    It 'still embeds JSON that parses, in share/report.html (M145)' {
        $blocks = @([regex]::Matches($script:Text['share/report.html'], '(?s)<script type="application/json" id="([^"]+)">(.*?)</script>'))
        $blocks.Count | Should -BeGreaterThan 0
        foreach ($b in $blocks) { { $null = $b.Groups[2].Value | ConvertFrom-Json -Depth 64 } | Should -Not -Throw -Because "the block $($b.Groups[1].Value) is read by the page" }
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
        # M145: the folders between a folder above the run and the file are left out, as the support text leaves them.
        @{ Where = 'a folder beside it'; Text = 'Read {parent}/other/y.json.'; Shown = 'Read <a folder of this machine>/y.json.' }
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

    It 'writes a path outside the home, run and module folders <Why>, in the copy made to share (M145 item 1)' -ForEach @(
        @{ Why = 'by its file name, a script'; Text = 'Could not load /opt/qzvowner/Get-Thing.ps1 today'; Shown = 'Could not load Get-Thing.ps1 today' }
        @{ Why = 'by its file name, a script with spaces in its folders'; Text = 'Could not load /opt/qzv owner/My Scripts/Get-Thing.ps1 today'; Shown = 'Could not load Get-Thing.ps1 today' }
        @{ Why = 'by its file name, a script ending a sentence'; Text = 'Could not run /opt/qzvowner-data/Get-It.ps1. Then stop.'; Shown = 'Could not run Get-It.ps1. Then stop.' }
        @{ Why = 'by its file name, a data file'; Text = 'Could not read /opt/qzvowner-data/x.json or C:\qzvowner\y.csv today'; Shown = 'Could not read x.json or y.csv today' }
        @{ Why = 'by its whole file name, a data file with more after its kind'; Text = 'Kept /opt/qzvowner-data/x.json.old and /opt/qzvowner/logs/app.log.5'; Shown = 'Kept x.json.old and app.log.5' }
        @{ Why = 'by its file name, in quotes with a space'; Text = "Could not read '/opt/qzv owner/x y.json' today"; Shown = "Could not read 'x y.json' today" }
        @{ Why = 'by its file name, as a file address'; Text = 'Could not load file:///opt/qzvowner/b.ps1 today'; Shown = 'Could not load b.ps1 today' }
        @{ Why = 'by its file name, on a share'; Text = 'Read \\fileserver\qzvowner\x.json today'; Shown = 'Read x.json today' }
        @{ Why = 'by its file name, after an ordinary word that is also an HTTP verb'; Text = 'Could not delete /opt/qzvowner/x.json today'; Shown = 'Could not delete x.json today' }
        @{ Why = 'by the folder above the run and its file name, a script under it'; Text = 'Could not load /work/-Users-qzvowner-x/qzvowner-scripts/Get-Thing.ps1 today'; Shown = 'Could not load <a folder of this machine>/Get-Thing.ps1 today' }
        @{ Why = 'by the folder above the run and its file name, a data file under it'; Text = 'Read /work/-Users-qzvowner-x/tools/x.json. Then'; Shown = 'Read <a folder of this machine>/x.json. Then' }
        @{ Why = 'by the folder above the run and its file name, in quotes with a space'; Text = "Read '/work/-Users-qzvowner-x/qzv owner/x y.json' today"; Shown = "Read '<a folder of this machine>/x y.json' today" }
        @{ Why = 'as ~, under the home folder'; Text = 'Could not load /home/op/scripts/Get-Thing.ps1 today'; Shown = 'Could not load ~/scripts/Get-Thing.ps1 today' }
        @{ Why = 'as it is, under the module'; Text = "Read <module>/Private/x.json and '<module>/Private/Get Thing.ps1'"; Shown = "Read <module>/Private/x.json and '<module>/Private/Get Thing.ps1'" }
        @{ Why = 'as it is, a Graph path'; Text = 'GET /v1.0/domains/example.com, /beta/reports/x.csv and GET /deviceManagement/settings.json refused'; Shown = 'GET /v1.0/domains/example.com, /beta/reports/x.csv and GET /deviceManagement/settings.json refused' }
        @{ Why = 'as it is, on a drive after an HTTP verb'; Text = 'GET C:\x\y.json refused'; Shown = 'GET C:\x\y.json refused' }
        @{ Why = 'as it is, a web address'; Text = 'See https://example.test/qzv/x.json, //cdn.example.test/a/b.json and "https://example.test/a b/c.ps1"'; Shown = 'See https://example.test/qzv/x.json, //cdn.example.test/a/b.json and "https://example.test/a b/c.ps1"' }
        @{ Why = 'as it is, a folder with no file'; Text = 'The folder /opt/tool is full; /opt/tool/x.json.d/conf too.'; Shown = 'The folder /opt/tool is full; /opt/tool/x.json.d/conf too.' }
        @{ Why = 'as it is, where a sentence would be taken for a folder'; Text = 'The path /opt/tool is where the script lives and it is bad/Get-It.ps1 maybe'; Shown = 'The path /opt/tool is where the script lives and it is bad/Get-It.ps1 maybe' }
        # M145 R1-5: what Windows or a service names, which is no folder of the account.
        @{ Why = 'as it is, a Graph path with no version and no verb, where its first segment is Graph''s in camel case (M145 R2-1)'; Text = 'Graph answered 404 to /deviceManagement/reports/export.csv and /users/x/photo.json'; Shown = 'Graph answered 404 to /deviceManagement/reports/export.csv and photo.json' }
        # M145 R2-1: a first folder spelled like a Graph segment that is an ordinary word is a folder of this machine.
        @{ Why = 'by its file name, under a first folder named like a Graph segment (M145 R2-1)'; Text = 'Read /reports/qzvowner/x.json, /users/qzvowner/x.json and /admin/qzvowner/scripts/Get-It.ps1 today'; Shown = 'Read x.json, x.json and Get-It.ps1 today' }
        @{ Why = 'by its file name, in quotes or as a file address, under a first folder named like a Graph segment (M145 R2-1)'; Text = "Read '/reports/qzv owner/x y.json' and file:///reports/qzvowner/b.ps1 today"; Shown = "Read 'x y.json' and b.ps1 today" }
        @{ Why = 'by its file name, under a macOS home folder that is not this one, which Graph''s users does not cover'; Text = 'Read /Users/qzvowner/x.json today'; Shown = 'Read x.json today' }
        @{ Why = 'as it is, a registry key'; Text = 'Read HKLM:\SOFTWARE\Policies\Contoso\agent.exe and HKEY_LOCAL_MACHINE:\x\y.dll'; Shown = 'Read HKLM:\SOFTWARE\Policies\Contoso\agent.exe and HKEY_LOCAL_MACHINE:\x\y.dll' }
        @{ Why = 'as it is, after an environment variable'; Text = 'Run %ProgramFiles%\Microsoft\Edge\msedge.exe now'; Shown = 'Run %ProgramFiles%\Microsoft\Edge\msedge.exe now' }
        @{ Why = 'as it is, inside a web address''s query or fragment'; Text = 'See https://x.test/?next=/a/b.json and https://entra.microsoft.com/#/a/b.html today'; Shown = 'See https://x.test/?next=/a/b.json and https://entra.microsoft.com/#/a/b.html today' }
        @{ Why = 'by its file name, after a web address and a space'; Text = 'See https://x.test/a then /opt/qzvowner/z.json'; Shown = 'See https://x.test/a then z.json' }
    ) {
        $root = '/work/-Users-qzvowner-x/3f2b9c1e-7a4d-4e8b-9c2f-1d6e5a7b8c90/run-08'
        $made = InModuleScope TenantKeep.Posture -Parameters @{ Said = $Text; Root = $root } {
            param($Said, $Root)
            Mock Get-PostureHomeRoot { '/home/op' }
            ConvertTo-PostureRedactedReport -Report ([ordered]@{
                    charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null
                    appendix = @{ evidence = $Root }
                    runHealth = @{ said = $Said }
                    story = @{ said = $Said }
                    results = @([ordered]@{ id = 'XX-001'; title = 'T'; affected = @(); reason = $Said })
                })
        }
        $made.report['runHealth']['said'] | Should -BeExactly $Shown
        $made.report['results'][0]['reason'] | Should -BeExactly $Shown -Because 'what a check says is searched as the Run Health view is'
        $made.report['story']['said'] | Should -BeExactly $Shown -Because 'a part the walk leaves as it is is searched for the paths too'
    }

    It 'hides an Azure resource id whole in the copy made to share, <Why> (M145 item 2)' -ForEach @(
        @{ Why = 'a resource''s spaced name that goes on with a slash included'; Said = 'Read /subscriptions/123/resourceGroups/rg/providers/Microsoft.Web/sites/Contoso Payroll/x.ps1 today'; Shown = '^Read resource-\d{3} today$' }
        @{ Why = 'a child resource''s spaced name too'; Said = 'Read /subscriptions/123/resourceGroups/rg/providers/Microsoft.Web/sites/My Pay App/slots/Blue Slot/config today'; Shown = '^Read resource-\d{3} today$' }
        @{ Why = 'a management group''s spaced name included'; Said = 'Read /providers/Microsoft.Management/managementGroups/Finance Team/x today'; Shown = '^Read resource-\d{3} today$' }
        @{ Why = 'to its closing quote'; Said = 'Read "/subscriptions/123/resourceGroups/rg/providers/Microsoft.Web/sites/My App/x" today'; Shown = '^Read "resource-\d{3}" today$' }
        @{ Why = 'to the end of its line'; Said = "Read /subscriptions/123/resourceGroups/rg/providers/Microsoft.Web/sites/a`none/x today"; Shown = "^Read resource-\d{3}`none/x today$" }
        @{ Why = 'not into a web address after it'; Said = 'Read /subscriptions/123/resourceGroups/rg/providers/Microsoft.Web/sites/a https://example.test/a/b today'; Shown = '^Read resource-\d{3} https://example\.test/a/b today$' }
        @{ Why = 'not across a comma'; Said = 'Read /subscriptions/123/resourceGroups/rg, then a/b today'; Shown = '^Read resource-\d{3}, then a/b today$' }
        @{ Why = 'not across a sentence''s end'; Said = 'Read /subscriptions/123/resourceGroups/rg. Then a/b today'; Shown = '^Read resource-\d{3} Then a/b today$' }
        @{ Why = 'not into words with no slash after them'; Said = 'Read /subscriptions/123/resourceGroups/rg today and stop'; Shown = '^Read resource-\d{3} today and stop$' }
        # M145 R1-2: prose after an id keeps its words, and a sign-in name its own placeholder. A resource group's name
        # holds no space (verify), so the id never goes past one there.
        @{ Why = 'not into a sign-in name after a resource group'; Said = 'Read /subscriptions/1/resourceGroups/rg for jane@contoso.com/inbox today'; Shown = '^Read resource-\d{3} for user-\d{3}/inbox today$' }
        @{ Why = 'not into a fraction after a resource group'; Said = 'Read /subscriptions/1/resourceGroups/rg has no lock and 3/5 others do'; Shown = '^Read resource-\d{3} has no lock and 3/5 others do$' }
        @{ Why = 'not into a type named after a resource'; Said = 'Read /subscriptions/1/resourceGroups/rg/providers/Microsoft.Compute/disks/d1 of type Microsoft.Compute/disks is unattached'; Shown = '^Read resource-\d{3} of type Microsoft\.Compute/disks is unattached$' }
        @{ Why = 'not into a fraction after a resource'; Said = 'Read /subscriptions/1/resourceGroups/rg/providers/Microsoft.Web/sites/a has 3/5 slots free'; Shown = '^Read resource-\d{3} has 3/5 slots free$' }
        @{ Why = 'not into a sign-in name after a resource'; Said = 'Read /subscriptions/1/resourceGroups/rg/providers/Microsoft.Web/sites/a for jane@contoso.com/inbox today'; Shown = '^Read resource-\d{3} for user-\d{3}/inbox today$' }
        @{ Why = 'not into a SharePoint address after a resource'; Said = 'Read /subscriptions/1/resourceGroups/rg/providers/Microsoft.Web/sites/a see https://contoso.sharepoint.com/sites/x today'; Shown = '^Read resource-\d{3} see site-\d{3} today$' }
        @{ Why = 'the same placeholder for the same resource, whatever prose follows'; Said = 'Read /subscriptions/1/resourceGroups/rg for jane@contoso.com/inbox and /subscriptions/1/resourceGroups/rg has 3/5 done'; Shown = '^Read (resource-\d{3}) for user-\d{3}/inbox and \1 has 3/5 done$' }
    ) {
        $made = InModuleScope TenantKeep.Posture -Parameters @{ Said = $Said } {
            param($Said)
            ConvertTo-PostureRedactedReport -Report ([ordered]@{ charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = 'Contoso'; clientName = $null; runHealth = @{ said = $Said }; results = @() })
        }
        $made.report['runHealth']['said'] | Should -Match $Shown
    }

    It 'keeps every key that differs only in the folders hidden, a key already so written included, in a part the walk leaves as it is and in what a check observed (M145 R1-6)' {
        $made = InModuleScope TenantKeep.Posture {
            ConvertTo-PostureRedactedReport -Report ([ordered]@{
                    charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null
                    story = [ordered]@{ '/opt/qzva/x.json' = 'first'; 'x.json' = 'second'; '/opt/qzvb/x.json' = 'third' }
                    results = @([ordered]@{ id = 'XX-001'; title = 'T'; affected = @(); observed = [ordered]@{ files = [ordered]@{ '/opt/qzva/x.json' = 'first'; 'x.json' = 'second'; '/opt/qzvb/x.json' = 'third' } } })
                })
        }
        foreach ($table in $made.report['story'], $made.report['results'][0]['observed']['files']) {
            @($table.get_Keys()) | Should -Be @('x.json', 'x.json (2)', 'x.json (3)')
            $table['x.json'] | Should -BeExactly 'first'
            $table['x.json (2)'] | Should -BeExactly 'second' -Because 'a key written as the first was hidden must not replace it (M145 R2-2)'
            $table['x.json (3)'] | Should -BeExactly 'third' -Because 'a later key must not replace an earlier one'
        }
    }

    It 'leaves the catalog''s own text as it is, a path in it included, where Run Health''s is written by its file name (M145 R1-7)' {
        $said = 'Edit /etc/ssh/sshd.config and C:\ProgramData\Agent\agent.ini first.'
        $made = InModuleScope TenantKeep.Posture -Parameters @{ Said = $said } {
            param($Said)
            ConvertTo-PostureRedactedReport -Report ([ordered]@{
                    charts = $null; admins = @(); tenantId = $null; tenantName = $null; clientName = $null; results = @()
                    catalogText = [ordered]@{ 'XX-001' = [ordered]@{ narrative = $Said; remediation = $Said } }
                    runHealth = @{ said = $Said }
                })
        }
        $made.report['catalogText']['XX-001']['narrative'] | Should -BeExactly $said
        $made.report['catalogText']['XX-001']['remediation'] | Should -BeExactly $said
        $made.report['runHealth']['said'] | Should -BeExactly 'Edit sshd.config and agent.ini first.' -Because 'the same text outside the catalog is searched'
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

    It 'writes a path a message names <Why> (M140 R2-3, R1-7)' -ForEach @(
        @{ Why = 'in quotes, with a space in its folders, by its file name'; Text = "Could not load '/opt/qzv owner/My Scripts/Get Spaced.ps1' today"; Shown = "Could not load 'Get Spaced.ps1' today" }
        @{ Why = 'in double quotes, on Windows, by its file name'; Text = 'Could not load "C:\qzv owner\Get Spaced.psm1" today'; Shown = 'Could not load "Get Spaced.psm1" today' }
        @{ Why = 'in quotes under a folder above the run, by that folder and its file name'; Text = "Could not load '/work/tool/qzvowner scripts/Get Spaced.ps1' today"; Shown = "Could not load '<a folder of this machine>/Get Spaced.ps1' today" }
        @{ Why = 'that is no script, outside the home folder and the run, by its file name'; Text = 'Could not read /opt/qzvowner-data/x.json or C:\qzvowner\y.csv today'; Shown = 'Could not read x.json or y.csv today' }
        @{ Why = 'that is no script, in quotes with a space, by its file name'; Text = "Could not read '/opt/qzv owner/x y.json' today"; Shown = "Could not read 'x y.json' today" }
        @{ Why = 'as a Graph path, as it is'; Text = 'GET /v1.0/domains/example.com and /beta/reports/x.csv refused'; Shown = 'GET /v1.0/domains/example.com and /beta/reports/x.csv refused' }
        @{ Why = 'as a Graph or Azure path in quotes, as it is (M140 R1-3)'; Text = "Read '/v1.0/reports/x.csv' and `"/subscriptions/1/providers/Microsoft.Web/sites/a/web.config`""; Shown = "Read '/v1.0/reports/x.csv' and `"/subscriptions/1/providers/Microsoft.Web/sites/a/web.config`"" }
        @{ Why = 'after an HTTP verb, with no version, as it is (M140 R1-3)'; Text = 'GET /deviceManagement/configurationPolicies/settings.json and POST /admin/x.json refused'; Shown = 'GET /deviceManagement/configurationPolicies/settings.json and POST /admin/x.json refused' }
        @{ Why = 'with a web address''s two slashes, as it is (M140 R1-3)'; Text = 'Loaded //cdn.example.test/a/b.json and //cdn.example.test/c/d.ps1'; Shown = 'Loaded //cdn.example.test/a/b.json and //cdn.example.test/c/d.ps1' }
        @{ Why = 'after an ordinary word that is also an HTTP verb, by its file name (M140 R2-1)'; Text = 'Could not delete /opt/acme-clients/x.json or get C:\acme-clients\y.csv today'; Shown = 'Could not delete x.json or get y.csv today' }
        @{ Why = 'after put and head in lower case, by its file name (M140 R2-1)'; Text = 'Failed to put /srv/acme-clients/data/z.log; head /srv/acme-clients/a.txt'; Shown = 'Failed to put z.log; head a.txt' }
        @{ Why = 'on a drive after an HTTP verb, as it is, the drive with it (M140 R2-1)'; Text = 'GET C:\x\y.json refused'; Shown = 'GET C:\x\y.json refused' }
        @{ Why = 'ending a sentence, by its file name and the full stop (M140 R3-1)'; Text = 'Could not read /opt/qzvowner-data/x.json. Then C:\qzvowner\y.csv.'; Shown = 'Could not read x.json. Then y.csv.' }
        @{ Why = 'a script under a folder above the run ending a sentence, by that folder and its file name (M140 R4-3)'; Text = 'Read /work/tool/qzvowner/tools/Get-It.ps1. Then'; Shown = 'Read <a folder of this machine>/Get-It.ps1. Then' }
        @{ Why = 'a script ending a sentence, by its file name and the full stop (M140 R3-1)'; Text = 'Could not run /opt/qzvowner-data/Get-It.ps1. Then stop.'; Shown = 'Could not run Get-It.ps1. Then stop.' }
        # M143 item 2: a name that goes on after its known kind (x.json.old, app.log.5, x.json.Next where a sentence
        # ran on with no space) is written whole without its folders, which named the account as before. Until M143
        # these stayed whole, folders and all. A folder named so (x.json.d/) is no file, and stays.
        @{ Why = 'with more after its extension, by its whole name (M140 R3-1, M143 item 2)'; Text = 'Kept /opt/qzvowner-data/x.json.old, /opt/qzvowner-data/x.json-old and /opt/qzvowner-data/x.json.bak'; Shown = 'Kept x.json.old, x.json-old and x.json.bak' }
        @{ Why = 'with a capital or a number after its extension, by its whole name (M143 item 2)'; Text = 'Read /opt/qzvowner/x.json.Next and /opt/qzvowner/logs/app.log.5 today'; Shown = 'Read x.json.Next and app.log.5 today' }
        @{ Why = 'in quotes, with a number after its extension, by its whole name (M143 item 2)'; Text = "Read '/opt/qzv owner/app.log.5' today"; Shown = "Read 'app.log.5' today" }
        @{ Why = 'as a folder named like a file, as it is (M143 item 2)'; Text = 'Read /opt/qzvowner/x.json.d/conf today'; Shown = 'Read /opt/qzvowner/x.json.d/conf today' }
        @{ Why = 'that is no script, under a folder above the run, by that folder and its file name (M143 item 1)'; Text = 'Read /work/tool/qzvowner/tools/x.json. Then /work/tool/qzvowner/app.log.5'; Shown = 'Read <a folder of this machine>/x.json. Then <a folder of this machine>/app.log.5' }
        @{ Why = 'a script with a space in its folders, by its file name (M143 item 5)'; Text = 'Could not load /opt/qzv owner/My Scripts/Get-Thing.ps1 today'; Shown = 'Could not load Get-Thing.ps1 today' }
        @{ Why = 'a script with a space in its folders and its name, on Windows, by its file name (M143 item 5)'; Text = 'Could not load C:\qzv owner\Get Spaced.psm1 today'; Shown = 'Could not load Get Spaced.psm1 today' }
        @{ Why = 'a script with a space in its folders under a folder above the run, by that folder and its file name (M143 item 5)'; Text = 'Could not load /work/tool/qzv owner/Get-Thing.ps1 today'; Shown = 'Could not load <a folder of this machine>/Get-Thing.ps1 today' }
        @{ Why = 'a script with a space, not across a comma, a sentence end or a folder that ends in a space (M143 item 5)'; Text = 'Read /opt/a, then /opt/qzv b/x.ps1. Saved /opt/c. Then /opt/qzv d/y.ps1 and /opt/e /opt/qzv f/z.ps1'; Shown = 'Read /opt/a, then x.ps1. Saved /opt/c. Then y.ps1 and /opt/e z.ps1' }
        @{ Why = 'a script whose spaced folder would be a sentence, as it is (M143 R1-3)'; Text = 'The path /opt/qzvowner is where the script lives and it is bad/Get-It.ps1 maybe'; Shown = 'The path /opt/qzvowner is where the script lives and it is bad/Get-It.ps1 maybe' }
        @{ Why = 'a script under an Azure path, as it is (M143 R1-4)'; Text = 'See /subscriptions/123/resourceGroups/rg one/providers/Microsoft.Web/x.ps1 and /subscriptions/123/y.ps1'; Shown = 'See /subscriptions/123/resourceGroups/rg one/providers/Microsoft.Web/x.ps1 and /subscriptions/123/y.ps1' }
        @{ Why = 'a script with a space, not across a line (M143 item 5)'; Text = "Read /opt/a`nb c/x.ps1"; Shown = "Read /opt/a`nb c/x.ps1" }
        @{ Why = 'straight after a colon, by its file name (M140 R1-6)'; Text = 'path:/opt/qzvowner/secret.json and script:/opt/qzvowner/Get-It.ps1'; Shown = 'path:secret.json and script:Get-It.ps1' }
        @{ Why = 'on a share, by its file name'; Text = 'Read \\fileserver\qzvowner\x.json today'; Shown = 'Read x.json today' }
        @{ Why = 'as a web address, as it is'; Text = 'See https://example.test/qzv/x.json and "https://example.test/a b/c.ps1"'; Shown = 'See https://example.test/qzv/x.json and "https://example.test/a b/c.ps1"' }
        # M145 R1-5: the patterns this text shares with the copy made to share.
        @{ Why = 'as a Graph path with no version and no verb, as it is (M145 R1-5)'; Text = 'Graph answered 404 to /deviceManagement/reports/export.csv'; Shown = 'Graph answered 404 to /deviceManagement/reports/export.csv' }
        @{ Why = 'under a first folder named like a Graph segment, by its file name (M145 R2-1)'; Text = 'Read /reports/qzvowner/x.json, /users/qzvowner/x.json and /admin/qzvowner/scripts/Get-It.ps1 today'; Shown = 'Read x.json, x.json and Get-It.ps1 today' }
        @{ Why = 'in quotes or as a file address under a first folder named like a Graph segment, by its file name (M145 R2-1)'; Text = "Read '/reports/qzv owner/x y.json' and file:///reports/qzvowner/b.ps1 today"; Shown = "Read 'x y.json' and b.ps1 today" }
        @{ Why = 'as a registry key or after an environment variable, as it is (M145 R1-5)'; Text = 'Read HKLM:\SOFTWARE\Policies\Contoso\agent.exe and %ProgramFiles%\Microsoft\Edge\msedge.exe'; Shown = 'Read HKLM:\SOFTWARE\Policies\Contoso\agent.exe and %ProgramFiles%\Microsoft\Edge\msedge.exe' }
        @{ Why = 'inside a web address''s query or fragment, as it is (M145 R1-5)'; Text = 'See https://x.test/?next=/a/b.json and https://entra.microsoft.com/#/a/b.html'; Shown = 'See https://x.test/?next=/a/b.json and https://entra.microsoft.com/#/a/b.html' }
        @{ Why = 'under the module, the run or the home folder, by those'; Text = "Read <module>/Private/x.json, '<module>/Private/Get Thing.ps1', /work/tool/-Users-qzvowner-x/g/run-08/x.json and '/home/op/my scripts/x.ps1'"; Shown = "Read <module>/Private/x.json, '<module>/Private/Get Thing.ps1', <run folder>/x.json and '~/my scripts/x.ps1'" }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ T = $Text } {
            param($T)
            Mock Get-PostureHomeRoot { '/home/op' }
            ConvertTo-PostureSupportText -Text $T -RunFolder '/work/tool/-Users-qzvowner-x/g/run-08' -LocalName ([ordered]@{})
        } | Should -BeExactly $Shown
    }

    It 'hides a site, a sign-in name and an onmicrosoft.com name whole in the copy made to share, with the tenant''s name Contoso (M140 R5-5)' {
        $said = 'Site https://contoso.sharepoint.com/sites/Secret-Project/x, user jsmith@contoso.com, tenant contoso.onmicrosoft.com, files https://contoso-my.sharepoint.com/personal/jsmith_contoso_com/Documents/x and GET https://graph.microsoft.com/v1.0/users/jsmith%40contoso.com/messages; Contoso.'
        $made = InModuleScope TenantKeep.Posture -Parameters @{ Said = $said } {
            param($Said)
            ConvertTo-PostureRedactedReport -Report ([ordered]@{ charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = 'Contoso'; clientName = $null; runHealth = @{ said = $Said }; results = @([ordered]@{ id = 'XX-001'; title = 'T'; affected = @(); reason = $Said }) })
        }
        foreach ($copy in $made.report['runHealth']['said'], $made.report['results'][0]['reason']) {
            foreach ($leak in 'contoso', 'Secret-Project', 'jsmith') { $copy | Should -Not -Match $leak -Because "$leak is the tenant's, in: $copy" }
            $copy | Should -Match '^Site site-\d{3} user user-\d{3}, tenant domain-\d{3}, files site-\d{3} and GET https://graph\.microsoft\.com/v1\.0/users/user-\d{3}/messages; Tenant\.$'
        }
    }

    It 'hides a site and an onmicrosoft name of every cloud whole in the copy made to share: <Why> (M140 R2-4)' -ForEach @(
        @{ Why = 'a SharePoint address of the DoD cloud'; Said = 'Site https://contoso.sharepoint-mil.us/sites/Secret-Project/x refused'; Shown = '^Site site-\d{3} refused$' }
        @{ Why = 'a 21Vianet name'; Said = 'Tenant fabrikam.partner.onmschina.cn refused'; Shown = '^Tenant domain-\d{3} refused$' }
        @{ Why = 'a site path with spaces that goes on'; Said = 'Read https://contoso.sharepoint.com/sites/x/Shared Documents/Secret Plan/Q3.docx today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'a last file name with spaces'; Said = 'Read https://contoso.sharepoint.com/sites/x/Shared Documents/Secret Plan.docx today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'an address in quotes, to its closing quote (M140 R3-3)'; Said = 'Read "https://contoso.sharepoint.com/sites/x/Board notes" today'; Shown = '^Read "site-\d{3}" today$' }
        @{ Why = 'an address in single quotes with an apostrophe in a folder (M140 R4-1)'; Said = "Site 'https://contoso.sharepoint.com/sites/x/Bob's Files/y.docx' refused"; Shown = "^Site 'site-\d{3}' refused$" }
        @{ Why = 'an address in single quotes with a plural''s apostrophe (M140 R4-1)'; Said = "Site 'https://contoso.sharepoint.com/sites/Directors' Files/y.docx' refused"; Shown = "^Site 'site-\d{3}' refused$" }
        @{ Why = 'an address in single quotes with an apostrophe in a name (M140 R4-1)'; Said = "Site 'https://contoso.sharepoint.com/sites/O'Brien' refused"; Shown = "^Site 'site-\d{3}' refused$" }
        @{ Why = 'an address in a JSON string''s escaped quotes, the backslash kept (M140 R4-2)'; Said = 'Site \"https://contoso.sharepoint.com/sites/x\" not found'; Shown = '^Site \\"site-\d{3}\\" not found$' }
        @{ Why = 'an address in quotes with a space, another address after it (M140 R5-1)'; Said = "Moved 'https://contoso.sharepoint.com/sites/a/Old Plans' https://graph.microsoft.com/v1.0/sites/root done"; Shown = "^Moved 'site-\d{3}' https://graph\.microsoft\.com/v1\.0/sites/root done$" }
        @{ Why = 'an address in quotes with a space, words with a slash after it (M140 R5-1)'; Said = "Moved 'https://contoso.sharepoint.com/sites/a/Old Plans' to/from the archive"; Shown = "^Moved 'site-\d{3}' to/from the archive$" }
        @{ Why = 'a page and a picture (M140 R3-4)'; Said = 'Read https://contoso.sharepoint.com/sites/x/SitePages/Board meeting.aspx and https://contoso.sharepoint.com/sites/x/Shared Documents/Team photo.jpeg today'; Shown = '^Read site-\d{3} and site-\d{3} today$' }
        @{ Why = 'an address ending in an escaped backslash in a JSON string, which stays JSON (M140 R5-2)'; Said = '{"url":"https://contoso.sharepoint.com/sites/x\\","n":1}'; Shown = '^\{"url":"site-\d{3}","n":1\}$' }
        @{ Why = 'an address in single quotes with a plural''s apostrophe before a file name (M143 item 3)'; Said = "Site 'https://contoso.sharepoint.com/sites/Directors' Minutes.docx' refused"; Shown = "^Site 'site-\d{3}' refused$" }
        @{ Why = 'a last file name of ten words (M143 item 4)'; Said = 'Read https://contoso.sharepoint.com/sites/x/Plans/One two three four five six seven eight nine ten.docx today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'a document name that holds a number like a status (M143 R1-1)'; Said = 'Read https://contoso.sharepoint.com/sites/x/Fortune 500 customers.xlsx was read'; Shown = '^Read site-\d{3} was read$' }
        @{ Why = 'a document name that holds 500 in its middle (M143 R1-1)'; Said = 'Read https://contoso.sharepoint.com/sites/x/Plans/Top 500 Acquisition Targets.docx today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'a document name that holds 401 (M143 R1-1)'; Said = 'Read https://contoso.sharepoint.com/sites/x/HR/Form 401 k rollover.pdf today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'a document name after Shared Documents that holds 450 (M143 R1-1)'; Said = 'Read https://contoso.sharepoint.com/sites/x/Shared Documents/Layoffs 450 people.xlsx today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'a sentence''s end before a file name, which stays (M143 R1-2)'; Said = 'Site https://contoso.sharepoint.com/sites/x was not read. Run Resume-PostureRun -Path <run folder> and see run.json'; Shown = '^Site site-\d{3} was not read\. Run Resume\-PostureRun \-Path <run folder> and see run\.json$' }
        @{ Why = 'a clause''s end before a file name, which stays (M143 R1-2)'; Said = 'Site https://contoso.sharepoint.com/sites/x could not be read, so check the file errors.json'; Shown = '^Site site-\d{3} could not be read, so check the file errors\.json$' }
        @{ Why = 'an address in quotes, a quoted file name after it, which stays (M143 R1-2)'; Said = "Site 'https://contoso.sharepoint.com/sites/a' to 'b.docx' moved"; Shown = "^Site 'site-\d{3}' to 'b\.docx' moved$" }
        @{ Why = 'a document name with a full stop on a word (M143 R2-1)'; Said = 'Read https://contoso.sharepoint.com/sites/x/HR/Acme Inc. merger terms.pdf today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'a document name with a comma (M143 R2-1)'; Said = 'Read https://contoso.sharepoint.com/sites/x/HR/Offer letter, John Smith.docx today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'a document name with a comma and a year (M143 R2-1)'; Said = 'Read https://contoso.sharepoint.com/sites/x/Board Minutes, March 2026.pdf today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'a document name that holds code and a number like a status (M143 R2-1)'; Said = 'Read https://contoso.sharepoint.com/sites/x/Plans/Area code 415 clients.xlsx today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'a document name that holds code 401 (M143 R2-1)'; Said = 'Read https://contoso.sharepoint.com/sites/x/Plans/Tax code 401 k summary.pdf today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'a list name with a comma (M143 R2-1)'; Said = 'Read https://contoso.sharepoint.com/sites/x/Customer list, EMEA.csv today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'a document name with a comma on its second word (M143 R2-1)'; Said = 'Read https://contoso.sharepoint.com/sites/x/Plans/Q3 Plan, final.docx today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'a document name with a status word on its second word (M143 R2-1)'; Said = 'Read https://contoso.sharepoint.com/sites/x/Plans/Budget error 500 fix.xlsx today'; Shown = '^Read site-\d{3} today$' }
        @{ Why = 'an address in single quotes with a plural''s apostrophe before a name with a comma (M143 R2-1)'; Said = "Site 'https://contoso.sharepoint.com/sites/Directors' Smith, John.docx' refused"; Shown = "^Site 'site-\d{3}' refused$" }
        @{ Why = 'a status code after the address, which stays (M143 item 4)'; Said = 'Site https://contoso.sharepoint.com/sites/x returned 403 for plan.json'; Shown = '^Site site-\d{3} returned 403 for plan\.json$' }
        @{ Why = 'a web address straight after the address, which stays (M143 item 4)'; Said = 'Site https://contoso.sharepoint.com/sites/x https://graph.microsoft.com/v1.0/sites/root.json done'; Shown = '^Site site-\d{3} https://graph\.microsoft\.com/v1\.0/sites/root\.json done$' }
    ) {
        $made = InModuleScope TenantKeep.Posture -Parameters @{ Said = $Said } {
            param($Said)
            ConvertTo-PostureRedactedReport -Report ([ordered]@{ charts = $null; catalogText = @{}; admins = @(); tenantId = $null; tenantName = 'Contoso'; clientName = $null; runHealth = @{ said = $Said }; results = @() })
        }
        $made.report['runHealth']['said'] | Should -Match $Shown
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
