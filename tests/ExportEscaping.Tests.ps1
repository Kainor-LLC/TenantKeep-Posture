# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Names in a report come from the tenant, and some from outside it: a guest chooses their own display name. These
# tests put hostile names through every export a person opens: the affected lists, findings.csv, the page's own CSV
# export, the JSON the page embeds and the Markdown report.
BeforeAll {
    Set-StrictMode -Version Latest
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-escape-$([guid]::NewGuid().ToString('n'))"
    $script:Ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'evidence')
    # The organisation's name and a collection error carry markup too: both are the tenant's words in the report.
    $script:Image = 'Contoso <img src=x onerror=alert(1)> & Co'
    $script:ErrorText = 'Teams settings :: <script>alert(2)</script> & more'
    @{ tenantId = 'tenant-guid'; account = 'reader@contoso.example'; collectors = @('Entra'); timestampUtc = '2026-10-14T01:00:00Z'; errors = @($script:ErrorText) } | ConvertTo-Json | Set-Content (Join-Path $script:Ev 'collection.json')
    @(@{ id = 'tenant-guid'; displayName = $script:Image }) | ConvertTo-Json | Set-Content (Join-Path $script:Ev '01-organization.json')

    # Two Global Administrators with names chosen to attack a spreadsheet and the page.
    $script:Formula = '=HYPERLINK("http://attacker.example/x","Open")'
    $script:Markup = '<!--<script>alert(1)</script> & "quoted"'
    $path = Join-Path $script:Ev '04-role-assignments-active.json'
    $rows = @(Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable)
    $admins = @($rows | Where-Object { $_['Role'] -eq 'Global Administrator' -and $_['PrincipalName'] -ne 'BreakGlass-01' })
    $admins[0]['PrincipalName'] = $script:Formula
    $admins[1]['PrincipalName'] = $script:Markup
    ConvertTo-Json -InputObject $rows -Depth 10 | Set-Content -LiteralPath $path

    $script:Out = Join-Path $script:Root 'out'
    $script:R = New-PostureReport -Evidence $script:Ev -OutputPath $script:Out -PassThru
}

AfterAll {
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'ConvertTo-PostureCsvSafeText' {
    It 'puts an apostrophe before <Why>' -ForEach @(
        @{ Why = 'an equals sign'; Text = '=1+1' }
        @{ Why = 'a plus'; Text = '+1+1' }
        @{ Why = 'a minus'; Text = '-2+3' }
        @{ Why = 'an at sign'; Text = '@SUM(A1:A9)' }
        @{ Why = 'a tab'; Text = "`t=1+1" }
        @{ Why = 'a carriage return'; Text = "`r=1+1" }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Text = $Text } { ConvertTo-PostureCsvSafeText $Text | Should -Be ("'" + $Text) }
    }

    It 'leaves <Text> alone' -ForEach @(
        @{ Text = 'megan@contoso.example' }
        @{ Text = 'DESKTOP-01, Windows 10.0.19045' }
        @{ Text = 'a = b' }
        @{ Text = '' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Text = $Text } { ConvertTo-PostureCsvSafeText $Text | Should -Be $Text }
    }

    It 'keeps numbers and dates as they are in a row, and only changes text' {
        InModuleScope TenantKeep.Posture {
            $row = [pscustomobject]@{ Name = '=cmd'; Affected = 12; When = [datetime]'2026-11-21' } | ConvertTo-PostureCsvSafeRow
            $row.Name | Should -Be "'=cmd"
            $row.Affected | Should -Be 12
            $row.When | Should -BeOfType ([datetime])
        }
    }
}

Describe 'ConvertTo-PostureMarkdownText' {
    # Rendered through Markdig (ConvertFrom-Markdown), in a table cell and in a line of text: what a reader sees.
    BeforeAll {
        function Get-PostureTestRendered {
            param([string] $Value, [string] $HomeFolder)
            $md = InModuleScope TenantKeep.Posture -Parameters @{ V = $Value; H = $HomeFolder } {
                param($V, $H)
                $script:TestHomeRoot = $H
                Mock Get-PostureHomeRoot { $script:TestHomeRoot }
                "| Value |`n|---|`n| $(ConvertTo-PostureMarkdownText $V -As Cell) |`n`n$(ConvertTo-PostureMarkdownText $V)`n`n### $(ConvertTo-PostureMarkdownText $V -As Cell)`n"
            }
            $html = (ConvertFrom-Markdown -InputObject $md).Html
            [pscustomobject]@{
                Markdown = $md
                Cell = [regex]::Match($html, '(?s)<td>(.*?)</td>').Groups[1].Value
                Text = [regex]::Match($html, '(?s)</table>\s*(.*?)\s*<h3').Groups[1].Value.Trim()
                Heading = [regex]::Match($html, '(?s)<h3.*?</h3>').Value
            }
        }
        $script:TestHome = Join-Path ([System.IO.Path]::GetTempPath()) 'operator-home'
    }

    It 'shows <Why> from the tenant as written, in a cell and in text' -ForEach @(
        @{ Why = 'struck-through text'; Value = '~~x~~' }
        @{ Why = 'a link'; Value = '[click](https://evil.example)' }
        @{ Why = 'an image'; Value = '![t](https://tracker.example/p.png)' }
        @{ Why = 'a reference link'; Value = '[r][1] and [1]' }
        @{ Why = 'code'; Value = '`tick`' }
        @{ Why = 'emphasis'; Value = '**loud** and _soft_' }
        @{ Why = 'its own backslash escape'; Value = '\[x] \~ \\' }
        @{ Why = 'a Windows path'; Value = 'C:\Users\x\file.txt' }
        @{ Why = 'a trailing backslash'; Value = 'ends in \' }
        @{ Why = 'Markdig''s highlight, superscript, inserted text and math'; Value = '==mark== ^sup^ ++ins++ $x$' }
        @{ Why = 'Markdig''s attributes'; Value = 'x {#id .cls onclick=alert(1)}' }
        @{ Why = 'Markdig''s attributes with a style that fetches'; Value = 'Sales {style="background:url(//tracker.example/p.png)" onmouseover=alert(1)}' }
        @{ Why = 'Markdig''s citation'; Value = 'a ""cite"" b' }
    ) {
        $r = Get-PostureTestRendered -Value $Value -HomeFolder $script:TestHome
        $shown = [System.Net.WebUtility]::HtmlEncode($Value)
        $r.Cell | Should -Be $shown
        $r.Text | Should -Be "<p>$shown</p>"
        # A heading is where Markdig takes {...} as attributes even after a backslash; only an id of its own is allowed.
        $r.Heading | Should -Match ('^<h3(?: id="[^"]*")?>' + [regex]::Escape($shown) + '</h3>$')
    }

    It 'makes no link of <Why>' -ForEach @(
        @{ Why = 'a bare https address'; Value = 'see https://bare.example/x' }
        @{ Why = 'a www address'; Value = 'see www.bare.example' }
        @{ Why = 'a www address after an underscore'; Value = 'x_www.bare.example/login' }
        @{ Why = 'a www address after two underscores'; Value = '__www.uu.example' }
        @{ Why = 'an address with no scheme'; Value = 'see //evil.example/x' }
        @{ Why = 'an address in angle brackets'; Value = 'see <https://auto.example/x>' }
    ) {
        $r = Get-PostureTestRendered -Value $Value -HomeFolder $script:TestHome
        $r.Cell | Should -Not -Match '<a '
        $r.Text | Should -Not -Match '<a '
        $r.Heading | Should -Not -Match '<a '
        $r.Cell | Should -Be ([System.Net.WebUtility]::HtmlEncode($Value))
    }

    It 'does not start a heading or a list with <Value>' -ForEach @(
        @{ Value = '# heading' }
        @{ Value = '- item' }
        @{ Value = '+ item' }
        @{ Value = '1. item' }
        @{ Value = '2) item' }
    ) {
        $r = Get-PostureTestRendered -Value $Value -HomeFolder $script:TestHome
        $r.Text | Should -Be "<p>$Value</p>"
    }

    It 'shows the module''s own ~ path as written, in a cell and in text, and two on a line strike nothing' {
        $sep = [System.IO.Path]::DirectorySeparatorChar
        $value = "$($script:TestHome)$($sep)runs$($sep)a and $($script:TestHome)$($sep)runs$($sep)b"
        $r = Get-PostureTestRendered -Value $value -HomeFolder $script:TestHome
        $expected = "~$($sep)runs$($sep)a and ~$($sep)runs$($sep)b"
        $r.Cell | Should -Be $expected
        $r.Text | Should -Be "<p>$expected</p>"
        $r.Markdown | Should -Not -Match ([regex]::Escape($script:TestHome))
    }

    It 'writes a value as code when code shows it as it is, and as text when not' {
        InModuleScope TenantKeep.Posture {
            ConvertTo-PostureMarkdownText 'device.trustType -eq "AzureAD"' -As Code | Should -Be '`device.trustType -eq "AzureAD"`'
            ConvertTo-PostureMarkdownText 'a | b [x]' -As Code | Should -Be 'a \| b \[x\]'
        }
    }

    It 'writes an address the module made with its & as it is' {
        InModuleScope TenantKeep.Posture { ConvertTo-PostureMarkdownText 'https://learn.example/a?b=1&c=2 d' -As Url | Should -Be 'https://learn.example/a?b=1&c=2%20d' }
    }
}

Describe 'Exports a person opens in a spreadsheet' {
    It 'writes the affected list with no cell that starts a formula' {
        $csv = Join-Path $script:Out 'affected' 'ID-001.csv'
        Test-Path -LiteralPath $csv | Should -BeTrue
        $names = @(Import-Csv -LiteralPath $csv | ForEach-Object { $_.Name })
        $names | Should -Contain ("'" + $script:Formula)
        foreach ($f in Get-ChildItem -LiteralPath (Join-Path $script:Out 'affected') -Filter '*.csv') {
            foreach ($row in Import-Csv -LiteralPath $f.FullName) {
                foreach ($cell in $row.PSObject.Properties.Value) { [string]$cell | Should -Not -Match '^[=+\-@\t\r]' -Because "$($f.Name) is opened in a spreadsheet" }
            }
        }
    }

    It 'writes findings.csv the same way, and hands -PassThru the rows unchanged' {
        # A custom check may carry any title; make one start a formula.
        $checks = Join-Path $script:Out 'checks.json'
        $run = Get-Content -Raw -LiteralPath $checks | ConvertFrom-Json -AsHashtable -Depth 20
        $failing = @($run['results'] | Where-Object { $_['status'] -eq 'fail' })[0]
        $failing['title'] = '=1+1 custom check'
        ConvertTo-Json -InputObject $run -Depth 20 | Set-Content -LiteralPath $checks
        $out = Join-Path $script:Root 'findings.csv'
        $rows = @(Export-PostureFindings -Path $checks -OutputPath $out -PassThru)
        @($rows | Where-Object { $_.Finding -like '=1+1 custom check*' }).Count | Should -Be 1
        $written = @(Import-Csv -LiteralPath $out)
        @($written | Where-Object { $_.Finding -like "'=1+1 custom check*" }).Count | Should -Be 1
        foreach ($row in $written) { foreach ($cell in $row.PSObject.Properties.Value) { [string]$cell | Should -Not -Match '^[=+\-@\t\r]' } }
    }

    It 'guards the page''s own CSV export' {
        $js = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'templates' 'report.js')
        $fn = [regex]::Match($js, '(?m)^\s*function toCsv\(headers, list\) \{.*\}\s*$').Value.Trim()
        $fn | Should -Not -BeNullOrEmpty
        $fn | Should -Match ([regex]::Escape('/^[=+\-@\t\r]/')) -Because 'a name exported from the page must not start a formula either'
        $node = Get-Command node -ErrorAction SilentlyContinue
        if (-not $node) { return }
        $script = Join-Path $script:Root 'tocsv.js'
        Set-Content -LiteralPath $script -Value ($fn + "`nprocess.stdout.write(toCsv(['Name', 'Detail'], [['=1+1', 'ok'], ['plain', '-5'], [null, 'say `"hi`"']]));")
        $text = (& $node.Source $script) -join "`n"
        $text | Should -Match ([regex]::Escape('"''=1+1","ok"'))
        $text | Should -Match ([regex]::Escape('"plain","''-5"'))
        $text | Should -Match ([regex]::Escape('"","say ""hi"""'))
    }
}

Describe 'The JSON the page embeds' {
    BeforeAll { $script:Html = Get-Content -Raw -LiteralPath (@($script:R.Files | Where-Object { $_ -like '*report.html' })[0]) }

    It 'never carries a raw angle bracket or ampersand from the data, so no name can open a comment or close the block' {
        $blocks = @([regex]::Matches($script:Html, '(?s)<script type="application/json" id="([^"]+)">(.*?)</script>'))
        $blocks.Count | Should -BeGreaterThan 2
        foreach ($b in $blocks) { $b.Groups[2].Value | Should -Not -Match '[<>&]' -Because "block $($b.Groups[1].Value) is inside a script element" }
    }

    It 'still hands the page the names exactly as they are' {
        $block = [regex]::Match($script:Html, '(?s)<script type="application/json" id="data-results">(.*?)</script>').Groups[1].Value
        $results = $block | ConvertFrom-Json -AsHashtable -Depth 20
        $names = @(@($results | Where-Object { $_['id'] -eq 'ID-001' })[0]['affected'] | ForEach-Object { $_['name'] })
        $names | Should -Contain $script:Markup
        $names | Should -Contain $script:Formula
    }

    It 'shows the hostile name as text in the rendered views' {
        $script:Html | Should -Not -Match ([regex]::Escape('<!--<script>alert(1)'))
        $script:Html | Should -Match ([regex]::Escape('&lt;!--&lt;script&gt;alert(1)'))
    }
}

Describe 'The Markdown report' {
    # A Markdown file is opened in viewers and converters (pandoc to HTML or PDF, some wikis) that pass HTML through,
    # so a tag in the data would run there. The text stays readable: the characters are written as entities.
    BeforeAll { $script:Md = Get-Content -Raw -LiteralPath (@($script:R.Files | Where-Object { $_ -like '*report.md' })[0]) }

    It 'carries no tag from the data: not the administrators'' names, the organisation''s name or a collection error' {
        $script:Md | Should -Not -Match '<script|<img|<!--|</script'
        # A backtick with a backslash before it opens no code: the text after it is text.
        ($script:Md -replace '(?<!\\)`[^`\r\n]*`', '') | Should -Not -Match '<' -Because 'outside the catalog''s own commands, the renderer writes no angle bracket, so any here came from the data'
        @([regex]::Matches($script:Md, '(?<!\\)`[^`\r\n]*`') | ForEach-Object { $_.Value -creplace '<[a-z][a-z ]*>', '' } | Where-Object { $_ -match '<' }) | Should -BeNullOrEmpty -Because 'a command holds placeholders such as <domain> and nothing else'
    }

    It 'shows each hostile string as text, encoded, where it was' {
        $script:Md | Should -Match ([regex]::Escape('| &lt;!--&lt;script&gt;alert(1)&lt;/script&gt; &amp; "quoted" |')) -Because 'the administrators table names the Global Administrator'
        $script:Md | Should -Match ([regex]::Escape('Tenant Contoso &lt;img src=x onerror=alert(1)&gt; &amp; Co `tenant-guid`'))
        $script:Md | Should -Match ('(?m)^- ' + [regex]::Escape('Teams settings :: &lt;script&gt;alert(2)&lt;/script&gt; &amp; more') + '\r?$')
    }

    It 'writes the address where the app is approved again as it is, so it works copied from the file' {
        $model = $script:R.Report
        $link = InModuleScope TenantKeep.Posture { Get-PostureConsentLink -TenantId '11111111-2222-3333-4444-555555555555' }
        $link | Should -Match '&' -Because 'the address carries several parameters'
        $model.runHealth.failures = @([ordered]@{ collector = 'Entra'; step = 'Users'; cause = 'permission'; causeLabel = 'Needs a permission'; advice = 'Approve the app again.'; approve = $link })
        $md = InModuleScope TenantKeep.Posture -Parameters @{ M = $model } { ConvertTo-PostureReportMarkdown -Report $M }
        $md | Should -Match ('(?m)^A Global Administrator approves the TenantKeep app again here: ' + [regex]::Escape($link) + '\r?$')
    }
}

Describe 'Commands and patterns in the Markdown report' {
    It 'writes the catalog''s commands and patterns as code, as they are typed, and the text around them as before' {
        InModuleScope TenantKeep.Posture {
            $step = 'Turn it off in [one] place: Get-User -Filter "A -eq ''True''" | Set-User -Remote $false. Publish _dmarc.<domain> and _mta-sts.<domain>.'
            $md = ConvertTo-PostureMarkdownStep -Text $step -Code '_dmarc.<domain>', '_mta-sts.<domain>', 'Get-User -Filter "A -eq ''True''" | Set-User -Remote $false'
            $md | Should -Be 'Turn it off in \[one\] place: `Get-User -Filter "A -eq ''True''" | Set-User -Remote $false`. Publish `_dmarc.<domain>` and `_mta-sts.<domain>`.'
            $html = (ConvertFrom-Markdown -InputObject $md).Html
            $html | Should -Match ([regex]::Escape('<code>_dmarc.&lt;domain&gt;</code>'))
            ConvertTo-PostureMarkdownStep -Text $step -Code @() | Should -Be (ConvertTo-PostureMarkdownText $step -As Cell)
            # Code that could end its own span, or open a tag, is written as text.
            ConvertTo-PostureMarkdownStep -Text 'Run a`b now' -Code 'a`b' | Should -Be 'Run a\`b now'
            ConvertTo-PostureMarkdownStep -Text 'Run <img src=x> now' -Code '<img src=x>' | Should -Be 'Run &lt;img src=x&gt; now'
            ConvertTo-PostureMarkdownStep -Text 'Run </script> now' -Code '</script>' | Should -Be 'Run &lt;/script&gt; now'
            # In a table a | would end the cell.
            ConvertTo-PostureMarkdownText 'Get-X | Set-Y' -As Command | Should -Be '`Get-X | Set-Y`'
            ConvertTo-PostureMarkdownText 'Get-X | Set-Y' -As TableCommand | Should -Be 'Get-X \| Set-Y'
            ConvertTo-PostureMarkdownText 'Import-PostureEvidence -Path <the folder the script wrote>' -As TableCommand | Should -Be '`Import-PostureEvidence -Path <the folder the script wrote>`'
        }
    }

    It 'shows them so in a report, the commands that complete an assessment included' {
        $model = [ordered]@{}; foreach ($k in $script:R.Report.Keys) { $model[$k] = $script:R.Report[$k] }
        $first = @($model.recommendations.Values | ForEach-Object { $_ } | Where-Object { $_ })[0]
        $card = [ordered]@{}; foreach ($k in $first.Keys) { $card[$k] = $first[$k] }
        $card.steps = @('One [step].', 'Run Set-OrganizationConfig -RejectDirectSend $true. It takes a while.'); $card.code = @('Set-OrganizationConfig -RejectDirectSend $true'); $card.why = 'Why ~all is weak.'
        $model.recommendations = [ordered]@{ 'Foundations' = @($card) }
        $model.completion = @([ordered]@{ title = 'Active Directory'; note = ''; checks = 3; who = 'w'; where = 'x'; get = "Export-PostureCollector -Kind ActiveDirectory -Run '/audit/run_1'"; bring = 'Nothing to bring back: *it* collects.' })
        $md = InModuleScope TenantKeep.Posture -Parameters @{ M = $model } { ConvertTo-PostureReportMarkdown -Report $M }
        $md | Should -Match ('(?m)^2\. Run `' + [regex]::Escape('Set-OrganizationConfig -RejectDirectSend $true') + '`\. It takes a while\.\r?$')
        $md | Should -Match ('(?m)^1\. ' + [regex]::Escape('One \[step\].') + '\r?$')
        $md | Should -Match ([regex]::Escape("| ``Export-PostureCollector -Kind ActiveDirectory -Run '/audit/run_1'`` | Nothing to bring back: \*it\* collects. |"))
        @($script:R.Report.recommendations.Values | ForEach-Object { $_ } | Where-Object { $_ -and -not $_.Contains('code') }).Count | Should -Be 0 -Because 'the model carries what the catalog says is code'
    }
}

Describe 'Every string the Markdown report takes from the model' {
    # The fixture above reaches a few sections. Here the made-up demo tenant fills nearly all of them (a trend against
    # an earlier run and a framework crosswalk included), and every string in the model is given markup and a path in
    # the home folder before the Markdown is rendered. A section that wrote a value without encoding it, or without
    # writing the home folder as ~, shows here whatever the value is. Two kinds of field keep their values: times
    # (named ...Utc), which the renderer reads as dates and prints in its own words, and check ids, which it looks
    # the catalog's text up by. Addresses (learn, deepLink, url, approve) get one of their own: an address keeps its
    # ampersands, so it works copied from the file, and what an address cannot hold is percent-encoded.
    BeforeAll {
        function Add-PostureTestSuffix {
            param($Value, [string] $Suffix, [string] $AddressSuffix)
            if ($Value -is [string]) { return "$Value$Suffix" }
            if ($Value -is [System.Collections.IDictionary]) {
                $copy = [ordered]@{}
                foreach ($k in @($Value.get_Keys())) {
                    $copy[$k] = $(if ([string]$k -match 'Utc$' -or [string]$k -eq 'id') { $Value[$k] } elseif ([string]$k -in 'learn', 'deepLink', 'url', 'approve') { "$($Value[$k])$AddressSuffix" } else { Add-PostureTestSuffix $Value[$k] $Suffix $AddressSuffix })
                }
                return $copy
            }
            if ($Value -is [System.Management.Automation.PSCustomObject]) { $copy = [ordered]@{}; foreach ($p in $Value.PSObject.Properties) { $copy[$p.Name] = Add-PostureTestSuffix $p.Value $Suffix $AddressSuffix }; return [pscustomobject]$copy }
            if ($Value -is [System.Collections.IEnumerable]) { return , @(foreach ($x in $Value) { Add-PostureTestSuffix $x $Suffix $AddressSuffix }) }
            return $Value
        }
        $made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $script:Root 'fernquill')
        $first = Join-Path $script:Root 'fernquill-first'
        $null = New-PostureReport -Evidence $made.Evidence -Client $made.Client -Format Markdown -OutputPath $first
        # An earlier run judged with an older catalog, with results that differ, so every list in the trend has rows.
        $prev = Get-Content -Raw -LiteralPath (Join-Path $first 'checks.json') | ConvertFrom-Json -AsHashtable -Depth 20
        $prev.catalogVersion = '2026.10.0'; $prev.checkedUtc = '2026-09-01T00:00:00Z'
        $fail = @($prev.results | Where-Object { $_.status -eq 'fail' }); $pass = @($prev.results | Where-Object { $_.status -eq 'pass' }); $none = @($prev.results | Where-Object { $_.status -eq 'notEvaluated' })
        $fail[0].status = 'pass'; $fail[0].affectedCount = 0; $fail[1].affectedCount = [int]$fail[1].affectedCount + 3; $pass[0].status = 'fail'; $none[0].status = 'fail'
        $prevPath = Join-Path $script:Root 'fernquill-previous.json'
        ConvertTo-Json -InputObject $prev -Depth 20 | Set-Content -LiteralPath $prevPath
        $model = (New-PostureReport -Evidence $made.Evidence -Client $made.Client -Baseline nist-csf-2 -Previous $prevPath -Format Markdown -OutputPath (Join-Path $script:Root 'fernquill-second') -PassThru).Report
        foreach ($section in 'trend', 'crosswalk', 'copilot', 'licenseAdvice', 'plan', 'chains', 'inventory', 'completion', 'admins', 'ca') { $model[$section] | Should -Not -BeNullOrEmpty -Because "the $section section is part of what this test covers" }

        $script:FakeHome = Join-Path $script:Root 'operator'
        $sep = [System.IO.Path]::DirectorySeparatorChar
        $script:Hostile = Add-PostureTestSuffix $model " <img src=x onerror=alert(1)> & </script><!--<script>alert(1)// $($script:FakeHome)$($sep)secret" '&next=1 <img src=x onerror=alert-1>|`end'
        $script:HostileMd = InModuleScope TenantKeep.Posture -Parameters @{ M = $script:Hostile; H = $script:FakeHome } {
            param($M, $H)
            # Through the module's own variable: the mock runs inside the renderer, whose own variables would hide $H.
            $script:TestHomeRoot = $H
            Mock Get-PostureHomeRoot { $script:TestHomeRoot }
            ConvertTo-PostureReportMarkdown -Report $M
        }

        # The same model with Markdown's own syntax in every string: a link, an image (fetched as soon as the file is
        # opened), an address in angle brackets, a bare address and a www. address (both made links by GitHub and by
        # Markdig), struck-through text, code and emphasis. Rendered through Markdig, the renderer PowerShell carries
        # (ConvertFrom-Markdown), which turns all of them into HTML when they are not escaped.
        $script:LinkText = ' [click](https://evil.example/a) ![t](https://tracker.example/p.png) <https://auto.example/b> https://bare.example/c www.wwwbare.example ~~struck~~ `tick` **loud** \[x]'
        $linky = Add-PostureTestSuffix $model "$($script:LinkText) $($script:FakeHome)$($sep)secret" ''
        $script:LinkMd = InModuleScope TenantKeep.Posture -Parameters @{ M = $linky; H = $script:FakeHome } {
            param($M, $H)
            $script:TestHomeRoot = $H
            Mock Get-PostureHomeRoot { $script:TestHomeRoot }
            ConvertTo-PostureReportMarkdown -Report $M
        }
        $script:LinkHtml = (ConvertFrom-Markdown -InputObject $script:LinkMd).Html
    }

    It 'makes no link, image, struck-through text or code out of Markdown in the data' {
        # Counted, not matched: a failure prints the count, not the whole page.
        ([regex]::Matches($script:LinkHtml, '<img')).Count | Should -Be 0 -Because 'an image in the data would be fetched when the file is opened'
        ([regex]::Matches($script:LinkHtml, '<del>')).Count | Should -Be 0 -Because '~~struck~~ in the data is text'
        ([regex]::Matches($script:LinkHtml, '<strong>loud')).Count | Should -Be 0
        ([regex]::Matches($script:LinkHtml, '<code>tick')).Count | Should -Be 0
        $hosts = @([regex]::Matches($script:LinkHtml, '<a href="([^"]*)"') | ForEach-Object { $_.Groups[1].Value })
        $hosts.Count | Should -BeGreaterThan 50 -Because 'the module''s own Learn, portal and ATT&CK links stay links'
        @($hosts | Where-Object { $_ -match 'evil\.example|tracker\.example|auto\.example|bare\.example' }) | Should -BeNullOrEmpty
    }

    It 'shows the data''s Markdown as the text it is, over and over' {
        $shown = [System.Net.WebUtility]::HtmlEncode($script:LinkText.Trim())
        ([regex]::Matches($script:LinkHtml, [regex]::Escape($shown))).Count | Should -BeGreaterThan 500
    }

    It 'shows the home folder as ~ in the rendered file, never struck through' {
        $sep = [System.IO.Path]::DirectorySeparatorChar
        ([regex]::Matches($script:LinkHtml, [regex]::Escape("~$($sep)secret"))).Count | Should -BeGreaterThan 500
        $script:LinkHtml | Should -Not -Match ([regex]::Escape($script:FakeHome))
    }

    It 'writes no angle bracket at all, and the markup is still there as text' {
        $script:HostileMd | Should -Not -Match '<'
        ([regex]::Matches($script:HostileMd, [regex]::Escape('&lt;img src=x onerror=alert(1)&gt; &amp; &lt;/script&gt;&lt;!--&lt;script&gt;alert(1)\/\/'))).Count | Should -BeGreaterThan 500 -Because 'a // is written \/\/, so no viewer links //host/path'
    }

    It 'writes an address with its ampersands and percent-encodes the rest of what it cannot hold' {
        ([regex]::Matches($script:HostileMd, [regex]::Escape('&next=1%20%3Cimg%20src=x%20onerror=alert-1%3E%7C%60end'))).Count | Should -BeGreaterThan 50
    }

    It 'writes every other ampersand from the data as &amp;' {
        # Out with the renderer's own MITRE ATT&CK label, every address in a link and the bare one after "approves the TenantKeep app again here".
        $text = $script:HostileMd -replace 'MITRE ATT&CK: ', '' -replace '\]\([^)\s]*\)', '](' -replace 'app again here: \S+', 'app again here:'
        # Besides the three, the encoder writes { as &#123; and two double quotes as &quot;&quot;.
        $text | Should -Not -Match '&(?!amp;|lt;|gt;|#123;|quot;)'
    }

    It 'writes the home folder as ~ in every value, as \~ outside code so two paths on a line are not read as struck through' {
        $sep = [System.IO.Path]::DirectorySeparatorChar
        $script:HostileMd | Should -Not -Match ([regex]::Escape("$($script:FakeHome)$sep"))
        $script:HostileMd | Should -Match ([regex]::Escape("\~$($sep)secret"))
        $text = [regex]::Replace($script:HostileMd, '`[^`\r\n]*`', '')
        [regex]::Matches($text, '(?<!\\)~' + [regex]::Escape("$($sep)secret")).Count | Should -Be 0 -Because 'outside code, two bare tildes on a line are struck-through text on GitHub'
    }
}
