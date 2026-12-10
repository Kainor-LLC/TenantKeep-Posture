# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    # As the gate runs it: build.ps1 sets strict mode and the suite inherits it.
    Set-StrictMode -Version Latest
    . (Join-Path $PSScriptRoot 'Fixtures' 'CaDiffFixture.ps1')
    . (Join-Path $PSScriptRoot '..' 'deploy' 'schedules' 'ca-notifications.ps1')
    $script:Sample = Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot'
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-notify-$([guid]::NewGuid().ToString('n'))"
    $script:Fx = Initialize-CaDiffFixture -Root $script:Root -Sample $script:Sample
    $script:Cmp = Compare-PostureCaSnapshot -Before $script:Fx.Before -After $script:Fx.After -OutputPath (Join-Path $script:Root 'out') -PassThru -WarningAction SilentlyContinue
    $script:Html = $script:Cmp.Files | Where-Object { $_ -like '*.html' }
}

AfterAll {
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'Get-CaChangeNotificationContent' {
    It 'builds a subject with the count and a body with the risk table' {
        $c = Get-CaChangeNotificationContent -Comparison $script:Cmp -BeforeName 'a' -AfterName 'b' -TenantLabel 'Contoso Ltd'
        $c.Subject | Should -Be 'Conditional Access: 9 risk-relevant changes (Contoso Ltd)'
        $c.Body | Should -Match '<td[^>]*>breakGlassExclusionRemoved</td>'
        $c.Body | Should -Match 'Between <strong>a</strong> and <strong>b</strong>'
        $c.Body | Should -Not -Match '<script'
    }

    It 'says one change in the singular' {
        # Before 2026-12-09 the subject said "1 risk-relevant change(s)".
        $one = [pscustomobject]@{ RiskRelevantCount = 1; Diff = @{ risk = @(@{ rule = 'r'; subject = 's'; detail = 'd' }) }; Counts = [pscustomobject]@{ added = 0; removed = 0; renamed = 0; stateChanged = 0; modified = 1; locations = 0; strengths = 0; scope = 0 } }
        (Get-CaChangeNotificationContent -Comparison $one -BeforeName 'a' -AfterName 'b').Subject | Should -Be 'Conditional Access: 1 risk-relevant change'
    }

    It 'says it could not tell, and never that nothing changed, when the count is missing or not a number' {
        # Before 2026-12-09 a missing count was cast to 0 and the notice said "no risk-relevant changes".
        $counts = [pscustomobject]@{ added = 0; removed = 0; renamed = 0; stateChanged = 0; modified = 1; locations = 0; strengths = 0; scope = 0 }
        foreach ($cmp in @(
                [pscustomobject]@{ Diff = @{ risk = @(@{ rule = 'r'; subject = 's'; detail = 'd' }) }; Counts = $counts }
                [pscustomobject]@{ RiskRelevantCount = $null; Diff = @{ risk = @() }; Counts = $counts }
                [pscustomobject]@{ RiskRelevantCount = 'several'; Diff = @{ risk = @() }; Counts = $counts }
            )) {
            $c = Get-CaChangeNotificationContent -Comparison $cmp -BeforeName 'a' -AfterName 'b' -TenantLabel 'Contoso Ltd'
            $c.Subject | Should -Be 'Conditional Access: could not tell how many risk-relevant changes there are (Contoso Ltd)'
            $c.Body | Should -Match 'did not say how many risk-relevant changes it found, so whether anything risky changed is not known'
            $c.Body | Should -Not -Match 'No risk-relevant changes'
        }
    }

    It 'says so when nothing is risk-relevant' {
        $same = Compare-PostureCaSnapshot -Before $script:Fx.Before -After $script:Fx.Before -OutputPath (Join-Path $script:Root 'same') -PassThru
        $c = Get-CaChangeNotificationContent -Comparison $same -BeforeName 'a' -AfterName 'b'
        $c.Subject | Should -Be 'Conditional Access: no risk-relevant changes'
        $c.Body | Should -Match 'No risk-relevant changes\.'
    }
}

Describe 'Get-CaReadFailureNotificationContent' {
    It 'says the policies could not be read and nothing was compared, and names what is missing and the next comparison' {
        $c = Get-CaReadFailureNotificationContent -NotRead 'policies.json', 'resolved-names.json', 'group-scope.json' -SnapshotName '20261125-0200-ca' -PreviousName '20261124-0200-ca' -TenantLabel 'Contoso <Ltd>'
        $c.Subject | Should -Be 'Conditional Access: could not read the policies (Contoso <Ltd>)'
        $c.Title | Should -Be 'Conditional Access: could not read the policies'
        $c.Text[0] | Should -Be 'The snapshot 20261125-0200-ca could not read the policies, so it was not compared with 20261124-0200-ca. This run reports no changes, and whether anything changed is unknown.'
        $c.Text[1] | Should -Be "Missing from the snapshot: policies.json, resolved-names.json, group-scope.json. The snapshot folder's errors.txt says why."
        $c.Text[2] | Should -Be 'The next run that reads the whole snapshot is compared with 20261124-0200-ca.'
        $c.Body | Should -Match '<h2[^>]*>Conditional Access: could not read the policies \(Contoso &lt;Ltd&gt;\)</h2>'
        $c.Body | Should -Not -Match '<Ltd>'
        "$($c.Subject) $($c.Text -join ' ') $($c.Body)" | Should -Not -Match '[\u2014\u2013]' -Because 'user-facing text has no em or en dashes'
    }

    It 'speaks of the whole snapshot when the policies were read, and of no earlier one when there is none' {
        $c = Get-CaReadFailureNotificationContent -NotRead 'named-locations.json' -SnapshotName '20261125-0200-ca'
        $c.Subject | Should -Be 'Conditional Access: could not read the whole snapshot'
        $c.Text[0] | Should -Match 'so it was not compared\. '
        $c.Text[2] | Should -Be 'There is no earlier whole snapshot to compare with yet.'
    }
}

Describe 'Send-CaTeamsNotice' {
    It 'posts the title and one text block per line, and honours -WhatIf' {
        Mock Invoke-RestMethod { $env:TKP_TEST_CARD = $Body; $null }
        Send-CaTeamsNotice -WebhookUrl 'https://example.invalid/webhook' -Title 'T' -Text 'one', 'two'
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter { $Method -eq 'Post' -and $Uri -eq 'https://example.invalid/webhook' -and $ContentType -eq 'application/json' }
        $card = $env:TKP_TEST_CARD | ConvertFrom-Json
        $card.attachments[0].contentType | Should -Be 'application/vnd.microsoft.card.adaptive'
        @($card.attachments[0].content.body | ForEach-Object { $_.text }) | Should -Be @('T', 'one', 'two')
        Remove-Item Env:TKP_TEST_CARD -ErrorAction SilentlyContinue
        Send-CaTeamsNotice -WebhookUrl 'https://example.invalid/webhook' -Title 'T' -Text 'one' -WhatIf
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly
    }
}

Describe 'Send-CaTeamsCard' {
    It 'titles the card with the count of risk-relevant changes, one or several' {
        Mock Invoke-RestMethod { $env:TKP_TEST_CARD = $Body; $null }
        foreach ($case in @(@{ N = 1; Title = 'Conditional Access: 1 risk-relevant change' }, @{ N = 2; Title = 'Conditional Access: 2 risk-relevant changes' })) {
            $cmp = [pscustomobject]@{ RiskRelevantCount = $case.N; Diff = @{ risk = @(@{ rule = 'r'; subject = 's'; detail = 'd' }) } }
            Send-CaTeamsCard -WebhookUrl 'https://example.invalid/webhook' -Comparison $cmp -BeforeName 'a' -AfterName 'b'
            ($env:TKP_TEST_CARD | ConvertFrom-Json).attachments[0].content.body[0].text | Should -Be $case.Title
        }
        $unknown = [pscustomobject]@{ Diff = @{ risk = @() } }
        Send-CaTeamsCard -WebhookUrl 'https://example.invalid/webhook' -Comparison $unknown -BeforeName 'a' -AfterName 'b'
        ($env:TKP_TEST_CARD | ConvertFrom-Json).attachments[0].content.body[0].text | Should -Be 'Conditional Access: could not tell how many risk-relevant changes there are'
        Remove-Item Env:TKP_TEST_CARD -ErrorAction SilentlyContinue
    }
}

Describe 'Send-CaChangeEmail' {
    Context 'Graph' {
        It 'refuses without Mail.Send and names the fix' {
            Mock Get-MgContext { [pscustomobject]@{ Scopes = @('Policy.Read.All') } }
            { Send-CaChangeEmail -To 'a@contoso.example' -From 'm@contoso.example' -Subject 's' -HtmlBody '<p/>' } | Should -Throw '*needs the Mail.Send permission*'
        }

        It 'posts sendMail as the From mailbox with the report attached and saveToSentItems false' {
            Mock Get-MgContext { [pscustomobject]@{ Scopes = @('Policy.Read.All', 'Mail.Send') } }
            Mock Invoke-MgGraphRequest { $env:TKP_TEST_MAIL = "$Uri`n$Body"; $null }
            Send-CaChangeEmail -To 'a@contoso.example', 'b@contoso.example' -From 'ca-monitor@contoso.example' -Subject 'Subject here' -HtmlBody '<p>hi</p>' -AttachmentPath $script:Html
            Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter { $Method -eq 'POST' -and $Uri -eq 'https://graph.microsoft.com/v1.0/users/ca-monitor%40contoso.example/sendMail' }
            $uri, $json = $env:TKP_TEST_MAIL -split "`n", 2
            $payload = $json | ConvertFrom-Json
            $payload.saveToSentItems | Should -BeFalse
            $payload.message.subject | Should -Be 'Subject here'
            $payload.message.body.contentType | Should -Be 'HTML'
            @($payload.message.toRecipients | ForEach-Object { $_.emailAddress.address }) | Should -Be @('a@contoso.example', 'b@contoso.example')
            $payload.message.attachments[0].name | Should -Be 'ca-changes.html'
            $payload.message.attachments[0].contentType | Should -Be 'text/html'
            [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload.message.attachments[0].contentBytes)) | Should -Match '^<!DOCTYPE html>'
            Remove-Item Env:TKP_TEST_MAIL -ErrorAction SilentlyContinue
        }

        It 'honours -WhatIf' {
            Mock Get-MgContext { [pscustomobject]@{ Scopes = @('Mail.Send') } }
            Mock Invoke-MgGraphRequest { throw 'must not be called' }
            Send-CaChangeEmail -To 'a@contoso.example' -From 'm@contoso.example' -Subject 's' -HtmlBody '<p/>' -WhatIf
            Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
        }
    }

    Context 'Smtp' {
        It 'builds the message without sending with -PassThru' {
            $m = Send-CaChangeEmail -To 'a@contoso.example' -From 'm@contoso.example' -Subject 's' -HtmlBody '<p/>' -AttachmentPath $script:Html -Method Smtp -SmtpServer 'smtp.contoso.example' -PassThru
            $m.Method | Should -Be 'Smtp'
            $m.Attachments[0].name | Should -Be 'ca-changes.html'
            $m.Attachments[0].bytes.Length | Should -BeGreaterThan 1000
        }

        It 'requires a server' {
            { Send-CaChangeEmail -To 'a@contoso.example' -From 'm@contoso.example' -Subject 's' -HtmlBody '<p/>' -Method Smtp } | Should -Throw '*-SmtpServer is required*'
        }

        It 'fails an attachment path that does not exist' {
            { Send-CaChangeEmail -To 'a@contoso.example' -From 'm@contoso.example' -Subject 's' -HtmlBody '<p/>' -AttachmentPath '/nope.html' -Method Smtp -SmtpServer x -PassThru } | Should -Throw '*Attachment not found*'
        }
    }
}
