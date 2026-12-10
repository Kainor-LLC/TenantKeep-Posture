# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    # As the gate runs it: build.ps1 sets strict mode and the suite inherits it.
    Set-StrictMode -Version Latest
    . (Join-Path $PSScriptRoot 'Fixtures' 'PlainText.ps1')
    . (Join-Path $PSScriptRoot 'Fixtures' 'CaDiffFixture.ps1')
    $script:Cycle = Join-Path $PSScriptRoot '..' 'deploy' 'schedules' 'ca-snapshot-cycle.ps1'
    $script:Sample = Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot'
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-cycle-$([guid]::NewGuid().ToString('n'))"
    $script:Fx = Initialize-CaDiffFixture -Root $script:Root -Sample $script:Sample

    # Mock bodies run in the cycle script's scope, so values cross over through environment variables.
    $env:TKP_TEST_AFTER = $script:Fx.After
    $env:TKP_TEST_POSTED = Join-Path $script:Root 'posted.json'
    Mock Invoke-RestMethod { Set-Content -LiteralPath $env:TKP_TEST_POSTED -Value $Body; $null }
    # The licence is looked for under the home root too: a temporary one, so no test reads the real home folder.
    $env:TKP_TEST_HOME_ROOT = Join-Path $script:Root 'home'
    Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $env:TKP_TEST_HOME_ROOT }
}

AfterAll {
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
    Remove-Item Env:TKP_TEST_AFTER, Env:TKP_TEST_POSTED, Env:TKP_TEST_HOME_ROOT -ErrorAction SilentlyContinue
}

Describe 'ca-snapshot-cycle.ps1' {
    BeforeAll {
        # Export is the only Graph-touching step; it is replaced by a copy of the fixture's "after" snapshot.
        Mock Export-PostureCaSnapshot {
            $stamp = (Get-Date).ToString('yyyyMMdd-HHmm')
            $folder = Join-Path $OutRoot "$stamp-ca"
            if (Test-Path $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
            Copy-Item -Path $env:TKP_TEST_AFTER -Destination $folder -Recurse
            [pscustomobject]@{ Folder = $folder; PolicyCount = 8; Errors = 0 }
        }
    }

    It 'takes a first snapshot with nothing to compare' {
        $out = Join-Path $script:Root 'first'
        $r = & $script:Cycle -OutRoot $out -InformationAction SilentlyContinue
        $r.Snapshot | Should -Exist
        $r.Previous | Should -BeNullOrEmpty
        $r.HasRiskRelevantChanges | Should -BeFalse
        @($r.Documents).Count | Should -Be 2
        @($r.ChangeReports).Count | Should -Be 0
        $r.Checks | Should -Exist
        $r.CheckCounts.fail | Should -BeGreaterThan 0
    }

    It 'says one policy and one error in the singular, and several in the plural' {
        # Before 2026-12-09 the line said "(1 policies, 1 error(s))".
        $out = Join-Path $script:Root 'agree'
        $said = @(& $script:Cycle -OutRoot $out 6>&1 | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | ForEach-Object { "$($_.MessageData)" })
        @($said | Where-Object { $_ -like 'Snapshot: *' }) | Should -BeLike 'Snapshot: * (8 policies, 0 errors)'
        Mock Export-PostureCaSnapshot {
            $folder = Join-Path $OutRoot "$((Get-Date).ToString('yyyyMMdd-HHmm'))-ca"
            if (Test-Path $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
            Copy-Item -Path $env:TKP_TEST_AFTER -Destination $folder -Recurse
            [pscustomobject]@{ Folder = $folder; PolicyCount = 1; Errors = 1 }
        }
        $said = @(& $script:Cycle -OutRoot (Join-Path $script:Root 'agree-one') 6>&1 | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | ForEach-Object { "$($_.MessageData)" })
        @($said | Where-Object { $_ -like 'Snapshot: *' }) | Should -BeLike 'Snapshot: * (1 policy, 1 error)'
    }

    It 'compares with the previous run, posts to Teams and fails the job on risk' {
        $out = Join-Path $script:Root 'second'
        New-Item -ItemType Directory -Path $out -Force | Out-Null
        Copy-Item -Path $script:Fx.Before -Destination (Join-Path $out '20260101-0000-ca') -Recurse
        Remove-Item -LiteralPath $env:TKP_TEST_POSTED -ErrorAction SilentlyContinue
        { & $script:Cycle -OutRoot $out -TeamsWebhookUrl 'https://example.invalid/webhook' -FailOnRiskRelevantChange -InformationAction SilentlyContinue -WarningAction SilentlyContinue } |
            Should -Throw '*9 risk-relevant Conditional Access changes*'
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://example.invalid/webhook' -and $Method -eq 'Post' }
        $card = Get-Content -Raw -LiteralPath $env:TKP_TEST_POSTED | ConvertFrom-Json
        $card.attachments[0].content.body[0].text | Should -Be 'Conditional Access: 9 risk-relevant changes'
        $card.attachments[0].content.body[2].facts.title | Should -Contain 'breakGlassExclusionRemoved'
        Get-ChildItem -Path $out -Directory | Where-Object Name -ne '20260101-0000-ca' | ForEach-Object { Join-Path $_.FullName 'ca-changes.html' } | Should -Exist
    }

    It 'returns normally on risk without -FailOnRiskRelevantChange and skips Teams without a webhook' {
        $out = Join-Path $script:Root 'third'
        New-Item -ItemType Directory -Path $out -Force | Out-Null
        Copy-Item -Path $script:Fx.Before -Destination (Join-Path $out '20260101-0000-ca') -Recurse
        $r = & $script:Cycle -OutRoot $out -InformationAction SilentlyContinue -WarningAction SilentlyContinue
        $r.HasRiskRelevantChanges | Should -BeTrue
        $r.RiskRelevantCount | Should -Be 9
        $r.Previous | Should -Be (Join-Path $out '20260101-0000-ca')
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly -Scope It
    }

    It 'emails through Graph on risk when -EmailTo is set, with the report attached' {
        $out = Join-Path $script:Root 'email'
        New-Item -ItemType Directory -Path $out -Force | Out-Null
        Copy-Item -Path $script:Fx.Before -Destination (Join-Path $out '20260101-0000-ca') -Recurse
        Mock Get-MgContext { [pscustomobject]@{ Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Group.Read.All', 'Mail.Send') } }
        Mock Invoke-MgGraphRequest { Set-Content -LiteralPath $env:TKP_TEST_POSTED -Value $Body; $null }
        Remove-Item -LiteralPath $env:TKP_TEST_POSTED -ErrorAction SilentlyContinue
        $r = & $script:Cycle -OutRoot $out -EmailTo 'secops@contoso.example' -EmailFrom 'ca-monitor@contoso.example' -InformationAction SilentlyContinue -WarningAction SilentlyContinue
        $r.Notified | Should -Be @('email:graph')
        Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter { $Uri -like '*/users/ca-monitor%40contoso.example/sendMail' }
        $payload = Get-Content -Raw -LiteralPath $env:TKP_TEST_POSTED | ConvertFrom-Json
        $payload.message.subject | Should -Match '^Conditional Access: 9 risk-relevant changes \(00000000-aaaa'
        $payload.message.attachments[0].name | Should -Be 'ca-changes.html'
    }

    It 'does not email a quiet night unless -EmailAlways' {
        $out = Join-Path $script:Root 'quiet'
        New-Item -ItemType Directory -Path $out -Force | Out-Null
        Copy-Item -Path $script:Fx.After -Destination (Join-Path $out '20260101-0000-ca') -Recurse
        Mock Get-MgContext { [pscustomobject]@{ Scopes = @('Mail.Send') } }
        Mock Invoke-MgGraphRequest { $null }
        $r = & $script:Cycle -OutRoot $out -EmailTo 'secops@contoso.example' -EmailFrom 'm@contoso.example' -InformationAction SilentlyContinue
        $r.HasRiskRelevantChanges | Should -BeFalse
        $r.Notified | Should -BeNullOrEmpty
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly -Scope It
        $r2 = & $script:Cycle -OutRoot $out -EmailTo 'secops@contoso.example' -EmailFrom 'm@contoso.example' -EmailAlways -InformationAction SilentlyContinue
        $r2.Notified | Should -Be @('email:graph')
    }

    It 'requires -EmailFrom with -EmailTo' {
        { & $script:Cycle -OutRoot (Join-Path $script:Root 'nofrom') -EmailTo 'a@contoso.example' } | Should -Throw '*-EmailFrom is required*'
    }

    It 'prunes the oldest runs beyond KeepRuns' {
        $out = Join-Path $script:Root 'prune'
        New-Item -ItemType Directory -Path $out -Force | Out-Null
        foreach ($stamp in '20250101-0000', '20250102-0000', '20250103-0000') { Copy-Item -Path $script:Fx.Before -Destination (Join-Path $out "$stamp-ca") -Recurse }
        $r = & $script:Cycle -OutRoot $out -KeepRuns 2 -InformationAction SilentlyContinue -WarningAction SilentlyContinue
        $r.Pruned | Should -Be @('20250101-0000-ca', '20250102-0000-ca')
        (Get-ChildItem -Path $out -Directory).Count | Should -Be 2
        Join-Path $out '20250103-0000-ca' | Should -Exist
    }

    It 'counts the runs with -KeepRuns on a first run, with one earlier run, and with several' {
        # Under strict mode a single run, which a first run always is, has no .Count of its own.
        $first = Join-Path $script:Root 'prune-first'
        $r = & $script:Cycle -OutRoot $first -KeepRuns 2 -InformationAction SilentlyContinue -WarningAction SilentlyContinue
        @($r.Pruned).Count | Should -Be 0
        @(Get-ChildItem -Path $first -Directory).Count | Should -Be 1

        $one = Join-Path $script:Root 'prune-one-earlier'
        New-Item -ItemType Directory -Path $one -Force | Out-Null
        Copy-Item -Path $script:Fx.Before -Destination (Join-Path $one '20250101-0000-ca') -Recurse
        $r = & $script:Cycle -OutRoot $one -KeepRuns 1 -InformationAction SilentlyContinue -WarningAction SilentlyContinue
        $r.Pruned | Should -Be @('20250101-0000-ca')
        @(Get-ChildItem -Path $one -Directory | ForEach-Object { $_.Name }) | Should -Be @(Split-Path $r.Snapshot -Leaf)

        $several = Join-Path $script:Root 'prune-several'
        New-Item -ItemType Directory -Path $several -Force | Out-Null
        foreach ($stamp in '20250101-0000', '20250102-0000', '20250103-0000') { Copy-Item -Path $script:Fx.Before -Destination (Join-Path $several "$stamp-ca") -Recurse }
        $r = & $script:Cycle -OutRoot $several -KeepRuns 3 -InformationAction SilentlyContinue -WarningAction SilentlyContinue
        $r.Pruned | Should -Be @('20250101-0000-ca')
        @(Get-ChildItem -Path $several -Directory).Count | Should -Be 3
    }

    It 'returns normally with -FailOnRiskRelevantChange on a night that read the policies and found no change' {
        $out = Join-Path $script:Root 'quiet-fail-switch'
        New-Item -ItemType Directory -Path $out -Force | Out-Null
        Copy-Item -Path $script:Fx.After -Destination (Join-Path $out '20260101-0000-ca') -Recurse
        $r = & $script:Cycle -OutRoot $out -FailOnRiskRelevantChange -InformationAction SilentlyContinue -WarningAction SilentlyContinue
        $r.HasRiskRelevantChanges | Should -BeFalse
        $r.RiskRelevantCount | Should -Be 0
        $r.Previous | Should -Be (Join-Path $out '20260101-0000-ca')
    }

    Context 'a comparison that does not say how many risk-relevant changes it found' {
        BeforeAll {
            # HasRiskRelevantChanges false and no RiskRelevantCount at all: a count that was not read is never none.
            Mock Compare-PostureCaSnapshot {
                [pscustomobject]@{
                    Files                  = @()
                    Counts                 = [pscustomobject]@{ added = 0; removed = 0; renamed = 0; stateChanged = 0; modified = 1; locations = 0; strengths = 0; scope = 0 }
                    Diff                   = [pscustomobject]@{ risk = @(); after = [pscustomobject]@{ tenantId = '00000000-aaaa-bbbb-cccc-000000000000' } }
                    HasRiskRelevantChanges = $false
                }
            }
            $script:UnknownOut = {
                param([string] $Name)
                $out = Join-Path $script:Root $Name
                New-Item -ItemType Directory -Path $out -Force | Out-Null
                Copy-Item -Path $script:Fx.Before -Destination (Join-Path $out '20260101-0000-ca') -Recurse
                $out
            }
        }

        It 'posts to Teams and emails that it could not tell how many, and says the changes are unknown' {
            $out = & $script:UnknownOut 'unknown-count'
            $env:TKP_TEST_MAILED = Join-Path $script:Root 'mailed.json'
            Mock Get-MgContext { [pscustomobject]@{ Scopes = @('Mail.Send') } }
            Mock Invoke-MgGraphRequest { Set-Content -LiteralPath $env:TKP_TEST_MAILED -Value $Body; $null }
            Remove-Item -LiteralPath $env:TKP_TEST_POSTED, $env:TKP_TEST_MAILED -ErrorAction SilentlyContinue
            try {
                $r = & $script:Cycle -OutRoot $out -TeamsWebhookUrl 'https://example.invalid/webhook' -EmailTo 'secops@contoso.example' -EmailFrom 'm@contoso.example' -InformationAction SilentlyContinue -WarningAction SilentlyContinue
                Should -Invoke Invoke-RestMethod -Times 1 -Exactly -Scope It -ParameterFilter { $Uri -eq 'https://example.invalid/webhook' -and $Method -eq 'Post' }
                $card = Get-Content -Raw -LiteralPath $env:TKP_TEST_POSTED | ConvertFrom-Json
                $card.attachments[0].content.body[0].text | Should -Be 'Conditional Access: could not tell how many risk-relevant changes there are'
                Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -Scope It -ParameterFilter { $Uri -like '*/sendMail' }
                (Get-Content -Raw -LiteralPath $env:TKP_TEST_MAILED | ConvertFrom-Json).message.subject | Should -BeLike 'Conditional Access: could not tell how many risk-relevant changes there are*' -Because 'no -EmailAlways: the mail goes out because the count is not known'
                $r.Notified | Should -Be @('teams', 'email:graph')
                $null -eq $r.HasRiskRelevantChanges | Should -BeTrue -Because 'whether anything risk-relevant changed is not known, which is not false'
                $null -eq $r.RiskRelevantCount | Should -BeTrue
            }
            finally { Remove-Item Env:TKP_TEST_MAILED -ErrorAction SilentlyContinue }
        }

        It 'fails the job with -FailOnRiskRelevantChange and says the count is not known' {
            $out = & $script:UnknownOut 'unknown-count-fail'
            { & $script:Cycle -OutRoot $out -FailOnRiskRelevantChange -InformationAction SilentlyContinue -WarningAction SilentlyContinue } |
                Should -Throw '*did not say how many risk-relevant Conditional Access changes it found*not known*'
        }
    }

    It 'compares with the last run that read the whole snapshot, never with a later one whose policies read failed' {
        $out = Join-Path $script:Root 'after-a-refused-night'
        New-Item -ItemType Directory -Path $out -Force | Out-Null
        Copy-Item -Path $script:Fx.Before -Destination (Join-Path $out '20260101-0000-ca') -Recurse
        # The night after, Graph refused the policies read: the export wrote neither the policies nor the two files
        # built from them (tests/Export-PostureCaSnapshot.Tests.ps1, 'a refused read').
        $refused = Join-Path $out '20260102-0000-ca'
        Copy-Item -Path $script:Fx.Before -Destination $refused -Recurse
        Remove-Item -LiteralPath (Join-Path $refused 'policies.json'), (Join-Path $refused 'resolved-names.json'), (Join-Path $refused 'group-scope.json')
        $r = & $script:Cycle -OutRoot $out -InformationAction SilentlyContinue -WarningAction SilentlyContinue
        $r.Previous | Should -Be (Join-Path $out '20260101-0000-ca')
        $r.RiskRelevantCount | Should -Be 9
        @($r.NotRead).Count | Should -Be 0
    }
}

Describe 'ca-snapshot-cycle.ps1 when Graph refuses the policies read' {
    BeforeAll {
        # The export runs for real. Only the Graph wrapper is stood in for: it refuses the policies read with a 403,
        # as Invoke-PostureGraphRequest reports one, and answers every other read with an empty list. The run before
        # it is the fixture's "before" snapshot, eight policies.
        Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = '00000000-aaaa-bbbb-cccc-000000000000'; Account = 'ca-monitor@contoso.example'; AuthType = 'AppOnly'; Scopes = @('Policy.Read.All', 'Directory.Read.All') } }
        Mock -ModuleName TenantKeep.Posture Start-Transcript { }
        Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
        Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest { @() }
        Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest {
            throw 'Response status code does not indicate success: Forbidden (Forbidden). [GET https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies] Insufficient privileges to complete the operation.'
        } -ParameterFilter { $Uri -eq 'identity/conditionalAccess/policies' }
        $script:NightAfter = {
            param([string] $Name)
            $out = Join-Path $script:Root $Name
            New-Item -ItemType Directory -Path $out -Force | Out-Null
            Copy-Item -Path $script:Fx.Before -Destination (Join-Path $out '20260101-0000-ca') -Recurse
            $out
        }
    }

    It 'posts the could-not-read notice to Teams, not every policy removed, and compares nothing' {
        $out = & $script:NightAfter 'refused-teams'
        Remove-Item -LiteralPath $env:TKP_TEST_POSTED -ErrorAction SilentlyContinue
        $r = & $script:Cycle -OutRoot $out -TeamsWebhookUrl 'https://example.invalid/webhook' -InformationAction SilentlyContinue -WarningAction SilentlyContinue
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly -Scope It -ParameterFilter { $Uri -eq 'https://example.invalid/webhook' }
        $posted = Get-Content -Raw -LiteralPath $env:TKP_TEST_POSTED
        $posted | Should -Not -Match 'enabledPolicyRemoved' -Because 'a refused read is not a tenant whose policies were deleted'
        $card = $posted | ConvertFrom-Json
        $card.attachments[0].content.body[0].text | Should -Be 'Conditional Access: could not read the policies'
        $card.attachments[0].content.body[1].text | Should -Match 'was not compared'
        Join-Path $r.Snapshot 'policies.json' | Should -Not -Exist
        $r.NotRead | Should -Be @('policies.json', 'resolved-names.json', 'group-scope.json')
        $r.Previous | Should -Be (Join-Path $out '20260101-0000-ca')
        @($r.ChangeReports).Count | Should -Be 0
        Join-Path $r.Snapshot 'ca-changes.html' | Should -Not -Exist
        @($r.Documents).Count | Should -Be 0
        $null -eq $r.HasRiskRelevantChanges | Should -BeTrue -Because 'whether anything changed is unknown'
        $null -eq $r.RiskRelevantCount | Should -BeTrue
        $r.Notified | Should -Be @('teams')
        $r.CheckCounts.pass + $r.CheckCounts.fail | Should -Be 0 -Because 'with no policies read every Conditional Access check is not evaluated'
    }

    It 'emails the notice without -EmailAlways and fails the job with -FailOnRiskRelevantChange' {
        $out = & $script:NightAfter 'refused-email'
        Mock Get-MgContext { [pscustomobject]@{ Scopes = @('Mail.Send') } }
        Mock Invoke-MgGraphRequest { Set-Content -LiteralPath $env:TKP_TEST_POSTED -Value $Body; $null }
        Remove-Item -LiteralPath $env:TKP_TEST_POSTED -ErrorAction SilentlyContinue
        { & $script:Cycle -OutRoot $out -EmailTo 'secops@contoso.example' -EmailFrom 'ca-monitor@contoso.example' -FailOnRiskRelevantChange -InformationAction SilentlyContinue -WarningAction SilentlyContinue } |
            Should -Throw 'Nothing was read tonight: the Conditional Access policies could not be read*there is no new snapshot to compare*'
        Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -Scope It -ParameterFilter { $Uri -like '*/users/ca-monitor%40contoso.example/sendMail' }
        $payload = Get-Content -Raw -LiteralPath $env:TKP_TEST_POSTED | ConvertFrom-Json
        $payload.message.subject | Should -Be 'Conditional Access: could not read the policies (00000000-aaaa-bbbb-cccc-000000000000)'
        $payload.message.body.content | Should -Match 'Missing from the snapshot: policies\.json, resolved-names\.json, group-scope\.json\.'
        $payload.message.body.content | Should -Match '20260101-0000-ca'
        @($payload.message.attachments).Count | Should -Be 0
    }

    It 'fails a night that read nothing with its own message, never as a risk-relevant change' {
        $out = & $script:NightAfter 'refused-message'
        $thrown = $(try { & $script:Cycle -OutRoot $out -FailOnRiskRelevantChange -InformationAction SilentlyContinue -WarningAction SilentlyContinue; $null } catch { $_.Exception.Message })
        $thrown | Should -Match '^Nothing was read tonight: '
        $thrown | Should -Match 'policies\.json, resolved-names\.json, group-scope\.json missing'
        $thrown | Should -Not -Match 'risk-relevant' -Because 'nothing was compared, so no change of any kind was found'
    }

    It 'fails a night whose sign-in failed with the same message, before any folder is written' {
        $out = & $script:NightAfter 'signin-failed'
        Mock -ModuleName TenantKeep.Posture Get-MgContext { $null }
        $thrown = $(try { & $script:Cycle -OutRoot $out -FailOnRiskRelevantChange -InformationAction SilentlyContinue -WarningAction SilentlyContinue; $null } catch { $_.Exception.Message })
        $thrown | Should -Match '^Nothing was read tonight: the Conditional Access snapshot did not start \(.*No Microsoft Graph session'
        $thrown | Should -Not -Match 'risk-relevant'
        @(Get-ChildItem -Path $out -Directory | ForEach-Object { $_.Name }) | Should -Be @('20260101-0000-ca') -Because 'no snapshot was taken'
    }

    It 'fails a night whose sign-in failed with the same message without -FailOnRiskRelevantChange too' {
        $out = & $script:NightAfter 'signin-failed-no-switch'
        Mock -ModuleName TenantKeep.Posture Get-MgContext { $null }
        $thrown = $(try { & $script:Cycle -OutRoot $out -InformationAction SilentlyContinue -WarningAction SilentlyContinue; $null } catch { $_.Exception.Message })
        $thrown | Should -Match '^Nothing was read tonight: the Conditional Access snapshot did not start \(.*No Microsoft Graph session'
        @(Get-ChildItem -Path $out -Directory | ForEach-Object { $_.Name }) | Should -Be @('20260101-0000-ca') -Because 'no snapshot was taken'
    }

    It 'says the snapshot did not finish, not that it did not start, when it stopped after reading the policies' {
        $out = & $script:NightAfter 'stopped-after-policies'
        Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest { @() } -ParameterFilter { $Uri -eq 'identity/conditionalAccess/policies' }
        Mock -ModuleName TenantKeep.Posture Get-PostureCaReference { throw 'A policy could not be walked.' }
        $thrown = $(try { & $script:Cycle -OutRoot $out -InformationAction SilentlyContinue -WarningAction SilentlyContinue; $null } catch { $_.Exception.Message })
        $new = @(Get-ChildItem -Path $out -Directory | Where-Object { $_.Name -ne '20260101-0000-ca' })
        $new.Count | Should -Be 1 -Because 'the snapshot started and wrote what it had read'
        Join-Path $new[0].FullName 'policies.json' | Should -Exist
        $thrown | Should -Match '^The Conditional Access snapshot did not finish \(A policy could not be walked\), so nothing was compared and whether anything changed is unknown\.'
        $thrown | Should -Match ([regex]::Escape($new[0].FullName))
        $thrown | Should -Not -Match 'did not start|Nothing was read tonight|risk-relevant'
    }

    It 'says nothing was read and the snapshot did not finish, when it stopped with no policies read' {
        $out = & $script:NightAfter 'stopped-no-policies'
        Mock -ModuleName TenantKeep.Posture Get-PostureModuleVersionUsed { throw 'The module list could not be read.' }
        $thrown = $(try { & $script:Cycle -OutRoot $out -FailOnRiskRelevantChange -InformationAction SilentlyContinue -WarningAction SilentlyContinue; $null } catch { $_.Exception.Message })
        $new = @(Get-ChildItem -Path $out -Directory | Where-Object { $_.Name -ne '20260101-0000-ca' })
        $new.Count | Should -Be 1
        Join-Path $new[0].FullName 'policies.json' | Should -Not -Exist
        $thrown | Should -Match '^Nothing was read tonight: the Conditional Access snapshot did not finish \(The module list could not be read\), so there is no new snapshot to compare\.'
        $thrown | Should -Not -Match 'did not start|risk-relevant'
    }

    It 'fails a night that read the policies but not the whole snapshot, and says nothing was compared' {
        $out = & $script:NightAfter 'locations-refused'
        Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest { @() } -ParameterFilter { $Uri -eq 'identity/conditionalAccess/policies' }
        Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest { throw 'Response status code does not indicate success: Forbidden (Forbidden).' } -ParameterFilter { $Uri -eq 'identity/conditionalAccess/namedLocations' }
        $thrown = $(try { & $script:Cycle -OutRoot $out -FailOnRiskRelevantChange -InformationAction SilentlyContinue -WarningAction SilentlyContinue; $null } catch { $_.Exception.Message })
        $thrown | Should -Match '^The Conditional Access snapshot could not be read whole \(named-locations\.json, resolved-names\.json, group-scope\.json missing\), so nothing was compared'
        $thrown | Should -Not -Match 'risk-relevant'
    }

    It 'keeps the last whole snapshot through a refused night with -KeepRuns 1, so the next whole night is compared with it' {
        $out = & $script:NightAfter 'refused-keep-one'
        Remove-Item -LiteralPath $env:TKP_TEST_POSTED -ErrorAction SilentlyContinue
        $r = & $script:Cycle -OutRoot $out -KeepRuns 1 -TeamsWebhookUrl 'https://example.invalid/webhook' -InformationAction SilentlyContinue -WarningAction SilentlyContinue
        (Get-Content -Raw -LiteralPath $env:TKP_TEST_POSTED | ConvertFrom-Json).attachments[0].content.body[3].text | Should -Be 'The next run that reads the whole snapshot is compared with 20260101-0000-ca.'
        @($r.Pruned).Count | Should -Be 0 -Because 'the notice the same run sent promises the next whole run is compared with it'
        Join-Path $out '20260101-0000-ca' | Should -Exist
        Join-Path $r.Snapshot 'metadata.json' | Should -Exist

        # The night after reads the whole snapshot: the fixture's "after", nine risk-relevant changes from "before".
        $next = (Get-Date).AddDays(1).ToString('yyyyMMdd-HHmm') + '-ca'
        $env:TKP_TEST_NEXT = $next
        Mock Export-PostureCaSnapshot {
            $folder = Join-Path $OutRoot $env:TKP_TEST_NEXT
            Copy-Item -Path $env:TKP_TEST_AFTER -Destination $folder -Recurse
            [pscustomobject]@{ Folder = $folder; PolicyCount = 8; Errors = 0 }
        }
        try {
            { & $script:Cycle -OutRoot $out -KeepRuns 1 -FailOnRiskRelevantChange -InformationAction SilentlyContinue -WarningAction SilentlyContinue } |
                Should -Throw '*9 risk-relevant Conditional Access changes*'
        }
        finally { Remove-Item Env:TKP_TEST_NEXT -ErrorAction SilentlyContinue }
        @(Get-ChildItem -Path $out -Directory | ForEach-Object { $_.Name }) | Should -Be @($next) -Because 'a whole night prunes as before'
    }

    It 'posts and emails the notice with a brand that names no client, labelled with the tenant id' {
        $out = & $script:NightAfter 'refused-brand'
        $brand = Join-Path $script:Root 'brand-no-client.json'
        @{ preparedBy = @{ name = 'Example MSP' } } | ConvertTo-Json | Set-Content -LiteralPath $brand
        Mock Get-MgContext { [pscustomobject]@{ Scopes = @('Mail.Send') } }
        Mock Invoke-MgGraphRequest { Set-Content -LiteralPath $env:TKP_TEST_POSTED -Value $Body; $null }
        $r = & $script:Cycle -OutRoot $out -Brand $brand -TeamsWebhookUrl 'https://example.invalid/webhook' -EmailTo 'secops@contoso.example' -EmailFrom 'ca-monitor@contoso.example' -InformationAction SilentlyContinue -WarningAction SilentlyContinue
        $r.Notified | Should -Be @('teams', 'email:graph')
        (Get-Content -Raw -LiteralPath $env:TKP_TEST_POSTED | ConvertFrom-Json).message.subject | Should -Be 'Conditional Access: could not read the policies (00000000-aaaa-bbbb-cccc-000000000000)'

        $named = Join-Path $script:Root 'brand-client.json'
        @{ preparedBy = @{ name = 'Example MSP' }; client = @{ name = 'Contoso Ltd' } } | ConvertTo-Json | Set-Content -LiteralPath $named
        $null = & $script:Cycle -OutRoot $out -Brand $named -EmailTo 'secops@contoso.example' -EmailFrom 'ca-monitor@contoso.example' -InformationAction SilentlyContinue -WarningAction SilentlyContinue
        (Get-Content -Raw -LiteralPath $env:TKP_TEST_POSTED | ConvertFrom-Json).message.subject | Should -Be 'Conditional Access: could not read the policies (Contoso Ltd)'
    }
}

Describe 'automation-runbook.ps1 chooses the run to compare with' {
    BeforeAll {
        # The function the runbook picks the run to download with, loaded from the runbook's own text. The runbook
        # itself signs in with the account's identity, so it is not run here.
        $script:Runbook = Join-Path $PSScriptRoot '..' 'deploy' 'schedules' 'automation-runbook.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Runbook, [ref]$null, [ref]$null)
        foreach ($name in 'Select-CaPreviousRun', 'Get-CaResultNotRead', 'Get-CaNotReadMessage', 'Select-CaRunToPrune', 'Get-CaRiskMessage') {
            $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }.GetNewClosure(), $true)
            $fn | Should -Not -BeNullOrEmpty -Because "the runbook defines $name"
            . ([scriptblock]::Create($fn.Extent.Text))
        }
        $script:WholeRun = { param([string] $Run) foreach ($n in 'policies', 'named-locations', 'auth-strengths', 'auth-context', 'resolved-names', 'group-scope', 'metadata') { "$Run/$n.json" } }
    }

    It 'takes the newest run that holds a whole snapshot, not a later one whose policies read was refused' {
        $refused = @(& $script:WholeRun '20260102-0000-ca' | Where-Object { $_ -notmatch '/(policies|resolved-names|group-scope)\.json$' }) + @('20260102-0000-ca/errors.txt')
        Select-CaPreviousRun -BlobName (@(& $script:WholeRun '20260101-0000-ca') + $refused) | Should -Be '20260101-0000-ca'
    }

    It 'takes the newest of the whole runs, and none when no run is whole' {
        Select-CaPreviousRun -BlobName (@(& $script:WholeRun '20260103-0000-ca') + @(& $script:WholeRun '20260101-0000-ca')) | Should -Be '20260103-0000-ca'
        Select-CaPreviousRun -BlobName @('20260102-0000-ca/metadata.json', 'other/policies.json') | Should -BeNullOrEmpty
        Select-CaPreviousRun -BlobName @() | Should -BeNullOrEmpty
    }

    It 'prunes beyond TENANTKEEP_KEEP_RUNS, but keeps the run it downloaded while its own run is not whole' {
        $whole = [pscustomobject]@{ Snapshot = 'x'; NotRead = @() }
        $refused = [pscustomobject]@{ Snapshot = 'x'; NotRead = @('policies.json', 'resolved-names.json', 'group-scope.json') }
        $two = '20260101-0000-ca', '20260102-0000-ca'
        Select-CaRunToPrune -RunName $two -KeepRuns 1 -Latest '20260101-0000-ca' -Result $whole | Should -Be '20260101-0000-ca'
        @(Select-CaRunToPrune -RunName $two -KeepRuns 1 -Latest '20260101-0000-ca' -Result $refused).Count | Should -Be 0 -Because 'the next job downloads it, and the notice says so'
        @(Select-CaRunToPrune -RunName $two -KeepRuns 1 -Latest '20260101-0000-ca' -Result $null).Count | Should -Be 0 -Because 'the cycle failed, so nothing newer was compared'
        # Two refused nights with a count of 2: the older of them goes, the whole run they followed stays.
        Select-CaRunToPrune -RunName '20260104-0000-ca', '20260101-0000-ca', '20260103-0000-ca', '20260102-0000-ca' -KeepRuns 2 -Latest '20260102-0000-ca' -Result $refused | Should -Be '20260101-0000-ca'
        @(Select-CaRunToPrune -RunName $two -KeepRuns 1 -Latest '' -Result $refused) | Should -Be @('20260101-0000-ca') -Because 'no run was downloaded, so none is kept'
        @(Select-CaRunToPrune -RunName $two -KeepRuns 0 -Latest '20260101-0000-ca' -Result $whole).Count | Should -Be 0
    }

    It 'reads NotRead from a cycle result that has it, and nothing from one that does not' {
        Get-CaResultNotRead -Result ([pscustomobject]@{ Snapshot = 'x'; NotRead = @('policies.json') }) | Should -Be 'policies.json'
        @(Get-CaResultNotRead -Result ([pscustomobject]@{ Snapshot = 'x'; HasRiskRelevantChanges = $false })).Count | Should -Be 0 -Because 'a cycle script from before 0.4.1 returns no NotRead'
        @(Get-CaResultNotRead -Result $null).Count | Should -Be 0
    }

    It 'fails a night that read nothing with its own message, and a night read in part with the other' {
        $nothing = Get-CaNotReadMessage -NotRead 'policies.json', 'resolved-names.json', 'group-scope.json' -Where 'ca-runs/20260102-0000-ca/'
        $nothing | Should -Match '^Nothing was read tonight: the Conditional Access policies could not be read \(policies\.json, resolved-names\.json, group-scope\.json missing\)'
        $nothing | Should -Not -Match 'risk-relevant'
        $part = Get-CaNotReadMessage -NotRead 'named-locations.json' -Where 'ca-runs/20260102-0000-ca/'
        $part | Should -Match '^The Conditional Access snapshot could not be read whole \(named-locations\.json missing\), so nothing was compared\. Uploaded to ca-runs/20260102-0000-ca/'
    }

    It 'says nothing was read tonight when the sign-in to Graph failed, with Graph''s own error' {
        $m = Get-CaNotReadMessage -SignInFailed "ManagedIdentityCredential authentication failed.`nStatus: 400 (Bad Request)"
        $m | Should -Be 'Nothing was read tonight: the sign-in to Microsoft Graph failed (ManagedIdentityCredential authentication failed. Status: 400 (Bad Request)), so there is no new snapshot to compare.'
    }

    It 'fails a compared night on risk-relevant changes and on a count the comparison did not give, and not on none' {
        $where = 'ca-runs/20260102-0000-ca/ca-changes.html'
        Get-CaRiskMessage -Result ([pscustomobject]@{ Snapshot = 'x'; NotRead = @(); RiskRelevantCount = 2; HasRiskRelevantChanges = $true }) -Where $where |
            Should -Be "2 risk-relevant Conditional Access changes. Report uploaded to $where"
        Get-CaRiskMessage -Result ([pscustomobject]@{ Snapshot = 'x'; NotRead = @(); RiskRelevantCount = 1; HasRiskRelevantChanges = $true }) -Where $where | Should -BeLike '1 risk-relevant Conditional Access change. *'
        # Before 2026-12-10 the job read $null as false and ended normally, so no alert fired on a count nobody knew.
        Get-CaRiskMessage -Result ([pscustomobject]@{ Snapshot = 'x'; NotRead = @(); RiskRelevantCount = $null; HasRiskRelevantChanges = $null }) -Where $where |
            Should -Be "The comparison did not say how many risk-relevant Conditional Access changes it found, so whether anything risk-relevant changed is not known. Report uploaded to $where"
        Get-CaRiskMessage -Result ([pscustomobject]@{ Snapshot = 'x'; NotRead = @(); RiskRelevantCount = 0; HasRiskRelevantChanges = $false }) -Where $where | Should -BeNullOrEmpty
        Get-CaRiskMessage -Result ([pscustomobject]@{ Snapshot = 'x'; NotRead = @('policies.json'); RiskRelevantCount = $null; HasRiskRelevantChanges = $null }) -Where $where | Should -BeNullOrEmpty -Because 'Get-CaNotReadMessage says why a night that was not compared fails'
        Get-CaRiskMessage -Result $null -Where $where | Should -BeNullOrEmpty
        $text = Get-Content -Raw -LiteralPath $script:Runbook
        $text | Should -Match '\$riskMessage = Get-CaRiskMessage -Result \$result -Where '
        $text | Should -Match 'if \(\$riskMessage\) \{ throw \$riskMessage \}'
    }

    It 'fails the job with that message when Connect-MgGraph fails' {
        # Stand-ins for the Automation sandbox's commands: functions come before cmdlets, so none of these reaches Azure.
        function Get-AutomationVariable { param([string] $Name) if ($Name -eq 'TENANTKEEP_CONTAINER_URL') { 'https://stcontoso.blob.core.windows.net/ca-runs' } else { '' } }
        function Connect-AzAccount { param([switch] $Identity) [pscustomobject]@{} }
        function Connect-MgGraph { param([switch] $Identity, [switch] $NoWelcome) throw 'ManagedIdentityCredential authentication failed: the identity has no access token.' }
        $thrown = $(try { $null = & $script:Runbook 2>$null 6>$null; $null } catch { $_.Exception.Message })
        $thrown | Should -Be 'Nothing was read tonight: the sign-in to Microsoft Graph failed (ManagedIdentityCredential authentication failed: the identity has no access token), so there is no new snapshot to compare.'
    }

    It 'downloads, prunes and fails the job through those functions' {
        $text = Get-Content -Raw -LiteralPath $script:Runbook
        $text | Should -Match '\$latest = Select-CaPreviousRun -BlobName'
        $text | Should -Match 'foreach \(\$old in @\(Select-CaRunToPrune -RunName \$all -KeepRuns \$keepRuns -Latest \$latest -Result \$result\)\)'
        $text | Should -Match '\$notRead = @\(Get-CaResultNotRead -Result \$result\)'
        $text | Should -Match 'throw \(Get-CaNotReadMessage -NotRead \$notRead -Where '
        # Case-sensitive: the job's own variable is $result; Get-CaResultNotRead reads $Result.NotRead behind its guard.
        $text | Should -Not -MatchExactly '\$result\.NotRead' -Because 'a result without the property would stop the job under strict mode'
    }
}

Describe 'github-action.yml signs in to Graph' {
    BeforeAll {
        # The sign-in step's script, taken from the workflow as GitHub would run it.
        $yaml = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot '..' 'deploy' 'schedules' 'github-action.yml'))
        $at = [array]::FindIndex([string[]]$yaml, [Predicate[string]] { param($l) $l -match '^\s*- name: Sign in to Graph' })
        $at | Should -BeGreaterOrEqual 0 -Because 'the workflow has a sign-in step'
        $run = $at + 1; while ($yaml[$run] -notmatch '^\s*run: \|\s*$') { $run++ }
        $indent = ($yaml[$run] -replace '^(\s*).*', '$1').Length
        $body = [System.Collections.Generic.List[string]]::new()
        for ($i = $run + 1; $i -lt $yaml.Count; $i++) {
            if ($yaml[$i].Trim() -and ($yaml[$i] -replace '^(\s*).*', '$1').Length -le $indent) { break }
            $body.Add($yaml[$i])
        }
        $script:SignInStep = [scriptblock]::Create(($body -join "`n"))
    }

    It 'fails the step with "Nothing was read tonight" and Graph''s own error when the sign-in fails' {
        # A mock, not a function: the file's first BeforeAll mocks Invoke-RestMethod, and a mock comes first.
        Mock Invoke-RestMethod { [pscustomobject]@{ value = 'jwt'; access_token = 'token' } }
        function Connect-MgGraph { param([securestring] $AccessToken, [switch] $NoWelcome) throw 'InvalidAuthenticationToken: Access token validation failure.' }
        $env:ACTIONS_ID_TOKEN_REQUEST_URL = 'https://token.example.invalid/?x=1'; $env:ACTIONS_ID_TOKEN_REQUEST_TOKEN = 't'
        $env:AZURE_CLIENT_ID = '00000000-0000-0000-0000-000000000001'; $env:AZURE_TENANT_ID = '00000000-0000-0000-0000-000000000002'
        try { $thrown = $(try { $null = & $script:SignInStep; $null } catch { $_.Exception.Message }) }
        finally { Remove-Item Env:ACTIONS_ID_TOKEN_REQUEST_URL, Env:ACTIONS_ID_TOKEN_REQUEST_TOKEN, Env:AZURE_CLIENT_ID, Env:AZURE_TENANT_ID -ErrorAction SilentlyContinue }
        $thrown | Should -Be 'Nothing was read tonight: the sign-in to Microsoft Graph failed (InvalidAuthenticationToken: Access token validation failure), so there is no new snapshot to compare.'
    }

    It 'fails the step the same way when the token exchange is refused' {
        Mock Invoke-RestMethod { [pscustomobject]@{ value = 'jwt' } }
        Mock Invoke-RestMethod { throw 'AADSTS70021: No matching federated identity record found for presented assertion.' } -ParameterFilter { $Method -eq 'Post' }
        function Connect-MgGraph { throw 'Connect-MgGraph was called without a token.' }
        $env:ACTIONS_ID_TOKEN_REQUEST_URL = 'https://token.example.invalid/?x=1'; $env:ACTIONS_ID_TOKEN_REQUEST_TOKEN = 't'
        $env:AZURE_CLIENT_ID = '00000000-0000-0000-0000-000000000001'; $env:AZURE_TENANT_ID = '00000000-0000-0000-0000-000000000002'
        try { $thrown = $(try { $null = & $script:SignInStep; $null } catch { $_.Exception.Message }) }
        finally { Remove-Item Env:ACTIONS_ID_TOKEN_REQUEST_URL, Env:ACTIONS_ID_TOKEN_REQUEST_TOKEN, Env:AZURE_CLIENT_ID, Env:AZURE_TENANT_ID -ErrorAction SilentlyContinue }
        $thrown | Should -Match '^Nothing was read tonight: the sign-in to Microsoft Graph failed \(AADSTS70021: No matching federated identity record found for presented assertion\), so there is no new snapshot to compare\.$'
    }
}

Describe 'github-action.yml commits the snapshots folder' {
    It 'without checks.json, which names the runner''s folder, and takes one an earlier run committed out' -Skip:($IsWindows) {
        $yaml = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot '..' 'deploy' 'schedules' 'github-action.yml'))
        $at = [array]::FindIndex([string[]]$yaml, [Predicate[string]] { param($l) $l -match '^\s*- name: Commit the snapshot' })
        $run = $at + 1; while ($yaml[$run] -notmatch '^\s*run: \|\s*$') { $run++ }
        $step = @($yaml | Select-Object -Skip ($run + 1) | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -ne 'git push' })
        $repo = Join-Path $TestDrive 'customer'
        foreach ($d in '20261129-0215-ca', '20261130-0215-ca') {
            New-Item -ItemType Directory -Path (Join-Path $repo 'snapshots' $d) -Force | Out-Null
            foreach ($f in 'policies.json', 'checks.json') { '[]' | Set-Content -LiteralPath (Join-Path $repo 'snapshots' $d $f) }
        }
        Push-Location -LiteralPath $repo
        try {
            $null = & git init -q . 2>&1
            & git config user.name t; & git config user.email t@contoso.example; & git config commit.gpgsign false; & git config core.hooksPath /dev/null
            & git add snapshots/20261129-0215-ca; $null = & git commit -q -m earlier
            $out = & bash -e -c ($step -join "`n") 2>&1 | ConvertTo-PlainText
            $LASTEXITCODE | Should -Be 0 -Because "$out"
            @(& git ls-tree -r --name-only HEAD) | Should -Be @('snapshots/20261129-0215-ca/policies.json', 'snapshots/20261130-0215-ca/policies.json')
        }
        finally { Pop-Location }
    }
}

# The module refuses a delegated Graph session that carries a permission that can write, and a Connect-MgGraph
# sign-in carries every permission the tenant granted the app. So the launchd sample, a person's own sign-in, asks
# for read permissions only and sends its email through SMTP, never Graph.
Describe 'The launchd sample' {
    BeforeAll {
        $script:LaunchdFolder = Join-Path $PSScriptRoot '..' 'deploy' 'schedules' 'launchd'
        $script:LaunchdScript = Get-Content -Raw -LiteralPath (Join-Path $script:LaunchdFolder 'run-ca-snapshot.sh')
    }

    It 'signs in to Graph with permissions that are read-only by name, in <File>' -ForEach @(
        @{ File = 'run-ca-snapshot.sh' }, @{ File = 'com.kainor.tenantkeep.ca-snapshot.plist' }
    ) {
        $text = Get-Content -Raw -LiteralPath (Join-Path $script:LaunchdFolder $File)
        $connects = @([regex]::Matches($text, 'Connect-MgGraph\s+-Scopes\s+(?<scopes>[^\r\n]*?)(?=\s+-[A-Za-z]|\s*(so the|$))', 'Multiline'))
        $connects.Count | Should -BeGreaterThan 0 -Because "$File shows the sign-in the job reuses"
        foreach ($connect in $connects) {
            $scopes = @($connect.Groups['scopes'].Value -split '[,\s]+' | Where-Object { $_ })
            $scopes | Should -Not -BeNullOrEmpty
            foreach ($scope in $scopes) {
                InModuleScope TenantKeep.Posture -Parameters @{ Scope = $scope } { param($Scope) Test-PostureReadOnlyScope -Scope $Scope | Should -BeTrue -Because "$Scope on a delegated session is refused by the module" }
            }
        }
        $text | Should -Not -Match 'scopes\s*\+=' -Because 'no permission is added to the sign-in later'
    }

    It 'sends email through SMTP with parameters the cycle takes, and never asks for Mail.Send' {
        $script:LaunchdScript | Should -Match "EmailMethod = 'Smtp'"
        $script:LaunchdScript | Should -Not -Match "EmailMethod = 'Graph'"
        $script:LaunchdScript | Should -Not -Match '\+= .Mail\.Send'
        $cycleParameters = (Get-Command -Name $script:Cycle).Parameters.Keys
        foreach ($name in [regex]::Matches($script:LaunchdScript, '\\\$p\.(?<name>[A-Za-z]+)\s*=') | ForEach-Object { $_.Groups['name'].Value } | Sort-Object -Unique) {
            $cycleParameters | Should -Contain $name -Because "the sample passes -$name to ca-snapshot-cycle.ps1"
        }
    }

    It 'checks for SMTP_SERVER before it starts PowerShell, when email is asked for' {
        $check = $script:LaunchdScript.IndexOf('if [[ -n "$EMAIL_TO" && -n "$EMAIL_FROM" && -z "$SMTP_SERVER" ]]; then')
        $check | Should -BeGreaterThan 0 -Because 'the job stops at the start without a relay, not at send time'
        $check | Should -BeLessThan $script:LaunchdScript.IndexOf('pwsh -NoProfile') -Because 'the check comes before the snapshot runs'
    }

    It 'stops at the start with a line naming SMTP_SERVER when EMAIL_TO and EMAIL_FROM are set and SMTP_SERVER is not' -Skip:(-not (Get-Command -Name zsh -CommandType Application -ErrorAction SilentlyContinue)) {
        # A zsh function named pwsh is found before any pwsh on PATH, so nothing here signs in or runs the cycle: it
        # only says whether the script got as far as starting PowerShell.
        $script = Join-Path $script:LaunchdFolder 'run-ca-snapshot.sh'
        $run = {
            param([hashtable] $Env)
            $saved = @{}
            foreach ($k in 'EMAIL_TO', 'EMAIL_FROM', 'SMTP_SERVER', 'TEAMS_WEBHOOK') { $saved[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $(if ($Env.ContainsKey($k)) { $Env[$k] } else { $null })) }
            try {
                $out = & zsh -c 'pwsh() { echo "pwsh started"; }; source "$1"' zsh $script 2>&1 | Out-String | ConvertTo-PlainText
                @{ Exit = $LASTEXITCODE; Out = $out }
            }
            finally { foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) } }
        }
        $missing = & $run @{ EMAIL_TO = 'secops@contoso.example'; EMAIL_FROM = 'tenantkeep@contoso.example' }
        $missing.Exit | Should -Be 2
        $missing.Out | Should -Match 'SMTP_SERVER is required for email'
        $missing.Out | Should -Not -Match 'pwsh started'
        $relay = & $run @{ EMAIL_TO = 'secops@contoso.example'; EMAIL_FROM = 'tenantkeep@contoso.example'; SMTP_SERVER = 'smtp.contoso.example' }
        $relay.Exit | Should -Be 0
        $relay.Out | Should -Match 'pwsh started'
        $none = & $run @{}
        $none.Exit | Should -Be 0 -Because 'a job with no email needs no relay'
        $none.Out | Should -Match 'pwsh started'
    }
}
