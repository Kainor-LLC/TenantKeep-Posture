# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The report must cost about the same memory on a large tenant as on a small one: the big lists are read a row at a
# time and only what a check needs is kept. This test grows the made-up demo tenant to 20,000 users (devices,
# groups, sites and mailboxes in proportion), runs the real New-PostureReport on both in a fresh process each, and
# holds the difference in peak memory to a budget. A second pass runs the fact providers one by one, at 400 users and
# at 20,000, and holds what each leaves in memory to two budgets of its own, so a failure names the provider.
#
# Measured 2026-11-21. Before the large lists were read a row at a time: peak 374 MB on the demo and 709 MB at
# 20,000 users, the experience provider keeping 70 MB. After: 373 MB and 368 MB, no provider keeping more than
# 7 MB. The budgets leave room for the difference between machines and runs, not for a list loaded whole.
#
# What a provider leaves has a fixed part, the same at any size: PowerShell keeps the compiled code of everything the
# provider ran, and the small evidence files stay in the cache for the next domain. Measured 2026-12-01 (PowerShell
# 7.7 on macOS): the identity provider, the first to run and the longest, leaves 20 MB at 300, 20,000 and 60,000
# users alike once its own lists are let go, 11 MB of it with no evidence at all, and no other provider more than
# 10 MB. That part grows with the code, not with the tenant, and left little room under the 25 MB this test allowed.
# What says a list is kept is the growth with the tenant, so that is held. Measured 2026-12-03 and 2026-12-04 on
# macOS, at least eight runs each on PowerShell 7.4 (.NET 8) and 7.7 (.NET 11), from 400 users to 20,000: identity
# grew by -0.1 to 1.5 MB (some 1 KB for each application in the service principal summary, when the collection still
# found it; 2.8 MB at 60,000 on 2026-12-01), and no other provider by more than 0.3 MB. Before the summary kept only
# the properties its readers use, identity grew by 6.4 MB. The narrowest list the fixture grows, as memory and not as
# rows, is the 667 service principals: a provider other than identity that kept them grew by 2.3 MB as Import-Csv rows
# and 2.7 MB through the evidence cache. The 2,666 BitLocker key rows grew it by 2.6 MB (3.0 MB through the cache) and
# 1,333 sites by 4.7 MB, the same on both versions. So identity has a budget of its own, 3 MB, twice its largest
# growth for runners that cannot be measured from here, and every other provider 1 MB: more than three times their
# largest growth, and 1.3 MB under the narrowest list kept. A narrow list kept inside identity can pass (the service
# principals would add about 2.3 MB, under its 3 MB when the rest of it grows little); tests/LargeLists.Tests.ps1
# ('loads no large list whole') is what guards a whole read there, by the source. The ceiling is for what the two
# sizes share: a list kept whole at both, or code that costs far more than any provider does today.
#
# What a provider leaves is the live objects after a compacting full collection (Fixtures/Measure-PostureReport.ps1),
# since 2026-12-03. The heap size it used before counted free space as well, which older .NET does not compact away:
# on .NET 8 one provider's result swung by 45 MB between identical runs and this test failed on .NET 10 while it
# passed on .NET 11. Counted as live objects, .NET 8 and .NET 11 agree within about 1 MB.
#
# Which test guards which regression:
#   a large list loaded whole while the report is made      'peaks within the budget of the demo's peak'
#   a list with a row per user, device, group, mailbox or   'leaves no large list in memory after a provider returns'
#     site left in memory by a provider, or kept as rows    (growth from 400 users to 20,000)
#   a provider's own code or fixed evidence grown far past  'leaves no more than a provider's own code and small files
#     any today, or a list kept whole at both sizes         need' (the ceiling)
#   a check that loses its answer on a large tenant         'judges every check it judges on the demo, and stops no
#                                                           provider'
#   a page that carries a list                              'keeps the page a size a browser opens at once'
# The service principal summary keeping whole rows again is guarded by tests/LargeLists.Tests.ps1 ('keeps of a row only
# the properties its list is read for'), not here: the memory it costs shows in the growth only when the collection still
# finds the summary (above). That file also guards the source against whole reads ('loads no large list whole').
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    . (Join-Path $PSScriptRoot 'Fixtures' 'New-PostureScaleEvidence.ps1')
    . (Join-Path $PSScriptRoot 'Fixtures' 'PlainText.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-scale-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Users = 20000
    # Megabytes. PeakGrowth: how much higher the report's peak may be at 20,000 users than on the demo.
    # ProviderGrows: how much more one fact provider may leave in memory at 20,000 users than at 400, and
    # GrowsFor the providers held to a budget of their own (identity: the service principal summary, above).
    # ProviderKeeps: how much one fact provider may leave in memory at all.
    $script:Budget = @{ PeakGrowth = 100; ProviderGrows = 1; GrowsFor = @{ identity = 3 }; ProviderKeeps = 30 }

    $script:Small = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $script:Root 'small')
    $script:Big = New-PostureScaleEvidence -Path (Join-Path $script:Root 'big') -Users $script:Users

    # A fresh PowerShell for each measurement, watched from here: the working set is sampled ten times a second
    # and the highest sample is the peak. (The process's own peak counter reads zero on macOS.)
    $script:Measure = {
        param([string] $Run, [string] $Name, [string] $Mode = 'Report')
        $out = Join-Path $script:Root $Name
        $start = [System.Diagnostics.ProcessStartInfo]::new([Environment]::ProcessPath)
        foreach ($a in '-NoProfile', '-File', (Join-Path $PSScriptRoot 'Fixtures' 'Measure-PostureReport.ps1'), '-Repo', (Join-Path $PSScriptRoot '..'), '-Run', $Run, '-Out', $out, '-Mode', $Mode) { $start.ArgumentList.Add([string]$a) }
        $start.UseShellExecute = $false; $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
        $process = [System.Diagnostics.Process]::Start($start)
        $said = $process.StandardOutput.ReadToEndAsync(); $failed = $process.StandardError.ReadToEndAsync()
        $peak = [long]0
        while (-not $process.HasExited) {
            try { $process.Refresh(); $peak = [Math]::Max($peak, $process.WorkingSet64) } catch { Write-Verbose $_.Exception.Message }
            Start-Sleep -Milliseconds 100
        }
        $file = Join-Path $out $(if ($Mode -eq 'Providers') { 'providers.json' } else { 'measure.json' })
        if ($process.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $file)) { throw "The measured run of $Name did not finish (exit $($process.ExitCode)): $(ConvertTo-PlainText "$($failed.Result) $($said.Result)")" }
        @{ peakMB = [int]($peak / 1MB); answer = (Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable) }
    }
    $script:SmallReport = & $script:Measure $script:Small.Path 'report-small'
    $script:BigReport = & $script:Measure $script:Big.Path 'report-big'
    # The comparison is the same fixture at about the demo's own size (386 users), not the demo itself: the demo has no
    # CSV files, so its lists are read through the evidence cache and a provider keeps more of it, which would hide
    # growth.
    $script:Near = New-PostureScaleEvidence -Path (Join-Path $script:Root 'near') -Users 400
    $script:Providers = (& $script:Measure $script:Big.Path 'providers-big' 'Providers').answer
    $script:NearProviders = (& $script:Measure $script:Near.Path 'providers-near' 'Providers').answer
}

AfterAll { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'The report on a tenant of 20,000 users' {
    It 'grew the demo to the size it says' {
        $script:Big.Rows['06-users'] | Should -Be $script:Users
        $script:Big.Rows['05-auth-registration'] | Should -Be $script:Users
        @(Get-ChildItem -LiteralPath $script:Big.Evidence -Filter '*.part').Count | Should -Be 0
    }

    It 'judges every check it judges on the demo, and stops no provider' {
        @($script:BigReport.answer.providersStopped) | Should -BeNullOrEmpty
        $script:BigReport.answer.results | Should -Be $script:SmallReport.answer.results
        $script:BigReport.answer.judged | Should -Be $script:SmallReport.answer.judged -Because 'more rows of the same tenant change no check from an answer to none'
    }

    It 'peaks within the budget of the demo''s peak' {
        $growth = $script:BigReport.peakMB - $script:SmallReport.peakMB
        $growth | Should -BeLessOrEqual $script:Budget.PeakGrowth -Because "the report peaked at $($script:SmallReport.peakMB) MB on the demo and $($script:BigReport.peakMB) MB at $($script:Users) users; memory that grows with the tenant means a large list was loaded whole"
    }

    It 'keeps the page a size a browser opens at once' {
        $script:BigReport.answer.reportMB | Should -BeLessOrEqual 5 -Because 'the page carries totals and the first rows of a list, never the lists'
    }

    It 'leaves no large list in memory after a provider returns' {
        @($script:Providers | Where-Object { $_.error } | ForEach-Object { "$($_.domain): $($_.error)" }) | Should -BeNullOrEmpty
        @($script:NearProviders | Where-Object { $_.error } | ForEach-Object { "$($_.domain): $($_.error)" }) | Should -BeNullOrEmpty
        @($script:Providers | ForEach-Object { $_.domain }) | Should -Be @($script:NearProviders | ForEach-Object { $_.domain }) -Because 'each provider is compared with itself'
        @($script:Providers).Count | Should -BeGreaterThan 10
        $near = @{}; foreach ($p in $script:NearProviders) { $near[[string]$p.domain] = [double]$p.retainedMB }
        # Each side is rounded to 0.1 MB, so the difference is too: 4.9 - 1.9 is 3.0, not 3.0000000000000004.
        $grew = @(foreach ($p in $script:Providers) {
                $domain = [string]$p.domain
                $allowed = $(if ($script:Budget.GrowsFor.ContainsKey($domain)) { $script:Budget.GrowsFor[$domain] } else { $script:Budget.ProviderGrows })
                $growth = [Math]::Round([double]$p.retainedMB - $near[$domain], 1)
                if ($growth -gt $allowed) { "$domain keeps $($p.retainedMB) MB, and $($near[$domain]) MB at $($script:Near.Users) users: $growth MB more, over its budget of $allowed MB" }
            })
        $grew | Should -BeNullOrEmpty -Because "what a provider keeps may grow by $($script:Budget.ProviderGrows) MB at most from $($script:Near.Users) users to $($script:Users) (identity $($script:Budget.GrowsFor.identity) MB)"
    }

    It 'leaves no more than a provider''s own code and small files need' {
        $over = @($script:Providers | Where-Object { [double]$_.retainedMB -gt $script:Budget.ProviderKeeps } | ForEach-Object { "$($_.domain) keeps $($_.retainedMB) MB" })
        $over | Should -BeNullOrEmpty -Because "each provider may keep $($script:Budget.ProviderKeeps) MB at most"
    }
}
