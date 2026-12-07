# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# What every test file of the AI brief starts from (AiBrief, AiBriefPrerequisites and AiBriefQuestions .Tests.ps1): the
# demo tenant, the brief of it with -Redact in $script:Demo, and the helpers that make another report, a copy of the
# run to alter, a changed profile, and the parts of a brief. The tests are split over several files so that the gate
# can run them at once; each file makes its own demo. Dot-sourced in a BeforeAll after the module is imported and the
# entitlement override is set.
$script:Made = & (Join-Path $PSScriptRoot '..' '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $TestDrive 'fernquill')
$script:N = 0
# One report of a run folder: its brief, its findings.json and its model.
$script:Report = {
    param([hashtable] $More = @{}, [string] $Evidence = $script:Made.Evidence, [string] $Client = $script:Made.Client)
    $out = Join-Path $TestDrive "out-$(($script:N++))"
    $r = New-PostureReport -Evidence $Evidence -Client $Client -Format Brief -OutputPath $out -PassThru @More 6>$null 3>$null
    @{
        Out = $out; Text = [System.IO.File]::ReadAllText((Join-Path $out 'ai-brief.md')); Model = $r.Report; Files = @($r.Files)
        Findings = Get-Content -Raw (Join-Path $out 'findings.json') | ConvertFrom-Json -AsHashtable -Depth 30
    }
}
# A copy of the demo run to alter.
$script:Copy = {
    $to = Join-Path $TestDrive "run-$(($script:N++))"
    Copy-Item -LiteralPath $script:Made.Path -Destination $to -Recurse
    @{ Evidence = (Join-Path $to 'evidence'); Client = (Join-Path $to 'client'); Path = $to }
}
$script:EditProfile = {
    param([string] $Client, [scriptblock] $Change)
    $f = Join-Path $Client 'profile.json'
    $p = Get-Content -Raw -LiteralPath $f | ConvertFrom-Json -AsHashtable -Depth 10
    & $Change $p
    ConvertTo-Json -InputObject $p -Depth 10 | Set-Content -LiteralPath $f
}
# The section under a "## <number>." heading, without the heading.
$script:Section = { param([string] $Text, [int] $Number) [regex]::Match($Text, "(?ms)^## $Number\. [^\n]*\n(.*?)(?=^## \d\. |\z)").Groups[1].Value }
$script:Questions = { param([string] $Text) @((& $script:Section $Text 2) -split "`n" | Where-Object { $_ -match '^- \*\*Q\d+\.\*\* ' }) }
$script:FindingIds = { param([string] $Text) @([regex]::Matches((& $script:Section $Text 5), '(?m)^- \*\*([A-Z]+-\d+)\*\* ') | ForEach-Object { $_.Groups[1].Value }) }
$script:Json = { param([string] $Text) [regex]::Match($Text, '(?s)```json\n(.*?)\n```').Groups[1].Value | ConvertFrom-Json -AsHashtable -Depth 10 }
$script:Demo = & $script:Report @{ Redact = $true }
