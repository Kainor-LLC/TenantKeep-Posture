# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The release workflow holds an OpenID Connect token and the path to the licence key, and it can publish to the
# PowerShell Gallery. A tag name, and the name typed into a manual run, are text whoever can push a tag chooses. These
# tests hold the workflow files to what keeps that text out of the scripts, the token in the jobs that need it (the
# package job, which signs in to Azure and attests the build, and the Scorecard job, which proves where its published
# results came from), and the actions and modules at versions someone chose. The runners have no YAML module, so the files are
# read as lines in the layout every workflow here keeps, and the first test checks that the reading found the jobs
# and steps there are. The steps that decide something (the tag's form, the length of the notes, the versions
# installed) are run here as GitHub runs them, from the text of the workflow.
BeforeAll {
    # As the gate runs it: build.ps1 sets strict mode and the suite inherits it.
    Set-StrictMode -Version Latest
    $script:Folder = Join-Path $PSScriptRoot '..' '.github' 'workflows'
    $script:Root = Join-Path $PSScriptRoot '..'

    function Get-IndentWidth([string] $Line) { $Line.Length - $Line.TrimStart(' ').Length }

    function Get-BlockText {
        # The block under the key on line $At: the lines after it indented past $Column, with the indentation of the
        # first taken off. For a run: | key, that is the script GitHub hands the shell.
        param([string[]] $Lines, [int] $At, [int] $Column)
        $block = [System.Collections.Generic.List[string]]::new()
        for ($j = $At + 1; $j -lt $Lines.Count; $j++) {
            if ($Lines[$j].Trim() -and (Get-IndentWidth $Lines[$j]) -le $Column) { break }
            $block.Add($Lines[$j])
        }
        while ($block.Count -and -not $block[$block.Count - 1].Trim()) { $block.RemoveAt($block.Count - 1) }
        $first = @($block | Where-Object { $_.Trim() })
        $cut = $(if ($first.Count) { Get-IndentWidth $first[0] } else { 0 })
        @($block | ForEach-Object { $_.Substring([Math]::Min($cut, (Get-IndentWidth $_))) }) -join "`n"
    }

    function ConvertFrom-KeyLine([string] $Text) {
        # "key: value" lines (a permissions or env block) as an ordered table; comment lines are skipped.
        $map = [ordered]@{}
        foreach ($l in $Text -split "`n") { if ($l -match '^(?<k>[A-Za-z_][A-Za-z0-9_-]*):\s*(?<v>.*?)\s*$') { $map[$Matches['k']] = $Matches['v'] } }
        $map
    }

    function Get-KeyBlock {
        # The block under the first line that is exactly $Key at $Column spaces, or an empty string.
        param([string[]] $Lines, [string] $Key, [int] $Column)
        for ($i = 0; $i -lt $Lines.Count; $i++) {
            if ($Lines[$i] -match "^ {$Column}$([regex]::Escape($Key)):\s*$") { return (Get-BlockText -Lines $Lines -At $i -Column $Column) }
        }
        ''
    }

    function Get-WorkflowScript {
        # Every run: value in a workflow file, wherever it sits and whatever the layout, as { File; Line; Text }.
        param([string] $Name)
        $lines = @(Get-Content -LiteralPath (Join-Path $script:Folder $Name))
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match '^(?<lead>\s*(?:-\s+)?)run:\s*(?<value>.*?)\s*$') {
                $value = $Matches['value']; $column = $Matches['lead'].Length
                $text = $(if ($value -match '^[|>][-+]?$') { Get-BlockText -Lines $lines -At $i -Column $column } else { $value })
                [pscustomobject]@{ File = $Name; Line = $i + 1; Text = $text }
            }
        }
    }

    function Get-WorkflowAction {
        # Every uses: value in a workflow file, wherever it sits, as { File; Line; Action; Comment }. A file outside
        # .github/workflows by its -Path.
        param([string] $Name, [string] $Path = (Join-Path $script:Folder $Name))
        $lines = @(Get-Content -LiteralPath $Path)
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match '^\s*(?:-\s+)?uses:\s*(?<action>\S+)(?:\s+#\s*(?<comment>.*?))?\s*$') {
                [pscustomobject]@{ File = $Name; Line = $i + 1; Action = $Matches['action']; Comment = $(if ($Matches.Contains('comment')) { $Matches['comment'] } else { '' }) }
            }
        }
    }

    function ConvertTo-WorkflowStep([string[]] $Lines) {
        # One "- " item of a job's steps: its keys sit eight spaces in once the dash is read as two spaces.
        $keys = @($Lines)
        $keys[0] = $keys[0] -replace '^      - ', '        '
        $step = [ordered]@{ Name = ''; Uses = ''; Run = ''; Env = [ordered]@{}; With = [ordered]@{} }
        for ($i = 0; $i -lt $keys.Count; $i++) {
            if ($keys[$i] -notmatch '^        (?<key>[A-Za-z-]+):\s*(?<value>.*?)\s*$') { continue }
            $key = $Matches['key']; $value = $Matches['value']
            switch ($key) {
                'name' { $step.Name = $value }
                'uses' { $step.Uses = ($value -split '\s+#', 2)[0] }
                'run' { $step.Run = $(if ($value -match '^[|>][-+]?$') { Get-BlockText -Lines $keys -At $i -Column 8 } else { $value }) }
                'env' { $step.Env = ConvertFrom-KeyLine (Get-BlockText -Lines $keys -At $i -Column 8) }
                'with' { $step.With = ConvertFrom-KeyLine (Get-BlockText -Lines $keys -At $i -Column 8) }
            }
        }
        [pscustomobject]$step
    }

    function Read-Workflow {
        # A workflow file as its own keys (everything outside jobs:) and its jobs, each with its own keys and its
        # steps: a job two spaces in under jobs:, its keys four, its steps "- " items six.
        param([string] $Name)
        $lines = @(Get-Content -LiteralPath (Join-Path $script:Folder $Name))
        $own = [System.Collections.Generic.List[string]]::new()
        $jobs = [ordered]@{}
        $inJobs = $false; $job = $null; $step = $null
        foreach ($line in $lines) {
            if ($line -match '^[A-Za-z]') { $inJobs = $line -match '^jobs:'; $job = $null; $step = $null }
            if (-not $inJobs) { $own.Add($line); continue }
            if ($line -match '^  (?<id>[A-Za-z0-9_-]+):\s*$') {
                $job = [pscustomobject]@{ Id = $Matches['id']; Own = [System.Collections.Generic.List[string]]::new(); StepLines = [System.Collections.Generic.List[object]]::new() }
                $jobs[$job.Id] = $job; $step = $null; continue
            }
            if ($null -eq $job) { continue }
            if ($line -match '^    \S') { $step = $null }
            if ($line -match '^      - ') { $step = [System.Collections.Generic.List[string]]::new(); $job.StepLines.Add($step) }
            if ($null -ne $step) { $step.Add($line) } else { $job.Own.Add($line) }
        }
        $read = [ordered]@{}
        foreach ($j in $jobs.Values) {
            $read[$j.Id] = [pscustomobject]@{
                Id          = $j.Id
                Permissions = ConvertFrom-KeyLine (Get-KeyBlock -Lines $j.Own -Key 'permissions' -Column 4)
                Env         = ConvertFrom-KeyLine (Get-KeyBlock -Lines $j.Own -Key 'env' -Column 4)
                Steps       = @($j.StepLines | ForEach-Object { ConvertTo-WorkflowStep -Lines $_ })
            }
        }
        [pscustomobject]@{
            Name        = $Name
            Lines       = $lines
            Permissions = ConvertFrom-KeyLine (Get-KeyBlock -Lines $own -Key 'permissions' -Column 0)
            Env         = ConvertFrom-KeyLine (Get-KeyBlock -Lines $own -Key 'env' -Column 0)
            Jobs        = $read
        }
    }

    function Get-WorkflowStep {
        param([object] $Workflow, [string] $Job, [string] $Name)
        $found = @($Workflow.Jobs[$Job].Steps | Where-Object Name -EQ $Name)
        if ($found.Count -ne 1) { throw "$($Workflow.Name), job $($Job): $($found.Count) steps named '$Name'." }
        $found[0]
    }

    function Get-BuildDependency([object] $Workflow) {
        # BUILD_DEPENDENCIES at the top of a workflow, "Name@1.2.3 Name@4.5.6", as an ordered name-to-version table.
        $pins = [ordered]@{}
        foreach ($entry in -split [string]$Workflow.Env['BUILD_DEPENDENCIES']) {
            $module, $exact = $entry -split '@', 2
            $pins[$module] = $exact
        }
        $pins
    }

    function Invoke-StepScript {
        # A step's script run as GitHub runs it (it stops at the first error), with the step's environment set for
        # the call and put back after it. What the script prints is dropped; what it throws is not.
        param([string] $Script, [hashtable] $Environment = @{})
        $saved = @{}
        foreach ($key in $Environment.get_Keys()) {
            $saved[$key] = [Environment]::GetEnvironmentVariable($key)
            [Environment]::SetEnvironmentVariable($key, $Environment[$key])
        }
        try { & ([scriptblock]::Create("`$ErrorActionPreference = 'Stop'`n$Script")) *> $null }
        finally { foreach ($key in $saved.get_Keys()) { [Environment]::SetEnvironmentVariable($key, $saved[$key]) } }
    }

    $script:Names = @('release.yml', 'ci.yml', 'upkeep.yml', 'scorecard.yml')
    $script:Release = Read-Workflow 'release.yml'
    $script:Ci = Read-Workflow 'ci.yml'
    $script:Upkeep = Read-Workflow 'upkeep.yml'
    $script:Scorecard = Read-Workflow 'scorecard.yml'
    $script:Scripts = @($script:Names | ForEach-Object { Get-WorkflowScript -Name $_ })
    $script:Actions = @($script:Names | ForEach-Object { Get-WorkflowAction -Name $_ })
}

Describe 'Reading the workflow files' {
    It 'finds the jobs and the steps each file holds, so no test below passes by reading nothing' {
        @($script:Release.Jobs.Keys) | Should -Be @('draft', 'package')
        @($script:Ci.Jobs.Keys) | Should -Be @('test', 'test-oldest-pwsh', 'property-contract', 'build')
        @($script:Upkeep.Jobs.Keys) | Should -Be @('upkeep')
        @($script:Scorecard.Jobs.Keys) | Should -Be @('analysis')
        # Every workflow file there is gets read here, so a new one cannot escape the rules below. -Force lists a file
        # the file system marks hidden too: GitHub runs it all the same.
        @(Get-ChildItem -LiteralPath $script:Folder -File -Force | ForEach-Object Name | Sort-Object) | Should -Be @($script:Names | Sort-Object)

        $draft = @($script:Release.Jobs['draft'].Steps.Name)
        foreach ($name in 'The tag is a release tag', 'Install build dependencies', 'Tag matches the manifest', 'Changelog has a section for this version, and the notes fit on a release', 'Analyze and test', 'Open the draft release, or refresh its notes and catalog') { $draft | Should -Contain $name }
        $package = @($script:Release.Jobs['package'].Steps.Name)
        foreach ($name in "Use the release tooling from this workflow's commit", 'Install build dependencies', 'Azure sign-in through OpenID Connect', 'Sign every staged script, module and manifest', 'Verify, write the integrity manifest, package', 'Write the software bill of materials', 'Attest the build provenance of the package and its bill of materials', 'Attach the package to the release', 'Publish to the PowerShell Gallery') { $package | Should -Contain $name }
        foreach ($job in 'test', 'test-oldest-pwsh', 'build') { @($script:Ci.Jobs[$job].Steps.Name) | Should -Contain 'Install build dependencies' }
        @($script:Upkeep.Jobs['upkeep'].Steps.Name) | Should -Contain 'File it as the upkeep issue'
        foreach ($name in 'Run the analysis', 'Keep the results') { @($script:Scorecard.Jobs['analysis'].Steps.Name) | Should -Contain $name }

        # The line scan below reads every run: and uses: whatever its place; the step reading must have seen each.
        foreach ($wf in $script:Release, $script:Ci, $script:Upkeep, $script:Scorecard) {
            $steps = @($wf.Jobs.Values | ForEach-Object { $_.Steps })
            @($steps | Where-Object Run).Count | Should -Be @($script:Scripts | Where-Object File -EQ $wf.Name).Count -Because "every script in $($wf.Name) belongs to a step that was read"
            @($steps | Where-Object Uses).Count | Should -Be @($script:Actions | Where-Object File -EQ $wf.Name).Count -Because "every action in $($wf.Name) belongs to a step that was read"
        }
        @($script:Scripts | Where-Object File -EQ 'release.yml').Count | Should -BeGreaterOrEqual 13
        @($script:Actions | Where-Object File -EQ 'release.yml').Count | Should -BeGreaterOrEqual 5
    }
}

Describe 'The tag and the manual run''s input' {
    It 'never appear inside a script; nor does any other expression' {
        # ${{ }} is replaced in the script's text before the shell starts, so a tag named v1'; <command>; ' would run
        # as script. An output worked out from the tag (the draft job's tag, read by the package job) carries the same
        # text, so no expression of any kind is let into a script: a value reaches one through env: and $env:NAME.
        $inScript = @($script:Scripts | Where-Object { $_.Text -match '\$\{\{' } | ForEach-Object { "$($_.File) line $($_.Line)" })
        $inScript | Should -BeNullOrEmpty
        $script:Release.Jobs['draft'].Env['TAG'] | Should -Be '${{ inputs.tag || github.ref_name }}'
        $script:Release.Jobs['package'].Env['TAG'] | Should -Be '${{ needs.draft.outputs.tag }}'
    }

    It 'are checked for the form of a release tag first, before anything is checked out' {
        $first = $script:Release.Jobs['draft'].Steps[0]
        $first.Name | Should -Be 'The tag is a release tag'
        $first.Uses | Should -BeNullOrEmpty
        $checkout = @($script:Release.Jobs['draft'].Steps | Where-Object Uses -Like 'actions/checkout@*')
        $checkout.Count | Should -Be 1
        $checkout[0].With['ref'] | Should -Be '${{ env.TAG }}'
    }

    It 'lets the release tag <Tag> through' -ForEach @(
        @{ Tag = 'v0.4.1' }, @{ Tag = 'v0.4.0-alpha' }, @{ Tag = 'v1.10.0-rc.1' }
    ) {
        $step = Get-WorkflowStep -Workflow $script:Release -Job 'draft' -Name 'The tag is a release tag'
        { Invoke-StepScript -Script $step.Run -Environment @{ TAG = $Tag } } | Should -Not -Throw
    }

    It 'stops the run on <What>' -ForEach @(
        @{ What = 'a tag with a quote and a command in it'; Tag = "v0.4.1'; Write-Host injected; '" }
        @{ What = 'a subexpression'; Tag = 'v0.4.1$(Get-Date)' }
        @{ What = 'a line break before a workflow command'; Tag = "v0.4.1`n::error::injected" }
        @{ What = 'a line break at the end'; Tag = "v0.4.1`n" }
        @{ What = 'a branch name'; Tag = 'main' }
        @{ What = 'a version without the v'; Tag = '0.4.1' }
        @{ What = 'a capital V'; Tag = 'V0.4.1' }
        @{ What = 'two parts only'; Tag = 'v0.4' }
        @{ What = 'digits that are not ASCII'; Tag = "v0.4.$([char]0x0661)" }
        @{ What = 'no tag at all'; Tag = $null }
    ) {
        $step = Get-WorkflowStep -Workflow $script:Release -Job 'draft' -Name 'The tag is a release tag'
        { Invoke-StepScript -Script $step.Run -Environment @{ TAG = $Tag } } | Should -Throw '*is not a release tag*'
    }
}

Describe 'The OpenID Connect token' {
    It 'is granted to the release''s package job and the Scorecard job and nowhere else; each workflow itself only reads' {
        @($script:Release.Permissions.Keys) | Should -Be @('contents')
        $script:Release.Permissions['contents'] | Should -Be 'read'
        # The draft job writes the draft release and its catalog files; the package job attaches the zip, signs in to
        # Azure and attests the zip's build provenance.
        ($script:Release.Jobs['draft'].Permissions | ConvertTo-Json -Compress) | Should -Be '{"contents":"write"}'
        ($script:Release.Jobs['package'].Permissions | ConvertTo-Json -Compress) | Should -Be '{"contents":"write","id-token":"write","attestations":"write"}'
        # Scorecard reads, and proves to the Scorecard API which repository and workflow its published results are from.
        ($script:Scorecard.Permissions | ConvertTo-Json -Compress) | Should -Be '{"contents":"read"}'
        ($script:Scorecard.Jobs['analysis'].Permissions | ConvertTo-Json -Compress) | Should -Be '{"contents":"read","id-token":"write"}'
        $grants = @(foreach ($wf in $script:Release, $script:Ci, $script:Upkeep, $script:Scorecard) { $wf.Lines | Where-Object { $_ -match '^\s*id-token:' } | ForEach-Object { "$($wf.Name): $($_.Trim())" } })
        $grants | Should -Be @('release.yml: id-token: write', 'scorecard.yml: id-token: write') -Because 'the lines under the package job and the Scorecard job are the only ones'
    }

    It 'and every other write grant are the ones listed here, and every workflow sets its permissions at the top' {
        # Least privilege across every workflow: a new write grant anywhere fails here until it is added on purpose.
        # YAML has many spellings of one grant (a quoted key, a space before the colon, an anchor, a tag, a flow
        # mapping, a value on the next line), so rather than list the bad ones, one form is allowed and anything else
        # fails: after comments and blank lines are taken off, a line that mentions permissions is exactly
        # 'permissions:' at the top or under a job, and each line of its block is 'name: read', 'name: write' or
        # 'name: none'. Every workflow has one such block at the top, with at least one line in it: without it, or with
        # it empty, the workflow gets the repository's default token permissions, which this file cannot see.
        $bad = [System.Collections.Generic.List[string]]::new()
        $writes = @(foreach ($wf in $script:Release, $script:Ci, $script:Upkeep, $script:Scorecard) {
                $rows = @(for ($i = 0; $i -lt $wf.Lines.Count; $i++) {
                        $text = $wf.Lines[$i] -replace '(^|\s)#.*$', ''
                        if ($text.Trim()) { [pscustomobject]@{ Number = $i + 1; Text = $text.TrimEnd() } }
                    })
                if (@($rows | Where-Object { $_.Text -ceq 'permissions:' }).Count -ne 1) { $bad.Add("$($wf.Name): no single permissions: at the top") }
                for ($r = 0; $r -lt $rows.Count; $r++) {
                    # A double-quoted key with an escape in it could spell 'permissions' without the word appearing.
                    if ($rows[$r].Text -match '^\s*(-\s+)?"[^"]*\\[^"]*"\s*:') { $bad.Add("$($wf.Name) line $($rows[$r].Number): a quoted key with an escape: $($rows[$r].Text.Trim())"); continue }
                    if ($rows[$r].Text -notmatch 'permissions') { continue }
                    if ($rows[$r].Text -cnotmatch '^( {4})?permissions:$') { $bad.Add("$($wf.Name) line $($rows[$r].Number): $($rows[$r].Text.Trim())"); continue }
                    $indent = $rows[$r].Text.IndexOf('p')
                    $held = 0
                    for ($k = $r + 1; $k -lt $rows.Count; $k++) {
                        $line = $rows[$k].Text
                        if (($line.Length - $line.TrimStart(' ').Length) -le $indent) { break }
                        $held++
                        if ($line -cnotmatch '^ +[a-z-]+: (read|write|none)$') { $bad.Add("$($wf.Name) line $($rows[$k].Number): $($line.Trim())"); continue }
                        if ($line.EndsWith(': write')) { "$($wf.Name): $($line.Trim())" }
                    }
                    if ($held -eq 0) { $bad.Add("$($wf.Name) line $($rows[$r].Number): permissions: with nothing under it") }
                }
            })
        @($bad) | Should -BeNullOrEmpty -Because 'each workflow sets its permissions at the top, each written as name: read, write or none on a line of its own under permissions:'
        $writes | Should -Be @(
            'release.yml: contents: write'
            'release.yml: contents: write'
            'release.yml: id-token: write'
            'release.yml: attestations: write'
            'upkeep.yml: issues: write'
            'scorecard.yml: id-token: write'
        )
    }
}

Describe 'The build provenance attestation' {
    BeforeAll {
        $script:Package = $script:Release.Jobs['package']
        $script:PackageSteps = @($script:Package.Steps.Name)
        $script:Attest = Get-WorkflowStep -Workflow $script:Release -Job 'package' -Name 'Attest the build provenance of the package and its bill of materials'
    }

    It 'runs GitHub''s attest-build-provenance action, in the package job only, behind the release environment''s approval' {
        $script:Attest.Uses | Should -Match '^actions/attest-build-provenance@[0-9a-f]{40}$'
        $all = @($script:Actions | Where-Object { $_.Action -like 'actions/attest-build-provenance@*' })
        $all.Count | Should -Be 1 -Because 'the package job attests once, for the zip and the bill of materials together'
        $all[0].File | Should -Be 'release.yml'
        # The job's own lines: the environment a maintainer approves before any step of the job runs.
        $jobStart = [array]::IndexOf($script:Release.Lines, '  package:')
        $jobStart | Should -BeGreaterOrEqual 0
        $own = @(for ($i = $jobStart + 1; $i -lt $script:Release.Lines.Count -and $script:Release.Lines[$i] -ne '    steps:'; $i++) { $script:Release.Lines[$i] })
        $own | Should -Contain '    environment: release'
    }

    It 'covers the zip and the bill of materials, and nothing the job did not build' {
        # A block value: the step reading keeps its first line (|), and the paths are the lines under it.
        $script:Attest.With['subject-path'] | Should -Be '|'
        @($script:Attest.With.Keys) | Should -Be @('subject-path') -Because 'nothing else changes what the action attests or where it sends it'
        $at = @(for ($i = 0; $i -lt $script:Release.Lines.Count; $i++) { if ($script:Release.Lines[$i] -match '^\s+subject-path:\s*\|\s*$') { $i } })
        $at.Count | Should -Be 1
        $subjects = @(for ($i = $at[0] + 1; $i -lt $script:Release.Lines.Count -and $script:Release.Lines[$i] -match '^\s{12}\S'; $i++) { $script:Release.Lines[$i].Trim() })
        $subjects | Should -Be @('out/TenantKeep.Posture-*.zip', 'out/TenantKeep.Posture-*.cdx.json')
    }

    It 'comes after the package and its bill of materials are written, and before they are attached or published' {
        $attest = $script:PackageSteps.IndexOf($script:Attest.Name)
        $attest | Should -BeGreaterThan $script:PackageSteps.IndexOf('Verify, write the integrity manifest, package')
        $attest | Should -BeGreaterThan $script:PackageSteps.IndexOf('Write the software bill of materials')
        $attest | Should -BeLessThan $script:PackageSteps.IndexOf('Attach the package to the release')
        $attest | Should -BeLessThan $script:PackageSteps.IndexOf('Publish to the PowerShell Gallery')
        $script:PackageSteps.IndexOf('Write the software bill of materials') | Should -BeGreaterThan $script:PackageSteps.IndexOf('Verify, write the integrity manifest, package')
        [string](Get-WorkflowStep -Workflow $script:Release -Job 'package' -Name 'Write the software bill of materials').Run | Should -Be './build.ps1 -Task Sbom -SkipInstall'
    }

    It 'is attached with the zip: the bill of materials goes on the release beside it' {
        $attach = [string](Get-WorkflowStep -Workflow $script:Release -Job 'package' -Name 'Attach the package to the release').Run
        $attach | Should -Match "ChangeExtension\(\`$zip\.FullName, '\.cdx\.json'\)"
        $attach | Should -Match 'gh release upload \$env:TAG \$zip\.FullName "\$\(\$zip\.FullName\)\.sha256" \$sbom --clobber'
    }

    It 'describes the workflow that is running: the release tooling step brings this file with build.ps1' {
        $tooling = [string](Get-WorkflowStep -Workflow $script:Release -Job 'package' -Name "Use the release tooling from this workflow's commit").Run
        $tooling | Should -Match 'Copy-Item -LiteralPath \./tooling/build\.ps1 -Destination \./build\.ps1 -Force'
        $tooling | Should -Match 'Copy-Item -LiteralPath \./tooling/\.github/workflows/release\.yml -Destination \./\.github/workflows/release\.yml -Force'
        $tooling.IndexOf('release.yml') | Should -BeLessThan $tooling.IndexOf('Remove-Item') -Because 'the copy is taken before the tooling folder is removed'
    }
}

Describe 'The Scorecard workflow' {
    BeforeAll {
        $script:ScorecardLines = $script:Scorecard.Lines
        $script:Analysis = $script:Scorecard.Jobs['analysis']
    }

    It 'runs each week and on every push to main, never on a pull request or by hand' {
        $text = $script:ScorecardLines -join "`n"
        $text | Should -Match "(?m)^  schedule:\n(?:\s+#.*\n)*    - cron: '[0-9]+ [0-9]+ \* \* [0-6]'$"
        $text | Should -Match '(?m)^  push:\n    branches: \[main\]$'
        $text | Should -Not -Match '(?m)^  pull_request(_target)?:'
        # Weekly and on push to main is the design; Scorecard's README calls the manual trigger experimental (verify).
        $text | Should -Not -Match '(?m)^  workflow_dispatch:'
    }

    It 'keeps to what publishing requires: no script, no environment or defaults at the top, only the three actions' {
        @($script:Scripts | Where-Object File -EQ 'scorecard.yml') | Should -BeNullOrEmpty -Because 'the job that holds the OpenID Connect token runs no script of its own'
        $script:Scorecard.Env.Count | Should -Be 0
        $script:ScorecardLines | Should -Not -Match '^(env|defaults):'
        @($script:Analysis.Steps | ForEach-Object { ($_.Uses -split '@')[0] }) | Should -Be @('actions/checkout', 'ossf/scorecard-action', 'actions/upload-artifact')
        $script:Analysis.Steps[0].With['persist-credentials'] | Should -Be 'false'
    }

    It 'publishes its results, as JSON, and keeps them as an artifact; it uploads nothing to code scanning' {
        $run = Get-WorkflowStep -Workflow $script:Scorecard -Job 'analysis' -Name 'Run the analysis'
        $run.Uses | Should -Match '^ossf/scorecard-action@[0-9a-f]{40}$'
        $run.With['publish_results'] | Should -Be 'true'
        $run.With['results_format'] | Should -Be 'json'
        $keep = Get-WorkflowStep -Workflow $script:Scorecard -Job 'analysis' -Name 'Keep the results'
        $keep.With['path'] | Should -Be $run.With['results_file']
        $script:ScorecardLines | Should -Not -Match 'upload-sarif|security-events'
    }
}

Describe 'The actions the workflows run' {
    It 'are each pinned to a full commit, with its version in a comment beside it' {
        $script:Actions.Count | Should -BeGreaterOrEqual 12
        foreach ($a in $script:Actions) {
            if ($a.Action -like './*') { continue }
            $a.Action | Should -Match '^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$' -Because "$($a.File) line $($a.Line) runs what a tag points to today otherwise"
            $a.Comment | Should -Match '^v[0-9]+\.[0-9]+\.[0-9]+$' -Because "$($a.File) line $($a.Line) says which release the commit is"
        }
    }

    It 'in the GitHub Action sample customers copy are pinned the same way, at the commit the workflows here run' {
        # The sample runs in a customer's repository with a token that can push there, so it is held to the same rule.
        $sample = @(Get-WorkflowAction -Name 'github-action.yml' -Path (Join-Path $script:Root 'deploy' 'schedules' 'github-action.yml'))
        $sample.Count | Should -BeGreaterOrEqual 1
        foreach ($a in $sample) {
            $a.Action | Should -Match '^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$' -Because "$($a.File) line $($a.Line) runs what a tag points to today otherwise"
            $a.Comment | Should -Match '^v[0-9]+\.[0-9]+\.[0-9]+$' -Because "$($a.File) line $($a.Line) says which release the commit is"
            # Dependabot reads .github/workflows only, so nothing proposes an update for the sample: an action the
            # workflows also run must be at their commit and version, whatever version the sample's comment names.
            $name = ($a.Action -split '@')[0]
            foreach ($same in @($script:Actions | Where-Object { ($_.Action -split '@')[0] -eq $name })) {
                "$($a.Action) # $($a.Comment)" | Should -Be "$($same.Action) # $($same.Comment)" -Because "$($same.File) line $($same.Line) runs $name, and the sample runs the same"
            }
        }
    }

    It 'get update proposals from Dependabot' {
        $dependabot = Get-Content -Raw -LiteralPath (Join-Path $script:Root '.github' 'dependabot.yml')
        $dependabot | Should -Match '(?m)^\s+- package-ecosystem: github-actions\r?$'
        $dependabot | Should -Match '(?m)^\s+directory: /\r?$'
    }
}

Describe 'The release notes' {
    BeforeAll {
        $script:Notes = Get-WorkflowStep -Workflow $script:Release -Job 'draft' -Name 'Changelog has a section for this version, and the notes fit on a release'
        function Invoke-NotesStep {
            # The notes step in a folder of its own, against a CHANGELOG.md holding one section of $Length characters
            # (or the repository's own when $Changelog is given). Returns the length of the notes file it wrote.
            param([string] $Version, [string] $Signing, [int] $Length = 0, [string] $Changelog)
            $folder = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
            New-Item -ItemType Directory -Path $folder | Out-Null
            $target = Join-Path $folder 'CHANGELOG.md'
            if ($Changelog) { Copy-Item -LiteralPath $Changelog -Destination $target }
            else { Set-Content -LiteralPath $target -Value @('# Changelog', '', "## $Version (2026-12-01)", ('x' * $Length), '## 0.0.1 (2026-01-01)', '', '- Earlier.') }
            Push-Location $folder
            try { Invoke-StepScript -Script $script:Notes.Run -Environment @{ VERSION = $Version; RELEASE_SIGNING = $Signing } }
            finally { Pop-Location }
            (Get-Content -Raw -LiteralPath (Join-Path $folder 'out-notes.md')).Length
        }
    }

    It 'are measured after the changelog is read and before the suite runs or the draft is made' {
        $names = @($script:Release.Jobs['draft'].Steps.Name)
        $at = [array]::IndexOf($names, $script:Notes.Name)
        $at | Should -BeLessThan ([array]::IndexOf($names, 'Analyze and test'))
        $at | Should -BeLessThan ([array]::IndexOf($names, 'Open the draft release, or refresh its notes and catalog'))
        $script:Notes.Run | Should -Match '-gt 125000\b'
        $script:Notes.Env['VERSION'] | Should -Be '${{ steps.version.outputs.version }}'
    }

    It 'stop the run, saying the length and the limit, one character over 125,000 and not at it (<Signing>)' -ForEach @(
        @{ Signing = 'on' }, @{ Signing = 'off' }
    ) {
        # What the step adds around the section (the line on signing, the line ends), from a short run first.
        $added = (Invoke-NotesStep -Version '9.9.9' -Signing $Signing -Length 10) - 10
        Invoke-NotesStep -Version '9.9.9' -Signing $Signing -Length (125000 - $added) | Should -Be 125000
        { Invoke-NotesStep -Version '9.9.9' -Signing $Signing -Length (125001 - $added) } |
            Should -Throw "The release notes are 125,001 characters, and GitHub takes at most 125,000.*Shorten the '## 9.9.9' section of CHANGELOG.md*"
    }

    It 'let through the notes of the version the manifest says (<Signing>)' -ForEach @(
        @{ Signing = 'on' }, @{ Signing = 'off' }
    ) {
        $data = Import-PowerShellDataFile -Path (Join-Path $script:Root 'TenantKeep.Posture' 'TenantKeep.Posture.psd1')
        $pre = [string]$data.PrivateData.PSData.Prerelease
        $version = "$($data.ModuleVersion)$(if ($pre) { "-$pre" })"
        Invoke-NotesStep -Version $version -Signing $Signing -Changelog (Join-Path $script:Root 'CHANGELOG.md') | Should -BeLessOrEqual 125000
    }

    It 'are ready for the tag the manifest names: its section is the newest released one, dated, and nothing for it is Unreleased' {
        # The version step as the draft job runs it, given the tag the manifest names, writes the version the notes step
        # reads; a tag it should refuse proves the step looked at the manifest.
        $step = Get-WorkflowStep -Workflow $script:Release -Job 'draft' -Name 'Tag matches the manifest'
        $data = Import-PowerShellDataFile -Path (Join-Path $script:Root 'TenantKeep.Posture' 'TenantKeep.Posture.psd1')
        $pre = [string]$data.PrivateData.PSData.Prerelease
        $tag = "v$($data.ModuleVersion)$(if ($pre) { "-$pre" })"
        $output = Join-Path $TestDrive 'version-output.txt'
        Push-Location $script:Root
        try {
            { Invoke-StepScript -Script $step.Run -Environment @{ TAG = 'v0.0.0'; GITHUB_OUTPUT = (Join-Path $TestDrive 'refused.txt') } } |
                Should -Throw '*does not match the manifest*'
            Invoke-StepScript -Script $step.Run -Environment @{ TAG = $tag; GITHUB_OUTPUT = $output }
        }
        finally { Pop-Location }
        $outputs = ConvertFrom-KeyLine ((Get-Content -LiteralPath $output) -replace '=', ': ' -join "`n")
        $outputs['tag'] | Should -Be $tag
        $version = $outputs['version']

        # The notes step, with that version, against the repository's CHANGELOG.md: it finds the section and it fits.
        Invoke-NotesStep -Version $version -Signing 'on' -Changelog (Join-Path $script:Root 'CHANGELOG.md') | Should -BeLessOrEqual 125000

        # The heading the notes step takes (its own expression: the first line that is "## <version>" and a word end).
        $headings = @(Get-Content -LiteralPath (Join-Path $script:Root 'CHANGELOG.md') | Where-Object { $_ -match '^## ' })
        $taken = @($headings | Where-Object { $_ -match "^## $([regex]::Escape($version))\b" })[0]
        $taken | Should -Match "^## $([regex]::Escape($version)) \(\d{4}-\d{2}-\d{2}\)" -Because 'the section released is dated the day it is released'
        $taken | Should -Not -Match 'Unreleased|never published'
        $forModule = @($headings | Where-Object { $_ -match "^## $([regex]::Escape([string]$data.ModuleVersion))(\b|-)" -and $_ -match 'Unreleased' })
        $forModule | Should -BeNullOrEmpty -Because "an Unreleased heading for $($data.ModuleVersion) means its entries are not in the section the release takes"
        # Above the released section there is only work for a later version, still Unreleased.
        $above = @($headings[0..([array]::IndexOf($headings, $taken))] | Select-Object -SkipLast 1)
        @($above | Where-Object { $_ -notmatch 'Unreleased' }) | Should -BeNullOrEmpty -Because 'the release tagged is the newest one released'
    }
}

Describe 'The property contract' {
    # tests/PropertyContract.Tests.ps1 changes every property the fact providers read: too slow for the gate and for
    # CI's test matrix, which leave it out with build.ps1 -SkipPropertyContract. It must still run somewhere: in CI's
    # job of its own, before a release, and before a push.
    It 'runs in a CI job of its own, on that file, without the switch that leaves it out' {
        $run = [string](Get-WorkflowStep -Workflow $script:Ci -Job 'property-contract' -Name 'Property contract').Run
        $run | Should -Match '\./build\.ps1 -Task Test\b'
        $run | Should -Match '-TestPath tests/PropertyContract\.Tests\.ps1'
        $run | Should -Not -Match 'SkipPropertyContract'
    }

    It 'is left out of the test matrix only' {
        [string](Get-WorkflowStep -Workflow $script:Ci -Job 'test' -Name 'Analyze and test').Run | Should -Match '-SkipPropertyContract'
    }

    # tests/EvidenceDegradation.Tests.ps1 takes a fixed sample of the evidence files everywhere else; every file is
    # taken away in turn here, in the same job, after the property contract.
    It 'is followed in its job by the evidence degradation test over every file, which the test matrix leaves to it' {
        $names = @($script:Ci.Jobs['property-contract'].Steps.Name)
        $names.IndexOf('Evidence degradation, every file') | Should -BeGreaterThan $names.IndexOf('Property contract')
        $run = [string](Get-WorkflowStep -Workflow $script:Ci -Job 'property-contract' -Name 'Evidence degradation, every file').Run
        $run | Should -Match '^\./build\.ps1 -Task Test -SkipInstall -FullEvidence -TestPath tests/EvidenceDegradation\.Tests\.ps1$'
        foreach ($job in 'test', 'test-oldest-pwsh') { [string](Get-WorkflowStep -Workflow $script:Ci -Job $job -Name 'Analyze and test').Run | Should -Not -Match 'FullEvidence' }
    }

    It 'runs before a release and before a push: neither leaves it out' {
        $tested = @($script:Scripts | Where-Object { $_.File -eq 'release.yml' -and $_.Text -match 'build\.ps1 -Task[^\r\n]*\bTest\b' })
        $tested.Count | Should -BeGreaterThan 0 -Because 'the release workflow runs the tests'
        foreach ($t in $tested) { $t.Text | Should -Not -Match 'SkipPropertyContract' }
        $prePush = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' '.githooks' 'pre-push')
        $prePush | Should -Match 'build\.ps1 -Task Analyze, Test'
        $prePush | Should -Not -Match 'SkipPropertyContract'
    }

    # A release tag is gated by the evidence degradation test over every file, as CI's property-contract job runs it;
    # the pre-push hook keeps the sample, so every push stays quick, and CI runs the whole test on what was pushed.
    It 'is followed before a release by the evidence degradation test over every file; the pre-push hook keeps the sample' {
        $run = [string](Get-WorkflowStep -Workflow $script:Release -Job 'draft' -Name 'Analyze and test').Run
        $run | Should -Match '^\./build\.ps1 -Task Analyze, Test\b'
        $run | Should -Match '(^|\s)-FullEvidence(\s|$)'
        $run | Should -Not -Match 'TestPath' -Because 'the release runs the whole suite, not one file'
        $prePush = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' '.githooks' 'pre-push')
        $prePush | Should -Not -Match 'FullEvidence'
    }
}

Describe 'The build dependencies' {
    It 'are one list of exact versions, the same in the release workflow and in CI' {
        $release = Get-BuildDependency $script:Release
        $release.Count | Should -BeGreaterOrEqual 4
        foreach ($module in $release.Keys) { $release[$module] | Should -Match '^[0-9]+\.[0-9]+\.[0-9]+$' -Because "$module is installed at that version and no other" }
        (Get-BuildDependency $script:Ci | ConvertTo-Json -Compress) | Should -Be ($release | ConvertTo-Json -Compress)
        # No script installs a module some other way, or names a version of its own.
        $installs = @($script:Scripts | Where-Object { $_.Text -match 'Install-Module|Install-PSResource|Save-PSResource|Save-Module' })
        $installs.Count | Should -Be 6
        foreach ($s in $installs) {
            ([regex]::Matches($s.Text, 'Install-PSResource')).Count | Should -Be 1 -Because "$($s.File) line $($s.Line) installs through its one helper"
            $s.Text | Should -Match 'Install-PSResource -Name \$Name -Version \$version '
            $s.Text | Should -Not -Match "Install-Module|Save-|'\[[0-9]"
        }
    }

    It 'are installed at the listed versions by <File> job <Job>' -ForEach @(
        @{ File = 'release.yml'; Job = 'draft'; Modules = @('PSScriptAnalyzer', 'Pester', 'Microsoft.Graph.Authentication') }
        @{ File = 'release.yml'; Job = 'package'; Modules = @('Microsoft.Graph.Authentication', 'Microsoft.PowerShell.PSResourceGet') }
        @{ File = 'ci.yml'; Job = 'test'; Modules = @('PSScriptAnalyzer', 'Pester', 'Microsoft.Graph.Authentication') }
        @{ File = 'ci.yml'; Job = 'test-oldest-pwsh'; Modules = @('PSScriptAnalyzer', 'Pester', 'Microsoft.Graph.Authentication') }
        @{ File = 'ci.yml'; Job = 'build'; Modules = @('Microsoft.Graph.Authentication') }
        @{ File = 'ci.yml'; Job = 'property-contract'; Modules = @('Pester', 'Microsoft.Graph.Authentication') }
    ) {
        $wf = Read-Workflow $File
        $pins = Get-BuildDependency $wf
        $script:Installed = [System.Collections.Generic.List[object]]::new()
        Mock Install-PSResource { $script:Installed.Add([pscustomobject]@{ Name = $Name -join ','; Version = $Version }) }
        $step = Get-WorkflowStep -Workflow $wf -Job $Job -Name 'Install build dependencies'
        Invoke-StepScript -Script $step.Run -Environment @{ BUILD_DEPENDENCIES = [string]$wf.Env['BUILD_DEPENDENCIES']; GITHUB_EVENT_NAME = 'push' }
        @($script:Installed.Name) | Should -Be $Modules
        foreach ($i in $script:Installed) { $i.Version | Should -Be "[$($pins[$i.Name])]" -Because "$($i.Name) is pinned" }
    }

    It 'hold the Graph SDK at the version the module is tested with, which the weekly upkeep reads its AuthType values from' {
        $requirement = Get-Content -Raw (Join-Path $script:Root 'TenantKeep.Posture' 'Private' 'Get-PostureModuleRequirement.ps1')
        $tested = [regex]::Match($requirement, "name = 'Microsoft\.Graph\.Authentication'; tested = '([^']+)'")
        $tested.Success | Should -BeTrue
        (Get-BuildDependency $script:Release)['Microsoft.Graph.Authentication'] | Should -Be $tested.Groups[1].Value
    }

    It 'are installed at the newest by the Monday run of CI, never older than the list, to show whether the list can move' {
        $pins = Get-BuildDependency $script:Ci
        $script:Installed = [System.Collections.Generic.List[object]]::new()
        Mock Install-PSResource { $script:Installed.Add([pscustomobject]@{ Name = $Name -join ','; Version = $Version }) }
        foreach ($job in 'test', 'build') {
            $step = Get-WorkflowStep -Workflow $script:Ci -Job $job -Name 'Install build dependencies'
            Invoke-StepScript -Script $step.Run -Environment @{ BUILD_DEPENDENCIES = [string]$script:Ci.Env['BUILD_DEPENDENCIES']; GITHUB_EVENT_NAME = 'schedule' }
        }
        $script:Installed.Count | Should -Be 4
        foreach ($i in $script:Installed) { $i.Version | Should -Be "[$($pins[$i.Name]),)" }
    }

    It 'are cached by CI under a key that changes with the list, so a cached older or newer module never stands in' {
        foreach ($job in 'test', 'build', 'property-contract') {
            $cache = @($script:Ci.Jobs[$job].Steps | Where-Object Uses -Like 'actions/cache@*')
            $cache.Count | Should -Be 1
            $cache[0].With['key'] | Should -Be 'psmodules-${{ runner.os }}-${{ hashFiles(''.github/workflows/ci.yml'') }}'
        }
    }
}

Describe 'The oldest PowerShell the module supports' {
    # The manifest's PowerShellVersion is a promise to customers on that release; the test matrix runs only each
    # runner's own pwsh, which is newer. CI's job test-oldest-pwsh downloads a pinned patch of that release, checks
    # the download against a pinned SHA-256, and runs the analyzer and the suite under it.
    BeforeAll {
        $script:Oldest = $script:Ci.Jobs['test-oldest-pwsh']
        $manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $script:Root 'TenantKeep.Posture' 'TenantKeep.Posture.psd1')
        $script:Minimum = [string]$manifest.PowerShellVersion
    }

    It 'is the version the job pins: a patch of the manifest''s minimum, with a SHA-256 to check the download against' {
        $script:Minimum | Should -Match '^[0-9]+\.[0-9]+$' -Because 'the manifest names a major and minor version'
        $script:Oldest.Env['PWSH_VERSION'] | Should -Match "^$([regex]::Escape($script:Minimum))\.[0-9]+$" -Because 'raising the minimum in the manifest means moving this job with it'
        $script:Oldest.Env['PWSH_SHA256'] | Should -Match '^[0-9A-Fa-f]{64}$'
    }

    It 'gets PowerShell, confirms the version, installs the build modules, then runs the analyzer and the suite under it' {
        $names = @($script:Oldest.Steps.Name)
        $order = foreach ($n in 'Install PowerShell', 'Confirm the PowerShell version', 'Install build dependencies', 'Analyze and test') {
            $names.IndexOf($n) | Should -BeGreaterOrEqual 0 -Because "the job has a step named '$n'"
            $names.IndexOf($n)
        }
        @($order) | Should -Be @($order | Sort-Object)
        $run = [string](Get-WorkflowStep -Workflow $script:Ci -Job 'test-oldest-pwsh' -Name 'Analyze and test').Run
        $run | Should -Match '^\./build\.ps1 -Task Analyze, Test -SkipInstall -SkipPropertyContract$'
    }

    It 'downloads the release''s linux-x64 archive, and stops on a SHA-256 that is not the pinned one before extracting anything' {
        $temp = Join-Path $TestDrive 'mismatch'
        New-Item -ItemType Directory -Path $temp | Out-Null
        $pathFile = Join-Path $temp 'github_path'
        Set-Content -LiteralPath $pathFile -Value '' -NoNewline
        $script:Fetched = $null
        $script:Extracted = $null
        Mock Invoke-WebRequest { $script:Fetched = $Uri; Set-Content -LiteralPath $OutFile -Value 'not the release archive' -NoNewline }
        function tar { $script:Extracted = $args; $global:LASTEXITCODE = 0 }
        $step = Get-WorkflowStep -Workflow $script:Ci -Job 'test-oldest-pwsh' -Name 'Install PowerShell'
        $environment = @{ PWSH_VERSION = $script:Oldest.Env['PWSH_VERSION']; PWSH_SHA256 = $script:Oldest.Env['PWSH_SHA256']; RUNNER_TEMP = $temp; GITHUB_PATH = $pathFile }
        { Invoke-StepScript -Script $step.Run -Environment $environment } | Should -Throw '*SHA-256*'
        $version = $script:Oldest.Env['PWSH_VERSION']
        [string]$script:Fetched | Should -Be "https://github.com/PowerShell/PowerShell/releases/download/v$version/powershell-$version-linux-x64.tar.gz"
        $script:Extracted | Should -BeNullOrEmpty
        Get-Content -Raw -LiteralPath $pathFile | Should -BeNullOrEmpty
    }

    It 'extracts a download whose SHA-256 matches into a folder of its own and puts that folder first on the path' {
        $temp = Join-Path $TestDrive 'match'
        New-Item -ItemType Directory -Path $temp | Out-Null
        $pathFile = Join-Path $temp 'github_path'
        Set-Content -LiteralPath $pathFile -Value '' -NoNewline
        $content = 'stands in for the release archive'
        $hash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($content)))
        $script:Extracted = $null
        Mock Invoke-WebRequest { Set-Content -LiteralPath $OutFile -Value 'stands in for the release archive' -NoNewline }
        function tar { $script:Extracted = $args; $global:LASTEXITCODE = 0 }
        $step = Get-WorkflowStep -Workflow $script:Ci -Job 'test-oldest-pwsh' -Name 'Install PowerShell'
        # Lower case, as some release notes print it: the comparison is of the value, not its case.
        Invoke-StepScript -Script $step.Run -Environment @{ PWSH_VERSION = '7.4.22'; PWSH_SHA256 = $hash.ToLowerInvariant(); RUNNER_TEMP = $temp; GITHUB_PATH = $pathFile }
        $folder = Join-Path $temp 'pwsh-7.4.22'
        $script:Extracted | Should -Be @('-xzf', (Join-Path $temp 'powershell-7.4.22-linux-x64.tar.gz'), '-C', $folder)
        Test-Path -LiteralPath $folder -PathType Container | Should -BeTrue
        @(Get-Content -LiteralPath $pathFile) | Should -Be @($folder)
    }

    It 'fails the job when the pwsh that runs is not the pinned version, and lets the pinned one through' {
        $step = Get-WorkflowStep -Workflow $script:Ci -Job 'test-oldest-pwsh' -Name 'Confirm the PowerShell version'
        $running = [string]$PSVersionTable.PSVersion
        { Invoke-StepScript -Script $step.Run -Environment @{ PWSH_VERSION = '7.3.99' } } | Should -Throw "*$running*"
        { Invoke-StepScript -Script $step.Run -Environment @{ PWSH_VERSION = $running } } | Should -Not -Throw
    }

    It 'caches its modules under a key of its own, which changes with the list, so it never takes a newer runner''s cache' {
        $cache = @($script:Oldest.Steps | Where-Object Uses -Like 'actions/cache@*')
        $cache.Count | Should -Be 1
        $cache[0].With['key'] | Should -Be 'psmodules-pwsh-${{ env.PWSH_VERSION }}-${{ runner.os }}-${{ hashFiles(''.github/workflows/ci.yml'') }}'
    }
}
