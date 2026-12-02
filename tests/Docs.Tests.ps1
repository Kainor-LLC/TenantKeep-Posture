# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Statements in the docs that the repository can check for itself: the paths the layout in docs/conventions.md names, the roles the
# scheduled run's identity is granted as docs/footprint.md lists them, and the number of checks baselines/README.md
# says are mapped to CISA SCuBA. Each was found out of date once (the second pre-release review, D2); these keep the
# words and the files from drifting apart again.

BeforeAll {
    $script:Repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

    # The Layout block of docs/conventions.md: the first fenced block after the "## Layout" heading, one entry a line, the
    # entry's own path first and what it holds after it.
    $script:LayoutEntries = {
        param([string] $Text)
        $lines = $Text -split '\r?\n'
        $start = [array]::IndexOf($lines, '## Layout')
        if ($start -lt 0) { throw 'docs/conventions.md has no "## Layout" heading.' }
        $open = -1
        for ($i = $start + 1; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^```') { $open = $i; break } }
        if ($open -lt 0) { throw 'The Layout section of docs/conventions.md has no fenced block.' }
        $entries = [System.Collections.Generic.List[object]]::new()
        for ($i = $open + 1; $i -lt $lines.Count -and $lines[$i] -notmatch '^```'; $i++) {
            if (-not $lines[$i].Trim()) { continue }
            $m = [regex]::Match($lines[$i], '^(\S+)\s*(.*)$')
            $entries.Add([pscustomobject]@{ Top = $m.Groups[1].Value; Text = $m.Groups[2].Value })
        }
        $entries.ToArray()
    }

    # What an entry's text names as a file or folder of the repository, by its form:
    #   a word with a slash that ends in one (deploy/release/), in a file name (TenantKeep.Posture/Private/x.ps1), or
    #   in a script name (windows/Get-ADBaseline); a file name with an extension the repository uses (main.bicep);
    #   and a script name, Verb-Noun with an approved verb (Get-SpoBaseline, Export-PostureCollector).
    # Words with a slash that are none of these (CSS/JS) are prose. Skipped, each for its reason:
    #   - anything under ~/ (the operator's home folder, never the repository);
    #   - CLAUDE.local.md (the maintainer's local notes, not among the files a clone holds);
    #   - hybrid/ (a folder of the client folder, not of the repository);
    #   - docs/* and docs/<name>.md (the planning docs are gitignored and local; the pattern is not a path).
    $script:Skipped = @('CLAUDE.local.md', 'hybrid/', 'docs/*')
    $script:NamedPaths = {
        param([string] $Text)
        $verbs = (Get-Verb).Verb -join '|'
        $script = "(?:$verbs)-[A-Z][A-Za-z0-9]+"
        $ext = '(?:ps1|psd1|psm1|json|md|bicep|yml|yaml)'
        $clean = [regex]::Replace($Text, '~/\S*', ' ')
        $found = [System.Collections.Generic.List[string]]::new()
        foreach ($m in [regex]::Matches($clean, '(?<![\w/.*<>-])(?:[A-Za-z0-9_.*-]+/)+[A-Za-z0-9_.*-]*')) {
            $v = $m.Value.TrimEnd('.')
            $leaf = ($v -split '/')[-1]
            if ($v.EndsWith('/') -or $leaf -match "\.$ext$" -or $leaf -cmatch "^$script$") { $found.Add($v) }
        }
        foreach ($m in [regex]::Matches($clean, "(?<![\w/.*<>-])[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.$ext(?![\w.-])")) { $found.Add($m.Value) }
        foreach ($m in [regex]::Matches($clean, "(?<![\w/.*<>-])$script(?![\w*./-])")) { $found.Add($m.Value) }
        @($found | Where-Object { $_ -notin $script:Skipped } | Select-Object -Unique)
    }

    # Where a named path is looked for: from the repository root, from the entry's own folder, and by its file name
    # anywhere under that folder (and under the module's own functions, for a cmdlet). A script name is a .ps1 file.
    # The build's output (out/) and Git's own folder are never looked in.
    $script:PathExists = {
        param([string] $Top, [string] $Named)
        $topPath = Join-Path $script:Repo $Top.TrimEnd('/')
        $candidates = @($Named)
        if (($Named -split '/')[-1] -match '^[A-Za-z]+-[A-Za-z0-9]+$') { $candidates = @("$Named.ps1") }
        foreach ($c in $candidates) {
            if (Test-Path -Path (Join-Path $script:Repo $c)) { return $true }
            if ((Test-Path -LiteralPath $topPath -PathType Container) -and (Test-Path -Path (Join-Path $topPath $c))) { return $true }
            if ($c -notmatch '/') {
                $roots = @($(if (Test-Path -LiteralPath $topPath -PathType Container) { $topPath }), (Join-Path $script:Repo 'TenantKeep.Posture'))
                foreach ($root in $roots) {
                    $hit = Get-ChildItem -LiteralPath $root -Recurse -File -Filter $c -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '[\\/](out|\.git)[\\/]' } | Select-Object -First 1
                    if ($hit) { return $true }
                }
            }
        }
        return $false
    }
}

Describe 'The layout in docs/conventions.md' {
    It 'reads the layout block and finds names in it, so the test below has something to check' {
        $entries = @(& $script:LayoutEntries (Get-Content -Raw -LiteralPath (Join-Path $script:Repo 'docs' 'conventions.md')))
        $entries.Count | Should -BeGreaterThan 10
        $entries.Top | Should -Contain 'collectors/'
        $named = @($entries | ForEach-Object { & $script:NamedPaths $_.Text })
        $named.Count | Should -BeGreaterThan 20
        $named | Should -Contain 'windows/Get-ADBaseline'
    }

    It 'names only paths that exist' {
        $missing = foreach ($entry in @(& $script:LayoutEntries (Get-Content -Raw -LiteralPath (Join-Path $script:Repo 'docs' 'conventions.md')))) {
            if (-not (Test-Path -LiteralPath (Join-Path $script:Repo $entry.Top.TrimEnd('/')))) { "$($entry.Top) (the entry itself)" }
            foreach ($named in @(& $script:NamedPaths $entry.Text)) {
                if (-not (& $script:PathExists $entry.Top $named)) { "$named (in the $($entry.Top) entry)" }
            }
        }
        @($missing) | Should -BeNullOrEmpty -Because 'the layout is how a reader finds the code; a name in it that is not in the repository sends them nowhere'
    }

    It 'finds a script the layout names that does not exist' {
        # The collectors line as it was before 0.4.1: five cloud collector scripts that had become module functions.
        $old = 'Get-EntraBaseline, Get-ExchangePurviewBaseline, Get-SpoTeamsBaseline, Get-DefenderBaseline, Get-AzureBaseline, windows/Get-ADBaseline, windows/Get-SpoBaseline (the SharePoint admin read on Microsoft''s own shell, no third-party app). Export-PostureCollector writes one out.'
        $missing = @(& $script:NamedPaths $old | Where-Object { -not (& $script:PathExists 'collectors/' $_) })
        $missing | Should -Be @('Get-EntraBaseline', 'Get-ExchangePurviewBaseline', 'Get-SpoTeamsBaseline', 'Get-DefenderBaseline', 'Get-AzureBaseline')
    }
}

Describe 'Where the repository sends a reader for its conventions' {
    BeforeAll {
        # The maintainer's local notes file at the root is not among the files a clone holds, and .gitignore does not
        # name it, so no file a clone holds may send a reader to it: the conventions are in docs/conventions.md. The name is built here so this file does
        # not hold it. Files looked in: everything a clone holds, which is the repository less Git's folder, the
        # build output, the local .claude folder, the local notes themselves, and the planning docs (docs/
        # other than the names .gitignore lets through).
        $script:LocalNotes = 'CLAUDE' + '.md'
        $script:Ignore = Get-Content -LiteralPath (Join-Path $script:Repo '.gitignore')
        $tracked = @($script:Ignore | Where-Object { $_ -match '^!docs/(.+)$' } | ForEach-Object { $_.Substring(6) })
        $script:Published = @(
            Get-ChildItem -LiteralPath $script:Repo -Recurse -File -Force |
                Where-Object { $_.FullName -notmatch '[\\/](out|\.git|\.claude)[\\/]' } |
                Where-Object { $_.Name -notin $script:LocalNotes, 'CLAUDE.local.md', '.gitignore' } |
                Where-Object {
                    $rel = [System.IO.Path]::GetRelativePath($script:Repo, $_.FullName) -replace '\\', '/'
                    -not ($rel -like 'docs/*') -or ($rel -match '^docs/([^/]+)$' -and $Matches[1] -in $tracked)
                }
        )
    }

    # What this checks: .gitignore names neither local notes file, and docs/conventions.md is tracked by its !docs
    # line. The next test checks that no file a clone holds points at the notes file. How the maintainer keeps the
    # notes out of a commit is local to that clone and not checked here.
    It 'publishes docs/conventions.md and names no local notes file in .gitignore' {
        Join-Path $script:Repo 'docs' 'conventions.md' | Should -Exist
        $script:Ignore | Should -Contain '!docs/conventions.md'
        $script:Ignore | Should -Not -Contain $script:LocalNotes
        $script:Ignore | Should -Not -Contain 'CLAUDE.local.md'
        $script:Published.Count | Should -BeGreaterThan 100
        @($script:Published | Where-Object { $_.Name -eq 'conventions.md' }).Count | Should -Be 1
    }

    It 'points no published file at the local notes' {
        $pattern = '(?<![\w.])' + [regex]::Escape($script:LocalNotes)
        $pointing = @($script:Published | Where-Object { (Get-Content -Raw -LiteralPath $_.FullName -ErrorAction SilentlyContinue) -cmatch $pattern } |
                ForEach-Object { [System.IO.Path]::GetRelativePath($script:Repo, $_.FullName) })
        $pointing | Should -BeNullOrEmpty -Because 'the file is not in the repository, so a pointer to it sends the reader nowhere'
    }
}

Describe 'docs/footprint.md on the scheduled run''s identity' {
    BeforeAll {
        # Every application role the grant script can give, read from its source: the role lists assigned to $roles
        # and $postureGraphRoles, and the roles of each other API in $grants.
        $grantPath = Join-Path $script:Repo 'deploy' 'automation' 'Grant-ManagedIdentityGraphRole.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($grantPath, [ref]$null, [ref]$null)
        $strings = { param($node) @($node.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value }) }
        $script:GrantedRoles = @(
            foreach ($a in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
                if ($a.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $a.Left.VariablePath.UserPath -in 'roles', 'postureGraphRoles') { & $strings $a.Right }
            }
            foreach ($h in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true)) {
                foreach ($pair in $h.KeyValuePairs) { if ($pair.Item1 -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $pair.Item1.Value -eq 'roles') { & $strings $pair.Item2 } }
            }
        ) | Where-Object { $_ -match '^[A-Za-z][A-Za-z0-9_-]*(\.[A-Za-z0-9]+)*$' } | Select-Object -Unique
        # The section of the footprint about the scheduled run, where the identity's roles are listed.
        $footprint = Get-Content -Raw -LiteralPath (Join-Path $script:Repo 'docs' 'footprint.md')
        $script:ScheduleSection = [regex]::Match($footprint, '(?s)## Running it on a schedule.*?(?=\n## )').Value
    }

    It 'reads every role the script grants, and the footprint''s section on the schedule' {
        $script:GrantedRoles.Count | Should -BeGreaterThan 30
        $script:GrantedRoles | Should -Contain 'Policy.Read.All'
        $script:GrantedRoles | Should -Contain 'Exchange.ManageAsApp'
        $script:GrantedRoles | Should -Contain 'Sites.FullControl.All'
        $script:ScheduleSection | Should -Not -BeNullOrEmpty
    }

    It 'names every role the grant script gives the identity, by the name Entra shows' {
        $unnamed = @($script:GrantedRoles | Where-Object { $script:ScheduleSection -notmatch ('(?<![\w.-])' + [regex]::Escape($_) + '(?![\w-]|\.\w)') })
        $unnamed | Should -BeNullOrEmpty -Because 'the footprint is the list a customer checks the identity''s permissions against'
    }
}

Describe 'The examples a customer copies' {
    BeforeAll {
        # Examples (help, comments, docs) use placeholders: a customer who copies one must not deploy into the
        # publisher's own resource names or send alerts to the publisher's mail. Files looked in: everything under
        # deploy/, the published docs (the names .gitignore lets through), README.md, SECURITY.md and the module
        # folder, which holds every public cmdlet's help.
        # A mail address at the publisher's domain is allowed only when it is a contact the publisher means a reader
        # to write to: security@ (SECURITY.md, how to report a vulnerability) and licensing@ (where a licence comes
        # from, docs/architecture.md).
        $script:PublisherContacts = @('security@kainor.com', 'licensing@kainor.com')
        # The publisher's own dev resource group and Automation account, built from parts so this file does not hold
        # the names whole.
        $script:DevResourcePattern = '(?<![\w-])(?:rg|aa)-tenantkeep-' + 'dev(?![\w-])'
        $script:MailPattern = '[A-Za-z0-9._%+-]+@kainor\.com(?![\w.-]*[A-Za-z0-9])'

        $ignore = Get-Content -LiteralPath (Join-Path $script:Repo '.gitignore')
        $docs = @($ignore | Where-Object { $_ -match '^!docs/(.+)$' } | ForEach-Object { Join-Path $script:Repo 'docs' $_.Substring(6) })
        $script:ExampleFiles = @(
            Get-ChildItem -LiteralPath (Join-Path $script:Repo 'deploy') -Recurse -File
            Get-ChildItem -LiteralPath (Join-Path $script:Repo 'TenantKeep.Posture') -Recurse -File
            Get-Item -LiteralPath (Join-Path $script:Repo 'README.md'), (Join-Path $script:Repo 'SECURITY.md')
            $docs | Where-Object { Test-Path -LiteralPath $_ } | Get-Item
        ) | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1', '.md', '.json', '.bicep', '.yml', '.yaml', '.plist', '.txt' }

        $script:FindIn = {
            param([System.IO.FileInfo[]] $Files, [string] $Pattern, [string[]] $Allowed = @())
            foreach ($f in $Files) {
                $text = Get-Content -Raw -LiteralPath $f.FullName
                if (-not $text) { continue }
                foreach ($m in [regex]::Matches($text, $Pattern, 'IgnoreCase')) {
                    if ($m.Value.ToLowerInvariant() -in $Allowed) { continue }
                    '{0}: {1}' -f ([System.IO.Path]::GetRelativePath($script:Repo, $f.FullName) -replace '\\', '/'), $m.Value
                }
            }
        }
    }

    It 'looks in the deploy scripts, the published docs, the README and the module''s help' {
        $rel = @($script:ExampleFiles | ForEach-Object { [System.IO.Path]::GetRelativePath($script:Repo, $_.FullName) -replace '\\', '/' })
        $rel | Should -Contain 'deploy/automation/deploy.ps1'
        $rel | Should -Contain 'deploy/setup/New-PosturePurviewApp.ps1'
        $rel | Should -Contain 'docs/scheduling.md'
        $rel | Should -Contain 'README.md'
        @($rel | Where-Object { $_ -like 'TenantKeep.Posture/Public/*.ps1' }).Count | Should -BeGreaterThan 10
    }

    It 'names no mail address at the publisher''s domain except its published contacts' {
        $found = @(& $script:FindIn $script:ExampleFiles $script:MailPattern $script:PublisherContacts)
        $found | Should -BeNullOrEmpty -Because 'an example that mails the publisher reads as alerts leaving the customer''s environment; use contoso.example'
    }

    It 'names none of the publisher''s own dev resources' {
        $found = @(& $script:FindIn $script:ExampleFiles $script:DevResourcePattern)
        $found | Should -BeNullOrEmpty -Because 'a customer copying the example would deploy into the publisher''s names; use a placeholder such as rg-posture'
    }

    It 'finds both kinds in a file that has them, and lets a published contact through' {
        $tmp = Join-Path $TestDrive 'example.md'
        $sample = "deploy.ps1 -ResourceGroup rg-tenantkeep-" + "dev -EmailTo ops" + "@kainor.com`nWrite to security" + "@kainor.com.`nSee https://kainor.com"
        Set-Content -LiteralPath $tmp -Value $sample
        $file = Get-Item -LiteralPath $tmp
        $mail = @(& $script:FindIn $file $script:MailPattern $script:PublisherContacts)
        $mail.Count | Should -Be 1
        $mail[0] | Should -BeLike '*: ops@*'
        @(& $script:FindIn $file $script:DevResourcePattern).Count | Should -Be 1
    }
}

Describe 'baselines/README.md on CISA SCuBA' {
    It 'gives the number of checks the catalog maps to SCuBA' {
        Import-Module (Join-Path $script:Repo 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
        $mapped = InModuleScope TenantKeep.Posture {
            @((Import-PostureCheckCatalog)['checks'] | Where-Object {
                    $fw = $_['frameworks']
                    $fw -is [System.Collections.IDictionary] -and $fw.Contains('cisa-scuba') -and @($fw['cisa-scuba'] | Where-Object { $_ }).Count -gt 0
                }).Count
        }
        $mapped | Should -BeGreaterThan 0
        $readme = Get-Content -Raw -LiteralPath (Join-Path $script:Repo 'baselines' 'README.md')
        $said = [regex]::Match($readme, 'cisa-scuba \((\d+) checks mapped')
        $said.Success | Should -BeTrue -Because 'the README says how many checks the SCuBA baseline maps'
        [int]$said.Groups[1].Value | Should -Be $mapped
    }
}
