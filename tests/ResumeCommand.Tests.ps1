# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# What the module tells someone to run to collect again is a command they can run. Resume-PostureRun with no -Path
# looks for a run by the tenant and the client folder, and a person reading a saved report does not know which run
# it was; a live run found the hint wrong without -Path. Every
# such sentence comes from Get-PostureResumeCommand, which names the run's folder, or writes {run} where the folder
# is not known yet and the evaluation or the report fills it in.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Repo = Join-Path $PSScriptRoot '..'
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-resume-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
}

AfterAll {
    if (Test-Path -LiteralPath $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'Every Resume-PostureRun the module writes names a run' {
    It 'has no string in the module that says Resume-PostureRun without -Path or -Client' {
        # The words in a string, not in a comment or the help: the AST holds only the strings. A command name on its
        # own (the lock's record of which command holds it) is no instruction to anyone.
        $found = foreach ($f in Get-ChildItem -LiteralPath (Join-Path $script:Repo 'TenantKeep.Posture') -Recurse -Filter '*.ps1') {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            $strings = $ast.FindAll({
                    param($n)
                    ($n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) -and
                    -not ($n.Parent -is [System.Management.Automation.Language.ExpandableStringExpressionAst])
                }, $true)
            foreach ($s in $strings) {
                if ($s.Value -eq 'Resume-PostureRun') { continue }
                if ($s.Value -match 'Resume-PostureRun(?! -Path | -Client )') { "$($f.Name):$($s.Extent.StartLineNumber): $([regex]::Match(($s.Value -replace '\s+', ' '), '.{0,50}Resume-PostureRun.{0,30}').Value)" }
            }
        }
        $found | Should -BeNullOrEmpty
    }

    It 'builds the command in one place: no other file writes Resume-PostureRun -Path' {
        $found = foreach ($f in Get-ChildItem -LiteralPath (Join-Path $script:Repo 'TenantKeep.Posture') -Recurse -Filter '*.ps1') {
            if ($f.Name -eq 'Get-PostureResumeCommand.ps1') { continue }
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($s in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)) {
                if ($s.Value -match 'Resume-PostureRun -Path ') { "$($f.Name):$($s.Extent.StartLineNumber)" }
            }
        }
        $found | Should -BeNullOrEmpty
    }

    It 'has no command in the catalog that says Resume-PostureRun without -Path' {
        $found = foreach ($f in Get-ChildItem -LiteralPath (Join-Path $script:Repo 'checks') -Recurse -Filter '*.json') {
            foreach ($m in [regex]::Matches((Get-Content -Raw -LiteralPath $f.FullName), 'Resume-PostureRun(?! -Path )[^"]{0,40}')) { "$($f.Name): $($m.Value)" }
        }
        $found | Should -BeNullOrEmpty
    }
}

Describe 'Get-PostureResumeCommand' {
    It 'writes {run} for the folder when it is not given' {
        InModuleScope TenantKeep.Posture { Get-PostureResumeCommand -Collector Entra } | Should -Be 'Resume-PostureRun -Path {run} -Collector Entra'
    }

    It 'names the run folder, quoted, when it is given the evidence folder of a run' {
        $run = Join-Path $script:Root "it's a run"
        foreach ($p in 'evidence', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $p) -Force | Out-Null }
        $said = InModuleScope TenantKeep.Posture -Parameters @{ F = (Join-Path $run 'evidence') } { param($F) Get-PostureResumeCommand -Collector Exchange, Purview -Folder $F }
        $said | Should -Be "Resume-PostureRun -Path '$($run.Replace("'", "''"))' -Collector Exchange, Purview"
    }

    It 'quotes a folder whose name holds any character PowerShell reads as a single quote (U+<Code>)' -ForEach @(
        @{ Code = '0027' }, @{ Code = '2018' }, @{ Code = '2019' }, @{ Code = '201A' }, @{ Code = '201B' }
    ) {
        $q = [string][char][Convert]::ToInt32($Code, 16)
        $run = Join-Path $script:Root "a$q; Write-Output INJECTED; ${q}b"
        foreach ($p in 'evidence', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $p) -Force | Out-Null }
        $said = InModuleScope TenantKeep.Posture -Parameters @{ F = $run } {
            param($F)
            Get-PostureResumeCommand -Collector Entra -Folder $F
            Resolve-PostureResumeCommand -Text (Get-PostureResumeCommand -Collector Entra) -Folder $F
            # The completion table's commands and the report's, built for the same run.
            $catalog = @{ checks = @(); completion = @(@{ id = 'x'; title = 'x'; who = ''; where = ''; evidence = @('x'); collector = 'Entra'; get = 'Resume-PostureRun -Path {run} -Collector Entra'; bring = 'Export-PostureCollector -Kind SharePoint -Run {run}' }) }
            foreach ($row in Get-PostureCompletion -Catalog $catalog -Evidence (Join-Path $F 'evidence') -Plan @{ skipped = @{ Entra = 'no' } } -Failure @(@{ cause = 'network'; scopes = @() })) { $row.get; if ($row.bring -match '^Export-') { $row.bring } }
        }
        @($said).Count | Should -Be 5
        foreach ($s in $said) {
            $problems = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($s, [ref]$null, [ref]$problems)
            @($problems).Count | Should -Be 0 -Because $s
            $commands = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
            $commands.Count | Should -Be 1 -Because $s
            @($commands[0].CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.StringConstantExpressionAst] } | ForEach-Object { $_.Value }) | Should -Contain $run
        }
    }

    It 'adds a switch, and leaves out -Collector when none is named' {
        InModuleScope TenantKeep.Posture { Get-PostureResumeCommand -Collector Teams -Switch TeamsAppSignIn } | Should -Be 'Resume-PostureRun -Path {run} -Collector Teams -TeamsAppSignIn'
        InModuleScope TenantKeep.Posture { Get-PostureResumeCommand } | Should -Be 'Resume-PostureRun -Path {run}'
    }

    It 'fills {run} in a sentence with the run folder, and leaves other text alone' {
        $run = Join-Path $script:Root 'fill'
        foreach ($p in 'evidence', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $p) -Force | Out-Null }
        $said = InModuleScope TenantKeep.Posture -Parameters @{ F = (Join-Path $run 'evidence') } {
            param($F)
            Resolve-PostureResumeCommand -Text "Collect Entra again ($(Get-PostureResumeCommand -Collector Entra)). A policy called {run} stays." -Folder $F
        }
        $said | Should -Be "Collect Entra again (Resume-PostureRun -Path '$run' -Collector Entra). A policy called {run} stays."
    }
}

Describe 'A check''s reason names the run it was judged on' {
    It 'fills the folder into a provider''s reason, its note and a domain''s reason' {
        $run = Join-Path $script:Root 'eval'
        foreach ($p in 'evidence', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $p) -Force | Out-Null }
        $evidence = Join-Path $run 'evidence'
        $r = InModuleScope TenantKeep.Posture -Parameters @{ E = $evidence } {
            param($E)
            $check = { param([string] $Id, [string] $Domain) [ordered]@{ id = $Id; domain = $Domain; title = $Id; severityDefault = 'high'; license = @(); applicableWhen = @{}; coveredBy = @(); thresholds = @{}; evidence = @(); pass = 'facts.ok'; remediation = ''; learn = ''; deepLink = ''; narrative = ''; frameworks = @{} } }
            $catalog = @{ version = 't'; checks = @((& $check 'T-001' 'identity'), (& $check 'T-002' 'identity'), (& $check 'T-003' 'auth')) }
            $fact = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ ok = $false }; notEvaluated = @{ 'T-001' = "Not known. Collect Entra again ($(Get-PostureResumeCommand -Collector Entra))." }; reasons = @{ 'T-002' = "Seen in part ($(Get-PostureResumeCommand -Collector Entra))." } } }
            $down = { param($Evidence, $OrgProfile, $Thresholds) @{ available = $false; reason = "Nothing read ($(Get-PostureResumeCommand -Collector Entra))." } }
            Invoke-PostureCheckEvaluation -Catalog $catalog -Baseline @{ name = 't'; checks = @('*'); exclude = @(); severity = @{}; thresholds = @{} } -OrgProfile (Import-PostureProfile) -Evidence $E -FactProvider @{ identity = $fact; auth = $down }
        }
        $by = @{}; foreach ($x in $r.results) { $by[$x.id] = $x }
        $expect = "Resume-PostureRun -Path '$run' -Collector Entra"
        $by['T-001'].reason | Should -Be "Not known. Collect Entra again ($expect)."
        $by['T-002'].reason | Should -Be "Seen in part ($expect)."
        $by['T-003'].reason | Should -Be "Nothing read ($expect)."
        $r.domains['auth'].reason | Should -Be "Nothing read ($expect)."
    }

    It 'leaves a name in the tenant that reads like the command as it is, and what follows it' {
        $run = Join-Path $script:Root 'names'
        foreach ($p in 'evidence', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $p) -Force | Out-Null }
        # The open quote in the first app's name, and a whole command, with a folder of its own, in another's.
        $texts = @{
            'T-001' = "3 apps have a secret that never expires: Resume-PostureRun -Path 'zzz, App B, Bob's app."
            'T-002' = "2 apps have no owner: Resume-PostureRun -Path '/srv/other' -Collector Entra, App C."
        }
        $r = InModuleScope TenantKeep.Posture -Parameters @{ E = (Join-Path $run 'evidence'); T = $texts } {
            param($E, $T)
            $check = { param([string] $Id, [string] $Domain) [ordered]@{ id = $Id; domain = $Domain; title = $Id; severityDefault = 'high'; license = @(); applicableWhen = @{}; coveredBy = @(); thresholds = @{}; evidence = @(); pass = 'facts.ok'; remediation = ''; learn = ''; deepLink = ''; narrative = ''; frameworks = @{} } }
            $catalog = @{ version = 't'; checks = @((& $check 'T-001' 'identity'), (& $check 'T-002' 'identity'), (& $check 'T-003' 'auth')) }
            $fact = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ ok = $false }; notEvaluated = @{ 'T-001' = $T['T-001'] }; reasons = @{ 'T-002' = $T['T-002'] } } }.GetNewClosure()
            $down = { param($Evidence, $OrgProfile, $Thresholds) @{ available = $false; reason = $T['T-001'] } }.GetNewClosure()
            Invoke-PostureCheckEvaluation -Catalog $catalog -Baseline @{ name = 't'; checks = @('*'); exclude = @(); severity = @{}; thresholds = @{} } -OrgProfile (Import-PostureProfile) -Evidence $E -FactProvider @{ identity = $fact; auth = $down }
        }
        $by = @{}; foreach ($x in $r.results) { $by[$x.id] = $x }
        $by['T-001'].reason | Should -BeExactly $texts['T-001']
        $by['T-002'].reason | Should -BeExactly $texts['T-002']
        $by['T-003'].reason | Should -BeExactly $texts['T-001']
        $r.domains['auth'].reason | Should -BeExactly $texts['T-001']
    }

    It 'says why a file was read in part, from a journal that names a folder: <Why>' -ForEach @(
        @{ Why = 'whole'; Message = "The rest was not read. Resume-PostureRun -Path '/Users/alice/run' -Collector Entra."; Says = "The rest was not read. Resume-PostureRun -Path '<run>' -Collector Entra. Run Health" }
        @{ Why = 'cut inside the folder'; Message = "The rest was not read. Resume-PostureRun -Path '/Users/ali..."; Says = "The rest was not read. Resume-PostureRun -Path '<run>'. Run Health" }
        @{ Why = 'cut inside a folder with a space in it'; Message = "The rest was not read. Resume-PostureRun -Path '/Users/alice/Client A/ru..."; Says = "The rest was not read. Resume-PostureRun -Path '/Users/alice/Client A/ru. Run Health" }
        @{ Why = 'cut inside {run}'; Message = 'The rest was not read. Resume-PostureRun -Path {r...'; Says = "The rest was not read. Resume-PostureRun -Path '<run>'. Run Health" }
    ) {
        $run = Join-Path $script:Root "part-$($Why -replace '\W', '-')"
        foreach ($p in 'evidence', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $p) -Force | Out-Null }
        '[]' | Set-Content -LiteralPath (Join-Path $run 'evidence' '06-users.json')
        @(
            @{ kind = 'step'; state = 'started'; collector = 'Entra'; step = 'Users' }
            @{ kind = 'file'; name = '06-users'; rows = 0; bytes = 2; collector = 'Entra'; step = 'Users' }
            @{ kind = 'step'; state = 'failed'; collector = 'Entra'; step = 'Users'; cause = 'network'; message = $Message }
        ) | ForEach-Object { $_ | ConvertTo-Json -Compress } | Set-Content -LiteralPath (Join-Path $run 'logs' 'journal.jsonl')
        $r = InModuleScope TenantKeep.Posture -Parameters @{ E = (Join-Path $run 'evidence') } {
            param($E)
            $check = [ordered]@{ id = 'T-001'; domain = 'identity'; title = 'T-001'; severityDefault = 'high'; license = @(); applicableWhen = @{}; coveredBy = @(); thresholds = @{}; evidence = @('06-users.json'); pass = 'facts.ok'; remediation = ''; learn = ''; deepLink = ''; narrative = ''; frameworks = @{} }
            $fact = { param($Evidence, $OrgProfile, $Thresholds) @{ facts = @{ ok = $true } } }
            Invoke-PostureCheckEvaluation -Catalog @{ version = 't'; checks = @($check) } -Baseline @{ name = 't'; checks = @('*'); exclude = @(); severity = @{}; thresholds = @{} } -OrgProfile (Import-PostureProfile) -Evidence $E -FactProvider @{ identity = $fact }
        }
        $reason = [string]@($r.results)[0].reason
        $reason | Should -BeLike 'Read in part: *'
        $reason.Contains($Says.Replace('<run>', $run)) | Should -BeTrue -Because $reason
        $reason.EndsWith("Run Health says why; Resume-PostureRun -Path '$run' collects it again.") | Should -BeTrue -Because $reason
    }
}

Describe 'Run Health says which run to collect again' {
    It 'names no collector for a failure that any second attempt can fix, so one command collects all of them again' {
        $run = Join-Path $script:Root 'health-one'
        foreach ($p in 'evidence', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $p) -Force | Out-Null }
        $said = InModuleScope TenantKeep.Posture -Parameters @{ F = (Join-Path $run 'evidence') } {
            param($F)
            foreach ($cause in 'throttled', 'network', 'token') { Get-PostureFailureAdvice -Failure @{ cause = $cause; collector = 'Intune'; step = 'x'; roles = @() } -Folder $F }
        }
        @($said) | Should -HaveCount 3
        foreach ($s in $said) { $s | Should -Match ([regex]::Escape("Resume-PostureRun -Path '$run' ") + '(tries again|signs in again and collects it)\.$') }
    }

    It 'gives advice with the run folder for a failure a grant can fix' {
        $run = Join-Path $script:Root 'health'
        foreach ($p in 'evidence', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $p) -Force | Out-Null }
        $said = InModuleScope TenantKeep.Posture -Parameters @{ F = (Join-Path $run 'evidence') } {
            param($F)
            foreach ($cause in 'unavailable') { Get-PostureFailureAdvice -Failure @{ cause = $cause; collector = 'Intune'; step = 'x'; roles = @('Intune Administrator') } -Folder $F }
        }
        foreach ($s in $said) { $s | Should -Match ([regex]::Escape("Resume-PostureRun -Path '$run' -Collector Intune")) }
    }
}

Describe 'A failed step whose message says to collect again' {
    BeforeAll {
        $script:StepRun = Join-Path $script:Root "o'run $([char]0x2019)"
        foreach ($p in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $script:StepRun $p) -Force | Out-Null }
        $script:Warned = @(InModuleScope TenantKeep.Posture -Parameters @{ F = (Join-Path $script:StepRun 'evidence') } {
                param($F)
                $script:PostureCurrentCollector = 'PowerBI'
                try { @(Invoke-PostureStep -Label 'Power BI tenant settings' -Folder $F -Script { throw "Power BI refused it; run $(Get-PostureResumeCommand -Collector PowerBI). Power BI answered 401: UserNotLicensed: User is not licensed" } 3>&1 | ForEach-Object { "$_" }) }
                finally { $script:PostureCurrentCollector = $null }
            })
        $script:Expect = InModuleScope TenantKeep.Posture -Parameters @{ F = $script:StepRun } { param($F) Get-PostureResumeCommand -Collector PowerBI -Folder $F }
        $script:Read = { param([string] $Run) InModuleScope TenantKeep.Posture -Parameters @{ F = $Run } { param($F) @(Read-PostureRunFailure -Folder $F) } }
    }

    It 'names the run in the console''s warning and in errors.txt' {
        @($script:Warned) | Should -HaveCount 1
        $script:Warned[0].Contains("run $($script:Expect). Power BI answered") | Should -BeTrue -Because $script:Warned[0]
        (Get-Content -Raw -LiteralPath (Join-Path $script:StepRun 'errors' 'errors.txt')).Contains($script:Expect) | Should -BeTrue
    }

    It 'keeps {run} in errors.jsonl, which is not longer for it, and is one failure, wherever the run folder is' {
        (Get-Content -Raw -LiteralPath (Join-Path $script:StepRun 'errors' 'errors.jsonl')) | Should -Match 'Resume-PostureRun -Path \{run}'
        @(& $script:Read $script:StepRun) | Should -HaveCount 1
        $moved = Join-Path $script:Root 'moved run'
        Copy-Item -LiteralPath $script:StepRun -Destination $moved -Recurse
        @(& $script:Read $moved) | Should -HaveCount 1 -Because 'errors.txt names the folder the run had'
    }

    It 'is taken out of errors.txt with the failure when the run is resumed' {
        $run = Join-Path $script:Root 'resumed run'
        Copy-Item -LiteralPath $script:StepRun -Destination $run -Recurse
        @{ tenantId = '33333333-3333-3333-3333-333333333333'; client = $script:Root; planned = @('PowerBI'); skipped = @{} } | ConvertTo-Json | Set-Content (Join-Path $run 'logs' 'run.json')
        Mock -ModuleName TenantKeep.Posture Start-PostureRun { [pscustomobject]@{ Folder = $Folder } }
        $null = Resume-PostureRun -Path $run -Collector PowerBI -Confirm:$false 6>$null
        @(Get-Content -LiteralPath (Join-Path $run 'errors' 'errors.txt') | Where-Object { $_.Trim() }) | Should -BeNullOrEmpty
        Join-Path $run 'errors' 'errors-previous.jsonl' | Should -Exist
    }
}

Describe 'A command stored with its folder' {
    It 'is filled in with the folder the run is in: <Why>' -ForEach @(
        @{ Why = 'whole'; Text = "x Resume-PostureRun -Path '/Users/alice/run' -Collector Entra. y" }
        @{ Why = 'with quotes in the folder'; Text = "x Resume-PostureRun -Path '/Users/o''brien/it$([char]0x2019)$([char]0x2019)s' -Collector Entra. y" }
        @{ Why = 'not filled in'; Text = 'x Resume-PostureRun -Path {run} -Collector Entra. y' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ T = $Text; F = $script:Root } { param($T, $F) Resolve-PostureResumeCommand -Text $T -Folder $F -Stored } | Should -Be "x Resume-PostureRun -Path '$($script:Root)' -Collector Entra. y"
    }

    It 'is filled in when it was cut inside the folder, and text with no command is left alone' {
        InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Root } { param($F) Resolve-PostureResumeCommand -Text "x Resume-PostureRun -Path '/Users/ali..." -Folder $F -Stored } | Should -Be "x Resume-PostureRun -Path '$($script:Root)'"
        InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Root } { param($F) Resolve-PostureResumeCommand -Text "Export-PostureDiagnostics -Run '/Users/alice/run' {run}" -Folder $F -Stored } | Should -Be "Export-PostureDiagnostics -Run '/Users/alice/run' {run}"
    }

    It 'is no path in text made for support, whether the run is under the home folder or not' {
        foreach ($run in '/srv/audits/contoso', (Join-Path $HOME 'tenantkeep' 'run')) {
            $said = InModuleScope TenantKeep.Posture -Parameters @{ R = $run } { param($R)
                $message = "run Resume-PostureRun -Path $(ConvertTo-PostureQuotedText -Text $R) -Collector PowerBI."
                Get-PostureSupportDetail -Failure @{ message = $message; step = 's' } -RunName (Split-Path $R -Leaf)
                ConvertTo-PostureSupportText -Text $message
                Get-PostureSupportDetail -Failure @{ message = 'run Resume-PostureRun -Path {run} -Collector PowerBI.'; step = 's' }
            }
            @($said) | Should -HaveCount 3
            foreach ($s in $said) { $s | Should -Match ([regex]::Escape('Resume-PostureRun -Path <run folder> -Collector PowerBI')); $s | Should -Not -Match 'audits|tenantkeep[\\/]' }
        }
    }

    It 'is stored as {run} by everything that records a failure, with one line in errors.txt for each, naming the folder' {
        $run = Join-Path $script:Root 'stored'
        foreach ($p in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $p) -Force | Out-Null }
        InModuleScope TenantKeep.Posture -Parameters @{ F = (Join-Path $run 'evidence') } {
            param($F)
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'admin@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Group.Read.All') } }
            Mock Start-Transcript { }
            Mock Stop-Transcript { }
            Mock Invoke-PostureEntraCollection {
                $null = Invoke-PostureStep -Label 'Users' -Folder $Folder -Script {
                    Restore-PostureSignIn -Session @{ interactive = $false } -Holder main -Reason 'AADSTS70043'
                }
                @{ files = @() }
            }
            $script:PostureSessionEnded.Clear(); $script:PostureSession = $null
            try { $null = Invoke-PostureCollection -Collector Entra -SkipCaSnapshot -OutputFolder $F -WarningAction SilentlyContinue 6>$null }
            finally { $script:PostureSessionEnded.Clear() }
        }
        $txt = @(Get-Content -LiteralPath (Join-Path $run 'errors' 'errors.txt'))
        $txt | Should -HaveCount 2
        foreach ($line in $txt) { $line.Contains("Resume-PostureRun -Path '$run'") | Should -BeTrue -Because $line }
        foreach ($f in (Join-Path $run 'errors' 'errors.jsonl'), (Join-Path $run 'logs' 'journal.jsonl'), (Join-Path $run 'evidence' 'collection.json')) {
            $text = Get-Content -Raw -LiteralPath $f
            $text.Contains('Resume-PostureRun -Path {run}') | Should -BeTrue -Because $f
            $text.Contains("Resume-PostureRun -Path '") | Should -BeFalse -Because $f
        }
        @(InModuleScope TenantKeep.Posture -Parameters @{ F = $run } { param($F) Read-PostureRunFailure -Folder $F }) | Should -HaveCount 2
    }
}

Describe 'Text that only looks like a stored command' {
    It 'is stored as it came, in Microsoft''s answer to a step, and is not shown with this run''s folder' {
        $run = Join-Path $script:Root 'microsoft'
        foreach ($p in 'evidence', 'errors', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $p) -Force | Out-Null }
        $theirs = "403: the app Resume-PostureRun -Path 'zzz, App B, Bob's app, and Resume-PostureRun -Path '/srv/other' -Collector Entra, is blocked."
        $warned = @(InModuleScope TenantKeep.Posture -Parameters @{ F = (Join-Path $run 'evidence'); T = $theirs } {
                param($F, $T)
                $script:PostureCurrentCollector = 'Entra'
                try { @(Invoke-PostureStep -Label 'Apps' -Folder $F -Script { throw $T } 3>&1 | ForEach-Object { "$_" }) }
                finally { $script:PostureCurrentCollector = $null }
            })
        $warned | Should -HaveCount 1
        $warned[0].Contains($theirs) | Should -BeTrue -Because $warned[0]
        (Get-Content -Raw -LiteralPath (Join-Path $run 'errors' 'errors.txt')).Contains($theirs) | Should -BeTrue
        $entry = Get-Content -LiteralPath (Join-Path $run 'errors' 'errors.jsonl') | ConvertFrom-Json -AsHashtable
        [string]$entry['message'] | Should -BeExactly $theirs
    }

    It 'keeps what follows a quote that is not closed, in text the module stored: <Text>' -ForEach @(
        @{ Text = "x Resume-PostureRun -Path 'zzz, App B, Bob's app." }
        @{ Text = "x Resume-PostureRun -Path '/zzz, App B, Bob's app." }
        @{ Text = "x Resume-PostureRun -Path '/zzz, both apps' owners." }
        @{ Text = "x Resume-PostureRun -Path '/zzz. Microsoft said no to the request..." }
        @{ Text = "x Resume-PostureRun -Path '/zzz" }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ T = $Text; F = $script:Root } { param($T, $F) Resolve-PostureResumeCommand -Text $T -Folder $F -Stored } | Should -BeExactly $Text
    }

    It 'keeps what stands between a quote that is not closed and the next command' {
        InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Root } { param($F) Resolve-PostureResumeCommand -Text "x Resume-PostureRun -Path '/zzz. Run Health says why; Resume-PostureRun -Path '/srv/old' collects it again." -Folder $F -Stored } |
            Should -BeExactly "x Resume-PostureRun -Path '/zzz. Run Health says why; Resume-PostureRun -Path '$($script:Root)' collects it again."
    }

    It 'is filled in where {run} was cut short, in text the module stored' {
        InModuleScope TenantKeep.Posture -Parameters @{ F = $script:Root } { param($F) Resolve-PostureResumeCommand -Text 'x Resume-PostureRun -Path {r...' -Folder $F -Stored } | Should -BeExactly "x Resume-PostureRun -Path '$($script:Root)'"
    }
}

Describe 'The README of a run folder' {
    It 'says how to collect again only what failed, with the run''s folder quoted' {
        # The report and the README write the home folder as ~ (ConvertTo-PostureTildePath). The temporary folder is
        # under the home folder on Windows (C:\Users\<name>\AppData\Local\Temp), so the home folder here is one the
        # run is not in, and the folder is written out in full on every system.
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { Join-Path $script:Root 'home' }
        $run = Join-Path $script:Root "it's"
        foreach ($p in 'evidence', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $p) -Force | Out-Null }
        InModuleScope TenantKeep.Posture -Parameters @{ R = $run } { param($R) Write-PostureRunReadme -Layout (Get-PostureRunLayout -Folder $R) -Confirm:$false }
        $text = Get-Content -Raw -LiteralPath (Join-Path $run 'README.txt')
        $text.Contains("Collect again only what failed:   Resume-PostureRun -Path '$($run.Replace("'", "''"))'") | Should -BeTrue
        $text | Should -Not -Match '\{resume}'
    }

    It 'writes the home folder as ~, as the report beside it does, also when it is called <Name>' -ForEach @(
        @{ Name = 'operator' }, @{ Name = "o'operator" }, @{ Name = "o$([char]0x2019)operator" }
    ) {
        $homeFolder = Join-Path $script:Root 'homes' $Name
        $run = Join-Path $homeFolder 'runs' 'one'
        foreach ($p in 'evidence', 'logs') { New-Item -ItemType Directory -Path (Join-Path $run $p) -Force | Out-Null }
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $homeFolder }
        InModuleScope TenantKeep.Posture -Parameters @{ R = $run } { param($R) Write-PostureRunReadme -Layout (Get-PostureRunLayout -Folder $R) -Confirm:$false }
        $text = Get-Content -Raw -LiteralPath (Join-Path $run 'README.txt')
        $text.Contains("Resume-PostureRun -Path '$(Join-Path '~' 'runs' 'one')'") | Should -BeTrue -Because $text
        $text | Should -Not -Match 'operator'
    }
}
