# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    # The gate runs the suite under strict mode; so does this file, whoever runs it.
    Set-StrictMode -Version Latest
    . (Join-Path $PSScriptRoot '..' '.githooks' 'Test-StagedSecrets.ps1')
    # The tests never read this machine's notes or client folders: no deny list unless a test builds one.
    $script:PostureDenyRegex = $null
    $script:PostureDenyLoaded = $true
    # What a hook printed, as text a failure message can carry. A hook run in a child pwsh prints its errors with ANSI
    # colour, and Pester's NUnit export on Windows stopped at the escape character (0x1B) in a failure message and
    # left test-results.xml cut short (2026-12-03). So escape sequences come out, then any other control character
    # but tab and line breaks, which XML cannot hold either.
    function ConvertTo-PlainHookText {
        param([AllowNull()] [AllowEmptyString()] [string] $Text)
        if (-not $Text) { return [string]$Text }
        $noEscapes = [regex]::Replace($Text, '\x1B(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\)|[@-Z\\-_])', '')
        [regex]::Replace($noEscapes, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', '')
    }
}

Describe 'Pre-commit secret scanner' {
    Context 'blocked file names' {
        It 'blocks <Path>' -ForEach @(
            @{ Path = 'signing.pfx' }
            @{ Path = 'certs/kainor.pem' }
            @{ Path = 'CLAUDE.local.md' }
            @{ Path = '.githooks/denylist.local.txt' }
            @{ Path = 'evidence/20261013-0900/01-organization.json' }
            @{ Path = 'samples/20261013-0900-ca/policies.json' }
            @{ Path = '.env' }
            @{ Path = 'clients/contoso/tenantkeep.lic' }
        ) {
            @(Test-PostureStagedContent -Path $Path -Content 'nothing').Count | Should -BeGreaterOrEqual 1
        }
    }

    Context 'content patterns' {
        # Every value below is a synthetic fixture built to the shape of the real thing. posture:allow-secret
        It 'flags <Rule>' -ForEach @(
            @{ Rule = 'Entra client secret'; Text = ('secret = "' + 'Abc8Q~' + ('x' * 34) + '"') }                     # posture:allow-secret
            @{ Rule = 'JWT / bearer token'; Text = ('Authorization: Bearer ' + 'eyJ' + ('a' * 20) + '.eyJ' + ('b' * 20) + '.' + ('c' * 20)) }   # posture:allow-secret
            @{ Rule = 'private key block'; Text = ('-----BEGIN ' + 'RSA PRIVATE KEY-----') }                           # posture:allow-secret
            @{ Rule = 'Azure storage account key'; Text = ('AccountKey=' + ('A' * 86) + '==') }                                # posture:allow-secret
            @{ Rule = 'connection string password'; Text = 'Server=db;User Id=sa;Password=Hunter2Hunter2;' }                    # posture:allow-secret
            @{ Rule = 'GitHub token'; Text = ('ghp_' + ('Z' * 36)) }                                              # posture:allow-secret
            @{ Rule = 'Teams or Slack webhook'; Text = 'https://contoso.webhook.office.com/webhookb2/abc' }                 # posture:allow-secret
            @{ Rule = 'generic secret assignment'; Text = ('ClientSecret: "' + ('q' * 24) + '"') }                             # posture:allow-secret
        ) {
            $hits = @(Test-PostureStagedContent -Path 'src/thing.ps1' -Content $Text)
            $hits.Rule | Should -Contain $Rule
        }

        It 'passes ordinary module code' {
            $clean = @'
function Export-PostureCaSnapshot {
    [CmdletBinding()]
    param([string] $OutRoot = "$HOME/tenantkeep/evidence")
    $policies = Invoke-PostureGraphRequest -Uri 'identity/conditionalAccess/policies' -ApiVersion 'v1.0'
    $password = Read-Host -AsSecureString
}
'@
            @(Test-PostureStagedContent -Path 'TenantKeep.Posture/Public/Export-PostureCaSnapshot.ps1' -Content $clean) | Should -BeNullOrEmpty
        }

        It 'skips a line carrying the allow marker' {
            $text = ('token = "' + 'ghp_' + ('Z' * 36) + '"  # posture:allow-secret')
            @(Test-PostureStagedContent -Path 'tests/fixture.ps1' -Content $text) | Should -BeNullOrEmpty
        }

        It 'reports the line number' {
            $text = "line one`nline two`nAccountKey=$('B' * 86)=="   # posture:allow-secret
            (Test-PostureStagedContent -Path 'x.txt' -Content $text).Line | Should -Be 3
        }

        It 'applies only path rules to binary content' {
            $binary = "PK`0`0" + ('ghp_' + ('Z' * 36))   # posture:allow-secret
            @(Test-PostureStagedContent -Path 'a.zip' -Content $binary) | Should -BeNullOrEmpty
        }
    }
}

Describe 'Company information: reserved names only' {
    # The made-up organisation below stands for a real customer. Its lines carry the marker so this file can be committed.
    It 'passes <Text>' -ForEach @(
        @{ Text = 'UserPrincipalName = "megan@contoso.example"' }
        @{ Text = 'contact: security@kainor.com, admin@contoso.com, a@b.example' }
        @{ Text = 'Co-Authored-By: Someone <12345+someone@users.noreply.github.com>' }
        @{ Text = 'uses: actions/checkout@v4.1.0' }
        @{ Text = "`$package['resourceRoleScopes@odata.nextLink'] = 'https://graph.microsoft.com/v1.0/next'" }
        @{ Text = '"@odata.type": "#microsoft.graph.user", "members@odata.bind": [], "users@odata.count": 2' }
        @{ Text = 'Organization contoso.onmicrosoft.com, site https://contoso-admin.sharepoint.com and https://fernquilldemo-my.sharepoint.com' }
        @{ Text = '$metadata = Invoke-RestMethod -Uri "https://login.microsoftonline.com/$Tenant.onmicrosoft.com/v2.0/.well-known/openid-configuration"' }
        @{ Text = 'Connect-PnPOnline -Url https://$short-admin.sharepoint.com and "https://$($session[''tenantName''])-admin.sharepoint.com"' }
        @{ Text = 'audience https://{tenant}-admin.sharepoint.com, or https://<tenant>-admin.sharepoint.com' }
    ) {
        @(Test-PostureStagedContent -Path 'tests/Thing.Tests.ps1' -Content $Text) | Should -BeNullOrEmpty
    }

    It 'refuses a mail domain that is not reserved' {
        $hits = @(Test-PostureStagedContent -Path 'samples/users.json' -Content ('"mail": "dana@woodgrove' + '-bank.com"'))   # posture:allow-secret
        $hits.Rule | Should -Be 'mail domain not on the allow list'
        $hits.Text | Should -Be ('woodgrove' + '-bank.com')
    }

    It 'refuses an address that only looks like one of Microsoft''s JSON annotations: <Domain>' -ForEach @(
        @{ Domain = 'odata.nextLink.woodgrove' + '-bank.com' }
        @{ Domain = 'odata.nextlink' }
        @{ Domain = 'odata.' + 'company' }
        @{ Domain = 'mail.odata.type' }
        @{ Domain = 'odata.id' }
    ) {
        $hits = @(Test-PostureStagedContent -Path 'samples/users.json' -Content "dana@$Domain")
        $hits.Rule | Should -Be 'mail domain not on the allow list'
        $hits.Text | Should -Be $Domain
    }

    It 'refuses an address beside an annotation on the same line' {
        $hits = @(Test-PostureStagedContent -Path 'samples/users.json' -Content ('"members@odata.bind": ["dana@woodgrove' + '-bank.com"]'))   # posture:allow-secret
        $hits.Text | Should -Be ('woodgrove' + '-bank.com')
    }

    It 'refuses a tenant name that is not reserved, on <Text>' -ForEach @(
        @{ Text = ('woodgrove' + 'bank.onmicrosoft.com') }   # posture:allow-secret
        @{ Text = ('https://woodgrove' + 'bank-admin.sharepoint.com/sites/x') }   # posture:allow-secret
        @{ Text = ('https://woodgrove' + 'bank-my.sharepoint.com/personal/dana') }   # posture:allow-secret
        @{ Text = ('woodgrove' + 'bank.mail.onmicrosoft.com') }   # posture:allow-secret
    ) {
        (Test-PostureStagedContent -Path 'docs/guide.md' -Content $Text).Rule | Should -Be 'tenant name not on the allow list'
    }

    It 'lets a marked fixture line through the allow list' {
        @(Test-PostureStagedContent -Path 'tests/x.ps1' -Content ('dana@woodgrove' + '-bank.com  # posture:allow-secret')) | Should -BeNullOrEmpty
    }
}

Describe 'Company information: the local deny list' {
    BeforeAll {
        # Local notes and a clients folder as they look on a developer's machine, with made-up names throughout.
        $script:Root = Join-Path $TestDrive 'deny'
        $clients = Join-Path $script:Root 'clients'
        New-Item -ItemType Directory -Path (Join-Path $clients 'kainor'), (Join-Path $clients 'northwind-traders') -Force | Out-Null
        $script:Tenant = 'aaaaaaaa-1111-4222-8333-bbbbbbbbbbbb'
        $notes = @(
            '# Local settings'
            ('- Publisher: tenant cccccccc-1111-4222-8333-dddddddddddd, kainor.onmicrosoft.com, sign in as owner' + '@kainor.com.')
            ("- First customer: tenant $script:Tenant, woodgrove" + 'bank1.onmicrosoft.com, sign in as dana@woodgrove' + '-bank.com.')   # posture:allow-secret
            '- Signing key in Key Vault kv-made-up-0001, key name kainor-2026-10.'
        ) -join "`n"
        Set-Content -LiteralPath (Join-Path $script:Root 'CLAUDE.local.md') -Value $notes
        Set-Content -LiteralPath (Join-Path $clients 'kainor' 'profile.json') -Value '{ "tenantId": "cccccccc-1111-4222-8333-dddddddddddd", "clientName": "Kainor LLC" }'
        Set-Content -LiteralPath (Join-Path $clients 'northwind-traders' 'profile.json') -Value ('{ "tenantId": "eeeeeeee-1111-4222-8333-ffffffffffff", "clientName": "Northwind Traders Ltd", "breakGlass": ["bg1@northwind' + '-traders.com"] }')   # posture:allow-secret
        Set-Content -LiteralPath (Join-Path $script:Root 'denylist.local.txt') -Value @('# extra', 'Project Bluebird', 're:tailspin\s*toys')
        $script:Deny = Get-PostureDenyRegex -NotesPath (Join-Path $script:Root 'CLAUDE.local.md') -ClientsRoot $clients -ExtraPath (Join-Path $script:Root 'denylist.local.txt')
    }

    It 'is empty when the machine has no notes, clients or extra file' {
        Get-PostureDenyRegex -NotesPath (Join-Path $TestDrive 'none.md') -ClientsRoot (Join-Path $TestDrive 'none') -ExtraPath (Join-Path $TestDrive 'none.txt') | Should -BeNullOrEmpty
    }

    It 'denies <Why>' -ForEach @(
        @{ Why = 'a tenant id from the notes'; Text = 'TenantId = "AAAAAAAA-1111-4222-8333-BBBBBBBBBBBB"' }
        @{ Why = 'the publisher tenant id, which is local too'; Text = 'cccccccc-1111-4222-8333-dddddddddddd' }
        @{ Why = 'a customer tenant name'; Text = ('woodgrove' + 'bank1.onmicrosoft.com') }   # posture:allow-secret
        @{ Why = 'a customer mail domain'; Text = ('see woodgrove' + '-bank.com for the address') }
        @{ Why = 'the customer name, spaced'; Text = 'Seen live on Woodgrove Bank, 2026-11-01' }
        @{ Why = 'the customer name, joined'; Text = 'WoodgroveBank-Prod' }
        @{ Why = 'the name read from the tenant name'; Text = 'woodgrovebank evidence' }
        @{ Why = 'an account at the publisher'; Text = ('sign in as owner' + '@kainor.com') }
        @{ Why = 'a Key Vault name'; Text = '-VaultName kv-made-up-0001' }
        @{ Why = 'a tenant id from a client profile'; Text = 'eeeeeeee-1111-4222-8333-ffffffffffff' }
        @{ Why = 'a client folder name'; Text = 'clients/northwind_traders/profile.json' }
        @{ Why = 'a client name from its profile'; Text = 'Prepared for Northwind  Traders Ltd' }
        @{ Why = 'a break-glass account from a profile'; Text = ('bg1@northwind' + '-traders.com') }
        @{ Why = 'a line of the extra file'; Text = 'project bluebird kickoff' }
        @{ Why = 'a regex of the extra file'; Text = 'Tailspin Toys' }
    ) {
        $script:Deny.IsMatch($Text) | Should -BeTrue
    }

    It 'leaves public names alone: <Text>' -ForEach @(
        @{ Text = '# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.' }
        @{ Text = 'security@kainor.com, kainor.onmicrosoft.com, https://kainor.com, TenantKeep, clients/kainor/profile.json' }
        @{ Text = 'megan@contoso.example in contoso.onmicrosoft.com, key kainor-2026-10' }
        @{ Text = '11111111-2222-3333-4444-555555555555' }
    ) {
        $script:Deny.IsMatch($Text) | Should -BeFalse
    }

    It 'reports a hit by file and line and never prints the text' {
        $hits = @(Test-PostureStagedContent -Path 'docs/collection.md' -Content "first line`nSeen live on Woodgrove Bank" -Deny $script:Deny)
        $hits.Count | Should -Be 1
        $hits[0].Rule | Should -Be 'company information (local deny list)'
        $hits[0].Line | Should -Be 2
        ($hits | Out-String) | Should -Not -Match '(?i)woodgrove'
    }

    It 'has no marker that lets a deny list hit through' {
        @(Test-PostureStagedContent -Path 'tests/x.ps1' -Content 'Woodgrove Bank  # posture:allow-secret' -Deny $script:Deny).Count | Should -Be 1
    }

    It 'refuses a file named after a customer without printing the name' {
        $hits = @(Test-PostureStagedContent -Path 'samples/woodgrove-bank/policies.json' -Content '{}' -Deny $script:Deny)
        $hits.Count | Should -Be 1
        ($hits | Out-String) | Should -Not -Match '(?i)woodgrove'
    }

    It 'scans a commit message, lines that start with # included' {
        @(Test-PostureCommitMessage -Message "Fix the sample`n`nSeen live on Woodgrove Bank." -Deny $script:Deny).Count | Should -Be 1
        # git keeps such a line in a commit made with -m, and the hook cannot tell that from one git strips.
        $hash = @(Test-PostureCommitMessage -Message "Fix the sample`n`n# Seen live on Woodgrove Bank`n" -Deny $script:Deny)
        $hash.Count | Should -Be 1
        $hash[0].Line | Should -Be 3
        $secret = @(Test-PostureCommitMessage -Message ("Fix the sample`n#-----BEGIN " + 'PRIVATE KEY-----') -Deny $null)
        $secret.Count | Should -Be 1
        $secret[0].Rule | Should -Be 'private key block'
        @(Test-PostureCommitMessage -Message "Fix the sample`n`nCo-Authored-By: Someone <12345+someone@users.noreply.github.com>" -Deny $script:Deny) | Should -BeNullOrEmpty
    }
}

Describe 'Outgoing commits (pre-push)' {
    BeforeAll {
        # A throwaway repository: one clean commit, one that names a customer in a file and removes it again in the
        # next, and one that names it in the message. All three would be published by a push.
        $script:Repo = Join-Path $TestDrive 'repo'
        New-Item -ItemType Directory -Path $script:Repo | Out-Null
        # Git's own variables decide which repository a git command acts on, and a git hook sets them: run under the
        # pre-push hook from a linked worktree, this block once committed its fixtures to the real repository. So the
        # variables are cleared here, whoever runs the tests, and a decoy stands in to prove it: GIT_DIR is pointed
        # at an empty repository first, and a test below fails if anything reached it.
        $script:Decoy = Join-Path $TestDrive 'decoy.git'
        & git init --quiet --bare $script:Decoy 2>&1 | Out-Null
        $script:GitEnvBefore = @{}
        $env:GIT_DIR = $script:Decoy
        foreach ($name in @(& git rev-parse --local-env-vars)) { if ($name -and (Test-Path "Env:$name")) { $script:GitEnvBefore[$name] = (Get-Item "Env:$name").Value; Remove-Item "Env:$name" } }
        $git = { param([string[]] $GitArgs) & git -C $script:Repo -c user.name=test -c user.email=test@contoso.example -c core.hooksPath=/dev/null -c commit.gpgsign=false @GitArgs 2>&1 | Out-Null; if ($LASTEXITCODE -ne 0) { throw "git $($GitArgs -join ' ') failed" } }
        & $git @('init', '--quiet')
        Set-Content -LiteralPath (Join-Path $script:Repo 'a.txt') -Value 'clean'
        & $git @('add', '.'); & $git @('commit', '--quiet', '-m', 'First')
        $script:Base = (& git -C $script:Repo rev-parse HEAD).Trim()
        Set-Content -LiteralPath (Join-Path $script:Repo 'a.txt') -Value "clean`nSeen live on Woodgrove Bank"
        & $git @('add', '.'); & $git @('commit', '--quiet', '-m', 'Second')
        Set-Content -LiteralPath (Join-Path $script:Repo 'a.txt') -Value 'clean again'
        & $git @('add', '.'); & $git @('commit', '--quiet', '-m', 'Third: take it out')
        Set-Content -LiteralPath (Join-Path $script:Repo 'b.txt') -Value 'more'
        & $git @('add', '.'); & $git @('commit', '--quiet', '-m', 'Fourth, for Woodgrove Bank')
        $script:Deny = [regex]::new('woodgrove[\s._-]*bank', 'IgnoreCase')
    }

    It 'keeps its fixture commits in its own throwaway repository, whatever git environment the tests were started in' {
        Join-Path $script:Repo '.git' | Should -Exist
        @(& git --git-dir $script:Decoy for-each-ref) | Should -BeNullOrEmpty -Because 'a commit there would have gone to the real repository under a git hook'
        (& git -C $script:Repo rev-list --count HEAD).Trim() | Should -Be '4'
        $script:GitEnvBefore.ContainsKey('GIT_DIR') | Should -BeTrue -Because 'the block cleared the variable it had set'
        $env:GIT_DIR | Should -BeNullOrEmpty
    }

    It 'clears git''s own variables in the pre-push hook before the tests run, and in the build''s test task' {
        $hook = Get-Content -Raw (Join-Path $PSScriptRoot '..' '.githooks' 'pre-push')
        $clear = $hook.IndexOf('unset $(git rev-parse --local-env-vars)')
        $clear | Should -BeGreaterThan 0
        $clear | Should -BeLessThan $hook.IndexOf('./build.ps1 -Task Analyze, Test')
        $clear | Should -BeGreaterThan $hook.IndexOf('Test-StagedSecrets.ps1" -Outgoing') -Because 'the scan of the outgoing commits is this repository''s own git and needs them'
        $build = Get-Content -Raw (Join-Path $PSScriptRoot '..' 'build.ps1')
        $build | Should -Match "(?s)function Invoke-Test \{\s+Write-Task 'Test'\s+Clear-GitHookEnvironment"
    }

    It 'finds the text in a commit even though a later commit removed it, and in a message' {
        Push-Location $script:Repo
        try { $hits = @(Test-PostureOutgoingCommit -Range "$script:Base..HEAD" -Deny $script:Deny) } finally { Pop-Location }
        $hits.Count | Should -Be 2
        @($hits | Where-Object { $_.Path -like '* a.txt' }).Count | Should -Be 1
        @($hits | Where-Object { $_.Path -like '* message' }).Count | Should -Be 1
        ($hits | Out-String) | Should -Not -Match '(?i)woodgrove'
    }

    It 'is clean for a range without it, and applies the file name rules' {
        Push-Location $script:Repo
        try {
            @(Test-PostureOutgoingCommit -Range "$script:Base..HEAD" -Deny $null) | Should -BeNullOrEmpty
            Set-Content -LiteralPath (Join-Path $script:Repo 'tenantkeep.lic') -Value 'x'
            & $git @('add', '.'); & $git @('commit', '--quiet', '-m', 'Fifth')
            $hits = @(Test-PostureOutgoingCommit -Range 'HEAD~1..HEAD' -Deny $null)
        }
        finally { Pop-Location }
        $hits.Rule | Should -Contain 'licence file'
    }
}

Describe 'Ways past the guard that are closed: other encodings, renames, identities, binary names, other forms of an id' {
    BeforeAll {
        # Git's own variables are cleared here as well, as in the block above, so that every git command below acts on
        # the throwaway repository it names.
        foreach ($name in @(& git rev-parse --local-env-vars)) { if ($name -and (Test-Path "Env:$name")) { Remove-Item "Env:$name" } }
        # A made-up deny list, built the way the hook builds one: an id, an address and an organisation name.
        $script:Id = 'aaaaaaaa-1111-4222-8333-bbbbbbbbbbbb'
        $script:Address = 'dana@woodgrove' + '-bank.com'
        $extra = Join-Path $TestDrive 'made-up-denylist.txt'
        Set-Content -LiteralPath $extra -Value @($script:Id, $script:Address, 're:woodgrove[\s._-]*bank')
        $script:MadeUpDeny = Get-PostureDenyRegex -NotesPath (Join-Path $TestDrive 'none.md') -ClientsRoot (Join-Path $TestDrive 'none') -ExtraPath $extra
        $script:DenyRuleName = 'company information (local deny list)'

        function Invoke-ThrowawayGit {
            param([Parameter(Mandatory)] [string] $Repo, [Parameter(Mandatory)] [string[]] $GitArgs)
            $out = & git -C $Repo -c core.hooksPath=/dev/null -c commit.gpgsign=false @GitArgs 2>&1
            if ($LASTEXITCODE -ne 0) { throw "git $($GitArgs -join ' ') failed: $out" }
        }
        function Initialize-ThrowawayRepo {
            param([Parameter(Mandatory)] [string] $Name)
            $repo = Join-Path $TestDrive $Name
            New-Item -ItemType Directory -Path $repo | Out-Null
            Invoke-ThrowawayGit $repo @('init', '--quiet')
            # An identity of its own, for the commits below and for git var in the commit-msg scan.
            Invoke-ThrowawayGit $repo @('config', 'user.name', 'test')
            Invoke-ThrowawayGit $repo @('config', 'user.email', 'test@contoso.example')
            Set-Content -LiteralPath (Join-Path $repo 'README.txt') -Value 'clean'
            Invoke-ThrowawayGit $repo @('add', '.')
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'First')
            $repo
        }
        # Runs a hook's entry point in a repository with the made-up deny list in place of this machine's, and
        # returns its exit code and everything it printed.
        function Invoke-HookScan {
            param([Parameter(Mandatory)] [string] $Repo, [Parameter(Mandatory)] [scriptblock] $Scan)
            Push-Location -LiteralPath $Repo
            $script:PostureDenyRegex = $script:MadeUpDeny
            try { $all = @(& $Scan 6>&1) }
            finally { $script:PostureDenyRegex = $null; Pop-Location }
            $codes = @($all | Where-Object { $_ -is [int] })
            [pscustomobject]@{
                Code = $(if ($codes.Count) { $codes[-1] } else { $null })
                Printed = ConvertTo-PlainHookText (@($all | Where-Object { $_ -isnot [int] } | ForEach-Object { "$_" }) -join "`n")
            }
        }
        function Get-OutgoingFinding {
            param([Parameter(Mandatory)] [string] $Repo)
            Push-Location -LiteralPath $Repo
            try { @(Test-PostureOutgoingCommit -Range 'HEAD~1..HEAD' -Deny $script:MadeUpDeny) }
            finally { Pop-Location }
        }
        # What Windows PowerShell 5.1 writes by default: UTF-16 with a byte order mark.
        function ConvertTo-EncodedByte {
            param([Parameter(Mandatory)] [System.Text.Encoding] $Encoding, [Parameter(Mandatory)] [string] $Text)
            [byte[]]($Encoding.GetPreamble() + $Encoding.GetBytes($Text))
        }
        # A text as its UTF-16 code units, so that two texts are compared character for character: a string comparison
        # by culture can pass over a byte order mark.
        function ConvertTo-CodeUnit {
            param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Text)
            (@($Text.ToCharArray() | ForEach-Object { '{0:X4}' -f [int]$_ }) -join ' ')
        }
        # A submodule as the index holds it: a commit id under a name, with no file behind it. By default the
        # repository's own HEAD; a real submodule's commit is in the submodule's repository, not this one, which
        # -Commit with an id of no object here stands for.
        function Add-ThrowawaySubmodule {
            param([Parameter(Mandatory)] [string] $Repo, [Parameter(Mandatory)] [string] $Name, [string] $Commit)
            $commit = $(if ($Commit) { $Commit } else { (& git -C $Repo rev-parse HEAD).Trim() })
            Invoke-ThrowawayGit $Repo @('update-index', '--add', '--cacheinfo', "160000,$commit,$Name")
        }
    }

    Context 'a listed id written another way' {
        BeforeAll {
            $root = Join-Path $TestDrive 'forms'
            $clients = Join-Path $root 'clients'
            New-Item -ItemType Directory -Path (Join-Path $clients 'northwind-traders') -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $root 'CLAUDE.local.md') -Value "- Tenant $script:Id, the only one."
            Set-Content -LiteralPath (Join-Path $clients 'northwind-traders' 'profile.json') -Value '{ "tenantId": "eeeeeeee-1111-4222-8333-ffffffffffff" }'
            Set-Content -LiteralPath (Join-Path $root 'extra.txt') -Value 'app 1a2b3c4d-1111-4222-8333-dddddddddddd'
            $script:FormsDeny = Get-PostureDenyRegex -NotesPath (Join-Path $root 'CLAUDE.local.md') -ClientsRoot $clients -ExtraPath (Join-Path $root 'extra.txt')
        }

        It 'denies <Why>' -ForEach @(
            @{ Why = 'the first eight characters of an id from the notes and a hyphen, the start of an example made from it'; Text = 'Connect-MgGraph -TenantId aaaaaaaa-0000-0000-0000-000000000000' }
            @{ Why = 'the same in capitals'; Text = 'AAAAAAAA-0000' }
            @{ Why = 'an id from the notes without its hyphens'; Text = 'tid=aaaaaaaa111142228333bbbbbbbbbbbb' }
            @{ Why = 'the same in capitals'; Text = 'AAAAAAAA111142228333BBBBBBBBBBBB' }
            @{ Why = 'the first eight characters of an id from a client profile and a hyphen'; Text = 'eeeeeeee-' }
            @{ Why = 'an id from a client profile without its hyphens'; Text = 'eeeeeeee111142228333ffffffffffff' }
            @{ Why = 'the first eight characters of an id on a line of the extra file and a hyphen'; Text = '{1a2b3c4d-9999-4999-8999-999999999999}' }
        ) {
            $script:FormsDeny.IsMatch($Text) | Should -BeTrue
        }

        It 'leaves alone <Why>' -ForEach @(
            @{ Why = 'an id that shares only seven characters with a listed one'; Text = 'aaaaaaa0-1111-4222-8333-bbbbbbbbbbbb' }
            @{ Why = 'another made-up id'; Text = '11111111-2222-3333-4444-555555555555' }
            @{ Why = 'the all-zero example id'; Text = '00000000-0000-0000-0000-000000000000' }
        ) {
            $script:FormsDeny.IsMatch($Text) | Should -BeFalse
        }

        It 'reports an example made from a listed id by file and line, without its text' {
            $hits = @(Test-PostureStagedContent -Path 'deploy/setup/New-Thing.ps1' -Content "line one`n    ./New-Thing.ps1 -TenantId aaaaaaaa-0000-0000-0000-000000000000" -Deny $script:FormsDeny)
            $hits.Count | Should -Be 1
            $hits[0].Rule | Should -Be $script:DenyRuleName
            $hits[0].Line | Should -Be 2
            ($hits | Out-String) | Should -Not -Match '(?i)aaaaaaaa'
        }
    }

    Context 'staged files (pre-commit)' {
        It 'reads a staged file with a <Name> byte order mark by its mark' -ForEach @(
            @{ Name = 'UTF-16 little endian'; Encoding = [System.Text.UnicodeEncoding]::new($false, $true) }
            @{ Name = 'UTF-16 big endian'; Encoding = [System.Text.UnicodeEncoding]::new($true, $true) }
        ) {
            $repo = Initialize-ThrowawayRepo "staged-$($Name -replace '\W', '')"
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'ad-users.csv'), (ConvertTo-EncodedByte -Encoding $Encoding -Text "Name,TenantId`r`ndana,$script:Id`r`n"))
            Invoke-ThrowawayGit $repo @('add', 'ad-users.csv')
            $r = Invoke-HookScan $repo { Invoke-PostureStagedScan }
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'ad-users\.csv:2\s'
            $r.Printed | Should -Not -Match '(?i)aaaaaaaa'
        }

        It 'reads a staged file that has no NUL byte as the scan read it before, through git show: <Name>' -ForEach @(
            @{ Name = 'a UTF-8 byte order mark'; Byte = [byte[]](@(0xEF, 0xBB, 0xBF) + [System.Text.Encoding]::ASCII.GetBytes("notes`nline two")) }
            @{ Name = 'a UTF-16 little endian mark on text that is not UTF-16'; Byte = [byte[]](@(0xFF, 0xFE) + [System.Text.Encoding]::ASCII.GetBytes("notes`nline two")) }
            @{ Name = 'a UTF-16 big endian mark on text that is not UTF-16'; Byte = [byte[]](@(0xFE, 0xFF) + [System.Text.Encoding]::ASCII.GetBytes("notes`nline two")) }
            @{ Name = 'bytes that are not UTF-8'; Byte = [byte[]](0x61, 0xE9, 0x62, 0xFF, 0x0A, 0x63, 0xC3) }
            @{ Name = 'lines ended by CR, LF and CRLF'; Byte = [System.Text.Encoding]::ASCII.GetBytes("a`rb`nc`r`nd`n") }
        ) {
            $repo = Initialize-ThrowawayRepo "as-before-$($Name -replace '\W', '')"
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'file.txt'), $Byte)
            Invoke-ThrowawayGit $repo @('add', 'file.txt')
            Push-Location -LiteralPath $repo
            try {
                # Until this change the scan read a staged file as git show's output reaches PowerShell, line by line.
                $before = @(& git show ':file.txt') -join "`n"
                $now = ConvertFrom-PostureFileByte -Byte (Get-PostureGitBlob -Object ':file.txt')
            }
            finally { Pop-Location }
            ConvertTo-CodeUnit $now | Should -BeExactly (ConvertTo-CodeUnit $before)
        }

        It 'still refuses a file that starts with a UTF-16 mark but has no NUL byte, so is not UTF-16' {
            $repo = Initialize-ThrowawayRepo 'staged-mark-no-nul'
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'notes.txt'), [byte[]](@(0xFF, 0xFE) + [System.Text.Encoding]::UTF8.GetBytes("notes`ntenant $script:Id`n")))
            Invoke-ThrowawayGit $repo @('add', 'notes.txt')
            $r = Invoke-HookScan $repo { Invoke-PostureStagedScan }
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'notes\.txt:2\s'
            $r.Printed | Should -Not -Match '(?i)aaaaaaaa'
        }

        It 'passes a staged submodule, which has no file to read, and holds its name to the rules' {
            $repo = Initialize-ThrowawayRepo 'staged-submodule'
            Add-ThrowawaySubmodule $repo 'vendor/thing'
            Set-Content -LiteralPath (Join-Path $repo 'README.txt') -Value "clean`nstill clean"
            Invoke-ThrowawayGit $repo @('add', 'README.txt')
            $r = Invoke-HookScan $repo { Invoke-PostureStagedScan }
            $r.Code | Should -Be 0
            $r.Printed | Should -Match 'scan clean \(2 file'

            Add-ThrowawaySubmodule $repo 'evidence/thing'
            Add-ThrowawaySubmodule $repo 'woodgrove-bank-sdk'
            $r = Invoke-HookScan $repo { Invoke-PostureStagedScan }
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'evidence/thing:0\s+\[tenant evidence folder\]'
            $r.Printed | Should -Match '\(withheld\):0\s+\[company information \(local deny list\)\]'
            $r.Printed | Should -Not -Match '(?i)woodgrove'
        }

        It 'scans a renamed file by its new content' {
            $repo = Initialize-ThrowawayRepo 'staged-rename-content'
            Set-Content -LiteralPath (Join-Path $repo 'notes.txt') -Value @(1..12 | ForEach-Object { "line $_ of the run notes" })
            Invoke-ThrowawayGit $repo @('add', '.')
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Notes')
            Invoke-ThrowawayGit $repo @('mv', 'notes.txt', 'run-notes.txt')
            Add-Content -LiteralPath (Join-Path $repo 'run-notes.txt') -Value "tenant $script:Id"
            Invoke-ThrowawayGit $repo @('add', 'run-notes.txt')
            @(& git -C $repo diff --cached --name-status) | Should -Match '^R\d+\s+notes\.txt\s+run-notes\.txt$' -Because 'git takes it for a rename, the case under test'
            $r = Invoke-HookScan $repo { Invoke-PostureStagedScan }
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'run-notes\.txt:13\s'
            $r.Printed | Should -Not -Match '(?i)aaaaaaaa'
        }

        It 'scans a renamed file by its new name, without printing it' {
            $repo = Initialize-ThrowawayRepo 'staged-rename-name'
            Set-Content -LiteralPath (Join-Path $repo 'notes.txt') -Value 'nothing to see'
            Invoke-ThrowawayGit $repo @('add', '.')
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Notes')
            Invoke-ThrowawayGit $repo @('mv', 'notes.txt', 'woodgrove-bank-notes.txt')
            @(& git -C $repo diff --cached --name-status) | Should -Match '^R100\s' -Because 'git takes it for a rename, the case under test'
            $r = Invoke-HookScan $repo { Invoke-PostureStagedScan }
            $r.Code | Should -Be 1
            $r.Printed | Should -Not -Match '(?i)woodgrove'
        }

        It 'passes a clean staged change and says how many files it read' {
            $repo = Initialize-ThrowawayRepo 'staged-clean'
            Set-Content -LiteralPath (Join-Path $repo 'README.txt') -Value "clean`nstill clean"
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'logo.png'), [byte[]](0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0x0D))
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'empty.txt'), [byte[]]@())
            Invoke-ThrowawayGit $repo @('add', '.')
            $r = Invoke-HookScan $repo { Invoke-PostureStagedScan }
            $r.Code | Should -Be 0
            $r.Printed | Should -Match 'scan clean \(3 file'
        }
    }

    Context 'the identity a commit will carry (commit-msg)' {
        BeforeAll {
            $script:Message = Join-Path $TestDrive 'COMMIT_EDITMSG'
            Set-Content -LiteralPath $script:Message -Value "An ordinary message`n`n# Please enter the commit message for your changes."
        }
        AfterEach {
            foreach ($v in 'GIT_AUTHOR_NAME', 'GIT_AUTHOR_EMAIL') { Remove-Item "Env:$v" -ErrorAction SilentlyContinue }
        }

        It 'refuses an author address on the list, as git commit hands an --author to the hook' {
            $repo = Initialize-ThrowawayRepo 'identity-author'
            # git commit puts the author it will write (from --author, or the commit being amended) in the hook's environment.
            $env:GIT_AUTHOR_NAME = 'Dana'
            $env:GIT_AUTHOR_EMAIL = $script:Address
            $r = Invoke-HookScan $repo { Invoke-PostureMessageScan -Path $script:Message }
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'author'
            $r.Printed | Should -Not -Match '(?i)woodgrove'
        }

        It 'refuses a committer on the list, from the repository''s own setting' {
            $repo = Initialize-ThrowawayRepo 'identity-committer'
            Invoke-ThrowawayGit $repo @('config', 'user.name', 'Woodgrove Bank IT')
            $env:GIT_AUTHOR_NAME = 'test'
            $env:GIT_AUTHOR_EMAIL = 'test@contoso.example'
            $r = Invoke-HookScan $repo { Invoke-PostureMessageScan -Path $script:Message }
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'committer'
            $r.Printed | Should -Not -Match '(?i)woodgrove'
        }

        It 'refuses a message for a line that starts with #, as git commit -m hands it over' {
            $repo = Initialize-ThrowawayRepo 'message-hash-line'
            $hash = Join-Path $TestDrive 'HASH_MSG'
            Set-Content -LiteralPath $hash -Value "An ordinary message`n`n# Seen live on Woodgrove Bank"
            $r = Invoke-HookScan $repo { Invoke-PostureMessageScan -Path $hash }
            $r.Code | Should -Be 1
            $r.Printed | Should -Not -Match '(?i)woodgrove'
        }

        It 'passes an ordinary message from a clean author and committer' {
            $repo = Initialize-ThrowawayRepo 'identity-clean'
            (Invoke-HookScan $repo { Invoke-PostureMessageScan -Path $script:Message }).Code | Should -Be 0
        }
    }

    Context 'outgoing commits (pre-push)' {
        It 'scans the author and the committer of every commit' {
            $repo = Initialize-ThrowawayRepo 'outgoing-identity'
            Set-Content -LiteralPath (Join-Path $repo 'b.txt') -Value 'more'
            Invoke-ThrowawayGit $repo @('add', '.')
            Invoke-ThrowawayGit $repo @('-c', 'user.name=Dana', '-c', "user.email=$script:Address", 'commit', '--quiet', '-m', 'Second')
            $hits = Get-OutgoingFinding $repo
            @($hits | Where-Object { $_.Path -like '* author' -and $_.Rule -eq $script:DenyRuleName }).Count | Should -Be 1
            @($hits | Where-Object { $_.Path -like '* committer' -and $_.Rule -eq $script:DenyRuleName }).Count | Should -Be 1
            ($hits | Out-String) | Should -Not -Match '(?i)woodgrove'
        }

        It 'holds every name to the file name rules, a name at the top of the tree and a binary file''s too' {
            $repo = Initialize-ThrowawayRepo 'outgoing-names'
            foreach ($name in '.env', 'transcript.txt', 'CLAUDE.local.md', 'id_rsa', '20261013-0900-ca/policies.json', 'sub/evidence/01-organization.json') {
                $path = Join-Path $repo $name
                New-Item -ItemType Directory -Path (Split-Path $path -Parent) -Force | Out-Null
                Set-Content -LiteralPath $path -Value 'harmless'
            }
            New-Item -ItemType Directory -Path (Join-Path $repo 'evidence') | Out-Null
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'evidence' 'blob.bin'), [byte[]](1, 0, 2, 0, 3))
            # --force: a global ignore file on the machine running the tests may list some of these names.
            Invoke-ThrowawayGit $repo @('add', '--force', '.')
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Files that never belong in a commit')
            $short = (& git -C $repo rev-parse HEAD).Substring(0, 7)
            $found = @(Get-OutgoingFinding $repo | ForEach-Object { "$($_.Path) [$($_.Rule)]" } | Sort-Object -Unique)
            $expected = @(
                "$short .env [dotenv file]"
                "$short transcript.txt [transcript or error log]"
                "$short CLAUDE.local.md [local notes file]"
                "$short id_rsa [ssh private key]"
                "$short 20261013-0900-ca/policies.json [CA snapshot folder]"
                "$short sub/evidence/01-organization.json [tenant evidence folder]"
                "$short evidence/blob.bin [tenant evidence folder]"
            ) | Sort-Object
            ($found -join "`n") | Should -BeExactly ($expected -join "`n")
        }

        It 'reads a commit that adds a submodule, which has no file to read, and holds its name to the rules' {
            $repo = Initialize-ThrowawayRepo 'outgoing-submodule'
            Add-ThrowawaySubmodule $repo 'vendor/thing'
            Add-ThrowawaySubmodule $repo 'evidence/thing'
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Submodules')
            $short = (& git -C $repo rev-parse HEAD).Substring(0, 7)
            $found = @(Get-OutgoingFinding $repo | ForEach-Object { "$($_.Path) [$($_.Rule)]" } | Sort-Object -Unique)
            ($found -join "`n") | Should -BeExactly "$short evidence/thing [tenant evidence folder]"
        }

        It 'holds the name of a binary file to the deny list' {
            $repo = Initialize-ThrowawayRepo 'outgoing-binary-name'
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'woodgrove-bank-export.zip'), [byte[]](0x50, 0x4B, 0x03, 0x04, 0, 0, 0, 0))
            Invoke-ThrowawayGit $repo @('add', '.')
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Export')
            @(& git -C $repo show --format= --numstat HEAD) | Should -Match '^-\s+-\s' -Because 'git takes it for binary, the case under test'
            $hits = Get-OutgoingFinding $repo
            @($hits | Where-Object { $_.Line -eq 0 -and $_.Rule -eq $script:DenyRuleName }).Count | Should -BeGreaterOrEqual 1
            ($hits | Out-String) | Should -Not -Match '(?i)woodgrove'
        }

        It 'reads a file git calls binary by its byte order mark' {
            $repo = Initialize-ThrowawayRepo 'outgoing-utf16'
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'ad-users.csv'), (ConvertTo-EncodedByte -Encoding ([System.Text.UnicodeEncoding]::new($false, $true)) -Text "Name,TenantId`r`ndana,$script:Id`r`n"))
            Invoke-ThrowawayGit $repo @('add', '.')
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'AD export')
            @(& git -C $repo show --format= --numstat HEAD) | Should -Match '^-\s+-\s' -Because 'git takes it for binary, the case under test'
            $hits = Get-OutgoingFinding $repo
            @($hits | Where-Object { $_.Path -like '* ad-users.csv' -and $_.Line -eq 2 -and $_.Rule -eq $script:DenyRuleName }).Count | Should -Be 1
            ($hits | Out-String) | Should -Not -Match '(?i)aaaaaaaa'
        }

        It 'finds nothing in a clean commit that adds a binary file' {
            $repo = Initialize-ThrowawayRepo 'outgoing-binary-clean'
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'logo.png'), [byte[]](0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0x0D))
            Invoke-ThrowawayGit $repo @('add', '.')
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Logo')
            Get-OutgoingFinding $repo | Should -BeNullOrEmpty
        }

        It 'reads a commit in which a binary file became a submodule, which has no file to read, and holds its name to the rules' {
            $repo = Initialize-ThrowawayRepo 'outgoing-binary-to-submodule'
            New-Item -ItemType Directory -Path (Join-Path $repo 'evidence') | Out-Null
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'evidence' 'thing'), [byte[]](0x61, 0, 0x62))
            Invoke-ThrowawayGit $repo @('add', '--force', 'evidence/thing')
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Binary')
            Add-ThrowawaySubmodule $repo 'evidence/thing' -Commit '1234567890abcdef1234567890abcdef12345678'
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Now a submodule')
            & git -C $repo cat-file -t '1234567890abcdef1234567890abcdef12345678' 2>&1 | Out-Null
            $LASTEXITCODE | Should -Not -Be 0 -Because 'the submodule''s commit is not in this repository, as with a real submodule'
            @(& git -C $repo show --format= --numstat HEAD) | Should -Contain "-`t-`tevidence/thing" -Because 'git takes the change of type for binary, the case under test'
            $short = (& git -C $repo rev-parse HEAD).Substring(0, 7)
            $found = @(Get-OutgoingFinding $repo | ForEach-Object { "$($_.Path) [$($_.Rule)]" } | Sort-Object -Unique)
            ($found -join "`n") | Should -BeExactly "$short evidence/thing [tenant evidence folder]"
        }

        It 'scans a message line that starts with #, which git keeps in a commit made with -m' {
            $repo = Initialize-ThrowawayRepo 'outgoing-hash-line'
            Set-Content -LiteralPath (Join-Path $repo 'b.txt') -Value 'more'
            Invoke-ThrowawayGit $repo @('add', '.')
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', "Second`n`n# Seen live on Woodgrove Bank")
            ((& git -C $repo log -1 --format=%B) -join "`n") | Should -Match '(?m)^# Seen live' -Because 'git published the line, the case under test'
            $hits = Get-OutgoingFinding $repo
            @($hits | Where-Object { $_.Path -like '* message' -and $_.Rule -eq $script:DenyRuleName }).Count | Should -Be 1
            ($hits | Out-String) | Should -Not -Match '(?i)woodgrove'
        }
    }

    Context 'text in other encodings: UTF-16 without a byte order mark, and UTF-32' {
        BeforeAll {
            # A made-up token of the form the rules catch, built here so that no line of this file holds one.
            $script:FakeToken = 'ghp_' + ('Z' * 36)   # posture:allow-secret
        }

        It 'refuses a staged file in <Name> that holds a token, by its line' -ForEach @(
            @{ Name = 'UTF-16 little endian without a mark'; Encoding = [System.Text.UnicodeEncoding]::new($false, $false) }
            @{ Name = 'UTF-16 big endian without a mark'; Encoding = [System.Text.UnicodeEncoding]::new($true, $false) }
            @{ Name = 'UTF-16 little endian without a mark, with accented letters'; Encoding = [System.Text.UnicodeEncoding]::new($false, $false); Accented = $true }
            @{ Name = 'UTF-32 little endian with a mark'; Encoding = [System.Text.UTF32Encoding]::new($false, $true) }
            @{ Name = 'UTF-32 big endian with a mark'; Encoding = [System.Text.UTF32Encoding]::new($true, $true) }
            @{ Name = 'UTF-32 little endian without a mark'; Encoding = [System.Text.UTF32Encoding]::new($false, $false) }
            @{ Name = 'UTF-32 big endian without a mark'; Encoding = [System.Text.UTF32Encoding]::new($true, $false) }
        ) {
            $first = $(if ($_['Accented']) { "Caf$([char]0xE9) na$([char]0xEF)ve $([char]0x0100)" } else { 'Name,Token' })
            $repo = Initialize-ThrowawayRepo "staged-enc-$($Name -replace '\W', '')"
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'tokens.csv'), (ConvertTo-EncodedByte -Encoding $Encoding -Text "$first`r`ndana,$script:FakeToken`r`n"))
            Invoke-ThrowawayGit $repo @('add', 'tokens.csv')
            $r = Invoke-HookScan $repo { Invoke-PostureStagedScan }
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'tokens\.csv:2\s+\[GitHub token\]'
        }

        It 'refuses a staged file in UTF-16 without a mark that ends with one stray byte, by its line' {
            $repo = Initialize-ThrowawayRepo 'staged-enc-odd'
            $bytes = [byte[]](@([System.Text.UnicodeEncoding]::new($false, $false).GetBytes("Name,Token`r`ndana,$script:FakeToken`r`n")) + 0x41)
            $bytes.Length % 2 | Should -Be 1 -Because 'an odd byte count is the case under test'
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'tokens.csv'), $bytes)
            Invoke-ThrowawayGit $repo @('add', 'tokens.csv')
            $r = Invoke-HookScan $repo { Invoke-PostureStagedScan }
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'tokens\.csv:2\s+\[GitHub token\]'
        }

        It 'refuses a commit about to be pushed that adds a file in <Name> holding a token, by its line' -ForEach @(
            @{ Name = 'UTF-16 little endian without a mark'; Encoding = [System.Text.UnicodeEncoding]::new($false, $false) }
            @{ Name = 'UTF-16 big endian without a mark'; Encoding = [System.Text.UnicodeEncoding]::new($true, $false) }
            @{ Name = 'UTF-32 little endian with a mark'; Encoding = [System.Text.UTF32Encoding]::new($false, $true) }
            @{ Name = 'UTF-32 big endian without a mark'; Encoding = [System.Text.UTF32Encoding]::new($true, $false) }
        ) {
            $repo = Initialize-ThrowawayRepo "outgoing-enc-$($Name -replace '\W', '')"
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'tokens.csv'), (ConvertTo-EncodedByte -Encoding $Encoding -Text "Name,Token`r`ndana,$script:FakeToken`r`n"))
            Invoke-ThrowawayGit $repo @('add', '.')
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Export')
            @(& git -C $repo show --format= --numstat HEAD) | Should -Match '^-\s+-\s' -Because 'git takes it for binary, the case under test'
            $hits = @(Get-OutgoingFinding $repo)
            @($hits | Where-Object { $_.Path -like '* tokens.csv' -and $_.Line -eq 2 -and $_.Rule -eq 'GitHub token' }).Count | Should -Be 1
        }

        It 'reads a binary file as binary, a token inside it or not: <Name>' -ForEach @(
            @{ Name = 'the PNG the report carries'; Kind = 'png' }
            @{ Name = 'a zip that stores a file holding a token'; Kind = 'zip' }
            @{ Name = 'random bytes'; Kind = 'random' }
            @{ Name = 'random bytes with every other byte zero'; Kind = 'sparse' }
        ) {
            $bytes = switch ($Kind) {
                'png' { , [System.IO.File]::ReadAllBytes((Join-Path $PSScriptRoot '..' 'templates' 'tenantkeep-mark.png')) }
                'zip' {
                    $stream = [System.IO.MemoryStream]::new()
                    $zip = [System.IO.Compression.ZipArchive]::new($stream, [System.IO.Compression.ZipArchiveMode]::Create, $true)
                    $writer = [System.IO.StreamWriter]::new($zip.CreateEntry('notes.txt', [System.IO.Compression.CompressionLevel]::NoCompression).Open())
                    $writer.Write("token $script:FakeToken`n")
                    $writer.Dispose(); $zip.Dispose()
                    , $stream.ToArray()
                }
                'random' { $b = [byte[]]::new(65536); [System.Random]::new(7).NextBytes($b); , $b }
                'sparse' { $b = [byte[]]::new(65536); [System.Random]::new(11).NextBytes($b); for ($i = 1; $i -lt $b.Length; $i += 2) { $b[$i] = 0 }; , $b }
            }
            [Array]::IndexOf($bytes, [byte]0) | Should -BeGreaterOrEqual 0 -Because 'a file with a NUL byte is the case under test'
            $text = ConvertFrom-PostureFileByte -Byte $bytes
            $text.Contains([char]0) | Should -BeTrue -Because 'the scan takes it for binary and checks only its name'
            @(Test-PostureStagedContent -Path "file.$Kind" -Content $text -Deny $script:MadeUpDeny) | Should -BeNullOrEmpty
        }
    }

    Context 'a file that changes type, a symlink and a regular file (T)' {
        BeforeAll {
            # A symlink as git holds it, written to the index alone, so the test needs no symlink support on disk.
            function Add-ThrowawaySymlink {
                param([Parameter(Mandatory)] [string] $Repo, [Parameter(Mandatory)] [string] $Name, [Parameter(Mandatory)] [string] $Target)
                $file = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
                [System.IO.File]::WriteAllBytes($file, [System.Text.Encoding]::UTF8.GetBytes($Target))
                $blob = (& git -C $Repo hash-object -w -- $file).Trim()
                Invoke-ThrowawayGit $Repo @('update-index', '--add', '--cacheinfo', "120000,$blob,$Name")
            }
            # A symlink committed, then replaced in the index by a regular file holding a token.
            function Initialize-SymlinkToFileRepo {
                param([Parameter(Mandatory)] [string] $Name)
                $repo = Initialize-ThrowawayRepo $Name
                Add-ThrowawaySymlink $repo 'link' 'docs/guide.md'
                Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Link')
                Set-Content -LiteralPath (Join-Path $repo 'link') -Value @('line one', "token $script:FakeToken")
                Invoke-ThrowawayGit $repo @('add', 'link')
                @(& git -C $repo diff --cached --name-status) | Should -Match '^T\s+link$' -Because 'git takes it for a change of type, the case under test'
                $repo
            }
            # A regular file committed, then replaced in the index by a symlink whose target names a customer.
            function Initialize-FileToSymlinkRepo {
                param([Parameter(Mandatory)] [string] $Name)
                $repo = Initialize-ThrowawayRepo $Name
                Set-Content -LiteralPath (Join-Path $repo 'shared') -Value 'clean'
                Invoke-ThrowawayGit $repo @('add', 'shared')
                Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Shared')
                Add-ThrowawaySymlink $repo 'shared' '../clients/woodgrove-bank/profile.json'
                @(& git -C $repo diff --cached --name-status) | Should -Match '^T\s+shared$' -Because 'git takes it for a change of type, the case under test'
                $repo
            }
        }

        It 'refuses a staged symlink that became a file holding a token' {
            $repo = Initialize-SymlinkToFileRepo 'type-staged-file'
            $r = Invoke-HookScan $repo { Invoke-PostureStagedScan }
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'link:2\s+\[GitHub token\]'
        }

        It 'refuses a staged file that became a symlink whose target names a customer, without printing it' {
            $repo = Initialize-FileToSymlinkRepo 'type-staged-link'
            $r = Invoke-HookScan $repo { Invoke-PostureStagedScan }
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'shared:1\s+\[company information \(local deny list\)\]'
            $r.Printed | Should -Not -Match '(?i)woodgrove'
        }

        It 'refuses a commit about to be pushed in which a symlink became a file holding a token' {
            $repo = Initialize-SymlinkToFileRepo 'type-outgoing-file'
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Now a file')
            $hits = @(Get-OutgoingFinding $repo)
            @($hits | Where-Object { $_.Path -like '* link' -and $_.Line -eq 2 -and $_.Rule -eq 'GitHub token' }).Count | Should -Be 1
        }

        It 'refuses a commit about to be pushed in which a file became a symlink whose target names a customer' {
            $repo = Initialize-FileToSymlinkRepo 'type-outgoing-link'
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Now a link')
            $hits = @(Get-OutgoingFinding $repo)
            @($hits | Where-Object { $_.Path -like '* shared' -and $_.Rule -eq $script:DenyRuleName }).Count | Should -Be 1
            ($hits | Out-String) | Should -Not -Match '(?i)woodgrove'
        }
    }

    Context 'a .gitattributes entry that changes how git shows a file' {
        It 'reads a file checked out in UTF-16 by working-tree-encoding as the UTF-8 git holds, before a commit and before a push' {
            $repo = Initialize-ThrowawayRepo 'attr-encoding'
            Set-Content -LiteralPath (Join-Path $repo '.gitattributes') -Value '*.csv working-tree-encoding=UTF-16LE-BOM'
            [System.IO.File]::WriteAllBytes((Join-Path $repo 'tokens.csv'), (ConvertTo-EncodedByte -Encoding ([System.Text.UnicodeEncoding]::new($false, $true)) -Text "Name,Token`ndana,$script:FakeToken`n"))
            Invoke-ThrowawayGit $repo @('add', '.')
            Push-Location -LiteralPath $repo
            try { $held = Get-PostureGitBlob -Object ':tokens.csv' } finally { Pop-Location }
            $held[0] | Should -Be ([byte][char]'N') -Because 'git holds the file in UTF-8 and checks it out in UTF-16, the case under test'
            $r = Invoke-HookScan $repo { Invoke-PostureStagedScan }
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'tokens\.csv:2\s+\[GitHub token\]'
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Export')
            @(Get-OutgoingFinding $repo | Where-Object { $_.Path -like '* tokens.csv' -and $_.Line -eq 2 -and $_.Rule -eq 'GitHub token' }).Count | Should -Be 1
        }

        It 'reads a text file marked -diff, which git shows no lines for, whole before a push' {
            $repo = Initialize-ThrowawayRepo 'attr-nodiff'
            Set-Content -LiteralPath (Join-Path $repo '.gitattributes') -Value '*.dat -diff'
            Set-Content -LiteralPath (Join-Path $repo 'tokens.dat') -Value @('Name,Token', "dana,$script:FakeToken")
            Invoke-ThrowawayGit $repo @('add', '.')
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Export')
            @(& git -C $repo show --format= --numstat HEAD) | Should -Contain "-`t-`ttokens.dat" -Because 'git takes it for binary, the case under test'
            @(Get-OutgoingFinding $repo | Where-Object { $_.Path -like '* tokens.dat' -and $_.Line -eq 2 -and $_.Rule -eq 'GitHub token' }).Count | Should -Be 1
        }

        It 'reads a file by what git holds, not by what a diff driver''s textconv shows of it, before a push' {
            $repo = Initialize-ThrowawayRepo 'attr-textconv'
            Set-Content -LiteralPath (Join-Path $repo '.gitattributes') -Value '*.txt diff=hide'
            # A conversion that shows nothing, as one for images or documents shows something else than the bytes.
            Invoke-ThrowawayGit $repo @('config', 'diff.hide.textconv', 'true')
            Set-Content -LiteralPath (Join-Path $repo 'tokens.txt') -Value @('Name,Token', "dana,$script:FakeToken")
            Invoke-ThrowawayGit $repo @('add', '.')
            Invoke-ThrowawayGit $repo @('commit', '--quiet', '-m', 'Export')
            ((& git -C $repo show --format= --unified=0 HEAD) -join "`n") | Should -Not -Match 'ghp_' -Because 'the conversion hides the file from git show, the case under test'
            @(Get-OutgoingFinding $repo | Where-Object { $_.Path -like '* tokens.txt' -and $_.Line -eq 2 -and $_.Rule -eq 'GitHub token' }).Count | Should -Be 1
        }
    }

    Context 'annotated tags (pre-push)' {
        BeforeAll {
            # A repository whose branch is already on the remote, as a remote-tracking ref says, so that a tag on it
            # publishes no commit of its own.
            function Initialize-PushedRepo {
                param([Parameter(Mandatory)] [string] $Name)
                $repo = Initialize-ThrowawayRepo $Name
                Invoke-ThrowawayGit $repo @('update-ref', 'refs/remotes/origin/main', 'HEAD')
                $repo
            }
            # The scan pre-push runs for a new ref: the range it builds and the object the ref points to.
            function Invoke-TagPushScan {
                param([Parameter(Mandatory)] [string] $Repo, [Parameter(Mandatory)] [string] $Tag)
                $script:TagObject = (& git -C $Repo rev-parse "refs/tags/$Tag").Trim()
                @(& git -C $Repo rev-list $script:TagObject --not --remotes) | Should -BeNullOrEmpty -Because 'the tag publishes no commit, the case under test'
                Invoke-HookScan $Repo { Invoke-PostureOutgoingScan -Range "$script:TagObject --not --remotes" -PushedObject $script:TagObject }
            }
        }

        It 'scans the message of a tag that points at a commit already on the remote' {
            $repo = Initialize-PushedRepo 'tag-message'
            Invoke-ThrowawayGit $repo @('tag', '-a', 'v1.0.0', '-m', "Release`n`ntoken $script:FakeToken")
            $r = Invoke-TagPushScan $repo 'v1.0.0'
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'tag message:3\s+\[GitHub token\]'
        }

        It 'scans a message line that starts with #, as the tag carries it' {
            $repo = Initialize-PushedRepo 'tag-hash-line'
            Invoke-ThrowawayGit $repo @('tag', '-a', 'v1.0.0', '--cleanup=verbatim', '-m', "Release`n# token $script:FakeToken")
            $r = Invoke-TagPushScan $repo 'v1.0.0'
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'tag message:2\s+\[GitHub token\]'
        }

        It 'scans past a line that looks like the start of a signature, in a tag that is not signed' {
            $repo = Initialize-PushedRepo 'tag-fake-signature'
            Invoke-ThrowawayGit $repo @('tag', '-a', 'v1.0.0', '-m', "Release`n-----BEGIN PGP SIGNATURE-----`ntoken $script:FakeToken")
            $r = Invoke-TagPushScan $repo 'v1.0.0'
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'tag message:3\s+\[GitHub token\]'
        }

        It 'holds the tag''s name, its tagger and its message to the deny list, without printing them' {
            $repo = Initialize-PushedRepo 'tag-deny'
            Invoke-ThrowawayGit $repo @('-c', 'user.name=Dana', '-c', "user.email=$script:Address", 'tag', '-a', 'woodgrove-bank-v1', '-m', 'Built for Woodgrove Bank')
            $object = (& git -C $repo rev-parse 'refs/tags/woodgrove-bank-v1').Trim()
            Push-Location -LiteralPath $repo
            try { $hits = @(Test-PostureOutgoingTag -Object $object -Deny $script:MadeUpDeny) } finally { Pop-Location }
            foreach ($what in 'tag name', 'tagger', 'tag message') {
                @($hits | Where-Object { $_.Path -like "* $what" -and $_.Rule -eq $script:DenyRuleName }).Count | Should -Be 1 -Because "the $what is published with the tag"
            }
            ($hits | Out-String) | Should -Not -Match '(?i)woodgrove'
        }

        It 'refuses a tagger whose name carries the allow marker, since the marker is for fixture lines' {
            $repo = Initialize-PushedRepo 'tag-tagger-marker'
            Invoke-ThrowawayGit $repo @('-c', 'user.name=Dana posture:allow-secret', '-c', ('user.email=dana@northwind' + '-traders.com'), 'tag', '-a', 'v1.0.0', '-m', 'Release')   # posture:allow-secret
            $r = Invoke-TagPushScan $repo 'v1.0.0'
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'tagger:1\s+\[mail domain not on the allow list\]'
        }

        It 'scans every tag in a chain, a clean tag on a tag that carries a token' {
            $repo = Initialize-PushedRepo 'tag-chain'
            Invoke-ThrowawayGit $repo @('tag', '-a', 'inner', '-m', "token $script:FakeToken")
            Invoke-ThrowawayGit $repo @('tag', '-a', 'outer', 'inner', '-m', 'Clean')
            $r = Invoke-TagPushScan $repo 'outer'
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'tag message:1\s+\[GitHub token\]'
        }

        It 'passes a clean annotated tag and a lightweight one' {
            $repo = Initialize-PushedRepo 'tag-clean'
            Invoke-ThrowawayGit $repo @('tag', '-a', 'v1.0.0', '-m', 'Release 1.0.0')
            Invoke-ThrowawayGit $repo @('tag', 'v1.0.1')
            (Invoke-TagPushScan $repo 'v1.0.0').Code | Should -Be 0
            (Invoke-TagPushScan $repo 'v1.0.1').Code | Should -Be 0
        }

        It 'is handed the object of every ref by the pre-push hook, so a tag pushed alone is scanned' -Skip:(-not (Get-Command sh -ErrorAction SilentlyContinue)) {
            $repo = Initialize-PushedRepo 'tag-hook'
            # The hook and the scanner as a clone has them. The scan runs in a process of its own, and only that
            # process is given a home folder with nothing in it, so it builds no deny list from this machine; this
            # session's home folder is never changed (tests/HomeRoot.Tests.ps1). TENANTKEEP_SKIP_PREPUSH stops the
            # hook after the scan: the analyzer and the tests are this repository's, not the throwaway one's.
            $hooks = New-Item -ItemType Directory -Path (Join-Path $repo '.githooks')
            Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..' '.githooks' 'pre-push'), (Join-Path $PSScriptRoot '..' '.githooks' 'Test-StagedSecrets.ps1') -Destination $hooks
            $emptyHome = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'tag-hook-home')).FullName
            Invoke-ThrowawayGit $repo @('tag', '-a', 'v1.0.0', '-m', "token $script:FakeToken")
            Invoke-ThrowawayGit $repo @('tag', 'v1.0.1')
            $zero = '0' * 40
            # The hook is handed its line as git hands it, ending in a line feed alone, from a file. A string piped
            # from PowerShell to sh ends in the system's line break, CR LF on Windows, and the hook read the remote
            # object as forty zeros and a carriage return, which git never sends (windows-latest, 2026-12-03).
            $inChild = 'HOME="$1" USERPROFILE="$1" TENANTKEEP_SKIP_PREPUSH=1 exec sh ./.githooks/pre-push origin https://example.invalid/repo.git < "$2"'
            $stdin = Join-Path $TestDrive 'tag-hook-stdin'
            Push-Location -LiteralPath $repo
            try {
                $results = foreach ($tag in 'v1.0.0', 'v1.0.1') {
                    $object = (& git rev-parse "refs/tags/$tag").Trim()
                    [System.IO.File]::WriteAllText($stdin, "refs/tags/$tag $object refs/tags/$tag $zero`n")
                    $printed = ConvertTo-PlainHookText ((& sh -c $inChild sh $emptyHome $stdin 2>&1) -join "`n")
                    [pscustomobject]@{ Tag = $tag; Code = $LASTEXITCODE; Printed = $printed }
                }
            }
            finally { Pop-Location }
            $results[0].Code | Should -Be 1
            $results[0].Printed | Should -Match 'tag message:1\s+\[GitHub token\]'
            $results[1].Code | Should -Be 0 -Because "a lightweight tag on a commit already on the remote publishes nothing: $($results[1].Printed)"
        }
    }

    Context 'the identity carries no allow marker' {
        It 'refuses an author whose name carries the marker, in commit-msg' {
            $repo = Initialize-ThrowawayRepo 'identity-marker-msg'
            Invoke-ThrowawayGit $repo @('config', 'user.name', 'Dana posture:allow-secret')
            Invoke-ThrowawayGit $repo @('config', 'user.email', ('dana@northwind' + '-traders.com'))   # posture:allow-secret
            $script:MarkerMessage = Join-Path $TestDrive 'MARKER_MSG'
            Set-Content -LiteralPath $script:MarkerMessage -Value 'An ordinary message'
            $r = Invoke-HookScan $repo { Invoke-PostureMessageScan -Path $script:MarkerMessage }
            $r.Code | Should -Be 1
            $r.Printed | Should -Match 'commit author:1\s+\[mail domain not on the allow list\]'
        }

        It 'refuses an author whose name carries the marker, before a push' {
            $repo = Initialize-ThrowawayRepo 'identity-marker-push'
            Set-Content -LiteralPath (Join-Path $repo 'b.txt') -Value 'more'
            Invoke-ThrowawayGit $repo @('add', '.')
            Invoke-ThrowawayGit $repo @('-c', 'user.name=Dana posture:allow-secret', '-c', ('user.email=dana@northwind' + '-traders.com'), 'commit', '--quiet', '-m', 'Second')   # posture:allow-secret
            Push-Location -LiteralPath $repo
            try { $hits = @(Test-PostureOutgoingCommit -Range 'HEAD~1..HEAD' -Deny $null) } finally { Pop-Location }
            @($hits | Where-Object { $_.Path -like '* author' -and $_.Rule -eq 'mail domain not on the allow list' }).Count | Should -Be 1
            @($hits | Where-Object { $_.Path -like '* committer' -and $_.Rule -eq 'mail domain not on the allow list' }).Count | Should -Be 1
        }
    }
}

Describe 'What the guard says to do about a finding' {
    It 'offers the allow marker only for a finding the marker lets through: <Why>' -ForEach @(
        @{ Why = 'a line of a file'; Finding = @{ Path = 'tests/x.ps1'; Line = 3; Rule = 'GitHub token'; Text = 'x' }; Offered = $true }
        @{ Why = 'a line of a commit message'; Finding = @{ Path = 'abc1234 message'; Line = 1; Rule = 'mail domain not on the allow list'; Text = 'x' }; Offered = $true }
        @{ Why = 'not for a file name rule'; Finding = @{ Path = 'signing.pfx'; Line = 0; Rule = 'certificate or key file'; Text = '(file name)' }; Offered = $false }
        @{ Why = 'not for an author'; Finding = @{ Path = 'commit author'; Line = 1; Rule = 'mail domain not on the allow list'; Text = 'x' }; Offered = $false }
        @{ Why = 'not for a committer before a push'; Finding = @{ Path = 'abc1234 committer'; Line = 1; Rule = 'mail domain not on the allow list'; Text = 'x' }; Offered = $false }
        @{ Why = 'not for a tagger'; Finding = @{ Path = 'abc1234 tagger'; Line = 1; Rule = 'mail domain not on the allow list'; Text = 'x' }; Offered = $false }
        @{ Why = 'not for a tag name'; Finding = @{ Path = 'abc1234 tag name'; Line = 1; Rule = 'tenant name not on the allow list'; Text = 'x' }; Offered = $false }
        @{ Why = 'not for the deny list'; Finding = @{ Path = 'docs/x.md'; Line = 2; Rule = 'company information (local deny list)'; Text = '(text withheld)' }; Offered = $false }
    ) {
        $printed = ConvertTo-PlainHookText ((@(Write-PostureScanFinding -Hook 'pre-commit' -What 'test' -Finding @([pscustomobject]$Finding) 6>&1) | ForEach-Object { "$_" }) -join "`n")
        if ($Offered) { $printed | Should -Match 'posture:allow-secret' } else { $printed | Should -Not -Match 'posture:allow-secret' }
    }

    It 'says where a tagger comes from' {
        $printed = ConvertTo-PlainHookText ((@(Write-PostureScanFinding -Hook 'pre-push' -What 'test' -Finding @([pscustomobject]@{ Path = 'abc1234 tagger'; Line = 1; Rule = 'mail domain not on the allow list'; Text = 'x' }) 6>&1) | ForEach-Object { "$_" }) -join "`n")
        $printed | Should -Match 'tagger comes from'
    }

    It 'is read without colour or control characters, so a failure message can be written to the results file' {
        $e = [char]0x1B
        $coloured = "${e}[31;1mWrite-Error: ${e}[0mtag message:1 [GitHub token]${e}]8;;https://example.invalid${e}\link${e}]8;;${e}\`a`r`nnext`tline"
        $plain = ConvertTo-PlainHookText $coloured
        $plain | Should -BeExactly "Write-Error: tag message:1 [GitHub token]link`r`nnext`tline"
        ConvertTo-PlainHookText '' | Should -BeExactly ''
    }
}
