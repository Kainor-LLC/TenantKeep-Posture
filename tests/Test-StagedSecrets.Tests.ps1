# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    # The gate runs the suite under strict mode; so does this file, whoever runs it.
    Set-StrictMode -Version Latest
    . (Join-Path $PSScriptRoot '..' '.githooks' 'Test-StagedSecrets.ps1')
    # The tests never read this machine's notes or client folders: no deny list unless a test builds one.
    $script:PostureDenyRegex = $null
    $script:PostureDenyLoaded = $true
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

    It 'scans a commit message and leaves out the comment lines' {
        @(Test-PostureCommitMessage -Message "Fix the sample`n`nSeen live on Woodgrove Bank." -Deny $script:Deny).Count | Should -Be 1
        @(Test-PostureCommitMessage -Message "Fix the sample`n# Woodgrove Bank is only in git's comment`n" -Deny $script:Deny) | Should -BeNullOrEmpty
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
                Printed = (@($all | Where-Object { $_ -isnot [int] } | ForEach-Object { "$_" }) -join "`n")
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
        # A submodule as the index holds it: a commit id under a name, with no file behind it.
        function Add-ThrowawaySubmodule {
            param([Parameter(Mandatory)] [string] $Repo, [Parameter(Mandatory)] [string] $Name)
            $commit = (& git -C $Repo rev-parse HEAD).Trim()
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
    }
}
