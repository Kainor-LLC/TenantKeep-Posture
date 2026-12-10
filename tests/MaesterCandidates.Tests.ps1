# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Four checks from Maester 3.0.0's candidates: federated identity credentials that trust a subject someone can rename
# (ID-088, MT.1226), dynamic groups whose rule processing failed (GV-023, MT.1265), and the passcode (DEV-049, near MT.1229,
# which stays planned because it fails a passcode asked Immediately)
# and minimum OS version (DEV-050, MT.1230) of the iOS compliance policies. Each check is judged on made-up evidence one
# change at a time, and the two new Entra reads and the Intune settings they rest on are collected from the made-up
# tenant of tests/Fixtures/GraphFixture.ps1, which this file extends with more dynamic groups for one test.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-mtc-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Write = { param([string] $Dir, [string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 20 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    # Files alone, judged in one domain, in a tenant that holds every licence. -Extra goes into the profile.
    $script:JudgeFiles = {
        param([string] $Domain, [hashtable] $Files, [hashtable] $Extra = @{})
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($k in $Files.Keys) { & $script:Write $dir $k $Files[$k] }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed') -Extra $Extra
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $dir -Domain $Domain -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results) { $by[[string]$x.id] = $x }
        $by
    }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'Federated identity credentials that trust a subject someone can rename (ID-088, MT.1226)' {
    BeforeAll {
        $script:GitHub = 'https://token.actions.githubusercontent.com'
        # One credential row as the collector writes it. -Expression is the claims matching expression's value; a
        # property given as $null is left out of the row, as the collector leaves out what Graph did not send.
        $script:Credential = {
            param([string] $Name, $Issuer, $Subject, $Expression = $null, [string] $App = 'Deploy pipeline')
            $row = [ordered]@{ Id = "obj-$App"; AppId = "app-$App"; DisplayName = $App; CredentialId = "fic-$Name"; CredentialName = $Name }
            if ($null -ne $Issuer) { $row.Issuer = $Issuer }
            if ($null -ne $Subject) { $row.Subject = $Subject }
            if ($null -ne $Expression) { $row.Expression = $Expression }
            $row
        }
        # The credentials of user-assigned managed identities, as the Azure collector writes them. Every judge below is
        # given an Azure read that found no identity unless it says otherwise: without one the managed identities are
        # not known.
        $script:NoIdentity = @{ Identities = 0; IdentitiesWithCredentials = 0; Credentials = 0; CredentialsNotRead = 0 }
        $script:IdentityCredential = {
            param([string] $Name, $Issuer, $Subject, [string] $Identity = 'id-deploy')
            $row = [ordered]@{ IdentityId = "/subscriptions/sub-1/resourceGroups/rg-ci/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$Identity"; IdentityName = $Identity; SubscriptionId = 'sub-1'; ResourceGroup = 'rg-ci'; CredentialName = $Name }
            if ($null -ne $Issuer) { $row.Issuer = $Issuer }
            if ($null -ne $Subject) { $row.Subject = $Subject }
            $row
        }
        $script:JudgeCredentials = {
            param([object[]] $Rows, [hashtable] $Summary = @{ Applications = 3; ApplicationsWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }, [object[]] $Identities = @(), [hashtable] $IdentitySummary = $script:NoIdentity, [hashtable] $Extra = @{})
            # -Rows $null leaves the app registrations' file out, as -Identities $null leaves the managed identities' out.
            $files = @{}
            if ($null -ne $Rows) { $files['10-app-federated-credentials'] = @($Rows) }
            if ($null -ne $Summary) { $files['10-app-federated-credentials-summary'] = $Summary }
            if ($null -ne $Identities) { $files['az-25-managed-identity-federated-credentials'] = @($Identities) }
            if ($null -ne $IdentitySummary) { $files['az-25-managed-identity-federated-credentials-summary'] = $IdentitySummary }
            (& $script:JudgeFiles 'identity' $files $Extra)['ID-088']
        }
    }

    It 'passes a credential that names <What>' -ForEach @(
        @{ What = 'the GitHub owner and repository by their numeric ids'; Issuer = 'https://token.actions.githubusercontent.com'; Subject = 'repo:contoso@1234/deploy@5678:environment:production' }
        @{ What = 'the repository id in a subject GitHub builds from a template'; Issuer = 'https://token.actions.githubusercontent.com'; Subject = 'repository_owner_id:1234:repository_id:5678:environment:production' }
        @{ What = 'the GitHub repository id under an enterprise''s own issuer'; Issuer = 'https://token.actions.githubusercontent.com/contoso-enterprise'; Subject = 'repo:contoso@1234/deploy@5678:ref:refs/heads/main' }
        @{ What = 'the GitLab project id at the head of its subject'; Issuer = 'https://gitlab.com'; Subject = 'project_id:57382910:ref_type:branch:ref:main' }
        @{ What = 'the GitLab project id in a claims matching expression'; Issuer = 'https://gitlab.com'; Subject = $null; Expression = "claims['project_id'] eq '4242' and claims['ref_type'] eq 'branch'" }
        @{ What = 'the GitHub repository id in a claims matching expression'; Issuer = 'https://token.actions.githubusercontent.com'; Subject = $null; Expression = "claims['repository_id'] eq '5678'" }
    ) {
        $expression = $(if ($_.ContainsKey('Expression')) { $_['Expression'] })
        $r = & $script:JudgeCredentials @((& $script:Credential 'ok' $Issuer $Subject $expression))
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It 'fails a credential that names <What>' -ForEach @(
        @{ What = 'a GitHub repository by its path'; Issuer = 'https://token.actions.githubusercontent.com'; Subject = 'repo:contoso/deploy:ref:refs/heads/main' }
        @{ What = 'a GitHub repository by its path for pull requests'; Issuer = 'https://token.actions.githubusercontent.com'; Subject = 'repo:contoso/deploy:pull_request' }
        @{ What = 'a GitHub repository by its path under an enterprise''s own issuer'; Issuer = 'https://token.actions.githubusercontent.com/contoso-enterprise'; Subject = 'repo:contoso/deploy:environment:production' }
        @{ What = 'only the owner''s id, with the repository by its name'; Issuer = 'https://token.actions.githubusercontent.com'; Subject = 'repository_owner_id:1234:repository:contoso/deploy:environment:production' }
        @{ What = 'a GitLab project by its path on gitlab.com'; Issuer = 'https://gitlab.com'; Subject = 'project_path:contoso/deploy:ref_type:branch:ref:main' }
        @{ What = 'a GitLab project by its path on a GitLab of the organisation''s own'; Issuer = 'https://gitlab.contoso.example'; Subject = 'project_path:contoso/deploy:ref_type:branch:ref:main' }
        @{ What = 'a GitHub repository by its path, with repository_id as a branch name'; Issuer = 'https://token.actions.githubusercontent.com'; Subject = 'repo:contoso/deploy:ref:refs/heads/repository_id' }
        @{ What = 'a GitLab project by its path, with project_id as the project''s name'; Issuer = 'https://gitlab.com'; Subject = 'project_path:acme/project_id:ref_type:branch:ref:main' }
        @{ What = 'a GitHub repository by its path in a claims matching expression'; Issuer = 'https://token.actions.githubusercontent.com'; Subject = $null; Expression = "claims['sub'] matches 'repo:contoso/*'" }
    ) {
        $expression = $(if ($_.ContainsKey('Expression')) { $_['Expression'] })
        $r = & $script:JudgeCredentials @((& $script:Credential 'weak' $Issuer $Subject $expression))
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected).Count | Should -Be 1
        $r.affected[0].name | Should -Match 'Deploy pipeline'
        $r.affected[0].detail | Should -Match ([regex]::Escape([string]$(if ($Subject) { $Subject } else { $expression })))
    }

    It 'judges only GitHub and GitLab: a credential from another issuer beside a weak one leaves the fail' {
        $rows = @((& $script:Credential 'aks' 'https://westus.oic.prod-aks.azure.com/t/c/' 'system:serviceaccount:apps:worker'), (& $script:Credential 'weak' $script:GitHub 'repo:contoso/deploy:ref:refs/heads/main' $null 'Release'))
        $r = & $script:JudgeCredentials $rows
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { $_.name }) | Should -Be @('Release: weak')
    }

    It 'is not applicable with <What>' -ForEach @(
        @{ What = 'no federated credential'; Rows = @() }
        @{ What = 'only a credential from another issuer'; Rows = @(@{ Id = 'o'; AppId = 'a'; DisplayName = 'Cluster'; CredentialId = 'f'; CredentialName = 'aks'; Issuer = 'https://westus.oic.prod-aks.azure.com/t/c/'; Subject = 'system:serviceaccount:apps:worker' }) }
    ) {
        $r = & $script:JudgeCredentials $Rows
        $r.status | Should -Be 'notApplicable' -Because $r.reason
    }

    It 'has no answer when <What>' -ForEach @(
        @{ What = 'a GitHub credential says neither its subject nor an expression'; Rows = @(@{ Id = 'o'; AppId = 'a'; DisplayName = 'Deploy'; CredentialId = 'f'; CredentialName = 'x'; Issuer = 'https://token.actions.githubusercontent.com' }); Summary = $null; Match = 'subject' }
        @{ What = 'a credential does not say its issuer'; Rows = @(@{ Id = 'o'; AppId = 'a'; DisplayName = 'Deploy'; CredentialId = 'f'; CredentialName = 'x'; Subject = 'repo:contoso/deploy:ref:refs/heads/main' }); Summary = $null; Match = 'issuer' }
        @{ What = 'Graph sent an application without its credentials'; Rows = @(); Summary = @{ Applications = 3; ApplicationsWithCredentials = 0; Credentials = 0; CredentialsNotRead = 1 }; Match = '1 application' }
        @{ What = 'the summary does not say how many were not read'; Rows = @(); Summary = @{ Applications = 3; ApplicationsWithCredentials = 0; Credentials = 0 }; Match = 'not read' }
    ) {
        $summary = $(if ($null -ne $Summary) { $Summary } else { @{ Applications = 3; ApplicationsWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 } })
        $r = & $script:JudgeCredentials $Rows $summary
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match $Match
    }

    It 'keeps a fail where another credential cannot be judged, and says so' {
        $rows = @((& $script:Credential 'weak' $script:GitHub 'repo:contoso/deploy:ref:refs/heads/main'), (& $script:Credential 'silent' $script:GitHub $null))
        $r = & $script:JudgeCredentials $rows @{ Applications = 3; ApplicationsWithCredentials = 1; Credentials = 2; CredentialsNotRead = 1 }
        $r.status | Should -Be 'fail' -Because $r.reason
        "$($r.judgedOnPart)" | Should -Match 'Judged on'
    }

    It 'fails a user-assigned managed identity that trusts a GitHub repository by its path, with every app registration clean' {
        $apps = @((& $script:Credential 'ok' $script:GitHub 'repo:contoso@1234/deploy@5678:environment:production'))
        $identities = @((& $script:IdentityCredential 'gh-main' $script:GitHub 'repo:owner/repo:ref:refs/heads/main'))
        $r = & $script:JudgeCredentials $apps -Identities $identities -IdentitySummary @{ Identities = 2; IdentitiesWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected | ForEach-Object { $_.name }) | Should -Be @('managed identity id-deploy: gh-main')
        $r.affected[0].detail | Should -Match '^user-assigned managed identity in subscription sub-1, resource group rg-ci; trusts GitHub by a path that can be renamed: repo:owner/repo:ref:refs/heads/main$'
    }

    It 'fails a user-assigned managed identity that trusts a GitLab project by its path' {
        $identities = @((& $script:IdentityCredential 'gl' 'https://gitlab.com' 'project_path:contoso/deploy:ref_type:branch:ref:main'))
        $r = & $script:JudgeCredentials @() -Identities $identities -IdentitySummary @{ Identities = 1; IdentitiesWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
        $r.status | Should -Be 'fail' -Because $r.reason
        $r.affected[0].detail | Should -Match 'trusts GitLab'
    }

    It 'names the kind of holder for each: an app registration and a managed identity both listed' {
        $apps = @((& $script:Credential 'weak' $script:GitHub 'repo:contoso/deploy:ref:refs/heads/main'))
        $identities = @((& $script:IdentityCredential 'gh-main' $script:GitHub 'repo:owner/repo:ref:refs/heads/main'))
        $r = & $script:JudgeCredentials $apps -Identities $identities -IdentitySummary @{ Identities = 1; IdentitiesWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { "$($_.name) | $(($_.detail -split ';')[0])" }) | Should -Be @('Deploy pipeline: weak | app registration', 'managed identity id-deploy: gh-main | user-assigned managed identity in subscription sub-1, resource group rg-ci')
    }

    It 'passes a user-assigned managed identity that trusts <What>' -ForEach @(
        @{ What = 'the GitHub owner and repository by their numeric ids'; Issuer = 'https://token.actions.githubusercontent.com'; Subject = 'repo:owner@1234/repo@5678:ref:refs/heads/main' }
        @{ What = 'the GitLab project id'; Issuer = 'https://gitlab.com'; Subject = 'project_id:57382910:ref_type:branch:ref:main' }
        @{ What = 'a Kubernetes service account, which is not judged'; Issuer = 'https://eastus.oic.prod-aks.azure.com/t/c/'; Subject = 'system:serviceaccount:apps:worker' }
    ) {
        $apps = @((& $script:Credential 'ok' $script:GitHub 'repo:contoso@1234/deploy@5678:environment:production'))
        $r = & $script:JudgeCredentials $apps -Identities @((& $script:IdentityCredential 'x' $Issuer $Subject)) -IdentitySummary @{ Identities = 1; IdentitiesWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It 'has no answer for clean app registrations when the managed identities were not read: <What>' -ForEach @(
        @{ What = 'no Azure file'; Identities = $null; IdentitySummary = $null; Match = 'az-25-managed-identity-federated-credentials\.json was not collected' }
        @{ What = 'no Azure summary'; Identities = @(); IdentitySummary = $null; Match = 'az-25-managed-identity-federated-credentials-summary\.json was not collected' }
        @{ What = 'an identity whose credentials could not be read'; Identities = @(); IdentitySummary = @{ Identities = 2; IdentitiesWithCredentials = 0; Credentials = 0; CredentialsNotRead = 1 }; Match = '1 user-assigned managed identit' }
        @{ What = 'a summary that does not say how many were not read'; Identities = @(); IdentitySummary = @{ Identities = 2; IdentitiesWithCredentials = 0; Credentials = 0 }; Match = 'does not say how many' }
        @{ What = 'a managed identity credential that does not say its issuer'; Identities = @(@{ IdentityId = '/x'; IdentityName = 'id-x'; SubscriptionId = 'sub-1'; ResourceGroup = 'rg'; CredentialName = 'c'; Subject = 'repo:owner/repo:ref:refs/heads/main' }); IdentitySummary = @{ Identities = 1; IdentitiesWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }; Match = 'issuer' }
    ) {
        $apps = @((& $script:Credential 'ok' $script:GitHub 'repo:contoso@1234/deploy@5678:environment:production'))
        $r = & $script:JudgeCredentials $apps -Identities $Identities -IdentitySummary $IdentitySummary
        $r.status | Should -Be 'notEvaluated' -Because 'a managed identity that was not read could trust a path that can be renamed'
        $r.reason | Should -Match $Match
    }

    It 'keeps the fail of an app registration when the managed identities were not read, and says what was not read' {
        $apps = @((& $script:Credential 'weak' $script:GitHub 'repo:contoso/deploy:ref:refs/heads/main'))
        $r = & $script:JudgeCredentials $apps -Identities $null -IdentitySummary $null
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected | ForEach-Object { $_.name }) | Should -Be @('Deploy pipeline: weak')
        "$($r.judgedOnPart)" | Should -Match 'managed identit'
    }

    It 'has no answer when every identity listed answered as gone' {
        $apps = @((& $script:Credential 'ok' $script:GitHub 'repo:contoso@1234/deploy@5678:environment:production'))
        $r = & $script:JudgeCredentials $apps -Identities @() -IdentitySummary @{ Identities = 4; IdentitiesWithCredentials = 0; Credentials = 0; CredentialsNotRead = 0; Gone = 4 }
        $r.status | Should -Be 'notEvaluated' -Because 'a wrong version could answer every identity as not found'
        $r.reason | Should -Match 'az-25-managed-identity-federated-credentials-summary\.json says every one of the 4'
        (& $script:JudgeCredentials $apps -Identities @() -IdentitySummary @{ Identities = 4; IdentitiesWithCredentials = 0; Credentials = 0; CredentialsNotRead = 0; Gone = 1 }).status | Should -Be 'pass' -Because 'one identity deleted after the list was read leaves the others judged'
    }

    It 'does not leave the managed identities out on azure: none when the journal shows Azure was tried and its subscription step failed' {
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        & $script:Write $dir '10-app-federated-credentials' @((& $script:Credential 'ok' $script:GitHub 'repo:contoso@1234/deploy@5678:environment:production'))
        & $script:Write $dir '10-app-federated-credentials-summary' @{ Applications = 1; ApplicationsWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
        $logs = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { (Get-PostureRunLayout -Folder $D).logs }
        New-Item -ItemType Directory -Path $logs -Force | Out-Null
        @(
            @{ kind = 'run'; state = 'started'; collectors = @('Azure') }
            @{ kind = 'step'; state = 'started'; collector = 'Azure'; step = 'Azure subscriptions' }
            @{ kind = 'step'; state = 'failed'; collector = 'Azure'; step = 'Azure subscriptions'; cause = 'denied'; message = 'Resource Graph refused.' }
        ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath (Join-Path $logs 'journal.jsonl')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false; foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed') -Extra @{ azure = 'none' }
        $r = @((Invoke-PostureChecks -Evidence $dir -Domain identity -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results | Where-Object { $_.id -eq 'ID-088' })[0]
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'az-25-managed-identity-federated-credentials\.json was not collected'
    }

    It 'leaves the managed identities out on azure: none when <What>' -ForEach @(
        @{ What = 'the journal shows Azure only asked for, as it is by default, and skipped without a session'; Journal = @(@{ kind = 'run'; state = 'started'; collectors = @('Entra', 'Azure') }); Collectors = $null; Status = 'pass' }
        @{ What = 'collection.json lists the collectors that finished, without Azure'; Journal = @(); Collectors = @('Entra'); Status = 'pass' }
        @{ What = 'collection.json lists Azure among the collectors that finished'; Journal = @(); Collectors = @('Entra', 'Azure'); Status = 'notEvaluated' }
    ) {
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        & $script:Write $dir '10-app-federated-credentials' @((& $script:Credential 'ok' $script:GitHub 'repo:contoso@1234/deploy@5678:environment:production'))
        & $script:Write $dir '10-app-federated-credentials-summary' @{ Applications = 1; ApplicationsWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
        if ($null -ne $Collectors) { & $script:Write $dir 'collection' @{ collectors = @($Collectors) } }
        if (@($Journal).Count -gt 0) {
            $logs = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { (Get-PostureRunLayout -Folder $D).logs }
            New-Item -ItemType Directory -Path $logs -Force | Out-Null
            @($Journal) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath (Join-Path $logs 'journal.jsonl')
        }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false; foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed') -Extra @{ azure = 'none' }
        $r = @((Invoke-PostureChecks -Evidence $dir -Domain identity -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results | Where-Object { $_.id -eq 'ID-088' })[0]
        $r.status | Should -Be $Status -Because $r.reason
    }

    It 'has no answer for clean app registrations when the managed identity file was read in part' {
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        & $script:Write $dir '10-app-federated-credentials' @((& $script:Credential 'ok' $script:GitHub 'repo:contoso@1234/deploy@5678:environment:production'))
        & $script:Write $dir '10-app-federated-credentials-summary' @{ Applications = 1; ApplicationsWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
        & $script:Write $dir 'az-25-managed-identity-federated-credentials' @((& $script:IdentityCredential 'ok' $script:GitHub 'repo:owner@1/repo@2:ref:refs/heads/main'))
        & $script:Write $dir 'az-25-managed-identity-federated-credentials-summary' @{ Identities = 1; IdentitiesWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
        # The journal says the step wrote the file and then failed.
        $logs = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { (Get-PostureRunLayout -Folder $D).logs }
        New-Item -ItemType Directory -Path $logs -Force | Out-Null
        @(
            @{ kind = 'step'; state = 'started'; collector = 'Azure'; step = 'Managed identity federated credentials' }
            @{ kind = 'file'; name = 'az-25-managed-identity-federated-credentials'; rows = 1; bytes = 100; collector = 'Azure'; step = 'Managed identity federated credentials' }
            @{ kind = 'step'; state = 'failed'; collector = 'Azure'; step = 'Managed identity federated credentials'; cause = 'throttled'; message = 'The run stopped.' }
        ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath (Join-Path $logs 'journal.jsonl')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false; foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed')
        $r = @((Invoke-PostureChecks -Evidence $dir -Domain identity -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results | Where-Object { $_.id -eq 'ID-088' })[0]
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'read in part'
    }

    It 'leaves the managed identities out where the profile says the tenant has no Azure' {
        $apps = @((& $script:Credential 'ok' $script:GitHub 'repo:contoso@1234/deploy@5678:environment:production'))
        $r = & $script:JudgeCredentials $apps -Identities $null -IdentitySummary $null -Extra @{ azure = 'none' }
        $r.status | Should -Be 'pass' -Because $r.reason
        (& $script:JudgeCredentials @() -Identities $null -IdentitySummary $null -Extra @{ azure = 'none' }).status | Should -Be 'notApplicable'
        (& $script:JudgeCredentials $apps -Identities $null -IdentitySummary $null -Extra @{ azure = 'workloads' }).status | Should -Be 'notEvaluated' -Because 'a tenant with Azure can hold managed identities'
    }

    It 'does not leave the managed identities out on azure: none when Azure was collected all the same' {
        # azure: none is New-PostureProfile's default; an Azure collection run anyway (az-01-subscriptions is there)
        # whose identity read failed is a gap, not a tenant with no Azure.
        $files = @{
            '10-app-federated-credentials'         = @((& $script:Credential 'ok' $script:GitHub 'repo:contoso@1234/deploy@5678:environment:production'))
            '10-app-federated-credentials-summary' = @{ Applications = 1; ApplicationsWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
            'az-01-subscriptions'                  = @(@{ SubscriptionId = 'sub-1'; Name = 'Prod'; State = 'Enabled'; DetailRead = $true })
        }
        $r = (& $script:JudgeFiles 'identity' $files @{ azure = 'none' })['ID-088']
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'az-25-managed-identity-federated-credentials\.json was not collected'
    }

    It 'is not applicable only when neither kind of holder has a GitHub or GitLab credential' {
        (& $script:JudgeCredentials @()).status | Should -Be 'notApplicable'
        $r = & $script:JudgeCredentials @() -Identities @((& $script:IdentityCredential 'gh' $script:GitHub 'repo:owner@1/repo@2:ref:refs/heads/main')) -IdentitySummary @{ Identities = 1; IdentitiesWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
        $r.status | Should -Be 'pass' -Because 'a managed identity holds a GitHub credential that was judged'
    }

    # The two kinds of holder are read alike: what was not read of one leaves a fail found in the other standing, with a
    # note, and otherwise there is no answer. Before 2026-12-09 a missing app registration file or summary took the
    # answer away whatever the managed identities showed, and a weak app registration read beside a missing summary.
    It 'has no answer without <File>, with no managed identity read either' -ForEach @(@{ File = '10-app-federated-credentials' }, @{ File = '10-app-federated-credentials-summary' }) {
        $files = @{ '10-app-federated-credentials' = @((& $script:Credential 'ok' $script:GitHub 'repo:contoso@1234/deploy@5678:environment:production')); '10-app-federated-credentials-summary' = @{ Applications = 1; ApplicationsWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 } }
        $files.Remove($File)
        $r = (& $script:JudgeFiles 'identity' $files)['ID-088']
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match ([regex]::Escape("$File.json"))
    }

    It 'keeps the fail of an app registration read beside a missing summary, and says what was not read' {
        $r = & $script:JudgeCredentials @((& $script:Credential 'weak' $script:GitHub 'repo:contoso/deploy:ref:refs/heads/main')) $null
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected | ForEach-Object { $_.name }) | Should -Be @('Deploy pipeline: weak')
        "$($r.judgedOnPart)" | Should -Match '10-app-federated-credentials-summary\.json was not collected'
    }

    It 'keeps the fail of a managed identity when the app registrations were not read (<What>), and says what was not read' -ForEach @(
        @{ What = 'no app registration file'; Rows = $null; Summary = $null; Match = '10-app-federated-credentials\.json was not collected' }
        @{ What = 'no app registration summary'; Rows = @(); Summary = $null; Match = '10-app-federated-credentials-summary\.json was not collected' }
    ) {
        $identities = @((& $script:IdentityCredential 'gh-main' $script:GitHub 'repo:owner/repo:ref:refs/heads/main'))
        $files = @{ 'az-25-managed-identity-federated-credentials' = $identities; 'az-25-managed-identity-federated-credentials-summary' = @{ Identities = 1; IdentitiesWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 } }
        if ($null -ne $Rows) { $files['10-app-federated-credentials'] = @($Rows) }
        $r = (& $script:JudgeFiles 'identity' $files)['ID-088']
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected | ForEach-Object { $_.name }) | Should -Be @('managed identity id-deploy: gh-main')
        "$($r.judgedOnPart)" | Should -Match $Match
    }

    It 'has no answer for clean managed identities when the app registrations were not read: <What>' -ForEach @(
        @{ What = 'no app registration file'; Rows = $null; Summary = $null; Match = '10-app-federated-credentials\.json was not collected' }
        @{ What = 'no app registration summary'; Rows = @(); Summary = $null; Match = '10-app-federated-credentials-summary\.json was not collected' }
    ) {
        $identities = @((& $script:IdentityCredential 'ok' $script:GitHub 'repo:owner@1/repo@2:ref:refs/heads/main'))
        $files = @{ 'az-25-managed-identity-federated-credentials' = $identities; 'az-25-managed-identity-federated-credentials-summary' = @{ Identities = 1; IdentitiesWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 } }
        if ($null -ne $Rows) { $files['10-app-federated-credentials'] = @($Rows) }
        $r = (& $script:JudgeFiles 'identity' $files)['ID-088']
        $r.status | Should -Be 'notEvaluated' -Because 'an app registration that was not read could trust a path that can be renamed'
        $r.reason | Should -Match $Match
        $r.reason | Should -Match 'Collect Entra again'
    }

    It 'has no answer for clean managed identities when the app registration file was read in part' {
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        & $script:Write $dir '10-app-federated-credentials' @((& $script:Credential 'ok' $script:GitHub 'repo:contoso@1234/deploy@5678:environment:production'))
        & $script:Write $dir '10-app-federated-credentials-summary' @{ Applications = 1; ApplicationsWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
        & $script:Write $dir 'az-25-managed-identity-federated-credentials' @((& $script:IdentityCredential 'ok' $script:GitHub 'repo:owner@1/repo@2:ref:refs/heads/main'))
        & $script:Write $dir 'az-25-managed-identity-federated-credentials-summary' @{ Identities = 1; IdentitiesWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
        # The journal says the step wrote the file and then failed.
        $logs = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { (Get-PostureRunLayout -Folder $D).logs }
        New-Item -ItemType Directory -Path $logs -Force | Out-Null
        @(
            @{ kind = 'step'; state = 'started'; collector = 'Entra'; step = 'Federated identity credentials' }
            @{ kind = 'file'; name = '10-app-federated-credentials'; rows = 1; bytes = 100; collector = 'Entra'; step = 'Federated identity credentials' }
            @{ kind = 'step'; state = 'failed'; collector = 'Entra'; step = 'Federated identity credentials'; cause = 'throttled'; message = 'The run stopped.' }
        ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath (Join-Path $logs 'journal.jsonl')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false; foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed')
        $r = @((Invoke-PostureChecks -Evidence $dir -Domain identity -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results | Where-Object { $_.id -eq 'ID-088' })[0]
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match '10-app-federated-credentials\.json was read in part'
    }

    # A weak credential in the rows that were written is a finding whatever the rest holds (evidencePartial
    # findingsStand). Before 2026-12-09 it stood only beside a managed identity file read whole: with no other file, or
    # the other read in part too, the engine's any-of rule took the answer away.
    It 'keeps the fail of an app registration in a file read in part when the managed identity file is <What>' -ForEach @(
        @{ What = 'not there'; Identity = 'absent' }
        @{ What = 'read in part too'; Identity = 'partial' }
    ) {
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        & $script:Write $dir '10-app-federated-credentials' @((& $script:Credential 'weak' $script:GitHub 'repo:contoso/deploy:ref:refs/heads/main'))
        & $script:Write $dir '10-app-federated-credentials-summary' @{ Applications = 1; ApplicationsWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
        $journal = @(
            @{ kind = 'step'; state = 'started'; collector = 'Entra'; step = 'Federated identity credentials' }
            @{ kind = 'file'; name = '10-app-federated-credentials'; rows = 1; bytes = 100; collector = 'Entra'; step = 'Federated identity credentials' }
            @{ kind = 'step'; state = 'failed'; collector = 'Entra'; step = 'Federated identity credentials'; cause = 'throttled'; message = 'The run stopped.' }
        )
        if ($Identity -eq 'partial') {
            & $script:Write $dir 'az-25-managed-identity-federated-credentials' @((& $script:IdentityCredential 'ok' $script:GitHub 'repo:owner@1/repo@2:ref:refs/heads/main'))
            & $script:Write $dir 'az-25-managed-identity-federated-credentials-summary' @{ Identities = 1; IdentitiesWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
            $journal += @(
                @{ kind = 'step'; state = 'started'; collector = 'Azure'; step = 'Managed identity federated credentials' }
                @{ kind = 'file'; name = 'az-25-managed-identity-federated-credentials'; rows = 1; bytes = 100; collector = 'Azure'; step = 'Managed identity federated credentials' }
                @{ kind = 'step'; state = 'failed'; collector = 'Azure'; step = 'Managed identity federated credentials'; cause = 'throttled'; message = 'The run stopped.' }
            )
        }
        $logs = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { (Get-PostureRunLayout -Folder $D).logs }
        New-Item -ItemType Directory -Path $logs -Force | Out-Null
        $journal | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath (Join-Path $logs 'journal.jsonl')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false; foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed') -Extra @{ azure = 'workloads' }
        $r = @((Invoke-PostureChecks -Evidence $dir -Domain identity -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results | Where-Object { $_.id -eq 'ID-088' })[0]
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected | ForEach-Object { $_.name }) | Should -Be @('Deploy pipeline: weak')
        "$($r.judgedOnPart)" | Should -Match '10-app-federated-credentials\.json was read in part'
    }

    It 'has no answer for clean app registrations in a file read in part with no managed identity file' {
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        & $script:Write $dir '10-app-federated-credentials' @((& $script:Credential 'ok' $script:GitHub 'repo:contoso@1234/deploy@5678:environment:production'))
        & $script:Write $dir '10-app-federated-credentials-summary' @{ Applications = 1; ApplicationsWithCredentials = 1; Credentials = 1; CredentialsNotRead = 0 }
        $logs = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { (Get-PostureRunLayout -Folder $D).logs }
        New-Item -ItemType Directory -Path $logs -Force | Out-Null
        @(
            @{ kind = 'step'; state = 'started'; collector = 'Entra'; step = 'Federated identity credentials' }
            @{ kind = 'file'; name = '10-app-federated-credentials'; rows = 1; bytes = 100; collector = 'Entra'; step = 'Federated identity credentials' }
            @{ kind = 'step'; state = 'failed'; collector = 'Entra'; step = 'Federated identity credentials'; cause = 'throttled'; message = 'The run stopped.' }
        ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath (Join-Path $logs 'journal.jsonl')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false; foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed') -Extra @{ azure = 'workloads' }
        $r = @((Invoke-PostureChecks -Evidence $dir -Domain identity -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results | Where-Object { $_.id -eq 'ID-088' })[0]
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'read in part'
    }
}

Describe 'Dynamic groups whose rule processing failed (GV-023, MT.1265)' {
    BeforeAll {
        # A group row as the collector writes it; a property given as $null is left out.
        $script:Dynamic = {
            param([string] $Name, $State, $Status, $ErrorText = $null)
            $row = [ordered]@{ Id = "id-$Name"; DisplayName = $Name }
            if ($null -ne $State) { $row.ProcessingState = $State }
            if ($null -ne $Status) { $row.Status = $Status }
            if ($null -ne $ErrorText) { $row.ErrorMessage = $ErrorText }
            $row
        }
        $script:JudgeGroups = {
            param([object[]] $Rows, [switch] $NoFile)
            $files = @{ '06-users-summary' = @{ Members = 10; Guests = 0 } }
            if (-not $NoFile) { $files['07-groups-dynamic-status'] = @($Rows) }
            (& $script:JudgeFiles 'governance' $files)['GV-023']
        }
    }

    It 'passes groups that <What>' -ForEach @(
        @{ What = 'succeeded'; Rows = @(@{ Id = '1'; DisplayName = 'All Staff'; ProcessingState = 'On'; Status = 'Succeeded' }) }
        @{ What = 'are running or not started'; Rows = @(@{ Id = '1'; DisplayName = 'A'; ProcessingState = 'On'; Status = 'Running' }, @{ Id = '2'; DisplayName = 'B'; ProcessingState = 'On'; Status = 'NotStarted' }) }
        @{ What = 'succeeded, beside one that is paused and has no status'; Rows = @(@{ Id = '1'; DisplayName = 'A'; ProcessingState = 'On'; Status = 'Succeeded' }, @{ Id = '2'; DisplayName = 'B'; ProcessingState = 'Paused' }) }
    ) {
        $r = & $script:JudgeGroups $Rows
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It 'fails a group whose processing failed, naming it and Microsoft''s error' {
        $r = & $script:JudgeGroups @((& $script:Dynamic 'Sales devices' 'On' 'Failed' 'The rule uses an attribute that is not supported.'), (& $script:Dynamic 'All Staff' 'On' 'Succeeded'))
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected).Count | Should -Be 1
        $r.affected[0].name | Should -Be 'Sales devices'
        $r.affected[0].detail | Should -Match 'not supported'
    }

    It 'reads the status whatever its case' {
        (& $script:JudgeGroups @((& $script:Dynamic 'Sales devices' 'On' 'failed'))).status | Should -Be 'fail'
    }

    It 'is not applicable with <What>' -ForEach @(
        @{ What = 'no dynamic group'; Rows = @() }
        @{ What = 'every dynamic group paused'; Rows = @(@{ Id = '1'; DisplayName = 'A'; ProcessingState = 'Paused' }) }
    ) {
        $r = & $script:JudgeGroups $Rows
        $r.status | Should -Be 'notApplicable' -Because $r.reason
    }

    It 'has no answer when <What>' -ForEach @(
        @{ What = 'a group with processing on came back without a status'; Rows = @(@{ Id = '1'; DisplayName = 'A'; ProcessingState = 'On' }) }
        @{ What = 'a group does not say whether processing is on'; Rows = @(@{ Id = '1'; DisplayName = 'A'; Status = 'Succeeded' }) }
    ) {
        $r = & $script:JudgeGroups $Rows
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match '07-groups-dynamic-status'
    }

    It 'keeps a fail where another group has no status, and says so' {
        $r = & $script:JudgeGroups @((& $script:Dynamic 'Sales devices' 'On' 'Failed'), (& $script:Dynamic 'Unsaid' 'On' $null))
        $r.status | Should -Be 'fail' -Because $r.reason
        "$($r.judgedOnPart)" | Should -Match 'Judged on'
    }

    It 'has no answer without the file' {
        $r = & $script:JudgeGroups @() -NoFile
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match '07-groups-dynamic-status'
    }
}

Describe 'The passcode and minimum OS version of the iOS compliance policies (DEV-049 near MT.1229, DEV-050 MT.1230)' {
    BeforeAll {
        # Microsoft's enhanced security level (level 2) for iOS compliance: a passcode, simple ones blocked, six characters, and the screen locked and
        # the passcode asked within five minutes. Each setting is a row of the settings file, as the collector writes it.
        $script:Strong = [ordered]@{ passcodeRequired = $true; passcodeBlockSimple = $true; passcodeMinimumLength = 6; passcodeMinutesOfInactivityBeforeLock = 5; passcodeMinutesOfInactivityBeforeScreenTimeout = 5; osMinimumVersion = '18.0'; securityBlockJailbrokenDevices = $true }
        # A policy: its row in the policy list and its rows in the settings file. -Change replaces settings ($null keeps
        # the row with no value, as Graph's null); -Drop leaves rows out, as a run before 0.4.3 left out a null passcode.
        $script:IosPolicy = {
            param([string] $Id, [hashtable] $Change = @{}, [string[]] $Drop = @(), $Assignments = 1, $Targets = @('group'), [string] $Type = 'iosCompliancePolicy')
            $policy = [ordered]@{ Id = $Id; DisplayName = "Policy $Id"; Type = $Type }
            if ($null -ne $Assignments) { $policy.Assignments = $Assignments }
            if ($null -ne $Targets) { $policy.Targets = @($Targets) }
            $values = [ordered]@{}; foreach ($k in $script:Strong.Keys) { $values[$k] = $script:Strong[$k] }
            foreach ($k in $Change.Keys) { $values[$k] = $Change[$k] }
            $settings = @(foreach ($k in $values.Keys) { if ($k -notin $Drop) { [ordered]@{ PolicyId = $Id; PolicyName = "Policy $Id"; Type = $Type; Setting = $k; Value = $values[$k] } } })
            @{ policy = $policy; settings = $settings }
        }
        $script:JudgeIos = {
            param([object[]] $Policies, [string[]] $Platforms = @('iOS'), [string[]] $Without = @())
            $files = @{ '09-intune-compliance-policies' = @($Policies | ForEach-Object { $_.policy }); '09-intune-compliance-policy-settings' = @($Policies | ForEach-Object { $_.settings }) }
            foreach ($f in $Without) { $files.Remove($f) }
            & $script:JudgeFiles 'devices' $files @{ platforms = $Platforms }
        }
    }

    It 'passes <What>' -ForEach @(
        @{ What = 'one assigned policy at Microsoft''s enhanced security level'; Policies = { , @(& $script:IosPolicy 'p1') } }
        @{ What = 'a policy that asks for the passcode at once and locks the screen at once'; Policies = { , @(& $script:IosPolicy 'p1' @{ passcodeMinutesOfInactivityBeforeLock = 0; passcodeMinutesOfInactivityBeforeScreenTimeout = 0 }) } }
        @{ What = 'a strong policy for all users beside a weak one for a group'; Policies = { @((& $script:IosPolicy 'p1' @{} @() 1 @('allUsers')), (& $script:IosPolicy 'p2' @{ passcodeMinimumLength = 4; osMinimumVersion = $null })) } }
        @{ What = 'a strong policy for all devices beside a weak one for a group'; Policies = { @((& $script:IosPolicy 'p1' @{} @() 1 @('allDevices')), (& $script:IosPolicy 'p2' @{ passcodeRequired = $false; osMinimumVersion = $null })) } }
        @{ What = 'two strong policies, each for a group'; Policies = { @((& $script:IosPolicy 'p1'), (& $script:IosPolicy 'p2')) } }
        @{ What = 'a strong policy beside an unassigned weak one'; Policies = { @((& $script:IosPolicy 'p1'), (& $script:IosPolicy 'p2' @{ passcodeRequired = $false; osMinimumVersion = $null } @() 0 @())) } }
    ) {
        $by = & $script:JudgeIos (& $Policies)
        $by['DEV-049'].status | Should -Be 'pass' -Because $by['DEV-049'].reason
        $by['DEV-050'].status | Should -Be 'pass' -Because $by['DEV-050'].reason
    }

    It 'fails a passcode where <What>' -ForEach @(
        @{ What = 'no passcode is required'; Change = @{ passcodeRequired = $false }; Detail = 'passcode not required' }
        @{ What = 'simple passcodes are allowed'; Change = @{ passcodeBlockSimple = $false }; Detail = 'simple passcodes allowed' }
        @{ What = 'the length is four'; Change = @{ passcodeMinimumLength = 4 }; Detail = 'minimum length 4' }
        @{ What = 'the length is not configured'; Change = @{ passcodeMinimumLength = $null }; Detail = 'minimum length not configured' }
        @{ What = 'the passcode is asked fifteen minutes after the screen locks'; Change = @{ passcodeMinutesOfInactivityBeforeLock = 15 }; Detail = 'passcode asked 15 minutes after the screen locks' }
        @{ What = 'the delay before the passcode is asked is not configured'; Change = @{ passcodeMinutesOfInactivityBeforeLock = $null }; Detail = 'delay before the passcode is asked not configured' }
        @{ What = 'the screen locks after ten minutes'; Change = @{ passcodeMinutesOfInactivityBeforeScreenTimeout = 10 }; Detail = 'screen locks after 10 minutes' }
        @{ What = 'the screen lock is not configured'; Change = @{ passcodeMinutesOfInactivityBeforeScreenTimeout = $null }; Detail = 'screen lock not configured' }
    ) {
        $by = & $script:JudgeIos @(, (& $script:IosPolicy 'p1' $Change))
        $r = $by['DEV-049']
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected).Count | Should -Be 1
        $r.affected[0].name | Should -Be 'Policy p1'
        $r.affected[0].detail | Should -Match ([regex]::Escape($Detail))
        $by['DEV-050'].status | Should -Be 'pass' -Because 'the version is set'
    }

    It 'fails a minimum version that is <What>' -ForEach @(@{ What = 'not configured'; Value = $null }, @{ What = 'empty'; Value = '' }) {
        $by = & $script:JudgeIos @(, (& $script:IosPolicy 'p1' @{ osMinimumVersion = $Value }))
        $by['DEV-050'].status | Should -Be 'fail' -Because $by['DEV-050'].reason
        $by['DEV-050'].affected[0].name | Should -Be 'Policy p1'
        $by['DEV-049'].status | Should -Be 'pass'
    }

    It 'fails both where <What>' -ForEach @(
        @{ What = 'a strong policy reaches a group and a weak one another'; Policies = { @((& $script:IosPolicy 'p1'), (& $script:IosPolicy 'p2' @{ passcodeMinimumLength = 4; osMinimumVersion = $null })) } }
        @{ What = 'the strong policy for all users leaves a group out'; Policies = { @((& $script:IosPolicy 'p1' @{} @() 1 @('allUsers', 'groupExcluded')), (& $script:IosPolicy 'p2' @{ passcodeMinimumLength = 4; osMinimumVersion = $null })) } }
        @{ What = 'the strong policy for all users is narrowed by a filter'; Policies = { @((& $script:IosPolicy 'p1' @{} @() 1 @('allUsers+filter')), (& $script:IosPolicy 'p2' @{ passcodeMinimumLength = 4; osMinimumVersion = $null })) } }
        @{ What = 'the only strong policy is assigned to nobody'; Policies = { , @(& $script:IosPolicy 'p1' @{} @() 0 @()) } }
        @{ What = 'there is no iOS policy'; Policies = { , @(& $script:IosPolicy 'w1' @{} @() 1 @('group') 'windows10CompliancePolicy') } }
    ) {
        $by = & $script:JudgeIos (& $Policies)
        foreach ($id in 'DEV-049', 'DEV-050') { $by[$id].status | Should -Be 'fail' -Because "$id $($by[$id].reason)" }
    }

    It 'has no answer when <What>' -ForEach @(
        @{ What = 'a setting was not saved, as before 0.4.3 a passcode setting with no value was not'; Policies = { , @(& $script:IosPolicy 'p1' @{} @('passcodeMinimumLength', 'osMinimumVersion')) }; Match = 'Collect Intune again' }
        @{ What = 'a policy does not say how often it is assigned'; Policies = { @((& $script:IosPolicy 'p1'), (& $script:IosPolicy 'p2' @{ passcodeMinimumLength = 4; osMinimumVersion = $null } @() $null)) }; Match = 'assigned' }
        @{ What = 'a policy does not say its kind'; Policies = { @((& $script:IosPolicy 'p1' @{} @() 1 @('group') ''), (& $script:IosPolicy 'w1' @{} @() 1 @('group') 'windows10CompliancePolicy')) }; Match = 'kind' }
    ) {
        $by = & $script:JudgeIos (& $Policies)
        foreach ($id in 'DEV-049', 'DEV-050') {
            $by[$id].status | Should -Be 'notEvaluated' -Because "$id $($by[$id].reason)"
            $by[$id].reason | Should -Match $Match
        }
    }

    It 'has no answer, and says why, when a strong policy does not say whom it reaches beside a weak one' {
        $by = & $script:JudgeIos @((& $script:IosPolicy 'p1' @{} @() 1 $null), (& $script:IosPolicy 'p2' @{ passcodeMinimumLength = 4; osMinimumVersion = $null }))
        foreach ($id in 'DEV-049', 'DEV-050') {
            $by[$id].status | Should -Be 'notEvaluated' -Because "$id $($by[$id].reason)"
            $by[$id].reason | Should -Match 'does not say whom it reaches'
            $by[$id].reason | Should -Not -Match 'setting this check reads missing'
        }
    }

    It 'has no answer when a setting row does not say its value' {
        $p = & $script:IosPolicy 'p1'
        foreach ($s in $p.settings) { $s.Remove('Value') }
        $by = & $script:JudgeIos @(, $p)
        foreach ($id in 'DEV-049', 'DEV-050') { $by[$id].status | Should -Be 'notEvaluated' -Because $id }
    }

    It 'keeps the fail of a weak policy beside one that cannot be judged' {
        $by = & $script:JudgeIos @((& $script:IosPolicy 'p1' @{} @('passcodeMinimumLength', 'osMinimumVersion')), (& $script:IosPolicy 'p2' @{ passcodeRequired = $false; osMinimumVersion = $null }))
        foreach ($id in 'DEV-049', 'DEV-050') { $by[$id].status | Should -Be 'fail' -Because "$id $($by[$id].reason)" }
    }

    It 'has no answer without <File>' -ForEach @(@{ File = '09-intune-compliance-policies' }, @{ File = '09-intune-compliance-policy-settings' }) {
        $by = & $script:JudgeIos @(, (& $script:IosPolicy 'p1')) -Without @($File)
        foreach ($id in 'DEV-049', 'DEV-050') {
            $by[$id].status | Should -Be 'notEvaluated'
            $by[$id].reason | Should -Match ([regex]::Escape($File))
        }
    }

    It 'is not applicable where the profile does not name iOS' {
        $by = & $script:JudgeIos @(, (& $script:IosPolicy 'p1' @{ passcodeRequired = $false })) @('windows')
        foreach ($id in 'DEV-049', 'DEV-050') { $by[$id].status | Should -Be 'notApplicable' -Because $id }
    }
}

Describe 'The reads the four checks rest on' {
    BeforeAll {
        Mock -ModuleName TenantKeep.Posture Get-MgContext {
            [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Application.Read.All', 'User.Read.All', 'AuditLog.Read.All', 'SharePointTenantSettings.Read.All', 'UserAuthenticationMethod.Read.All', 'RoleManagement.Read.Directory', 'IdentityRiskEvent.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementApps.Read.All') }
        }
        Mock -ModuleName TenantKeep.Posture Start-Transcript { }
        Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
        Mock -ModuleName TenantKeep.Posture Test-PostureAzureSession { $false }
        . (Join-Path $PSScriptRoot 'Fixtures' 'GraphFixture.ps1')
        # The made-up tenant's groups with four dynamic ones: one failed, one succeeded, one paused and one deleted since
        # the list was read. Any other request goes to the shared tenant, a request in a $batch included.
        $script:SharedRoute = $script:GraphRoute
        $script:GraphRoute = {
            param([string] $Uri, $Body)
            $path = [uri]::UnescapeDataString(([uri]$Uri).PathAndQuery) -replace '^/(v1\.0|beta)/', ''
            if ($env:TKP_TEST_DYNAMIC -eq 'many') {
                switch -Regex ($path) {
                    '^groups\?\$select=id,displayName,groupTypes,' {
                        return @{ value = @(
                                @{ id = 'grp1'; displayName = 'All Staff'; groupTypes = @('Unified'); mailEnabled = $true; securityEnabled = $false }
                                @{ id = 'd-fail'; displayName = 'Sales devices'; groupTypes = @('DynamicMembership'); mailEnabled = $false; securityEnabled = $true; membershipRule = 'device.deviceOwnership -eq "Company"'; membershipRuleProcessingState = 'On' }
                                @{ id = 'd-ok'; displayName = 'Engineers'; groupTypes = @('DynamicMembership'); mailEnabled = $false; securityEnabled = $true; membershipRule = 'user.department -eq "Engineering"'; membershipRuleProcessingState = 'On' }
                                @{ id = 'd-paused'; displayName = 'Contractors'; groupTypes = @('DynamicMembership'); mailEnabled = $false; securityEnabled = $true; membershipRule = 'user.userType -eq "Guest"'; membershipRuleProcessingState = 'Paused' }
                                @{ id = 'd-gone'; displayName = 'Old rule'; groupTypes = @('DynamicMembership', 'Unified'); mailEnabled = $true; securityEnabled = $false; membershipRule = 'user.city -eq "Paris"'; membershipRuleProcessingState = 'On' }
                            )
                        }
                    }
                    '^groups/d-fail\?\$select=id,displayName,membershipRuleProcessingState,membershipRuleProcessingStatus$' { return @{ id = 'd-fail'; displayName = 'Sales devices'; membershipRuleProcessingState = 'On'; membershipRuleProcessingStatus = @{ status = 'Failed'; errorMessage = 'The rule uses an attribute that is not supported.'; lastMembershipUpdated = '2026-10-01T06:00:00Z' } } }
                    '^groups/d-paused\?\$select=id,displayName,membershipRuleProcessingState,membershipRuleProcessingStatus$' { return @{ id = 'd-paused'; displayName = 'Contractors'; membershipRuleProcessingState = 'Paused'; membershipRuleProcessingStatus = $null } }
                    '^groups/d-gone\?' { throw 'TKP_TEST_STATUS=404 Request_ResourceNotFound' }
                }
            }
            & $script:SharedRoute $Uri $Body
        }
        $script:GraphAsked = [System.Collections.Generic.List[string]]::new()
        Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest { $script:GraphAsked.Add([string]$Uri); & $script:GraphRoute $Uri $PesterBoundParameters['Body'] }
        $script:Collect = {
            param([string] $Name, [string[]] $Collector = @('Entra'))
            $f = Join-Path $script:Root $Name; New-Item -ItemType Directory -Path $f | Out-Null
            Invoke-PostureCollection -OutputFolder $f -Collector $Collector -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue
        }
        $script:RowsOf = { param($Run, [string] $Name) $p = Join-Path $Run.Folder "$Name.json"; if (Test-Path -LiteralPath $p) { @(Get-Content -Raw -LiteralPath $p | ConvertFrom-Json -AsHashtable | ForEach-Object { $_ }) } else { $null } }
        $script:Run = & $script:Collect 'collected' @('Entra', 'Intune')
    }

    AfterAll { Remove-Item Env:TKP_TEST_DYNAMIC, Env:TKP_TEST_FIC, Env:TKP_TEST_GROUPREAD -ErrorAction SilentlyContinue }

    It 'reads every registration''s federated identity credentials on beta and writes one row for each' {
        @($script:GraphAsked | Where-Object { $_ -match '/beta/applications\?\$select=id,appId,displayName&\$expand=federatedIdentityCredentials' }).Count | Should -BeGreaterOrEqual 1
        $rows = & $script:RowsOf $script:Run '10-app-federated-credentials'
        @($rows | ForEach-Object { "$($_['DisplayName'])|$($_['CredentialName'])|$($_['Issuer'])|$($_['Subject'])" }) | Should -Be @(
            'Old App|deploy-main|https://token.actions.githubusercontent.com|repo:contoso/deploy:ref:refs/heads/main'
            'Old App|aks-workload|https://westus.oic.prod-aks.azure.com/tenant-guid/cluster-1/|system:serviceaccount:apps:worker'
            'Locked App|release|https://token.actions.githubusercontent.com|repo:contoso@1234/release@5678:environment:production'
        )
        foreach ($row in $rows) { $row.Contains('Expression') | Should -BeFalse -Because 'a credential matched on its subject has no expression, and the row leaves out what Graph sent empty' }
        $summary = Get-Content -Raw -LiteralPath (Join-Path $script:Run.Folder '10-app-federated-credentials-summary.json') | ConvertFrom-Json -AsHashtable
        $summary['Applications'] | Should -Be 4
        $summary['ApplicationsWithCredentials'] | Should -Be 2
        $summary['Credentials'] | Should -Be 3
        $summary['CredentialsNotRead'] | Should -Be 1 -Because 'Graph sent one registration without the list'
        Join-Path $script:Run.Folder '10-app-federated-credentials.csv' | Should -Exist
    }

    It 'judges what it read: one GitHub credential names a repository by its path' {
        $run = Invoke-PostureChecks -Evidence $script:Run.Folder -Domain identity -OutputPath (Join-Path $script:Run.Folder 'out-id') -PassThru
        $r = @($run.results | Where-Object { $_.id -eq 'ID-088' })[0]
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected | ForEach-Object { $_.name }) | Should -Be @('Old App: deploy-main')
        "$($r.judgedOnPart)" | Should -Match 'not read' -Because 'one registration came without its credentials'
    }

    It 'writes no credential file when the read is refused, and the check has no answer' {
        $env:TKP_TEST_FIC = 'refused'
        try { $r = & $script:Collect 'fic-refused' }
        finally { Remove-Item Env:TKP_TEST_FIC -ErrorAction SilentlyContinue }
        @($r.Errors | Where-Object { $_ -like 'Federated identity credentials ::*Insufficient privileges*' }).Count | Should -Be 1
        Join-Path $r.Folder '10-app-federated-credentials.json' | Should -Not -Exist
        $run = Invoke-PostureChecks -Evidence $r.Folder -Domain identity -OutputPath (Join-Path $r.Folder 'out') -PassThru
        @($run.results | Where-Object { $_.id -eq 'ID-088' })[0].status | Should -Be 'notEvaluated'
    }

    It 'reads the processing status of each dynamic group by itself, on beta, and skips one deleted since' {
        $env:TKP_TEST_DYNAMIC = 'many'
        try { $r = & $script:Collect 'dynamic' }
        finally { Remove-Item Env:TKP_TEST_DYNAMIC -ErrorAction SilentlyContinue }
        @($r.Errors | Where-Object { $_ -like 'Dynamic group processing ::*' }) | Should -BeNullOrEmpty
        $rows = & $script:RowsOf $r '07-groups-dynamic-status'
        @($rows | ForEach-Object { "$($_['Id'])|$($_['ProcessingState'])|$($_['Status'])" }) | Should -Be @('d-fail|On|Failed', 'd-ok|On|Succeeded', 'd-paused|Paused|')
        @($rows | Where-Object { $_['Id'] -eq 'd-fail' })[0]['ErrorMessage'] | Should -Be 'The rule uses an attribute that is not supported.'
        @($rows | Where-Object { $_['Id'] -eq 'd-paused' })[0].Contains('Status') | Should -BeFalse -Because 'a paused group has no status, and the row leaves out what Graph did not send'
        Join-Path $r.Folder '07-groups-dynamic-status.csv' | Should -Exist
        $run = Invoke-PostureChecks -Evidence $r.Folder -Domain governance -OutputPath (Join-Path $r.Folder 'out') -PassThru
        $g = @($run.results | Where-Object { $_.id -eq 'GV-023' })[0]
        $g.status | Should -Be 'fail' -Because $g.reason
        @($g.affected | ForEach-Object { $_.name }) | Should -Be @('Sales devices')
    }

    It 'fails the step and invents no status when the reads are refused' {
        $env:TKP_TEST_GROUPREAD = 'refused'
        try { $r = & $script:Collect 'dynamic-refused' }
        finally { Remove-Item Env:TKP_TEST_GROUPREAD -ErrorAction SilentlyContinue }
        @($r.Errors | Where-Object { $_ -like 'Dynamic group processing ::*Insufficient privileges*' }).Count | Should -Be 1
        foreach ($row in @(& $script:RowsOf $r '07-groups-dynamic-status')) { $row.Contains('Status') | Should -BeFalse; $row.Contains('ProcessingState') | Should -BeFalse }
        $run = Invoke-PostureChecks -Evidence $r.Folder -Domain governance -OutputPath (Join-Path $r.Folder 'out') -PassThru
        @($run.results | Where-Object { $_.id -eq 'GV-023' })[0].status | Should -Be 'notEvaluated'
    }

    It 'keeps in the compliance settings a passcode setting Graph sent with no value, and still no secret' {
        $rows = @(& $script:RowsOf $script:Run '09-intune-compliance-policy-settings')
        $length = @($rows | Where-Object { $_['PolicyId'] -eq 'cp2' -and $_['Setting'] -eq 'passcodeMinimumLength' })
        $length.Count | Should -Be 1 -Because 'a setting with no value is Microsoft''s Not configured, which DEV-049 fails, not a setting it cannot see'
        $length[0].Contains('Value') | Should -BeTrue
        $length[0]['Value'] | Should -BeNullOrEmpty
        @($rows | Where-Object { $_['PolicyId'] -eq 'cp2' -and $_['Setting'] -eq 'osMinimumVersion' })[0]['Value'] | Should -Be '18.0'
        $profileSettings = Get-Content -Raw -LiteralPath (Join-Path $script:Run.Folder '09-intune-config-profile-settings.json')
        $profileSettings | Should -Not -Match 'FIXTURE-PSK-123' -Because 'a secret with a value is still left out'
    }
}
