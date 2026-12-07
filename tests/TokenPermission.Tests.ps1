# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The rule every sign-in holds its tokens to: a sign-in basic, a permission the governing manifest names for the
# token's API, or a permission that is read-only by its name. Anything else could write and is refused.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    Set-StrictMode -Version Latest
    function script:New-FakeJwt([hashtable] $Claims) {
        $b64 = { param($o) [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(($o | ConvertTo-Json -Compress))).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
        return "$(& $b64 @{ alg = 'none' }).$(& $b64 $Claims).sig"
    }
}

AfterAll { Remove-Module TenantKeep.Posture -Force -ErrorAction SilentlyContinue }

Describe 'Read-only by name' {
    It 'passes <Scope>' -ForEach @(
        @{ Scope = 'User.Read' }, @{ Scope = 'Directory.Read.All' }, @{ Scope = 'BitlockerKey.ReadBasic.All' }, @{ Scope = 'RoleManagement.Read.Directory' }
        @{ Scope = 'DeviceManagementConfiguration.Read.All' }, @{ Scope = 'PrivilegedEligibilitySchedule.Read.AzureADGroup' }, @{ Scope = 'BackupRestore-Configuration.Read.All' }
        @{ Scope = 'Tenant.Read.All' }, @{ Scope = 'Read' }, @{ Scope = 'ManagedTenants.Read.All' }, @{ Scope = 'DeviceManagementRBAC.Read.All' }
        @{ Scope = 'WindowsUpdates.Read.All' }, @{ Scope = 'Domain-InternalFederation.Read.All' }, @{ Scope = 'DeletedItems.Read.All' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Scope = $Scope } { param($Scope) Test-PostureReadOnlyScope -Scope $Scope | Should -BeTrue }
    }

    It 'refuses <Scope>' -ForEach @(
        @{ Scope = 'Directory.ReadWrite.All' }, @{ Scope = 'Mail.Send' }, @{ Scope = 'user_impersonation' }, @{ Scope = 'User' }, @{ Scope = 'Exchange.Manage' }
        @{ Scope = 'AllSites.FullControl' }, @{ Scope = 'AllSites.Manage' }, @{ Scope = 'Policy.ReadWrite.ConditionalAccess' }, @{ Scope = 'Sites.Selected' }
        @{ Scope = 'Group.Create' }, @{ Scope = 'User.Read.Update' }, @{ Scope = 'Application.Read.Delete' }, @{ Scope = 'Mail.Read.Send' }, @{ Scope = '' }
        # A write word in the first segment too: the API name is no place to hide one.
        @{ Scope = 'ReadWrite.Read' }, @{ Scope = 'readwrite.Read' }, @{ Scope = 'MailSend.Read' }, @{ Scope = 'Manage.Read.All' }, @{ Scope = 'SitesFullControl.Read' }
        @{ Scope = 'UserUpdate.Read.All' }, @{ Scope = 'GroupDelete.ReadBasic.All' }, @{ Scope = 'mailsend.Read' }, @{ Scope = 'MAILSEND.Read' }, @{ Scope = 'SendMail.Read' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Scope = $Scope } { param($Scope) Test-PostureReadOnlyScope -Scope $Scope | Should -BeFalse }
    }
}

Describe 'The shipped manifests and the sign-in rule' {
    It 'lets every scope of <File> through on its own sign-in, for the API it names it for' -ForEach @(
        @{ File = 'app.json'; App = 'main' }, @{ File = 'app-services.json'; App = 'services' }, @{ File = 'app-sharepoint.json'; App = 'sharepoint' }
    ) {
        $manifest = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' $File) | ConvertFrom-Json -AsHashtable
        InModuleScope TenantKeep.Posture -Parameters @{ Manifest = $manifest; App = $App } {
            param($Manifest, $App)
            foreach ($resource in @($Manifest['resources'])) {
                $audience = ([string]$resource['audience']).Replace('{tenant}', 'contoso')
                # By its audience address and by its app id: Microsoft writes either in aud.
                foreach ($aud in $audience, [string]$resource['appId']) {
                    @(Get-PostureWritePermission -App $App -Scope @($resource['scopes']) -Audience $aud) | Should -BeNullOrEmpty -Because "$($resource['label']) as $aud"
                }
            }
        }
    }

    It 'lets the services app''s user_impersonation and User through only because app-services.json names them for that API' {
        InModuleScope TenantKeep.Posture {
            # On the second sign-in, for the API that names it.
            Get-PostureWritePermission -App services -Scope 'user_impersonation' -Audience 'https://management.core.windows.net/' | Should -BeNullOrEmpty
            Get-PostureWritePermission -App services -Scope 'user_impersonation' -Audience '48ac35b8-9aa8-4d74-927d-1f4a14a0b239' | Should -BeNullOrEmpty
            Get-PostureWritePermission -App services -Scope 'User' -Audience 'https://service.powerapps.com/' | Should -BeNullOrEmpty
            # Not for another API of the same app: Graph on the second app holds only what signing in needs.
            Get-PostureWritePermission -App services -Scope 'user_impersonation', 'User' -Audience 'https://graph.microsoft.com' | Should -Be @('user_impersonation', 'User')
            Get-PostureWritePermission -App services -Scope 'User' -Audience 'https://management.core.windows.net/' | Should -Be @('User')
            # Never on the main sign-in, which app.json holds to read-only names on every API.
            Get-PostureWritePermission -App main -Scope 'user_impersonation' -Audience 'https://management.core.windows.net/' | Should -Be @('user_impersonation') -Because 'app.json names no Azure permission'
            Get-PostureWritePermission -App main -Scope 'user_impersonation' -Audience '797f4846-ba00-4fd7-ba43-dac1f8f63013' | Should -Be @('user_impersonation')
            Get-PostureWritePermission -App main -Scope 'User' -Audience 'https://service.powerapps.com/' | Should -Be @('User')
            Get-PostureWritePermission -App main -Scope 'AllSites.FullControl' -Audience 'https://contoso-admin.sharepoint.com' | Should -Be @('AllSites.FullControl') -Because 'SharePoint full control is the SharePoint app''s alone'
            Get-PostureWritePermission -App main -Scope 'Directory.Read.All', 'Directory.ReadWrite.All', 'Mail.Send', 'openid', 'email' -Audience 'https://graph.microsoft.com' | Should -Be @('Directory.ReadWrite.All', 'Mail.Send')
        }
    }

    It 'checks the scopes against the API the token was asked for only when the token names no audience' {
        InModuleScope TenantKeep.Posture {
            Get-PostureWritePermission -App services -Scope 'user_impersonation' -Resource azure | Should -BeNullOrEmpty
            Get-PostureWritePermission -App services -Scope 'user_impersonation' -Audience 'https://graph.microsoft.com' -Resource azure | Should -Be @('user_impersonation') -Because 'the audience the token names wins over what was asked for'
            Get-PostureWritePermission -App services -Scope 'user_impersonation' | Should -Be @('user_impersonation') -Because 'with neither, no API is assumed'
        }
    }
}

Describe 'Assert-PostureTokenPermission' {
    It 'refuses a token with a permission that can write, naming each and the app id, and says how to fix it' {
        $token = New-FakeJwt @{ aud = 'https://graph.microsoft.com'; scp = 'Directory.Read.All Directory.ReadWrite.All Mail.Send' }
        InModuleScope TenantKeep.Posture -Parameters @{ Token = $token } {
            param($Token)
            $thrown = $null
            try { $null = Assert-PostureTokenPermission -AccessToken $Token -App main -ClientId 'dddddddd-0000-0000-0000-000000000004' } catch { $thrown = $_.Exception.Message }
            $thrown | Should -Match 'app id dddddddd-0000-0000-0000-000000000004'
            $thrown | Should -Match 'can write: Directory\.ReadWrite\.All, Mail\.Send\.'
            $thrown | Should -Match 'remove them from the app registration, revoke the consent'
            $thrown | Should -Match '-AllowPermission Directory\.ReadWrite\.All, Mail\.Send'
            $thrown | Should -Not -Match 'Directory\.Read\.All' -Because 'a read is never named as a write'
        }
    }

    It 'lets through exactly the permissions named with -AllowPermission, and returns them' {
        $token = New-FakeJwt @{ aud = 'https://graph.microsoft.com'; scp = 'Directory.Read.All Mail.Send' }
        $both = New-FakeJwt @{ aud = 'https://graph.microsoft.com'; scp = 'Directory.Read.All Mail.Send Directory.ReadWrite.All' }
        $readOnly = New-FakeJwt @{ aud = 'https://graph.microsoft.com'; scp = 'Directory.Read.All' }
        InModuleScope TenantKeep.Posture -Parameters @{ Token = $token; Both = $both; ReadOnly = $readOnly } {
            param($Token, $Both, $ReadOnly)
            Assert-PostureTokenPermission -AccessToken $Token -App main -ClientId 'x' -AllowPermission 'Mail.Send' | Should -Be @('Mail.Send')
            Assert-PostureTokenPermission -AccessToken $Token -App main -ClientId 'x' -AllowPermission 'mail.send' | Should -Be @('Mail.Send') -Because 'Entra compares permission names without regard to case'
            { Assert-PostureTokenPermission -AccessToken $Both -App main -ClientId 'x' -AllowPermission 'Mail.Send' } | Should -Throw '*can write: Directory.ReadWrite.All.*'
            { Assert-PostureTokenPermission -AccessToken $Token -App main -ClientId 'x' -AllowPermission 'Mail.*' } | Should -Throw '*can write: Mail.Send.*' -Because 'a name is compared whole: no wildcard'
            { Assert-PostureTokenPermission -AccessToken $Token -App main -ClientId 'x' -AllowPermission 'Mail' } | Should -Throw '*can write: Mail.Send.*'
            Assert-PostureTokenPermission -AccessToken $ReadOnly -App main -ClientId 'x' -AllowPermission 'Mail.Send' | Should -BeNullOrEmpty -Because 'only what the token carried is returned'
        }
    }

    It 'refuses a token whose permissions cannot be read at all, rather than taking it as harmless' {
        InModuleScope TenantKeep.Posture -Parameters @{ NoScp = (New-FakeJwt @{ aud = 'https://graph.microsoft.com' }) } {
            param($NoScp)
            { Assert-PostureTokenPermission -AccessToken 'opaque-token' -App main -ClientId 'x' } | Should -Throw '*could not be read*cannot tell*'
            # A readable token with no scp is no delegated token: refused as a token for the app itself.
            { Assert-PostureTokenPermission -AccessToken $NoScp -App main -ClientId 'x' } | Should -Throw '*token for the app itself*names no delegated permission.*'
        }
    }

    It 'refuses a readable token that names no delegated permission, whatever the token endpoint listed beside it' {
        $noScp = New-FakeJwt @{ aud = 'https://graph.microsoft.com' }
        $appOnly = New-FakeJwt @{ aud = 'https://graph.microsoft.com'; roles = @('Directory.Read.All') }
        InModuleScope TenantKeep.Posture -Parameters @{ NoScp = $noScp; AppOnly = $appOnly } {
            param($NoScp, $AppOnly)
            # The list beside the token is read-only: it is not what the token carries, so it is not taken instead.
            { Assert-PostureTokenPermission -AccessToken $NoScp -App main -ClientId 'x' -ResponseScope 'https://graph.microsoft.com/Directory.Read.All' -Resource graph } | Should -Throw '*app id x*token for the app itself*names no delegated permission.*Nothing was read*'
            { Assert-PostureTokenPermission -AccessToken $AppOnly -App main -ClientId 'x' -ResponseScope 'https://graph.microsoft.com/Directory.Read.All' -Resource graph } | Should -Throw '*app id x*token for the app itself*names no delegated permission and carries permissions of the app itself (Directory.Read.All)*Nothing was read*'
        }
    }

    It 'judges a token that has scp on scp alone: roles beside it are the signed-in user''s own app roles' {
        $readOnly = New-FakeJwt @{ aud = 'https://graph.microsoft.com'; scp = 'Directory.Read.All'; roles = @('Directory.ReadWrite.All', 'Some.Admin') }
        $writes = New-FakeJwt @{ aud = 'https://graph.microsoft.com'; scp = 'Directory.Read.All Mail.Send'; roles = @('Some.Admin') }
        InModuleScope TenantKeep.Posture -Parameters @{ ReadOnly = $readOnly; Writes = $writes } {
            param($ReadOnly, $Writes)
            Assert-PostureTokenPermission -AccessToken $ReadOnly -App main -ClientId 'x' -Resource graph | Should -BeNullOrEmpty
            $thrown = $null
            try { $null = Assert-PostureTokenPermission -AccessToken $Writes -App main -ClientId 'x' -Resource graph } catch { $thrown = $_.Exception.Message }
            $thrown | Should -Match 'can write: Mail\.Send\.'
            $thrown | Should -Not -Match 'app itself|Some\.Admin' -Because 'the roles beside scp are not what is refused'
        }
    }

    It 'reads the scope list the token endpoint returned when the token itself is not readable' {
        InModuleScope TenantKeep.Posture {
            Assert-PostureTokenPermission -AccessToken 'opaque-token' -App services -ClientId 'x' -ResponseScope 'https://management.core.windows.net//user_impersonation' -Resource azure | Should -BeNullOrEmpty
            { Assert-PostureTokenPermission -AccessToken 'opaque-token' -App main -ClientId 'x' -ResponseScope 'https://graph.microsoft.com/Directory.ReadWrite.All' -Resource graph } | Should -Throw '*can write: Directory.ReadWrite.All.*'
        }
    }
}

# The same rule for a Graph session a person opened with Connect-MgGraph and handed to the module: it carries every
# permission the tenant granted the app it signed in through, whatever -Scopes asked for, so it is judged before
# anything is read with it. An application's own session (the scheduled run's managed identity) is not judged here.
Describe 'A Graph session opened with Connect-MgGraph' {
    BeforeEach {
        InModuleScope TenantKeep.Posture {
            $script:PostureSession = $null
            $script:PostureGraphSessionCleared = $null
            Mock Invoke-MgGraphRequest { @{ id = 'org'; displayName = 'Contoso' } }
        }
    }

    AfterAll { InModuleScope TenantKeep.Posture { $script:PostureSession = $null; $script:PostureGraphSessionCleared = $null } }

    It 'refuses a delegated session that carries Directory.ReadWrite.All, naming it and the app it was granted to, before anything is read' {
        InModuleScope TenantKeep.Posture {
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'admin@contoso.example'; AuthType = 'Delegated'; ClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'; Scopes = @('Directory.Read.All', 'Directory.ReadWrite.All', 'openid') } }
            $thrown = $null
            try { $null = Assert-PostureGraphScope -RequiredScope 'Directory.Read.All' } catch { $thrown = $_.Exception.Message }
            $thrown | Should -Match 'Connect-MgGraph'
            $thrown | Should -Match 'app id 14d82eec-204b-4c2f-b7e8-296a70dab67e'
            $thrown | Should -Match 'can write: Directory\.ReadWrite\.All\.'
            $thrown | Should -Match 'Nothing was read'
            $thrown | Should -Match 'Enterprise applications'
            $thrown | Should -Match 'Connect-PostureSession'
            $thrown | Should -Match '-AllowPermission'
            $thrown | Should -Not -Match 'Directory\.Read\.All|openid' -Because 'a read or a sign-in basic is never named as a write'
            $thrown | Should -Not -Match 'Remove-PostureStaleGrant' -Because 'that script removes only what the TenantKeep app retired'
            $thrown | Should -Not -Match ([char]0x2014) -Because 'user-facing text has no em dash'
            Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
        }
    }

    It 'refuses <Scope> on a delegated session' -ForEach @(
        @{ Scope = 'Mail.Send' }, @{ Scope = 'User.ReadWrite.All' }, @{ Scope = 'Application.ReadWrite.All' }, @{ Scope = 'DelegatedPermissionGrant.ReadWrite.All' }
        @{ Scope = 'RoleManagement.ReadWrite.Directory' }, @{ Scope = 'Policy.ReadWrite.ConditionalAccess' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Scope = $Scope } {
            param($Scope)
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'a'; AuthType = 'Delegated'; ClientId = 'cccccccc-0000-0000-0000-000000000001'; Scopes = @('Policy.Read.All', 'Directory.Read.All', $Scope) } }
            { Assert-PostureGraphScope -RequiredScope 'Policy.Read.All' } | Should -Throw "*can write: $Scope.*"
        }
    }

    It 'names every permission that can write, once each' {
        InModuleScope TenantKeep.Posture {
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'a'; AuthType = 'Delegated'; ClientId = 'x'; Scopes = @('Directory.Read.All', 'Mail.Send', 'Directory.ReadWrite.All', 'Mail.Send') } }
            { Assert-PostureGraphScope -RequiredScope 'Directory.Read.All' } | Should -Throw '*permissions that can write: Mail.Send, Directory.ReadWrite.All.*'
        }
    }

    It 'lets a delegated session through that carries only read-only names and sign-in basics' {
        InModuleScope TenantKeep.Posture {
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; ClientId = 'x'; Scopes = @('openid', 'profile', 'offline_access', 'email', 'User.Read', 'Policy.Read.All', 'Directory.Read.All', 'BitLockerKey.ReadBasic.All') } }
            $context = Assert-PostureGraphScope -RequiredScope 'Policy.Read.All', 'Directory.Read.All'
            $context.TenantId | Should -Be 'tenant-guid'
            $context.Scopes | Should -Contain 'Directory.Read.All'
            (Invoke-PostureGraphRequest -Uri 'organization' -ApiVersion v1.0 -Single)['displayName'] | Should -Be 'Contoso'
        }
    }

    It 'refuses a delegated session whose permission list is empty, since it cannot tell that it holds nothing that can write' {
        InModuleScope TenantKeep.Posture {
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'a'; AuthType = 'Delegated'; ClientId = 'x'; Scopes = @() } }
            { Assert-PostureGraphScope } | Should -Throw '*lists no permissions*cannot tell*Nothing was read*'
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'a'; AuthType = 'Delegated'; ClientId = 'x' } }
            { Assert-PostureGraphScope } | Should -Throw '*lists no permissions*' -Because 'a context with no Scopes property is no better than an empty one'
        }
    }

    It 'refuses at the Graph request itself, so a read that skipped the scope check is held to the rule too' {
        InModuleScope TenantKeep.Posture {
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'a'; AuthType = 'Delegated'; ClientId = 'x'; Scopes = @('Directory.Read.All', 'Directory.ReadWrite.All') } }
            { Invoke-PostureGraphRequest -Uri 'organization' -ApiVersion v1.0 -Single } | Should -Throw '*can write: Directory.ReadWrite.All.*'
            { Invoke-PostureGraphStream -Uri 'organization/x/branding/localizations/0/bannerLogo' -ApiVersion v1.0 } | Should -Throw '*can write: Directory.ReadWrite.All.*'
            Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
        }
    }

    It 'stops a collector before it reads: Export-PostureCaSnapshot writes no folder' {
        $out = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-graphsession-$([guid]::NewGuid().ToString('n'))"
        try {
            InModuleScope TenantKeep.Posture -Parameters @{ Out = $out } {
                param($Out)
                Mock Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'a'; AuthType = 'Delegated'; ClientId = 'x'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Directory.ReadWrite.All') } }
                { Export-PostureCaSnapshot -OutRoot $Out } | Should -Throw '*can write: Directory.ReadWrite.All.*'
                Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
            }
            $out | Should -Not -Exist
        }
        finally { Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'leaves an application''s own session (<AuthType>) to its roles, as before' -ForEach @(
        @{ AuthType = 'AppOnly' }, @{ AuthType = 'ManagedIdentity' }, @{ AuthType = 'EnvironmentVariable' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ AuthType = $AuthType } {
            param($AuthType)
            Test-PostureAppOnlySignIn -AuthType $AuthType | Should -BeTrue
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'identity'; AuthType = $AuthType; ClientId = 'x'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Mail.Send') } }
            $null = Assert-PostureGraphScope -RequiredScope 'Policy.Read.All'
            (Invoke-PostureGraphRequest -Uri 'organization' -ApiVersion v1.0 -Single)['displayName'] | Should -Be 'Contoso'
        }
    }

    It 'does not judge the module''s own sign-in a second time: Connect-PostureSession hands its token to the SDK' {
        $token = New-FakeJwt @{ aud = 'https://graph.microsoft.com'; tid = 'tenant-guid'; scp = 'Directory.Read.All Policy.Read.All' }
        InModuleScope TenantKeep.Posture -Parameters @{ Token = $token } {
            param($Token)
            $script:PostureSession = @{ account = 'reader@contoso.example'; tokens = @{ graph = @{ accessToken = $Token } } }
            # After Connect-MgGraph -AccessToken the context may list nothing; the token, judged at sign-in, does.
            Mock Get-MgContext { [pscustomobject]@{ TenantId = $null; Account = $null; AuthType = 'UserProvidedAccessToken'; ClientId = $null; Scopes = @() } }
            $context = Assert-PostureGraphScope -RequiredScope 'Directory.Read.All'
            $context.Scopes | Should -Be @('Directory.Read.All', 'Policy.Read.All')
            $context.TenantId | Should -Be 'tenant-guid'
            (Invoke-PostureGraphRequest -Uri 'organization' -ApiVersion v1.0 -Single)['displayName'] | Should -Be 'Contoso'
        }
    }

    It 'judges a Connect-MgGraph session opened over the module''s own: the session in use is no longer the one judged at sign-in' {
        $token = New-FakeJwt @{ aud = 'https://graph.microsoft.com'; tid = 'tenant-guid'; scp = 'Directory.Read.All' }
        InModuleScope TenantKeep.Posture -Parameters @{ Token = $token } {
            param($Token)
            $script:PostureSession = @{ account = 'reader@contoso.example'; tokens = @{ graph = @{ accessToken = $Token } } }
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'admin@contoso.example'; AuthType = 'Delegated'; ClientId = 'x'; Scopes = @('Directory.Read.All', 'Mail.Send') } }
            { Assert-PostureGraphScope -RequiredScope 'Directory.Read.All' } | Should -Throw '*can write: Mail.Send.*'
        }
    }

    # Pinned on purpose (docs/security-review.md says so): a token handed over with Connect-MgGraph -AccessToken is
    # reported as UserProvidedAccessToken whether it is a person's or an application's (the GitHub Action sample
    # signs in that way as an application), so the session alone cannot be judged. Changing this is a decision.
    It 'does not judge a token handed over with Connect-MgGraph -AccessToken (<Case>), whatever it carries' -ForEach @(
        @{ Case = 'no module session'; WithSession = $false }, @{ Case = 'over a Connect-PostureSession sign-in'; WithSession = $true }
    ) {
        $token = New-FakeJwt @{ aud = 'https://graph.microsoft.com'; tid = 'tenant-guid'; scp = 'Directory.Read.All' }
        InModuleScope TenantKeep.Posture -Parameters @{ Token = $token; WithSession = $WithSession } {
            param($Token, $WithSession)
            if ($WithSession) { $script:PostureSession = @{ account = 'reader@contoso.example'; tokens = @{ graph = @{ accessToken = $Token } } } }
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'admin@contoso.example'; AuthType = 'UserProvidedAccessToken'; ClientId = 'x'; Scopes = @('Directory.Read.All', 'Directory.ReadWrite.All', 'Mail.Send') } }
            $null = Assert-PostureGraphScope -RequiredScope 'Directory.Read.All'
            (Invoke-PostureGraphRequest -Uri 'organization' -ApiVersion v1.0 -Single)['displayName'] | Should -Be 'Contoso'
            Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly
        }
    }

    It 'judges a session again once it has changed, after one that passed' {
        InModuleScope TenantKeep.Posture {
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'a'; AuthType = 'Delegated'; ClientId = 'x'; Scopes = @('Directory.Read.All') } }
            $null = Assert-PostureGraphScope -RequiredScope 'Directory.Read.All'
            Mock Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'a'; AuthType = 'Delegated'; ClientId = 'x'; Scopes = @('Directory.Read.All', 'Directory.ReadWrite.All') } }
            { Invoke-PostureGraphRequest -Uri 'organization' -ApiVersion v1.0 -Single } | Should -Throw '*can write: Directory.ReadWrite.All.*'
        }
    }
}
