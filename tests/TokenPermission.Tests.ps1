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
        @{ Scope = 'User.Read' }, @{ Scope = 'Directory.Read.All' }, @{ Scope = 'BitLockerKey.ReadBasic.All' }, @{ Scope = 'RoleManagement.Read.Directory' }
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
