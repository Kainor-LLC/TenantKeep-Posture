# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    # As the gate runs it: build.ps1 sets strict mode and the suite inherits it.
    Set-StrictMode -Version Latest
    function script:New-FakeJwt([hashtable] $Claims) {
        $b64 = { param($o) [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(($o | ConvertTo-Json -Compress))).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
        return "$(& $b64 @{ alg = 'none' }).$(& $b64 $Claims).sig"
    }
    $script:Tid = '33333333-3333-3333-3333-333333333333'
    $script:GraphJwt = New-FakeJwt @{ tid = $script:Tid; upn = 'admin@contoso.example'; scp = 'Directory.Read.All Policy.Read.All Group.Read.All'; exp = 1 }
    # What the browser step returns: a token that signs the admin in and reads nothing a report needs.
    $script:FirstJwt = New-FakeJwt @{ tid = $script:Tid; upn = 'admin@contoso.example'; scp = 'User.Read openid profile'; exp = 1 }
}

AfterAll { Remove-Module TenantKeep.Posture -Force -ErrorAction SilentlyContinue }

Describe 'ConvertFrom-PostureJwt' {
    It 'returns the payload claims of a token with base64url padding handled' {
        InModuleScope TenantKeep.Posture -Parameters @{ jwt = $script:GraphJwt } {
            $claims = ConvertFrom-PostureJwt -Token $jwt
            $claims['upn'] | Should -Be 'admin@contoso.example'
            $claims['scp'] | Should -Match 'Policy.Read.All'
        }
    }
}

Describe 'Connect-PostureSession in the browser flow' {
    BeforeAll {
        InModuleScope TenantKeep.Posture -Parameters @{ jwt = $script:GraphJwt; first = $script:FirstJwt; tid = $script:Tid } {
            $script:TestJwt = $jwt
            $script:TestFirstJwt = $first
            $script:TestTid = $tid
            Mock Start-Process { }
            Mock New-PostureLoopbackListener { @{ listener = $null; port = 43210; redirectUri = 'http://localhost:43210' } }
            Mock Wait-PostureAuthCode { 'the-code' }
            Mock Connect-PostureService { }
            Mock Assert-PostureGraphScope { @{ TenantId = $script:TestTid; Account = 'admin@contoso.example'; Scopes = @('Directory.Read.All') } }
            Mock Invoke-PostureGraphRequest { @{ id = $script:TestTid; displayName = 'Contoso'; verifiedDomains = @(@{ name = 'contoso.com'; isInitial = $false }, @{ name = 'contoso.onmicrosoft.com'; isInitial = $true }) } }
            Mock Invoke-PostureTokenRequest {
                param($Endpoint, $TenantId, $Form)
                if ($Form['grant_type'] -eq 'authorization_code') { return @{ access_token = $script:TestFirstJwt; refresh_token = 'refresh-0'; expires_in = 3600; scope = 'User.Read' } }
                if ($Form['grant_type'] -eq 'refresh_token' -and $Form['scope'] -eq 'https://graph.microsoft.com/.default' -and $Form['refresh_token'] -eq 'refresh-0') { return @{ access_token = $script:TestJwt; refresh_token = 'refresh-1'; expires_in = 3600; scope = 'Directory.Read.All' } }
                if ($Form['grant_type'] -eq 'refresh_token') { return @{ access_token = "token-for-$($Form['scope'])"; refresh_token = 'refresh-2'; expires_in = 3600; scope = 'Tenant.Read.All' } }
                throw "unexpected grant $($Form['grant_type'])"
            }
        }
    }
    AfterAll { InModuleScope TenantKeep.Posture { $script:PostureSession = $null } }

    It 'signs in with PKCE on the loopback, opens Graph, reads the tenant name and keeps the refresh token in memory only' {
        InModuleScope TenantKeep.Posture {
            $result = Connect-PostureSession -ClientId 'aaaaaaaa-0000-0000-0000-000000000001' 6>$null
            $result.tenantId | Should -Be $script:TestTid
            $result.tenantName | Should -Be 'contoso'
            $result.tenantDisplayName | Should -Be 'Contoso'
            $result.account | Should -Be 'admin@contoso.example'
            $result.scopes | Should -Contain 'Policy.Read.All'
            Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { $FilePath -match 'login\.microsoftonline\.com/organizations/oauth2/v2\.0/authorize' -and $FilePath -match 'code_challenge_method=S256' -and $FilePath -match 'redirect_uri=http%3A%2F%2Flocalhost%3A43210' -and $FilePath -match 'client_id=aaaaaaaa-0000-0000-0000-000000000001' }
            Should -Invoke Invoke-PostureTokenRequest -Times 1 -Exactly -ParameterFilter { $Form['grant_type'] -eq 'authorization_code' -and $Form['code'] -eq 'the-code' -and $Form['code_verifier'].Length -ge 43 -and $Form['redirect_uri'] -eq 'http://localhost:43210' }
            Should -Invoke Connect-PostureService -Times 1 -Exactly -ParameterFilter { $Name -eq 'graph' }
            $script:PostureSession['refreshToken'] | Should -Be 'refresh-1'
            $script:PostureSession['tokens']['graph']['accessToken'] | Should -Be $script:TestJwt
        }
    }

    It 'asks the browser only to sign the admin in, and fetches what the organisation approved without a prompt' {
        InModuleScope TenantKeep.Posture {
            $null = Connect-PostureSession -ClientId 'aaaaaaaa-0000-0000-0000-000000000001' 6>$null
            Should -Invoke Start-Process -Times 1 -Exactly -Scope It -ParameterFilter { [uri]::UnescapeDataString($FilePath) -match 'scope=openid profile offline_access https://graph\.microsoft\.com/User\.Read&' } -Because 'a .default request in the browser would, in a tenant that approved nothing, offer every permission registered on the shared app'
            Should -Invoke Start-Process -Times 0 -Exactly -Scope It -ParameterFilter { $FilePath -match '\.default' }
            Should -Invoke Invoke-PostureTokenRequest -Times 1 -Exactly -Scope It -ParameterFilter { $Form['grant_type'] -eq 'refresh_token' -and $Form['scope'] -eq 'https://graph.microsoft.com/.default' -and $TenantId -eq $script:TestTid }
            $script:PostureSession['refreshToken'] | Should -Be 'refresh-1' -Because 'the newer of the two refresh tokens is kept'
        }
    }

    It 'says where an admin approves the reads when the sign-in works and nothing was approved' {
        InModuleScope TenantKeep.Posture {
            Mock Invoke-PostureTokenRequest {
                param($Endpoint, $TenantId, $Form)
                # A tenant where people may sign in to an app by themselves: both steps answer, with the basics only.
                return @{ access_token = $script:TestFirstJwt; refresh_token = 'refresh-0'; expires_in = 3600; scope = 'User.Read' }
            }
            # The shipped app, by the id its manifest names: the consent link.
            $shipped = [string](Get-PostureAppManifest)['clientId']
            { Connect-PostureSession -ClientId $shipped 6>$null } | Should -Throw "*has not approved what TenantKeep Posture reads yet*v2.0/adminconsent?client_id=$shipped*"
            # Any other id is the organisation's own registration: the admin center step, and no consent address.
            $own = $(try { Connect-PostureSession -ClientId 'aaaaaaaa-0000-0000-0000-000000000001' 6>$null; '' } catch { $_.Exception.Message })
            $own | Should -Match 'has not granted admin consent on your own registration aaaaaaaa-0000-0000-0000-000000000001 yet'
            $own | Should -Match 'Microsoft Entra admin center'
            $own | Should -Not -Match 'v2\.0/adminconsent|tenantkeep\.app'
        }
    }

    It 'hands out a token per resource from the refresh token, caches it, and rotates the refresh token' {
        InModuleScope TenantKeep.Posture {
            $powerBi = Get-PostureToken -Resource powerbi
            $script:PostureSession['refreshToken'] | Should -Be 'refresh-2'
            Get-PostureToken -Resource powerbi | Should -Be $powerBi
            Should -Invoke Invoke-PostureTokenRequest -Times 1 -Exactly -ParameterFilter { $Form['grant_type'] -eq 'refresh_token' -and $Form['scope'] -eq 'https://analysis.windows.net/powerbi/api/.default' }
            { Get-PostureToken -Resource sharepoint } | Should -Throw '*its own sign-in*' -Because 'the main app asks for no SharePoint permission'
            { Get-PostureToken -Resource exchange } | Should -Throw '*names no resource*' -Because 'Exchange signs in through its own module; the app asks for no Exchange permission'
            Get-PostureToken -Resource powerbi | Should -Be $powerBi
            # The app this sign-in is to holds read-only permissions only, so it has no token for an API without one.
            foreach ($api in 'azure', 'teams', 'powerplatform') { { Get-PostureToken -Resource $api } | Should -Throw '*read through a second sign-in: Connect-PostureSession -Services*' -Because $api }
            Should -Invoke Invoke-PostureTokenRequest -Times 0 -Exactly -ParameterFilter { $Form['scope'] -match 'management\.core|48ac35b8|powerapps' } -Because 'the main refresh token is never sent for one of those three'
            (Get-PostureToken -Resource graph -AsSecureString) | Should -BeOfType [securestring]
            { Get-PostureToken -Resource nothing } | Should -Throw '*names no resource*'
        }
    }

    It 'refuses a sign-in to another tenant when -TenantId was pinned' {
        InModuleScope TenantKeep.Posture {
            { Connect-PostureSession -ClientId 'aaaaaaaa-0000-0000-0000-000000000001' -TenantId '44444444-4444-4444-4444-444444444444' 6>$null } | Should -Throw '*Signed in to tenant 33333333*'
        }
    }

    It 'tells an unconsented tenant where the admin consents, with the app id' {
        InModuleScope TenantKeep.Posture {
            Mock Invoke-PostureTokenRequest { throw 'Sign-in failed (invalid_grant): AADSTS65001: The user or administrator has not consented to use the application' }
            $shipped = [string](Get-PostureAppManifest)['clientId']
            { Connect-PostureSession -ClientId $shipped 6>$null } | Should -Throw "*v2.0/adminconsent?client_id=$shipped&scope=*"
            $own = $(try { Connect-PostureSession -ClientId 'aaaaaaaa-0000-0000-0000-000000000001' 6>$null; '' } catch { $_.Exception.Message })
            $own | Should -Match 'has not granted admin consent on your own registration aaaaaaaa-0000-0000-0000-000000000001 yet'
            $own | Should -Match 'AADSTS65001' -Because 'the service''s own words follow the step'
            $own | Should -Not -Match 'v2\.0/adminconsent|tenantkeep\.app'
        }
    }

    It 'reports a Conditional Access block with the app id and does not retry' {
        InModuleScope TenantKeep.Posture {
            Mock Invoke-PostureTokenRequest { throw 'Sign-in failed (access_denied): AADSTS53003: Access has been blocked by Conditional Access policies. The access policy does not allow token issuance.' }
            { Connect-PostureSession -ClientId 'aaaaaaaa-0000-0000-0000-000000000001' 6>$null } | Should -Throw '*Conditional Access policy*app id aaaaaaaa-0000-0000-0000-000000000001*'
            Should -Invoke Invoke-PostureTokenRequest -Times 1 -Exactly
        }
    }

    It 'Disconnect-PostureSession forgets the tokens' {
        InModuleScope TenantKeep.Posture {
            Mock Disconnect-PostureService { }
            $script:PostureSession = @{ refreshToken = 'r'; tokens = @{ graph = @{} } }
            Disconnect-PostureSession
            $script:PostureSession | Should -BeNullOrEmpty
            { Get-PostureToken -Resource graph } | Should -Throw '*No session*'
        }
    }
}

Describe 'Connect-PostureSession refuses a sign-in that can write' {
    BeforeAll {
        InModuleScope TenantKeep.Posture -Parameters @{ first = $script:FirstJwt; tid = $script:Tid } {
            $script:TestFirstJwt = $first
            $script:TestTid = $tid
            Mock Start-Process { }
            Mock New-PostureLoopbackListener { @{ listener = $null; port = 43210; redirectUri = 'http://localhost:43210' } }
            Mock Wait-PostureAuthCode { 'the-code' }
            Mock Connect-PostureService { }
            Mock Assert-PostureGraphScope { @{ TenantId = $script:TestTid; Account = 'admin@contoso.example'; Scopes = @('Directory.Read.All') } }
            Mock Invoke-PostureGraphRequest { @{ id = $script:TestTid; displayName = 'Contoso'; verifiedDomains = @(@{ name = 'contoso.onmicrosoft.com'; isInitial = $true }) } }
        }
    }
    AfterAll { InModuleScope TenantKeep.Posture { $script:PostureSession = $null } }

    It 'throws on <Permission>, naming it and the app id, keeps no session and reads nothing' -ForEach @(
        @{ Permission = 'Directory.ReadWrite.All' }
        @{ Permission = 'Mail.Send' }
        @{ Permission = 'user_impersonation' }
    ) {
        $jwt = New-FakeJwt @{ tid = $script:Tid; upn = 'admin@contoso.example'; aud = 'https://graph.microsoft.com'; scp = "Directory.Read.All Policy.Read.All $Permission" }
        InModuleScope TenantKeep.Posture -Parameters @{ Jwt = $jwt; Permission = $Permission } {
            param($Jwt, $Permission)
            $script:TestWriteJwt = $Jwt
            Mock Invoke-PostureTokenRequest {
                param($Endpoint, $TenantId, $Form)
                if ($Form['grant_type'] -eq 'authorization_code') { return @{ access_token = $script:TestFirstJwt; refresh_token = 'refresh-0'; expires_in = 3600 } }
                return @{ access_token = $script:TestWriteJwt; refresh_token = 'refresh-1'; expires_in = 3600 }
            }
            # An earlier sign-in of this process: a refused one must not leave it, or its refresh token, behind.
            $script:PostureSession = @{ refreshToken = 'earlier'; tokens = @{} }
            $thrown = $null
            try { $null = Connect-PostureSession -ClientId 'dddddddd-0000-0000-0000-000000000004' 6>$null } catch { $thrown = $_.Exception.Message }
            $thrown | Should -Match "can write: $([regex]::Escape($Permission))\."
            $thrown | Should -Match 'app id dddddddd-0000-0000-0000-000000000004'
            $script:PostureSession | Should -BeNullOrEmpty -Because 'no refresh token is kept from a refused sign-in'
            Should -Invoke Invoke-PostureGraphRequest -Times 0 -Exactly -Scope It -Because 'nothing is read before the check'
            Should -Invoke Connect-PostureService -Times 0 -Exactly -Scope It
        }
    }

    It 'lets the one permission named with -AllowPermission through, records it, and still refuses any other' {
        $mail = New-FakeJwt @{ tid = $script:Tid; upn = 'admin@contoso.example'; aud = 'https://graph.microsoft.com'; scp = 'Directory.Read.All Mail.Send' }
        $both = New-FakeJwt @{ tid = $script:Tid; upn = 'admin@contoso.example'; aud = 'https://graph.microsoft.com'; scp = 'Directory.Read.All Mail.Send Directory.ReadWrite.All' }
        InModuleScope TenantKeep.Posture -Parameters @{ Mail = $mail; Both = $both } {
            param($Mail, $Both)
            $script:TestWriteJwt = $Mail
            Mock Invoke-PostureTokenRequest {
                param($Endpoint, $TenantId, $Form)
                if ($Form['grant_type'] -eq 'authorization_code') { return @{ access_token = $script:TestFirstJwt; refresh_token = 'refresh-0'; expires_in = 3600 } }
                return @{ access_token = $script:TestWriteJwt; refresh_token = 'refresh-1'; expires_in = 3600 }
            }
            $result = Connect-PostureSession -ClientId 'dddddddd-0000-0000-0000-000000000004' -AllowPermission 'Mail.Send' 6>$null
            $result.tenantId | Should -Be $script:TestTid
            @($result.allowedPermissions) | Should -Be @('Mail.Send')
            @($script:PostureSession['allowPermission']) | Should -Be @('Mail.Send') -Because 'tokens fetched later in the run are held to the same allowance'
            $script:PostureSession['refreshToken'] | Should -Be 'refresh-1'

            $script:TestWriteJwt = $Both
            { Connect-PostureSession -ClientId 'dddddddd-0000-0000-0000-000000000004' -AllowPermission 'Mail.Send' 6>$null } | Should -Throw '*can write: Directory.ReadWrite.All.*'
            $script:PostureSession | Should -BeNullOrEmpty
            { Connect-PostureSession -ClientId 'dddddddd-0000-0000-0000-000000000004' -AllowPermission 'Mail.*' 6>$null } | Should -Throw '*AllowPermission*' -Because 'a permission is named exactly, never by a pattern'
        }
    }

    It 'refuses a later token of the same sign-in that can write, and forgets the sign-in' {
        $graph = New-FakeJwt @{ tid = $script:Tid; upn = 'admin@contoso.example'; aud = 'https://graph.microsoft.com'; scp = 'Directory.Read.All' }
        $powerBi = New-FakeJwt @{ tid = $script:Tid; aud = 'https://analysis.windows.net/powerbi/api'; scp = 'Tenant.Read.All Tenant.ReadWrite.All' }
        InModuleScope TenantKeep.Posture -Parameters @{ Graph = $graph; PowerBi = $powerBi } {
            param($Graph, $PowerBi)
            $script:TestGraphJwt = $Graph; $script:TestPowerBiJwt = $PowerBi
            Mock Invoke-PostureTokenRequest {
                param($Endpoint, $TenantId, $Form)
                if ($Form['grant_type'] -eq 'authorization_code') { return @{ access_token = $script:TestFirstJwt; refresh_token = 'refresh-0'; expires_in = 3600 } }
                if ($Form['scope'] -match 'powerbi') { return @{ access_token = $script:TestPowerBiJwt; refresh_token = 'refresh-2'; expires_in = 3600 } }
                return @{ access_token = $script:TestGraphJwt; refresh_token = 'refresh-1'; expires_in = 3600 }
            }
            $null = Connect-PostureSession -ClientId 'dddddddd-0000-0000-0000-000000000004' 6>$null
            { Get-PostureToken -Resource powerbi } | Should -Throw '*can write: Tenant.ReadWrite.All.*'
            $script:PostureSession | Should -BeNullOrEmpty -Because 'the refresh token that could redeem it is not kept'
        }
    }
}

Describe 'Connect-PostureSession with a device code' {
    It 'polls through authorization_pending and slow_down until the token arrives' {
        InModuleScope TenantKeep.Posture -Parameters @{ jwt = $script:GraphJwt; tid = $script:Tid } {
            $script:Polls = 0
            $script:TestJwt = $jwt
            Mock Start-Sleep { }
            Mock Connect-PostureService { }
            Mock Assert-PostureGraphScope { @{ TenantId = $tid; Account = 'admin@contoso.example'; Scopes = @('Directory.Read.All') } }
            Mock Invoke-PostureGraphRequest { @{ displayName = 'Contoso'; verifiedDomains = @(@{ name = 'contoso.onmicrosoft.com'; isInitial = $true }) } }
            Mock Invoke-PostureTokenRequest {
                param($Endpoint, $TenantId, $Form)
                if ($Endpoint -eq 'devicecode') { return @{ device_code = 'dc'; user_code = 'ABCD-1234'; verification_uri = 'https://microsoft.com/devicelogin'; expires_in = 900; interval = 5; message = 'Go to https://microsoft.com/devicelogin and enter ABCD-1234' } }
                # After the device code is redeemed, the Graph token comes from the refresh token: not a poll.
                if ($Form['grant_type'] -eq 'refresh_token') { return @{ access_token = $script:TestJwt; refresh_token = 'refresh-dc2'; expires_in = 3600 } }
                $script:Polls++
                if ($script:Polls -eq 1) { return @{ error = 'authorization_pending' } }
                if ($script:Polls -eq 2) { return @{ error = 'slow_down' } }
                return @{ access_token = $script:TestJwt; refresh_token = 'refresh-dc'; expires_in = 3600 }
            }
            $result = Connect-PostureSession -ClientId 'aaaaaaaa-0000-0000-0000-000000000001' -DeviceCode 6>$null
            $result.tenantName | Should -Be 'contoso'
            $script:Polls | Should -Be 3
            Should -Invoke Start-Sleep -Times 3 -Exactly
            Should -Invoke Start-Sleep -Times 1 -Exactly -ParameterFilter { $Seconds -eq 10 }
            $script:PostureSession = $null
        }
    }
}

Describe 'The loopback listener' {
    It 'takes a free port, answers the browser once and returns the code when the state matches' {
        InModuleScope TenantKeep.Posture {
            $loopback = New-PostureLoopbackListener
            $loopback.port | Should -BeGreaterThan 0
            $port = $loopback.port
            $job = Start-ThreadJob -ScriptBlock { Start-Sleep -Milliseconds 300; (Invoke-WebRequest -Uri "http://localhost:$using:port/?code=abc123&state=st-1" -UseBasicParsing).Content }
            $code = Wait-PostureAuthCode -Loopback $loopback -State 'st-1' -TimeoutSeconds 20
            $code | Should -Be 'abc123'
            # Received, then removed on its own. Receive-Job -Wait -AutoRemoveJob can remove a job twice when the job
            # ends while it is being received (once on this thread, once from the job's state change), and the
            # second removal fails with "Job repository does not contain an item with ID". Seen on PowerShell 7.7.
            $page = Receive-Job -Job $job -Wait
            Remove-Job -Job $job -Force
            $page | Should -Match 'Signed in'
        }
    }

    It 'discards a code whose state does not match' {
        InModuleScope TenantKeep.Posture {
            $loopback = New-PostureLoopbackListener
            $port = $loopback.port
            $job = Start-ThreadJob -ScriptBlock { Start-Sleep -Milliseconds 300; try { Invoke-WebRequest -Uri "http://localhost:$using:port/?code=abc123&state=wrong" -UseBasicParsing | Out-Null } catch { Write-Verbose 'expected' } }
            { Wait-PostureAuthCode -Loopback $loopback -State 'st-1' -TimeoutSeconds 20 } | Should -Throw '*unexpected state*'
            Receive-Job -Job $job -Wait | Out-Null
            Remove-Job -Job $job -Force   # on its own, as in the test above
        }
    }
}
