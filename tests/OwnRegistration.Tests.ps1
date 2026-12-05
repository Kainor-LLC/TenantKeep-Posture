# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A run that signs in through the organisation's own registration: what its token lacks of what the manifest names,
# and every consent link and instruction naming that registration rather than the shipped app.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    Set-StrictMode -Version Latest
    function script:New-FakeJwt([hashtable] $Claims) {
        $b64 = { param($o) [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes(($o | ConvertTo-Json -Compress))).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
        return "$(& $b64 @{ alg = 'none' }).$(& $b64 $Claims).sig"
    }
    $script:Own = '11111111-aaaa-bbbb-cccc-000000000001'
    $script:OwnServices = '11111111-aaaa-bbbb-cccc-000000000002'
    $script:Shipped = 'e5b148e7-9689-40b2-9b09-9d0bef133049'
    $script:Tid = '33333333-3333-3333-3333-333333333333'
}

AfterAll { Remove-Module TenantKeep.Posture -Force -ErrorAction SilentlyContinue }

Describe 'What the organisation''s own registration lacks' {
    BeforeAll {
        $script:GraphScopes = InModuleScope TenantKeep.Posture { @((Get-PostureAppManifest)['byName']['graph']['scopes'] | Where-Object { $_ -notin 'openid', 'profile', 'offline_access' }) }
    }

    It 'names each permission the manifest names for an API that the token lacks, with the steps that read with it' {
        $token = New-FakeJwt @{ aud = 'https://graph.microsoft.com'; scp = (@($script:GraphScopes | Where-Object { $_ -ne 'IdentityRiskyUser.Read.All' }) -join ' ') }
        $gap = @(InModuleScope TenantKeep.Posture -Parameters @{ t = $token } { param($t) Get-PostureRegistrationGap -App main -Token @{ graph = @{ accessToken = $t; scope = '' } } })
        $gap.Count | Should -Be 1
        $gap[0].scope | Should -Be 'IdentityRiskyUser.Read.All'
        $gap[0].label | Should -Be 'Microsoft Graph'
        $gap[0].neededBy | Should -Match 'Entra: Risky users, Risk detections'
    }

    It 'names nothing when the token carries every permission, compared without regard to case' {
        $token = New-FakeJwt @{ aud = 'https://graph.microsoft.com'; scp = (@($script:GraphScopes | ForEach-Object { $_.ToLowerInvariant() }) -join ' ') }
        @(InModuleScope TenantKeep.Posture -Parameters @{ t = $token } { param($t) Get-PostureRegistrationGap -App main -Token @{ graph = @{ accessToken = $t } } }).Count | Should -Be 0
    }

    It 'says nothing of a token whose permissions cannot be read, or of an API it holds no token for' {
        @(InModuleScope TenantKeep.Posture { Get-PostureRegistrationGap -App main -Token @{ graph = @{ accessToken = 'not-a-jwt' } } }).Count | Should -Be 0 -Because 'not known is not missing'
        @(InModuleScope TenantKeep.Posture { Get-PostureRegistrationGap -App main -Token @{} }).Count | Should -Be 0
    }

    It 'compares the second registration''s APIs, but not what signing in to it needs' {
        $azure = New-FakeJwt @{ aud = 'https://management.core.windows.net/'; scp = 'openid' }
        $gap = @(InModuleScope TenantKeep.Posture -Parameters @{ t = $azure } { param($t) Get-PostureRegistrationGap -App services -Token @{ azure = @{ accessToken = $t }; graph = @{ accessToken = 'x' } } })
        $gap.Count | Should -Be 1
        $gap[0].resource | Should -Be 'azure'
        $gap[0].scope | Should -Be 'user_impersonation'
        $gap[0].neededBy | Should -Match 'Azure'
    }
}

Describe 'Consent instructions for the organisation''s own registration involve no TenantKeep website' {
    # Decided 2026-12-04: an organisation that registers its own app is told to grant consent in its own Entra admin
    # center, or to run the setup script again. Nothing it is told points at tenantkeep.app, and nothing is a consent
    # address whose redirect goes there. The shipped apps keep their links.
    BeforeAll {
        $script:AssertOwnStep = {
            param([string] $Text, [string] $ClientId, [switch] $Services)
            $Text | Should -Not -Match 'tenantkeep\.app'
            $Text | Should -Not -Match 'v2\.0/adminconsent' -Because 'no consent address: the organisation grants it in its own tenant'
            $Text | Should -Match 'Microsoft Entra admin center'
            $Text | Should -Match ([regex]::Escape("App registrations > All applications > $ClientId > API permissions > Grant admin consent for"))
            $Text | Should -Match 'Connect-MgGraph -TenantId \S+ -Scopes Application\.ReadWrite\.All, DelegatedPermissionGrant\.ReadWrite\.All -NoWelcome'
            if ($Services) { $Text | Should -Match 'New-PostureOwnApp\.ps1 -TenantId \S+ -Services' } else { $Text | Should -Match 'New-PostureOwnApp\.ps1 -TenantId \S+'; $Text | Should -Not -Match 'New-PostureOwnApp\.ps1 -TenantId \S+ -Services' }
        }
    }

    It 'Power BI and Power Platform give the Entra admin center step for the run''s own registration, and the shipped app''s link otherwise' {
        $said = InModuleScope TenantKeep.Posture -Parameters @{ own = $script:Own; svc = $script:OwnServices; tid = $script:Tid } {
            param($own, $svc, $tid)
            $msg = 'AADSTS65001: The user or administrator has not consented to use the application.'
            @{
                bi      = Get-PosturePowerSkipReason -Collector PowerBI -Message $msg -TenantId $tid -ClientId $own
                pp      = Get-PosturePowerSkipReason -Collector PowerPlatform -Message $msg -TenantId $tid -ClientId $svc
                shipped = Get-PosturePowerSkipReason -Collector PowerBI -Message $msg -TenantId $tid
            }
        }
        & $script:AssertOwnStep $said.bi $script:Own
        $said.bi | Should -Match "your own registration $($script:Own)"
        $said.bi | Should -Match ([regex]::Escape("-TenantId $($script:Tid)"))
        & $script:AssertOwnStep $said.pp $script:OwnServices -Services
        $said.shipped | Should -Match "client_id=$($script:Shipped)&" -Because 'the shipped app keeps today''s link'
        $said.shipped | Should -Match 'redirect_uri=https%3A%2F%2Ftenantkeep\.app%2Fconsent%2F'
    }

    It 'Azure and Teams give the step for the run''s own second registration' {
        $reason = InModuleScope TenantKeep.Posture -Parameters @{ svc = $script:OwnServices; tid = $script:Tid } {
            param($svc, $tid)
            Get-PostureServicesSkipReason -Collector Teams -Message 'AADSTS65001: consent required' -TenantId $tid -ClientId $svc
        }
        & $script:AssertOwnStep $reason $script:OwnServices -Services
        $reason | Should -Match "your own registration $($script:OwnServices)"
        InModuleScope TenantKeep.Posture -Parameters @{ tid = $script:Tid } {
            param($tid)
            Get-PostureServicesSkipReason -Collector Teams -Message 'AADSTS65001: consent required' -TenantId $tid | Should -Match 'adminconsent\?client_id=a686cc9b-9c27-46ac-8138-055836506946&' -Because 'the shipped second app keeps its link'
        }
    }

    It 'the advice for a missing permission names the organisation''s own registration and how to grant it' {
        $advice = InModuleScope TenantKeep.Posture -Parameters @{ own = $script:Own; tid = $script:Tid } {
            param($own, $tid)
            $f = @{ cause = 'permission'; collector = 'Entra'; step = 'Risky users'; roles = @('Security Reader'); scopes = @('IdentityRiskyUser.Read.All'); licence = ''; message = 'Forbidden'; signIn = 'app'; scopesMissing = @('IdentityRiskyUser.Read.All') }
            @{
                missing  = Get-PostureFailureAdvice -Failure $f -OwnClientId $own -TenantId $tid
                role     = Get-PostureFailureAdvice -Failure @{ cause = 'permission'; collector = 'Entra'; step = 'Risky users'; roles = @('Security Reader'); scopes = @('IdentityRiskyUser.Read.All'); licence = ''; message = 'Forbidden'; signIn = 'app' } -OwnClientId $own -TenantId $tid
                shipped  = Get-PostureFailureAdvice -Failure $f
            }
        }
        $advice.missing | Should -Match "your own registration $($script:Own) does not include the permission IdentityRiskyUser\.Read\.All"
        & $script:AssertOwnStep $advice.missing $script:Own
        $advice.missing | Should -Not -Match 'TenantKeep app'
        $advice.role | Should -Not -Match 'tenantkeep\.app|TenantKeep app'
        $advice.shipped | Should -Match 'approval of the TenantKeep app' -Because 'the shipped app keeps today''s advice'
    }

    It 'the collection''s warning about permissions an earlier approval lacks gives the step for the session''s own registration' {
        $said = InModuleScope TenantKeep.Posture -Parameters @{ own = $script:Own; tid = $script:Tid } {
            param($own, $tid)
            $script:PostureSession = @{ tenantId = $tid; clientId = $own; tokens = @{} }
            try {
                $o = Get-PostureMissingConsentWarning -TenantId $tid -Count 2
                $script:PostureSession['clientId'] = 'e5b148e7-9689-40b2-9b09-9d0bef133049'
                @{ own = $o; shipped = Get-PostureMissingConsentWarning -TenantId $tid -Count 2 }
            }
            finally { $script:PostureSession = $null }
        }
        $said.own | Should -Match "your own registration $($script:Own)"
        & $script:AssertOwnStep $said.own $script:Own
        $said.shipped | Should -Match '^This tenant approved the TenantKeep app before those 2 permissions were added\.'
        $said.shipped | Should -Match 'redirect_uri=https%3A%2F%2Ftenantkeep\.app%2Fconsent%2F&state=posture$' -Because 'the shipped app keeps its link'
    }

    It 'the sign-in, and the second sign-in, refused for want of consent give the step for the organisation''s own registration' {
        $said = InModuleScope TenantKeep.Posture -Parameters @{ own = $script:Own; svc = $script:OwnServices; tid = $script:Tid } {
            param($own, $svc, $tid)
            Mock Invoke-PostureSignIn { throw 'AADSTS65001: The user or administrator has not consented to use the application.' }
            $main = $(try { Connect-PostureSession -TenantId $tid -ClientId $own -NoBrowser 6>$null; '' } catch { $_.Exception.Message })
            $saved = $script:PostureSession
            $script:PostureSession = @{ tenantId = $tid; clientId = $own; account = 'admin@contoso.example'; refreshToken = 'r'; tokens = @{} }
            try { $second = $(try { Connect-PostureSession -Services -ClientId $svc -NoBrowser 6>$null; '' } catch { $_.Exception.Message }) }
            finally { $script:PostureSession = $saved }
            Mock Invoke-PostureGraphRequest { @{ value = @() } }
            @{ main = $main; second = $second; access = (Test-PostureServicesAccess -TenantId $tid -ClientId $svc).reason }
        }
        $said.main | Should -Not -BeNullOrEmpty
        & $script:AssertOwnStep $said.main $script:Own
        & $script:AssertOwnStep $said.second $script:OwnServices -Services
        & $script:AssertOwnStep $said.access $script:OwnServices -Services
    }

    It 'the consent link is refused for a registration the manifest does not name, so none can be made for an organisation''s own' {
        InModuleScope TenantKeep.Posture -Parameters @{ own = $script:Own; tid = $script:Tid } {
            param($own, $tid)
            { Get-PostureConsentLink -TenantId $tid -ClientId $own } | Should -Throw '*own registration*'
            Get-PostureConsentLink -TenantId $tid -ClientId 'E5B148E7-9689-40B2-9B09-9D0BEF133049' | Should -Match '^https://login\.microsoftonline\.com/' -Because 'the shipped id, in any case, is the shipped app'
        }
    }

    It 'the Entra collection''s step refused for a permission added later names the registration the run signed in through' {
        # A delegated sign-in whose token lacks SharePointTenantSettings.Read.All: the step's failure message is what
        # Run Health shows beside the advice, so it must not tell an organisation with its own registration that it
        # consented to the TenantKeep app.
        $said = InModuleScope TenantKeep.Posture -Parameters @{ own = $script:Own; shipped = $script:Shipped; tid = $script:Tid } {
            param($own, $shipped, $tid)
            Mock Invoke-MgGraphRequest { throw 'Request_ResourceNotFound: not part of this test' }
            Mock Get-MgContext { [pscustomobject]@{ TenantId = $tid; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Directory.Read.All') } }
            Mock Write-Host { }
            $saved = $script:PostureSession
            try {
                $out = @{}
                foreach ($pair in @(@('own', $own), @('shipped', $shipped))) {
                    $script:PostureSession = @{ tenantId = $tid; clientId = $pair[1]; tokens = @{} }
                    $f = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-ownreg-$([guid]::NewGuid().ToString('n'))"
                    New-Item -ItemType Directory -Path $f | Out-Null
                    try {
                        $null = Invoke-PostureEntraCollection -Folder $f -SkipPerUserMfa 3>$null 6>$null
                        $out[$pair[0]] = [string](@(Get-Content -LiteralPath (Join-Path $f 'errors.txt')) -match '^.*SharePoint tenant settings \(Graph\) :: ' | Select-Object -First 1)
                    }
                    finally { Remove-Item -LiteralPath $f -Recurse -Force -ErrorAction SilentlyContinue }
                }
                $out
            }
            finally { $script:PostureSession = $saved }
        }
        $said.own | Should -Match 'missing scope SharePointTenantSettings\.Read\.All'
        $said.own | Should -Not -Match 'TenantKeep app'
        $said.own | Should -Match "your own registration $($script:Own)"
        $said.shipped | Should -Match 'missing scope SharePointTenantSettings\.Read\.All: the tenant consented to the TenantKeep app before this permission was added' -Because 'the shipped app keeps today''s message'
    }
}

Describe 'A refused token in the main window while the token service holds a copy of the session' {
    AfterAll { InModuleScope TenantKeep.Posture { $script:PostureSession = $null; $script:PostureTokenServer = $null; $script:PostureSessionEnded.Clear() } }

    It 'ends the main sign-in and throws the refusal, even when clearing the copy throws' {
        $writes = New-FakeJwt @{ tid = $script:Tid; aud = 'https://graph.microsoft.com'; scp = 'Directory.Read.All Directory.ReadWrite.All' }
        InModuleScope TenantKeep.Posture -Parameters @{ Writes = $writes; Tid = $script:Tid } {
            param($Writes, $Tid)
            $script:TestWrites = $Writes
            $script:PostureSessionEnded.Clear()
            $script:PostureSession = @{ clientId = 'aaaaaaaa-0000-0000-0000-000000000001'; tenantId = $Tid; tenantName = 'contoso'; account = 'admin@contoso.example'; refreshToken = 'refresh-1'; interactive = $false; tokens = @{} }
            $copy = [hashtable]::Synchronized(@{ refreshToken = 'refresh-1'; tokens = @{}; serviceThread = $true })
            $script:PostureTokenServer = @{ pipe = 'p'; secret = 's'; job = $null; session = $copy }
            Mock Invoke-PostureTokenRequest { @{ access_token = $script:TestWrites; refresh_token = 'refresh-2'; expires_in = 3600 } }
            # The thread stores a renewed token while its copy is being cleared.
            Mock Clear-PostureSignInHolder { throw 'Collection was modified; enumeration operation may not execute.' } -ParameterFilter { $Session.ContainsKey('serviceThread') }
            { Get-PostureToken -Resource graph } | Should -Throw '*can write: Directory.ReadWrite.All.*'
            $script:PostureSession | Should -BeNullOrEmpty -Because 'the main sign-in ends whatever happens to the copy'
        }
    }
}
