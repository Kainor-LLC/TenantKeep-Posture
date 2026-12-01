# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-init-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root -Force | Out-Null
    $k = [System.Security.Cryptography.ECDsa]::Create(); $k.GenerateKey([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $script:PrivatePem = Join-Path $script:Root 'test.private.pem'
    [System.IO.File]::WriteAllText($script:PrivatePem, $k.ExportECPrivateKeyPem())
    $script:PublicPem = $k.ExportSubjectPublicKeyInfoPem()
    $script:Tenant = 'aaaaaaaa-1111-2222-3333-444444444444'
    $issuer = Join-Path $PSScriptRoot '..' 'deploy' 'licensing' 'New-PostureLicense.ps1'
    $script:Lic = & $issuer -TenantId $script:Tenant -Tier full -Customer 'Contoso Ltd' -KeyId test-key -PrivateKeyPath $script:PrivatePem -OutputPath (Join-Path $script:Root 'download' 'tenantkeep.lic')
    # The module trusts the throwaway key for the duration of this file only.
    InModuleScope TenantKeep.Posture -Parameters @{ Pem = $script:PublicPem } { $script:PostureLicenceKeys['test-key'] = $Pem }
    # The home folder is a temporary one for every test here, so a default never reaches a real client folder.
    $script:FakeHome = Join-Path $script:Root 'home'
    Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $script:FakeHome }
}

AfterAll {
    InModuleScope TenantKeep.Posture { $script:PostureLicenceKeys.Remove('test-key') }
    Remove-Module TenantKeep.Posture -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'Initialize-PostureClient' {
    It 'creates the folder, copies a valid licence in, seeds the profile from it and says what to run next' {
        $target = Join-Path $script:Root 'clients' 'contoso'
        $r = Initialize-PostureClient -Path $target -LicensePath $script:Lic -PassThru
        $r.Path | Should -Be $target
        $r.TenantId | Should -Be $script:Tenant
        $r.ClientName | Should -Be 'Contoso Ltd'
        $r.Licence.Valid | Should -BeTrue -Because $r.Licence.Reason
        $r.Licence.Tier | Should -Be 'full'
        $r.Next | Should -Be "Start-PostureRun -Client '$target' -TenantId $($script:Tenant)"
        Join-Path $target 'tenantkeep.lic' | Should -Exist
        Join-Path $target 'imports' | Should -Exist
        Join-Path $target 'hybrid' | Should -Exist
        $seed = Get-Content -Raw (Join-Path $target 'profile.json') | ConvertFrom-Json -AsHashtable
        $seed.tenantId | Should -Be $script:Tenant
        $seed.clientName | Should -Be 'Contoso Ltd'
    }

    It 'names the default folder after the licence customer under ~/tenantkeep/clients' {
        $r = Initialize-PostureClient -LicensePath $script:Lic -PassThru
        $r.Path | Should -Be (Join-Path $script:Root 'home' 'tenantkeep' 'clients' 'contoso-ltd')
        Should -Invoke -ModuleName TenantKeep.Posture Get-PostureHomeRoot -Scope It -Because 'the default folder starts at the home root'
    }

    It 'refuses an unusable licence before writing anything, and needs a name when there is none' {
        $target = Join-Path $script:Root 'clients' 'wrong-tenant'
        { Initialize-PostureClient -Path $target -LicensePath $script:Lic -TenantId 'bbbbbbbb-1111-2222-3333-444444444444' } | Should -Throw '*not usable*'
        $target | Should -Not -Exist
        { Initialize-PostureClient } | Should -Throw '*-Path, or -ClientName*'
        { Initialize-PostureClient -LicensePath (Join-Path $script:Root 'missing.lic') } | Should -Throw '*No licence file*'
    }

    It 'works without a licence, reports the free tier, and keeps an existing profile unless it belongs to another tenant' {
        $target = Join-Path $script:Root 'clients' 'free'
        $r = Initialize-PostureClient -Path $target -ClientName 'Free Co' -TenantId $script:Tenant -PassThru
        $r.Licence.Valid | Should -BeFalse
        $r.Licence.Tier | Should -Be 'none'
        Join-Path $target 'tenantkeep.lic' | Should -Not -Exist
        (Get-Content -Raw (Join-Path $target 'profile.json') | ConvertFrom-Json -AsHashtable).clientName | Should -Be 'Free Co'
        Set-Content -LiteralPath (Join-Path $target 'profile.json') -Value (@{ tenantId = $script:Tenant; clientName = 'Edited' } | ConvertTo-Json)
        $null = Initialize-PostureClient -Path $target -ClientName 'Free Co' -TenantId $script:Tenant -PassThru
        (Get-Content -Raw (Join-Path $target 'profile.json') | ConvertFrom-Json -AsHashtable).clientName | Should -Be 'Edited' -Because 'an existing profile is left alone'
        { Initialize-PostureClient -Path $target -TenantId 'bbbbbbbb-1111-2222-3333-444444444444' } | Should -Throw '*already belongs to tenant*'
    }

    Context 'a tenant given by its domain' {
        # -TenantId takes a domain as well as an id, but the licence and the profile hold the tenant's id. The module
        # can match the two only from what it already has: the signed-in session's tenant id and initial domain.
        BeforeEach { InModuleScope TenantKeep.Posture { $script:PostureSession = $null } }
        AfterAll { InModuleScope TenantKeep.Posture { $script:PostureSession = $null } }

        It 'refuses a licence and a domain no sign-in matches to it, says what to do, and writes nothing' {
            $target = Join-Path $script:Root 'clients' 'domain-licence'
            $said = $(try { $null = Initialize-PostureClient -Path $target -LicensePath $script:Lic -TenantId 'contoso.onmicrosoft.com' -PassThru 3>$null; '' } catch { [string]$_.Exception.Message })
            $said | Should -Match ([regex]::Escape("is for tenant $($script:Tenant)"))
            $said | Should -Match 'Connect-PostureSession -TenantId contoso\.onmicrosoft\.com'
            $said | Should -Match ([regex]::Escape("-TenantId $($script:Tenant)"))
            $target | Should -Not -Exist
            # Either thing it says to do works.
            (Initialize-PostureClient -Path $target -LicensePath $script:Lic -TenantId $script:Tenant -PassThru).TenantId | Should -Be $script:Tenant
        }

        It 'refuses a domain that is not the tenant signed in to' {
            InModuleScope TenantKeep.Posture -Parameters @{ T = $script:Tenant } { $script:PostureSession = @{ tenantId = $T; tenantName = 'contoso' } }
            $target = Join-Path $script:Root 'clients' 'domain-fabrikam'
            { Initialize-PostureClient -Path $target -LicensePath $script:Lic -TenantId 'fabrikam.onmicrosoft.com' -PassThru 3>$null } | Should -Throw '*fabrikam.onmicrosoft.com*'
            $target | Should -Not -Exist
        }

        It 'matches the domain to the signed-in tenant, in any case, and then refuses a licence for another tenant' {
            InModuleScope TenantKeep.Posture -Parameters @{ T = $script:Tenant } { $script:PostureSession = @{ tenantId = $T; tenantName = 'contoso' } }
            $target = Join-Path $script:Root 'clients' 'domain-signed-in'
            $r = Initialize-PostureClient -Path $target -LicensePath $script:Lic -TenantId 'Contoso.OnMicrosoft.com' -PassThru -WarningVariable said
            $r.TenantId | Should -Be $script:Tenant
            $r.Licence.Valid | Should -BeTrue -Because $r.Licence.Reason
            $said | Should -BeNullOrEmpty -Because 'the sign-in says which tenant the domain is'

            InModuleScope TenantKeep.Posture { $script:PostureSession = @{ tenantId = 'bbbbbbbb-1111-2222-3333-444444444444'; tenantName = 'contoso' } }
            $other = Join-Path $script:Root 'clients' 'domain-other-tenant'
            { Initialize-PostureClient -Path $other -LicensePath $script:Lic -TenantId 'contoso.onmicrosoft.com' } | Should -Throw '*not usable*'
            $other | Should -Not -Exist
        }

        It 'without a licence, records the tenant id the sign-in gives for the domain, and never the domain itself' {
            $target = Join-Path $script:Root 'clients' 'domain-free'
            $r = Initialize-PostureClient -Path $target -ClientName 'Domain Co' -TenantId 'contoso.onmicrosoft.com' -PassThru
            $r.Next | Should -Be "Start-PostureRun -Client '$target' -TenantId contoso.onmicrosoft.com" -Because 'the first run signs in to the tenant named, and records its id'
            (Get-Content -Raw (Join-Path $target 'profile.json') | ConvertFrom-Json -AsHashtable).Contains('tenantId') | Should -BeFalse -Because 'Start-PostureRun compares the profile''s tenant with the id it signs in to'

            InModuleScope TenantKeep.Posture -Parameters @{ T = $script:Tenant } { $script:PostureSession = @{ tenantId = $T; tenantName = 'contoso' } }
            $signed = Join-Path $script:Root 'clients' 'domain-free-signed-in'
            $null = Initialize-PostureClient -Path $signed -ClientName 'Domain Co' -TenantId 'contoso.onmicrosoft.com' -PassThru
            (Get-Content -Raw (Join-Path $signed 'profile.json') | ConvertFrom-Json -AsHashtable).tenantId | Should -Be $script:Tenant
        }

        It 'shows a licensed folder''s licence as valid when it is set up again by a domain no sign-in matches' {
            $target = Join-Path $script:Root 'clients' 'domain-licensed-again'
            $null = Initialize-PostureClient -Path $target -LicensePath $script:Lic -PassThru
            $r = Initialize-PostureClient -Path $target -TenantId 'contoso.onmicrosoft.com' -PassThru 3>$null
            $r.Licence.Valid | Should -BeTrue -Because "the folder's licence is not compared with a domain ($($r.Licence.Reason))"
            $r.Licence.Tier | Should -Be 'full'
        }

        It 'keeps a folder whose profile names the tenant by id, and refuses it only for a domain that is another tenant' {
            $target = Join-Path $script:Root 'clients' 'domain-existing'
            $null = Initialize-PostureClient -Path $target -ClientName 'Existing Co' -TenantId $script:Tenant -PassThru
            { Initialize-PostureClient -Path $target -TenantId 'contoso.onmicrosoft.com' -PassThru 3>$null } | Should -Not -Throw -Because 'without a sign-in the domain cannot be told apart from the id'

            InModuleScope TenantKeep.Posture -Parameters @{ T = $script:Tenant } { $script:PostureSession = @{ tenantId = $T; tenantName = 'contoso' } }
            { Initialize-PostureClient -Path $target -TenantId 'contoso.onmicrosoft.com' -PassThru } | Should -Not -Throw -Because 'the domain is the tenant the profile names'

            InModuleScope TenantKeep.Posture { $script:PostureSession = @{ tenantId = 'bbbbbbbb-1111-2222-3333-444444444444'; tenantName = 'contoso' } }
            { Initialize-PostureClient -Path $target -TenantId 'contoso.onmicrosoft.com' -PassThru } | Should -Throw '*already belongs to tenant*'
            (Get-Content -Raw (Join-Path $target 'profile.json') | ConvertFrom-Json -AsHashtable).tenantId | Should -Be $script:Tenant
        }
    }

    It 'supports -WhatIf without creating the folder' {
        $target = Join-Path $script:Root 'clients' 'whatif'
        Initialize-PostureClient -Path $target -ClientName 'X' -WhatIf
        $target | Should -Not -Exist
    }
}
