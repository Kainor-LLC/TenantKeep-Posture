# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-profile-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Skus = @(
        @{ skuPartNumber = 'SPB'; consumedUnits = 12; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM' }, @{ servicePlanName = 'INTUNE_A' }, @{ servicePlanName = 'ATP_ENTERPRISE' }, @{ servicePlanName = 'MDE_SMB' }, @{ servicePlanName = 'EXCHANGE_S_STANDARD' }) }
        @{ skuPartNumber = 'AAD_PREMIUM_P2'; consumedUnits = 2; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2' }, @{ servicePlanName = 'AAD_PREMIUM' }) }
    )
}

AfterAll {
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'Get-PostureLicenseToken' {
    It 'expands bundles into the tokens the catalog gates on' {
        InModuleScope TenantKeep.Posture -Parameters @{ S = $script:Skus } {
            Get-PostureLicenseToken -Sku $S | Should -Be @('BusinessPremium', 'Intune', 'IP1', 'MDE1', 'MDEBusiness', 'MDO1', 'P1', 'P2') -Because 'Defender for Business brings the Plan 1 features, and Business Premium manual labels'
        }
    }

    It 'reads the audit plan CSV-shaped rows too' {
        InModuleScope TenantKeep.Posture {
            $rows = @(@{ SkuPartNumber = 'SPE_E5'; ServicePlans = 'AAD_PREMIUM;AAD_PREMIUM_P2;WINDEFATP;THREAT_INTELLIGENCE;INTUNE_A;MIP_S_CLP2' })
            foreach ($t in 'M365E5', 'MDE1', 'MDO1', 'IP1', 'Purview') { Get-PostureLicenseToken -Sku $rows | Should -Contain $t -Because 'Plan 2 includes Plan 1, and Microsoft 365 E5 brings its whole feature list' }
            Get-PostureLicenseToken -Sku @(@{ SkuPartNumber = 'SPE_E5'; ServicePlans = 'WINDEFATP'; CapabilityStatus = 'Suspended' }) | Should -BeNullOrEmpty -Because 'a suspended subscription is not owned'
            Get-PostureLicenseToken -Sku @() | Should -BeNullOrEmpty
        }
    }
}

Describe 'The suite names' {
    It 'writes each suite''s own name for its part number, never the bare E5 that stands for both' {
        InModuleScope TenantKeep.Posture {
            $expect = [ordered]@{ SPE_E5 = 'M365E5'; ENTERPRISEPREMIUM = 'O365E5'; M365EDU_A5_FACULTY = 'M365A5'; IDENTITY_THREAT_PROTECTION = 'DefenderSuite' }
            foreach ($part in $expect.get_Keys()) {
                $got = @(Get-PostureLicenseToken -Sku @(@{ skuPartNumber = $part; capabilityStatus = 'Enabled'; servicePlans = @() }))
                $got | Should -Contain $expect[$part] -Because "$part is $($expect[$part])"
                $got | Should -Not -Contain 'E5'
            }
        }
    }

    It 'gives each name what its suite brings, and Office 365 E5 none of what only Microsoft 365 E5 has' {
        InModuleScope TenantKeep.Posture {
            $m365 = @(Expand-PostureLicenceToken -Token 'M365E5')
            foreach ($t in 'P1', 'P2', 'Intune', 'MDE2', 'MDO2', 'Purview') { $m365 | Should -Contain $t -Because 'Microsoft 365 E5 includes it (bundles.json)' }
            $o365 = @(Expand-PostureLicenceToken -Token 'O365E5')
            foreach ($t in 'MDO2', 'Purview') { $o365 | Should -Contain $t }
            foreach ($t in 'P1', 'P2', 'Intune', 'MDE1', 'MDE2', 'E5') { $o365 | Should -Not -Contain $t -Because 'Office 365 E5 has no Entra ID P1 or P2, no Intune and no Defender for Endpoint' }
            foreach ($t in 'P1', 'P2', 'MDE2') { @(Expand-PostureLicenceToken -Token 'DefenderSuite') | Should -Contain $t }
            @(Expand-PostureLicenceToken -Token 'E5') | Should -Be @('E5') -Because 'the bare E5 stands for either suite and is read where it was read before'
            (Get-PostureSuiteToken)['M365A5'].servicePlans | Should -Contain 'SAFEDOCS'
            (Get-PostureSuiteToken)['O365E5'].servicePlans | Should -Not -Contain 'SAFEDOCS'
        }
    }

    It 'judges a check gated on E5 for either E5 suite' {
        InModuleScope TenantKeep.Posture {
            $h = Get-PostureHeldLicence -Evidence $TestDrive -OrgProfile @{ present = $true; licenses = @('O365E5') }
            $h.gate | Should -Contain 'E5'
            $h.held | Should -Not -Contain 'E5' -Because 'a reader that takes E5 for Microsoft 365 E5 must not take Office 365 E5 for it'
        }
    }
}

Describe 'New-PostureProfile' {
    Context 'non-interactive' {
        It 'refuses a break-glass test date in the future, as Set-PostureAttestation does, and writes nothing' {
            $path = Join-Path $script:Root 'future.json'
            { New-PostureProfile -Path $path -NonInteractive -ClientName 'Contoso' -BreakGlassTestedUtc ([datetime]::UtcNow.AddDays(3)) } | Should -Throw '*in the future*'
            $path | Should -Not -Exist
            $null = New-PostureProfile -Path $path -NonInteractive -ClientName 'Contoso' -BreakGlassTestedUtc ([datetime]::UtcNow)
            (Get-Content -Raw -LiteralPath $path | ConvertFrom-Json).operations.breakGlassTestedUtc | Should -Not -BeNullOrEmpty
        }

        It 'writes defaults plus parameters and reads back through Import-PostureProfile' {
            $path = Join-Path $script:Root 'a' 'profile.json'
            $out = New-PostureProfile -Path $path -NonInteractive -Licenses P1, Intune -Platforms windows, macOS -BreakGlass 'bg01@contoso.example' -Thresholds @{ namePattern = '^CA\d{3} - '; maxExclusionGroupMembers = 10 } -ThirdParty @{ mfa = 'duo' } -Frameworks cisa-scuba -ClientName 'Contoso Ltd'
            $out | Should -Be $path
            $j = Get-Content -Raw $path | ConvertFrom-Json
            $j.version | Should -Be 1
            $j.clientName | Should -Be 'Contoso Ltd'
            $j.licenses | Should -Be @('P1', 'Intune')
            $j.platforms | Should -Be @('windows', 'macOS')
            $j.identityModel | Should -Be 'cloud-only'
            $j.thirdParty.mfa | Should -Be 'duo'
            $j.thirdParty.edr | Should -Be 'none'
            $j.thirdParty.cspm | Should -Be 'none'
            $j.frameworks | Should -Be @('cisa-scuba')
            $j.thresholds.namePattern | Should -Be '^CA\d{3} - '
            $j.thresholds.maxExclusionGroupMembers | Should -Be 10
            $j.thresholds.reportOnlyMaxDays | Should -Be 90
            $j.breakGlass | Should -Be @('bg01@contoso.example')
            $j.licensesSource | Should -Be 'manual'
            InModuleScope TenantKeep.Posture -Parameters @{ P = $path } {
                $m = Import-PostureProfile -Path $P
                $m.present | Should -BeTrue
                $m.licenses | Should -Be @('P1', 'Intune')
                $m.thresholds.namePattern | Should -Be '^CA\d{3} - '
                $m.breakGlass | Should -Be @('bg01@contoso.example')
            }
        }

        It 'edits an existing file: unspecified answers survive, createdUtc is kept' {
            $path = Join-Path $script:Root 'a' 'profile.json'
            $before = (Get-Content -Raw $path | ConvertFrom-Json).createdUtc
            $null = New-PostureProfile -Path $path -NonInteractive -Copilot pilot -Goal 'device-risk', 'copilot-data'
            (Get-Content -Raw $path | ConvertFrom-Json).goals | Should -Be @('device-risk', 'copilot-data') -Because 'the licensing advisor reads them'
            { New-PostureProfile -Path $path -NonInteractive -Goal 'world-peace' } | Should -Throw '*world-peace is not a goal*'
            $j = Get-Content -Raw $path | ConvertFrom-Json
            $j.copilot | Should -Be 'pilot'
            $j.licenses | Should -Be @('P1', 'Intune')
            $j.breakGlass | Should -Be @('bg01@contoso.example')
            $j.createdUtc | Should -Be $before
        }

        It 'records the organisation''s own registrations for the two sign-ins, as GUIDs, and keeps them on a rewrite' {
            $path = Join-Path $script:Root 'own-apps' 'profile.json'
            New-Item -ItemType Directory -Path (Split-Path $path -Parent) -Force | Out-Null
            $null = New-PostureProfile -Path $path -NonInteractive -ClientName 'Own' -ClientId '11111111-aaaa-bbbb-cccc-000000000001' -ServicesClientId '11111111-aaaa-bbbb-cccc-000000000002'
            $j = Get-Content -Raw $path | ConvertFrom-Json
            $j.clientId | Should -Be '11111111-aaaa-bbbb-cccc-000000000001'
            $j.servicesClientId | Should -Be '11111111-aaaa-bbbb-cccc-000000000002'
            $null = New-PostureProfile -Path $path -NonInteractive -Copilot pilot
            (Get-Content -Raw $path | ConvertFrom-Json).clientId | Should -Be '11111111-aaaa-bbbb-cccc-000000000001' -Because 'a rewrite keeps the answer'
            { New-PostureProfile -Path $path -NonInteractive -ClientId 'not-a-guid' } | Should -Throw
            { New-PostureProfile -Path $path -NonInteractive -ServicesClientId '11111111-aaaa-bbbb-cccc-00000000000' } | Should -Throw
        }

        It 'expands a tilde in -Path to the home root, because the file writer does not' {
            # The home root is a temporary folder: the test writes nothing under the real home folder.
            $script:FakeHome = Join-Path $script:Root 'home'
            Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $script:FakeHome }
            $expected = Join-Path $script:FakeHome 'tilde' 'profile.json'
            $out = New-PostureProfile -Path '~/tilde/profile.json' -NonInteractive -ClientName 'Tilde' -SharePointClientId '99999999-8888-7777-6666-555555555555' -TenantId '11111111-2222-3333-4444-555555555555'
            $out | Should -Be $expected
            $written = Get-Content -Raw $expected | ConvertFrom-Json
            $written.sharePointClientId | Should -Be '99999999-8888-7777-6666-555555555555'
            $written.tenantId | Should -Be '11111111-2222-3333-4444-555555555555'
            # Written again: the file under the home root is the existing one, and its answers are kept.
            $null = New-PostureProfile -Path '~/tilde/profile.json' -NonInteractive -Copilot pilot
            (Get-Content -Raw $expected | ConvertFrom-Json).clientName | Should -Be 'Tilde' -Because 'the existing file was read through the same ~'
        }

        It 'discovers licenses, platforms, identity model, BYOD, collaboration, Copilot, tenant and name from an evidence folder, and asks only the rest' {
            $ev = Join-Path $script:Root 'discover'
            New-Item -ItemType Directory -Path $ev -Force | Out-Null
            $w = { param([string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $ev "$Name.json") }
            & $w 'collection' @{ tenantId = '11111111-2222-3333-4444-555555555555' }
            & $w '01-organization' @(@{ id = 't'; displayName = 'Contoso Ltd'; onPremisesSyncEnabled = $true })
            & $w '01-domains' @(@{ Id = 'contoso.example'; AuthenticationType = 'Federated'; IsVerified = $true }, @{ Id = 'contoso.onmicrosoft.com'; AuthenticationType = 'Managed'; IsVerified = $true })
            & $w '01-subscribed-skus' @(
                @{ skuPartNumber = 'SPE_E5'; consumedUnits = 400; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2' }, @{ servicePlanName = 'INTUNE_A' }, @{ servicePlanName = 'THREAT_INTELLIGENCE' }, @{ servicePlanName = 'WINDEFATP' }) }
                @{ skuPartNumber = 'Microsoft_365_Copilot'; consumedUnits = 40; servicePlans = @(@{ servicePlanName = 'M365_COPILOT' }) }
            )
            & $w '09-intune-managed-devices' (@(1..60 | ForEach-Object { @{ OperatingSystem = 'Windows'; ManagedDeviceOwnerType = 'company' } }) + @(1..6 | ForEach-Object { @{ OperatingSystem = 'macOS'; ManagedDeviceOwnerType = 'company' } }) + @(@{ OperatingSystem = 'iOS'; ManagedDeviceOwnerType = 'personal' }))
            & $w '08-entra-devices' (@(1..30 | ForEach-Object { @{ OperatingSystem = 'IPhone' } }) + @(@{ OperatingSystem = 'Android' }, @{ OperatingSystem = 'Linux' }))
            & $w '09-intune-app-protection-policies' @(@{ Type = 'iosManagedAppProtection'; IsAssigned = $true })
            & $w '06-users-summary' @{ Total = 420; Members = 400; Guests = 20 }
            & $w 'spo-tenant-settings' @{ SharingCapability = 'ExternalUserSharingOnly'; ExternalUserExpirationRequired = $true; SharingDomainRestrictionMode = 'None' }
            $path = Join-Path $script:Root 'discovered-profile.json'
            $p = New-PostureProfile -Path $path -NonInteractive -Evidence $ev -Platforms windows, macOS, iOS, android -PassThru 6>$null
            @($p.licenses) | Should -Contain 'Copilot'
            @($p.licenses) | Should -Contain 'SAM' -Because 'Copilot includes SharePoint Advanced Management'
            @($p.platforms) | Should -Be @('windows', 'macOS', 'iOS', 'android') -Because 'the parameter wins over discovery'
            $p.identityModel | Should -Be 'hybrid-adfs'
            $p.byod | Should -Be 'mam'
            $p.externalCollaboration | Should -Be 'governed'
            $p.copilot | Should -Be 'pilot' -Because '40 seats for 400 members'
            $p.tenantId | Should -Be '11111111-2222-3333-4444-555555555555'
            $p.clientName | Should -Be 'Contoso Ltd'
            @($p.discovery.keys) | Should -Not -Contain 'platforms'
            @($p.discovery.keys) | Should -Contain 'identityModel'
            $p.discovery.sources.identityModel | Should -Match 'federated=1'
            InModuleScope TenantKeep.Posture -Parameters @{ Ev = $ev } {
                $d = Get-PostureProfileDiscovery -Evidence $Ev
                @($d.facts.platforms) | Should -Be @('iOS', 'macOS', 'windows') -Because 'Android and Linux have one device each, under the floor'
            }
        }

        It 'detects licenses from an evidence folder' {
            $ev = Join-Path $script:Root 'evidence'
            New-Item -ItemType Directory -Path $ev | Out-Null
            ConvertTo-Json -InputObject @(@{ SkuPartNumber = 'SPE_E3'; ServicePlans = 'AAD_PREMIUM;INTUNE_A' }) -Depth 5 | Set-Content (Join-Path $ev '01-subscribed-skus.json')
            $p = New-PostureProfile -Path (Join-Path $script:Root 'b.json') -NonInteractive -Evidence $ev -PassThru
            $p.licenses | Should -Be @('E3', 'Intune', 'IP1', 'MDE1', 'MDO1', 'P1') -Because 'Microsoft 365 E3 carries Defender for Endpoint P1, Defender for Office P1 and labels (Microsoft service plan list)'
            $p.licensesSource | Should -Match '^evidence:'
        }

        It 'records a licence the subscriptions cannot show as not known, and the Conditional Access checks that need it are judged' {
            # A government Business Premium: Entra ID P1 comes only as AAD_PREMIUM_GOV, a name the report does not list,
            # so the subscriptions cannot show P1. Detection leaves P1 out of the licences and records it as not known.
            $ev = Join-Path $script:Root 'gov-evidence'
            New-Item -ItemType Directory -Path $ev | Out-Null
            Copy-Item -Path (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot' '*') -Destination $ev -Recurse
            $plans = @('AAD_PREMIUM_GOV', 'INTUNE_A_GOV', 'EXCHANGE_S_STANDARD_GOV') | ForEach-Object { @{ servicePlanName = $_; servicePlanId = [guid]::NewGuid().ToString(); provisioningStatus = 'Success' } }
            ConvertTo-Json -InputObject @(@{ skuPartNumber = 'SPB_GOV'; skuId = [guid]::NewGuid().ToString(); capabilityStatus = 'Enabled'; consumedUnits = 10; prepaidUnits = @{ enabled = 10 }; servicePlans = @($plans) }) -Depth 6 | Set-Content (Join-Path $ev '01-subscribed-skus.json')
            $path = Join-Path $script:Root 'gov.json'
            $p = New-PostureProfile -Path $path -NonInteractive -Evidence $ev -PassThru
            @($p.licenses) | Should -Not -Contain 'P1'
            @($p.licensesUnknown['P1']) | Should -Be @('AAD_PREMIUM_GOV') -Because 'the profile says which plan leaves P1 unknown'
            $p1Checks = @(InModuleScope TenantKeep.Posture { (Import-PostureCheckCatalog).checks | Where-Object { [string]$_['domain'] -eq 'ca' -and @($_['license']) -contains 'P1' } | ForEach-Object { [string]$_['id'] } })
            $p1Checks.Count | Should -BeGreaterThan 5
            $results = @((Invoke-PostureChecks -Evidence $ev -Domain ca -ProfilePath $path -PassThru).results | Where-Object { $_.id -in $p1Checks })
            $results.Count | Should -Be $p1Checks.Count
            $gated = @($results | Where-Object { $_.status -eq 'notApplicable' -and [string]$_.reason -like 'Requires *' } | ForEach-Object { "$($_.id): $($_.reason)" })
            $gated | Should -BeNullOrEmpty -Because 'a licence not known is never gated as absent'
            @($results | Where-Object { $_.status -eq 'notEvaluated' -and -not $_.reason }).Count | Should -Be 0 -Because 'a check with no answer says why'
            # Named in the list by hand, P1 is held and no longer recorded as not known.
            $again = New-PostureProfile -Path $path -NonInteractive -Evidence $ev -Licenses Intune, P1 -PassThru
            @($again.licensesUnknown.get_Keys()) | Should -Not -Contain 'P1'
        }

        It 'reads a profile detected from Microsoft 365 A5 as complete, and one where a person added the suite name as written by hand' {
            # The report holds no feature list for Microsoft 365 A5. Detected from the subscription, the profile lists the
            # features its plans show beside M365A5, and a licence it does not list (Workload ID) is not held.
            $ev = Join-Path $script:Root 'a5-evidence'
            New-Item -ItemType Directory -Path $ev | Out-Null
            Copy-Item -Path (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot' '*') -Destination $ev -Recurse
            $plans = @('AAD_PREMIUM', 'AAD_PREMIUM_P2', 'INTUNE_A', 'WINDEFATP', 'ATP_ENTERPRISE', 'THREAT_INTELLIGENCE', 'EXCHANGE_S_ENTERPRISE', 'SAFEDOCS') | ForEach-Object { @{ servicePlanName = $_; servicePlanId = [guid]::NewGuid().ToString(); provisioningStatus = 'Success' } }
            ConvertTo-Json -InputObject @(@{ skuPartNumber = 'M365EDU_A5_FACULTY'; skuId = [guid]::NewGuid().ToString(); capabilityStatus = 'Enabled'; consumedUnits = 10; prepaidUnits = @{ enabled = 10 }; servicePlans = @($plans) }) -Depth 6 | Set-Content (Join-Path $ev '01-subscribed-skus.json')
            $path = Join-Path $script:Root 'a5.json'
            $p = New-PostureProfile -Path $path -NonInteractive -Evidence $ev -PassThru
            @($p.licenses) | Should -Contain 'M365A5'
            @($p.licenses) | Should -Not -Contain 'WorkloadID'
            $p.Contains('licensesUnknown') | Should -BeTrue -Because 'detection keeps its record'
            $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $ev -Domain ca -ProfilePath $path -PassThru).results) { $by[$x.id] = $x }
            foreach ($id in 'CA-026', 'CA-027') { $by[$id].status | Should -Be 'notApplicable' -Because "a detected profile without WorkloadID says the tenant does not hold it (${id}: $($by[$id].reason))" }
            # Written by hand the same suite name is not known to bring nothing, so nothing is gated out on it.
            $hand = Join-Path $script:Root 'a5-hand.json'
            $null = New-PostureProfile -Path $hand -NonInteractive -Licenses M365A5
            (Get-Content -Raw -LiteralPath $hand | ConvertFrom-Json -AsHashtable).Contains('licensesUnknown') | Should -BeFalse
            $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $ev -Domain ca -ProfilePath $hand -PassThru).results) { $by[$x.id] = $x }
            foreach ($id in 'CA-026', 'CA-027') { $by[$id].status | Should -Not -Be 'notApplicable' -Because "$id ($($by[$id].reason))" }
            # Added by hand to a detected profile that did not have it, the suite name drops the record: its features may
            # be missing from the list, so the profile is read as written by hand. One detection wrote keeps the record.
            $added = Join-Path $script:Root 'a5-added.json'
            Copy-Item -LiteralPath $path -Destination $added
            $null = New-PostureProfile -Path $added -NonInteractive -Licenses @(@($p.licenses) + 'M365G5')
            (Get-Content -Raw -LiteralPath $added | ConvertFrom-Json -AsHashtable).Contains('licensesUnknown') | Should -BeFalse -Because 'M365G5 was added by hand'
            $null = New-PostureProfile -Path $path -NonInteractive -Licenses @($p.licenses)
            (Get-Content -Raw -LiteralPath $path | ConvertFrom-Json -AsHashtable).Contains('licensesUnknown') | Should -BeTrue -Because 'detection wrote M365A5'
            # Cut down by hand to the suite name, the list leaves out P1 and P2 that detection wrote: the record goes, and
            # no check is gated out on the licences the subscriptions carry.
            $cut = Join-Path $script:Root 'a5-cut.json'
            Copy-Item -LiteralPath $path -Destination $cut
            $null = New-PostureProfile -Path $cut -NonInteractive -Licenses M365A5
            (Get-Content -Raw -LiteralPath $cut | ConvertFrom-Json -AsHashtable).Contains('licensesUnknown') | Should -BeFalse -Because 'the list no longer holds what detection wrote'
            $ca1 = @((Invoke-PostureChecks -Evidence $ev -Domain ca -ProfilePath $cut -PassThru).results | Where-Object { $_.id -eq 'CA-001' })[0]
            $ca1.status | Should -Not -Be 'notApplicable' -Because "CA-001 ($($ca1.reason))"
        }

        It 'reads a licence the profile records as not known as neither held nor missing' {
            InModuleScope TenantKeep.Posture {
                $h = Get-PostureHeldLicence -Evidence $TestDrive -OrgProfile @{ present = $true; licenses = @('Intune'); licensesUnknown = @{ P1 = @('AAD_PREMIUM_GOV') } }
                $h.cannotShow | Should -Contain 'P1'
                Test-PostureHeldToken -Held $h -Token 'P1' | Should -BeNullOrEmpty -Because 'not known is neither yes nor no'
                Test-PostureHeldToken -Held $h -Token 'Intune' | Should -BeTrue
                Test-PostureHeldToken -Held $h -Token 'MDE2' | Should -BeFalse
            }
        }

        It 'detects licenses from Graph with a read-only scope' {
            Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'a'; AuthType = 'Delegated'; Scopes = @('Organization.Read.All') } }
            Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest { @{ value = $script:Skus } }
            $p = New-PostureProfile -Path (Join-Path $script:Root 'c.json') -NonInteractive -FromGraph -PassThru
            $p.licenses | Should -Contain 'BusinessPremium'
            $p.licensesSource | Should -Match '^graph:\d{4}-\d{2}-\d{2}$'
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://graph.microsoft.com/v1.0/subscribedSkus' }
        }

        It 'refuses -FromGraph without a suitable scope' {
            Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 't'; Account = 'a'; AuthType = 'Delegated'; Scopes = @('User.Read') } }
            { New-PostureProfile -Path (Join-Path $script:Root 'd.json') -NonInteractive -FromGraph } | Should -Throw '*needs one of: Organization.Read.All, Directory.Read.All*'
        }

        It 'honours -WhatIf' {
            $path = Join-Path $script:Root 'whatif.json'
            New-PostureProfile -Path $path -NonInteractive -WhatIf
            $path | Should -Not -Exist
        }
    }

    Context 'interactive' {
        It 'leaves a break-glass test date in the future blank, with a warning, and takes one of today' {
            Mock -ModuleName TenantKeep.Posture Read-PostureAnswer { if ($Question -like 'When were the break-glass*') { '2999-01-01' } else { $Default } }
            $p = New-PostureProfile -Path (Join-Path $script:Root 'bg-ahead.json') -PassThru -WarningVariable warned -WarningAction SilentlyContinue
            @($warned | Where-Object { $_ -match '2999-01-01 is in the future; left blank' }).Count | Should -Be 1
            $p.operations.breakGlassTestedUtc | Should -BeNullOrEmpty
            Mock -ModuleName TenantKeep.Posture Read-PostureAnswer { if ($Question -like 'When were the break-glass*') { [datetime]::UtcNow.ToString('o') } else { $Default } }
            $p = New-PostureProfile -Path (Join-Path $script:Root 'bg-today.json') -PassThru -WarningVariable warned -WarningAction SilentlyContinue
            @($warned).Count | Should -Be 0
            $p.operations.breakGlassTestedUtc | Should -Not -BeNullOrEmpty
        }

        It 'asks every question with defaults and writes the answers' {
            Mock -ModuleName TenantKeep.Posture Read-PostureAnswer {
                switch -Wildcard ($Question) {
                    'Client or tenant*' { 'Fabrikam' }
                    'Licenses present*' { @('E5', 'P2') }
                    'Platforms in scope*' { @('windows', 'linux') }
                    'Identity model*' { 'hybrid-connect' }
                    'Third-party endpoint detection*' { 'sentinelone' }
                    'Azure footprint*' { 'workloads' }
                    'Third-party cloud security posture (Wiz, *' { 'Wiz' }
                    'Regulated frameworks*' { @('hipaa', 'iso27001') }
                    'Threshold maxPermanentGlobalAdmins*' { '4' }
                    'Threshold namePattern*' { '^CA-' }
                    'Break-glass*' { @('bg@fabrikam.example') }
                    'Partner domains*' { @('@Supplier.example', 'law.example', 'someone@other.example', 'not-a-domain') }
                    'Where should the run folders go*' { '~/Clients/Fabrikam/Runs' }
                    default { $Default }
                }
            }
            $p = New-PostureProfile -Path (Join-Path $script:Root 'i.json') -PassThru
            $p.clientName | Should -Be 'Fabrikam'
            $p.licenses | Should -Be @('E5', 'P2')
            $p.platforms | Should -Be @('windows', 'linux')
            $p.identityModel | Should -Be 'hybrid-connect'
            $p.byod | Should -Be 'mam'
            $p.thirdParty.edr | Should -Be 'sentinelone'
            $p.thirdParty.cspm | Should -Be 'Wiz'
            $p.thirdParty.mfa | Should -Be 'none'
            $p.frameworks | Should -Be @('hipaa', 'iso27001')
            $p.thresholds.maxPermanentGlobalAdmins | Should -Be 4
            $p.thresholds.namePattern | Should -Be '^CA-'
            $p.thresholds.staleDeviceDays | Should -Be 90
            $p.breakGlass | Should -Be @('bg@fabrikam.example')
            $p.partnerDomains | Should -Be @('supplier.example', 'law.example') -Because 'the wizard takes what -PartnerDomains takes'
            $p.outputRoot | Should -Be '~/Clients/Fabrikam/Runs'
            Should -Invoke -ModuleName TenantKeep.Posture Read-PostureAnswer -Times 36 -Exactly -Because 'client, licenses, platforms, identity, byod, external, copilot, azure, eleven third-party categories, goals, frameworks, eight thresholds, break-glass, break-glass test date, Message Center owner, audience, cadence, run folder'
        }

        It 'keeps keys it does not own, such as attestations, when it rewrites the file' {
            $path = Join-Path $script:Root 'keep.json'
            @{ version = 1; clientName = 'Keep'; attestations = @{ dspmReviewedUtc = '2026-11-02T00:00:00Z' }; handAdded = 'yes' } | ConvertTo-Json | Set-Content $path
            $p = New-PostureProfile -Path $path -NonInteractive -PassThru
            $p.attestations.dspmReviewedUtc | Should -Not -BeNullOrEmpty
            $p.handAdded | Should -Be 'yes'
            (Get-Content -Raw $path) | Should -Match 'dspmReviewedUtc'
        }

        It 'keeps a date in an existing profile as the text it was, an offset date and a Z date alike' {
            # Read as ConvertFrom-Json reads it, a date-like string becomes a DateTime and is written back in another
            # form (the offset turned into local time, the Z date losing its Z on some versions).
            $path = Join-Path $script:Root 'dates.json'
            [ordered]@{
                version      = 1; clientName = 'Dates'; createdUtc = '2026-11-15T02:03:22+02:00'
                operations   = [ordered]@{ breakGlassTestedUtc = '2026-11-15T02:03:22Z'; messageCenterOwner = $null }
                attestations = [ordered]@{ dspmReviewedUtc = '2026-11-15T02:03:22+02:00' }
            } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $path
            $null = New-PostureProfile -Path $path -NonInteractive -Copilot pilot
            $raw = Get-Content -Raw -LiteralPath $path
            $raw | Should -Match ([regex]::Escape('"createdUtc": "2026-11-15T02:03:22+02:00"'))
            $raw | Should -Match ([regex]::Escape('"breakGlassTestedUtc": "2026-11-15T02:03:22Z"'))
            $raw | Should -Match ([regex]::Escape('"dspmReviewedUtc": "2026-11-15T02:03:22+02:00"'))
            $raw | Should -Match '"copilot": "pilot"' -Because 'the update itself was written'
        }

        It 'does not ask about a cloud security posture product when the Azure answer is none, and keeps the one it had' {
            $path = Join-Path $script:Root 'no-azure.json'
            @{ version = 1; azure = 'workloads'; thirdParty = @{ edr = 'none'; cspm = 'Wiz' } } | ConvertTo-Json -Depth 4 | Set-Content $path
            Mock -ModuleName TenantKeep.Posture Read-PostureAnswer { if ($Question -like 'Azure footprint*') { 'none' } else { $Default } }
            $p = New-PostureProfile -Path $path -Force -PassThru
            $p.azure | Should -Be 'none'
            $p.thirdParty.cspm | Should -Be 'Wiz' -Because 'a question that is not asked changes nothing'
            Should -Invoke -ModuleName TenantKeep.Posture Read-PostureAnswer -Times 0 -Exactly -ParameterFilter { $Question -like 'Third-party cloud security posture*' }
            Should -Invoke -ModuleName TenantKeep.Posture Read-PostureAnswer -Times 1 -Exactly -ParameterFilter { $Question -like 'Third-party endpoint detection*' }
        }

        It 'gains the cloud security posture category, at none, when it rewrites a profile written before it existed' {
            $path = Join-Path $script:Root 'old-categories.json'
            @{ version = 1; clientName = 'Old'; thirdParty = @{ email = 'none'; edr = 'CrowdStrike'; mfa = 'none' } } | ConvertTo-Json -Depth 4 | Set-Content $path
            InModuleScope TenantKeep.Posture -Parameters @{ P = $path } { param($P) (Import-PostureProfile -Path $P).thirdParty.Contains('cspm') | Should -BeFalse -Because 'reading an old profile adds nothing to it' }
            $p = New-PostureProfile -Path $path -NonInteractive -PassThru
            $p.thirdParty.edr | Should -Be 'CrowdStrike'
            $p.thirdParty.cspm | Should -Be 'none'
        }

        It 'records -PartnerDomains, keeps the ones the file has, and gains the key in a profile written before it' {
            $path = Join-Path $script:Root 'partners.json'
            @{ version = 1; clientName = 'Old' } | ConvertTo-Json | Set-Content $path
            $p = New-PostureProfile -Path $path -NonInteractive -PassThru
            @($p.partnerDomains).Count | Should -Be 0
            (New-PostureProfile -Path $path -NonInteractive -PartnerDomains 'Supplier.example', '@law.example' -PassThru).partnerDomains | Should -Be @('supplier.example', 'law.example')
            (New-PostureProfile -Path $path -NonInteractive -PassThru).partnerDomains | Should -Be @('supplier.example', 'law.example')
            { New-PostureProfile -Path $path -NonInteractive -PartnerDomains 'someone@law.example' } | Should -Throw
        }

        It 'records -OutputRoot, and a blank wizard answer leaves it unset' {
            $p = New-PostureProfile -Path (Join-Path $script:Root 'out.json') -NonInteractive -OutputRoot '/data/runs' -PassThru
            $p.outputRoot | Should -Be '/data/runs'
            Mock -ModuleName TenantKeep.Posture Read-PostureAnswer { $Default }
            $q = New-PostureProfile -Path (Join-Path $script:Root 'out2.json') -Force -PassThru
            $q.outputRoot | Should -BeNullOrEmpty -Because 'the default place is not written out'
        }

        It 'asks before overwriting and respects no' {
            $path = Join-Path $script:Root 'i.json'
            Mock -ModuleName TenantKeep.Posture Read-PostureAnswer { if ($Question -like 'Overwrite*') { 'no' } else { $Default } }
            $stamp = (Get-Item $path).LastWriteTimeUtc
            $out = New-PostureProfile -Path $path -WarningAction SilentlyContinue
            $out | Should -BeNullOrEmpty
            (Get-Item $path).LastWriteTimeUtc | Should -Be $stamp
        }
    }
}

Describe 'Read-PostureAnswer' {
    It 'validates choices, takes the default on empty input, splits lists' {
        InModuleScope TenantKeep.Posture {
            Mock Read-Host { '' }
            Read-PostureAnswer -Question 'q' -Choices @('a', 'b') -Default 'b' | Should -Be 'b'
            Mock Read-Host { 'A' }
            Read-PostureAnswer -Question 'q' -Choices @('a', 'b') -Default 'b' | Should -Be 'a' -Because 'the canonical spelling comes back'
            Mock Read-Host { 'a, b ,b' }
            Read-PostureAnswer -Question 'q' -Choices @('a', 'b') -Default @() -Multi | Should -Be @('a', 'b', 'b')
            $script:Calls = 0
            Mock Read-Host { $script:Calls++; if ($script:Calls -eq 1) { 'zzz' } else { 'a' } }
            Read-PostureAnswer -Question 'q' -Choices @('a', 'b') -Default 'b' | Should -Be 'a' -Because 'an invalid answer re-asks'
        }
    }
}
