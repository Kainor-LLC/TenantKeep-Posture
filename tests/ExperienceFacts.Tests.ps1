# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-experience-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Write = { param([string] $Dir, [string] $Name, $Data) New-Item -ItemType Directory -Path $Dir -Force | Out-Null; ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    $script:Facts = { param([string] $Dir) InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir } { param($D) Clear-PostureEvidenceCache; Get-PostureExperienceFact -Evidence $D } }
    # A tenant that holds every licence: these folders have no subscription list, and the checks are judged on their facts.
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    $script:Licensed = Write-TestLicensedProfile -Folder (Join-Path $script:Root 'licensed')
    $script:Checks = { param([string] $Dir) $r = Invoke-PostureChecks -Evidence $Dir -Domain experience -ProfilePath $script:Licensed -PassThru; $by = @{}; foreach ($x in $r.results) { $by[$x.id] = $x }; $by }
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Get-PostureExperienceFact' {
    It 'is unavailable without Entra or Intune evidence, even with a CA snapshot' {
        $d = Join-Path $script:Root 'ca-only'
        & $script:Write $d 'policies' @(@{ displayName = 'p'; state = 'enabled' })
        (& $script:Facts $d).available | Should -BeFalse
    }

    It 'reads OneDrive, Edge, the Enrollment Status Page, restore, Autopilot naming and branding' {
        $d = Join-Path $script:Root 'devices'
        & $script:Write $d '09-intune-config-profiles-settings-catalog' @(@{ Id = 'od'; Assignments = 1; Targets = @('group') }, @{ Id = 'edge'; Assignments = 1; Targets = @('group') }, @{ Id = 'draft'; Assignments = 0; Targets = @() })
        & $script:Write $d '09-intune-policy-settings' @(
            @{ PolicyId = 'od'; PolicyName = 'OneDrive'; SettingDefinitionId = 'device_vendor_msft_policy_config_onedrivengscv2~policy~onedrivengsc_silentaccountconfig'; Value = 'device_vendor_msft_policy_config_onedrivengscv2~policy~onedrivengsc_silentaccountconfig_1' }
            @{ PolicyId = 'draft'; PolicyName = 'Draft'; SettingDefinitionId = 'device_vendor_msft_policy_config_onedrivengscv2~policy~onedrivengsc_kfmsilentoptin'; Value = 'device_vendor_msft_policy_config_onedrivengscv2~policy~onedrivengsc_kfmsilentoptin_1' }
            @{ PolicyId = 'edge'; PolicyName = 'Edge lockdown'; SettingDefinitionId = 'device_vendor_msft_policy_config_microsoft_edge~policy~microsoft_edge_browsersignin'; Value = 'device_vendor_msft_policy_config_microsoft_edge~policy~microsoft_edge_browsersignin_0' }
        )
        & $script:Write $d '09-intune-enrollment-restrictions' @(@{ Type = 'windows10EnrollmentCompletionPageConfiguration'; Assignments = 1; ShowInstallationProgress = $true }, @{ Type = 'windowsRestoreDeviceEnrollmentConfiguration'; Assignments = 1; State = 'notConfigured' })
        & $script:Write $d '09-autopilot-profiles' @(@{ DisplayName = 'Standard'; DeviceNameTemplate = 'CTS-%SERIAL%'; Assignments = 1 }, @{ DisplayName = 'Kiosk'; DeviceNameTemplate = $null; Assignments = 1 })
        & $script:Write $d '01-company-branding' @{ Present = $true; HasBannerLogo = $true; HasSignInText = $true }
        $by = & $script:Checks $d
        $by['UX-001'].status | Should -Be 'fail' -Because 'the folder move sits in an unassigned policy'
        $by['UX-001'].observed['onedriveSilentSignIn'] | Should -BeTrue
        $by['UX-002'].status | Should -Be 'fail'
        $by['UX-002'].affected[0].name | Should -Be 'Edge lockdown'
        $by['UX-003'].status | Should -Be 'pass'
        $by['UX-004'].status | Should -Be 'fail'
        $by['UX-005'].affected.name | Should -Be @('Kiosk')
        $by['UX-006'].status | Should -Be 'pass'
    }

    It 'judges the Enrollment Status Page with <What> as <Expected>' -ForEach @(
        @{ What = 'one page, not known'; Values = @($null); Expected = 'notEvaluated' }
        @{ What = 'one not known beside one that is off'; Values = @($null, $false); Expected = 'notEvaluated' }
        @{ What = 'one not known beside one that is on'; Values = @($null, $true); Expected = 'pass' }
        @{ What = 'one page, off'; Values = @($false); Expected = 'fail' }
    ) {
        # The collector writes a value that is neither true nor false as null, and the page whose value is not known
        # could be the one that shows progress. The policy settings file is there so the folder is an Intune one.
        $d = Join-Path $script:Root "esp-$([guid]::NewGuid().ToString('n'))"
        & $script:Write $d '09-intune-policy-settings' @()
        & $script:Write $d '09-intune-enrollment-restrictions' @($Values | ForEach-Object { @{ Type = 'windows10EnrollmentCompletionPageConfiguration'; Assignments = 1; ShowInstallationProgress = $_ } })
        $r = (& $script:Checks $d)['UX-003']
        $r.status | Should -Be $Expected -Because "$What ($($r.reason))"
    }

    It 'flags short sign-in frequency for everyone but not for admin roles or risk, and judges self-service reset' {
        $d = Join-Path $script:Root 'access'
        & $script:Write $d 'policies' @(
            @{ displayName = 'Everyone 4h'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') } }; sessionControls = @{ signInFrequency = @{ isEnabled = $true; type = 'hours'; value = 4; frequencyInterval = 'timeBased' } } }
            @{ displayName = 'Admins 4h'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All'); includeRoles = @('62e90394-69f5-4237-9190-012177145e10') }; applications = @{ includeApplications = @('All') } }; sessionControls = @{ signInFrequency = @{ isEnabled = $true; type = 'hours'; value = 4; frequencyInterval = 'timeBased' } } }
            @{ displayName = 'Risky every time'; state = 'enabled'; conditions = @{ signInRiskLevels = @('high'); users = @{ includeUsers = @('All') }; applications = @{ includeApplications = @('All') } }; sessionControls = @{ signInFrequency = @{ isEnabled = $true; frequencyInterval = 'everyTime' } } }
            @{ displayName = 'Everyone 7d'; state = 'enabled'; conditions = @{ users = @{ includeUsers = @('All') } }; sessionControls = @{ signInFrequency = @{ isEnabled = $true; type = 'days'; value = 7; frequencyInterval = 'timeBased' } } }
        )
        & $script:Write $d '05-auth-registration' @(@{ UserType = 'member'; IsSsprEnabled = $true }, @{ UserType = 'member'; IsSsprEnabled = $false }, @{ UserType = 'guest'; IsSsprEnabled = $false })
        $by = & $script:Checks $d
        $by['UX-007'].affected.name | Should -Be @('Everyone 4h')
        $by['UX-008'].status | Should -Be 'fail'
        $by['UX-008'].observed['ssprEnabledPct'] | Should -Be 50 -Because 'guests are not counted'
    }

    It 'compares sign-in names with email and finds Last, First display names, and asks for a fresh collection on old evidence' {
        $d = Join-Path $script:Root 'users'
        & $script:Write $d '06-users' @(
            @{ UserPrincipalName = 'jane@contoso.example'; Mail = 'jane@contoso.example'; DisplayName = 'Jane Doe'; GivenName = 'Jane'; Surname = 'Doe'; UserType = 'Member'; AccountEnabled = $true }
            @{ UserPrincipalName = 'jsmith@contoso.onmicrosoft.com'; Mail = 'john.smith@contoso.example'; DisplayName = 'Smith, John'; GivenName = 'John'; Surname = 'Smith'; UserType = 'Member'; AccountEnabled = $true }
            @{ UserPrincipalName = 'ext#EXT#@contoso.example'; Mail = 'x@partner.example'; DisplayName = 'Partner, X'; UserType = 'Guest'; AccountEnabled = $true }
        )
        $by = & $script:Checks $d
        $by['UX-009'].affected.name | Should -Be @('jsmith@contoso.onmicrosoft.com')
        $by['UX-010'].affected.name | Should -Be @('Smith, John') -Because 'guests are someone else''s directory'
        $old = Join-Path $script:Root 'users-old'
        & $script:Write $old '06-users' @(@{ UserPrincipalName = 'jane@contoso.example'; DisplayName = 'Jane Doe'; UserType = 'Member'; AccountEnabled = $true })
        $f = & $script:Facts $old
        $f.notEvaluated['UX-009'] | Should -Match 'collected before'
    }

    It 'counts every mismatch when there are more than the 500 it lists' {
        $d = Join-Path $script:Root 'users-many'
        & $script:Write $d '06-users' @(1..620 | ForEach-Object { @{ UserPrincipalName = "u$_@contoso.onmicrosoft.com"; Mail = "user.$_@contoso.example"; DisplayName = "Person, Number$_"; GivenName = "Number$_"; Surname = 'Person'; UserType = 'Member'; AccountEnabled = $true } })
        $by = & $script:Checks $d
        foreach ($id in 'UX-009', 'UX-010') {
            $by[$id].status | Should -Be 'fail'
            $by[$id].affectedCount | Should -Be 620 -Because 'the count is of the tenant, not of the rows kept for the report'
            $by[$id].affectedListed | Should -Be 500
            @($by[$id].affected).Count | Should -Be 500
        }
    }
}

Describe 'More user experience checks' {
    BeforeAll {
        $script:Ux = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-ux2-$([guid]::NewGuid().ToString('n'))"
        $d = $script:Ux
        & $script:Write $d '02-authentication-methods-policy' @{
            registrationEnforcement = @{ authenticationMethodsRegistrationCampaign = @{ state = 'default' } }
            authenticationMethodConfigurations = @(@{ id = 'MicrosoftAuthenticator'; state = 'enabled'; includeTargets = @(@{ id = 'all_users'; authenticationMode = 'push' }) })
        }
        & $script:Write $d '02-auth-system-preferred' @{ State = 'disabled' }
        # Whom each policy reaches, from its count and the kinds of its targets (IntuneReachRollout.Tests.ps1).
        & $script:Write $d '09-intune-config-profiles-settings-catalog' @(@{ Id = 'win'; Assignments = 1; Targets = @('group') }, @{ Id = 'ios'; Assignments = 1; Targets = @('group') })
        & $script:Write $d '09-intune-policy-settings' @(
            @{ PolicyId = 'win'; PolicyName = 'Windows sign-in'; SettingDefinitionId = 'device_vendor_msft_policy_config_authentication_allowaadpasswordreset'; Value = 'device_vendor_msft_policy_config_authentication_allowaadpasswordreset_1' }
            @{ PolicyId = 'ios'; PolicyName = 'iOS SSO'; SettingDefinitionId = 'com.apple.extensiblesso_com.apple.extensiblesso_extensionidentifier'; Value = 'com.microsoft.azureauthenticator.ssoextension' }
        )
        & $script:Write $d '01-onprem-sync-features' @(@{ features = @{ passwordWritebackEnabled = $false } })
        & $script:Write $d '09-intune-config-profile-settings' @(
            @{ PolicyId = 'ring1'; PolicyName = 'Broad ring'; Type = 'windowsUpdateForBusinessConfiguration'; Setting = 'deadlineGracePeriodInDays'; Value = 0 }
            @{ PolicyId = 'ring2'; PolicyName = 'Pilot ring'; Type = 'windowsUpdateForBusinessConfiguration'; Setting = 'deadlineGracePeriodInDays'; Value = 2 }
        )
        # UX-017 judges a ring the template list says is assigned (IntuneAssignmentReach.Tests.ps1).
        & $script:Write $d '09-intune-config-profiles-templates' @(@{ Id = 'ring1'; Type = 'windowsUpdateForBusinessConfiguration'; Assignments = 1 }, @{ Id = 'ring2'; Type = 'windowsUpdateForBusinessConfiguration'; Assignments = 1 })
        & $script:Write $d '09-intune-app-protection-policies' @(
            @{ DisplayName = 'iOS apps'; Type = 'iosManagedAppProtection'; IsAssigned = $true; PinRequired = $true; FingerprintBlocked = $false; FaceIdBlocked = $true }
            @{ DisplayName = 'Android apps'; Type = 'androidManagedAppProtection'; IsAssigned = $true; PinRequired = $true; FingerprintBlocked = $false; FaceIdBlocked = $null }
        )
        & $script:Write $d '07-groups' @(@{ Id = 'g1'; DisplayName = 'E5 licence'; Licensed = $true }, @{ Id = 'g2'; DisplayName = 'Team'; Licensed = $false })
        & $script:Write $d '06-users' @(
            @{ UserPrincipalName = 'a@contoso.example'; Mail = 'a@contoso.example'; DisplayName = 'Ann A'; Surname = 'A'; UserType = 'Member'; AccountEnabled = $true; Department = 'Sales'; JobTitle = 'Rep' }
            @{ UserPrincipalName = 'b@contoso.example'; Mail = 'b@contoso.example'; DisplayName = 'Bob B'; Surname = 'B'; UserType = 'Member'; AccountEnabled = $true; Department = ''; JobTitle = 'Engineer' }
        )
        & $script:Write $d 'exo-13-external-in-outlook' @(@{ Enabled = $false })
        & $script:Write $d 'exo-01-orgconfig' @{ Name = 'contoso'; MailTipsAllTipsEnabled = $true; MailTipsExternalRecipientsTipsEnabled = $true; AutoExpandingArchiveEnabled = $false }
        & $script:Write $d 'exo-13-report-submission' @(@{ EnableReportToMicrosoft = $true })
        $pf = Join-Path $d 'profile.json'
        @{ version = 1; identityModel = 'hybrid-connect'; platforms = @('windows', 'iOS', 'android'); licenses = @('Intune', 'P1', 'E3'); thirdParty = @{ email = 'none'; mdm = 'none' } } | ConvertTo-Json -Depth 4 | Set-Content $pf
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
        $r = Invoke-PostureChecks -Evidence $d -Domain experience -ProfilePath $pf -PassThru
        $script:By = @{}; foreach ($x in $r.results) { $script:By[$x.id] = $x }
    }
    AfterAll { Remove-Item -LiteralPath $script:Ux -Recurse -Force -ErrorAction SilentlyContinue }

    It 'gives <Id> status <Status>' -ForEach @(
        @{ Id = 'UX-011'; Status = 'fail' }   # Authenticator set to push only
        @{ Id = 'UX-012'; Status = 'fail' }   # system-preferred MFA disabled
        @{ Id = 'UX-013'; Status = 'pass' }   # Microsoft-managed campaign
        @{ Id = 'UX-014'; Status = 'fail' }   # no passwordless experience setting
        @{ Id = 'UX-015'; Status = 'fail' }   # reset link on, but no writeback for a hybrid tenant
        @{ Id = 'UX-016'; Status = 'pass' }   # Enterprise SSO plug-in deployed
        @{ Id = 'UX-017'; Status = 'fail' }   # one ring with no grace period
        @{ Id = 'UX-018'; Status = 'fail' }   # iOS policy blocks Face ID
        @{ Id = 'UX-019'; Status = 'pass' }   # a group assigns licences
        @{ Id = 'UX-020'; Status = 'fail' }   # one of two members lacks a department
        @{ Id = 'UX-021'; Status = 'fail' }   # external tag off
        @{ Id = 'UX-022'; Status = 'pass' }   # MailTips for outside recipients on
        @{ Id = 'UX-023'; Status = 'pass' }   # Report button on
        @{ Id = 'UX-024'; Status = 'fail' }   # auto-expanding archiving off
    ) { $script:By[$Id].status | Should -Be $Status -Because ($script:By[$Id].reason) }

    It 'names what to fix' {
        @($script:By['UX-017'].affected.name) | Should -Be @('Broad ring')
        @($script:By['UX-018'].affected.name) | Should -Be @('iOS apps')
        $script:By['UX-020'].observed['profileCompletePct'] | Should -Be 50
    }
}

Describe 'Nothing to judge is not a pass (UX-017, UX-018)' {
    BeforeAll {
        $script:Nothing = {
            param([hashtable] $Files)
            $d = Join-Path $script:Root "none-$([guid]::NewGuid().ToString('n'))"
            # The domain answers only with some Entra or Intune evidence beside the file judged.
            & $script:Write $d '09-intune-policy-settings' @()
            foreach ($k in $Files.Keys) { & $script:Write $d $k $Files[$k] }
            $pf = Join-Path $d 'profile.json'
            @{ version = 1; platforms = @('windows', 'iOS', 'android'); licenses = @('Intune', 'P1'); thirdParty = @{ mdm = 'none' } } | ConvertTo-Json -Depth 4 | Set-Content $pf
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $r = Invoke-PostureChecks -Evidence $d -Domain experience -ProfilePath $pf -PassThru
            $by = @{}; foreach ($x in $r.results) { $by[$x.id] = $x }; $by
        }
    }

    It 'UX-017 is not applicable when Intune has no Windows update ring' {
        $r = (& $script:Nothing @{ '09-intune-config-profile-settings' = @(@{ PolicyId = 'p1'; PolicyName = 'Wi-Fi'; Type = 'windows10GeneralConfiguration'; Setting = 'wifiBlocked'; Value = $false }) })['UX-017']
        $r.status | Should -Be 'notApplicable' -Because 'no ring has no grace period to give'
        $r.reason | Should -Match 'update ring'
        (& $script:Nothing @{ '09-intune-config-profile-settings' = @() })['UX-017'].status | Should -Be 'notApplicable'
    }

    It 'UX-018 is not applicable when no app protection policy for phones is assigned' {
        $r = (& $script:Nothing @{ '09-intune-app-protection-policies' = @(@{ DisplayName = 'Draft'; Type = 'iosManagedAppProtection'; IsAssigned = $false; PinRequired = $true; FingerprintBlocked = $true; FaceIdBlocked = $true }) })['UX-018']
        $r.status | Should -Be 'notApplicable' -Because 'with no policy assigned there is no PIN to unlock with biometrics'
        $r.reason | Should -Match 'app protection policy'
        (& $script:Nothing @{ '09-intune-app-protection-policies' = @() })['UX-018'].status | Should -Be 'notApplicable'
    }

    It 'UX-017 and UX-018 have no answer, not "not applicable", when the files were read in part' {
        # The journal says the step wrote both files and then failed: the ring or the policy may be in what was not read.
        $d = Join-Path $script:Root "partial-$([guid]::NewGuid().ToString('n'))"
        & $script:Write $d '09-intune-policy-settings' @()
        & $script:Write $d '09-intune-config-profile-settings' @(@{ PolicyId = 'p1'; PolicyName = 'Wi-Fi'; Type = 'windows10GeneralConfiguration'; Setting = 'wifiBlocked'; Value = $false })
        & $script:Write $d '09-intune-app-protection-policies' @()
        $logs = InModuleScope TenantKeep.Posture -Parameters @{ D = $d } { (Get-PostureRunLayout -Folder $D).logs }
        New-Item -ItemType Directory -Path $logs -Force | Out-Null
        @(
            @{ kind = 'step'; state = 'started'; collector = 'Intune'; step = 'Profiles' }
            @{ kind = 'file'; name = '09-intune-config-profile-settings'; rows = 1; bytes = 100; collector = 'Intune'; step = 'Profiles' }
            @{ kind = 'file'; name = '09-intune-app-protection-policies'; rows = 0; bytes = 2; collector = 'Intune'; step = 'Profiles' }
            @{ kind = 'step'; state = 'failed'; collector = 'Intune'; step = 'Profiles'; cause = 'permission'; message = 'Some profiles could not be read: 403 Forbidden.' }
        ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath (Join-Path $logs 'journal.jsonl')
        $pf = Join-Path $d 'profile.json'
        @{ version = 1; platforms = @('windows', 'iOS', 'android'); licenses = @('Intune', 'P1'); thirdParty = @{ mdm = 'none' } } | ConvertTo-Json -Depth 4 | Set-Content $pf
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache; foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $d -Domain experience -ProfilePath $pf -PassThru).results) { $by[$x.id] = $x }
        foreach ($id in 'UX-017', 'UX-018') {
            $by[$id].status | Should -Be 'notEvaluated' -Because "${id}: what was not read may hold it"
            $by[$id].reason | Should -Match '^Read in part' -Because $id
        }
    }

    It 'UX-018 has no answer when a policy does not say whether it is assigned, or what kind it is' {
        $silent = (& $script:Nothing @{ '09-intune-app-protection-policies' = @(@{ DisplayName = 'iOS apps'; Type = 'iosManagedAppProtection'; PinRequired = $true; FingerprintBlocked = $true; FaceIdBlocked = $true }) })['UX-018']
        $silent.status | Should -Be 'notEvaluated' -Because 'the policy could be the one assigned'
        $kindless = (& $script:Nothing @{ '09-intune-app-protection-policies' = @(@{ DisplayName = 'Phones'; IsAssigned = $true; PinRequired = $true; FingerprintBlocked = $true; FaceIdBlocked = $true }) })['UX-018']
        $kindless.status | Should -Be 'notEvaluated' -Because 'a policy that does not say its kind could be for phones'
        $mixed = (& $script:Nothing @{ '09-intune-app-protection-policies' = @(@{ DisplayName = 'iOS apps'; Type = 'iosManagedAppProtection'; IsAssigned = $true; PinRequired = $true; FingerprintBlocked = $false; FaceIdBlocked = $false }, @{ DisplayName = 'Android apps'; Type = 'androidManagedAppProtection'; PinRequired = $true; FingerprintBlocked = $true }) })['UX-018']
        $mixed.status | Should -Be 'notEvaluated' -Because 'the policy that does not say whether it is assigned could block biometrics'
    }

    It 'UX-018 sends the person to the policy in Intune when a new collection reads it the same way (<What>)' -ForEach @(
        @{ What = 'no policy known to be assigned, one policy unsure'; Unsure = 1; Policies = @(@{ DisplayName = 'iOS apps'; Type = 'iosManagedAppProtection'; PinRequired = $true; FingerprintBlocked = $true; FaceIdBlocked = $true }); Look = 'the policy' }
        @{ What = 'none assigned blocks biometrics, two policies unsure'; Unsure = 2; Policies = @(@{ DisplayName = 'iOS apps'; Type = 'iosManagedAppProtection'; IsAssigned = $true; PinRequired = $true; FingerprintBlocked = $false; FaceIdBlocked = $false }, @{ DisplayName = 'Android apps'; Type = 'androidManagedAppProtection'; PinRequired = $true; FingerprintBlocked = $true }, @{ DisplayName = 'Phones'; PinRequired = $true }); Look = 'each policy' }
    ) {
        # The collector writes Type and IsAssigned from what Graph returned, so a row Graph left them out of reads the
        # same on a new collection.
        $r = (& $script:Nothing @{ '09-intune-app-protection-policies' = $Policies })['UX-018']
        $r.status | Should -Be 'notEvaluated' -Because $What
        $r.reason | Should -Match "Collect Intune again \([^)]*\); if the answer stays, check $Look in the Intune admin center\."
        $r.reason | Should -Match "\b$Unsure app protection $(if ($Unsure -eq 1) { 'policy in 09-intune-app-protection-policies\.json does' } else { 'policies in 09-intune-app-protection-policies\.json do' }) not say"
    }
}

Describe 'The Company Portal carries the organisation''s name (UX-025)' {
    # Maester's MT.1101: the default Intune branding profile has an organisation name or a privacy statement link, or
    # there is more than one branding profile. The check asks for the name on the default profile, with the support
    # phone number and email address (Zero Trust 24823; tests/IntuneHighestStandard.Tests.ps1).
    BeforeAll {
        $script:Branding = {
            param($Profiles)
            $d = Join-Path $script:Root "branding-$([guid]::NewGuid().ToString('n'))"
            & $script:Write $d '09-intune-policy-settings' @()
            if ($null -ne $Profiles) { & $script:Write $d '09-intune-branding' @($Profiles) }
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            (& $script:Checks $d)['UX-025']
        }
        $script:Default = @{ Id = 'b0'; ProfileName = 'Default'; IsDefault = $true; HasDisplayName = $false; HasPrivacyUrl = $false; HasSupportPhone = $true; HasSupportEmail = $true }
    }

    It 'gives <Status> when <What>' -ForEach @(
        @{ What = 'the default profile has the organisation name'; Status = 'pass'; Name = $true; Url = $false; Extra = $null }
        @{ What = 'the default profile has the privacy statement link and no name'; Status = 'fail'; Name = $false; Url = $true; Extra = $null }
        @{ What = 'the default profile is blank and another has the organisation name'; Status = 'fail'; Name = $false; Url = $false; Extra = @{ HasDisplayName = $true } }
        @{ What = 'the default profile is blank and another has the privacy statement link'; Status = 'fail'; Name = $false; Url = $false; Extra = @{ HasPrivacyUrl = $true } }
        @{ What = 'the default profile has the name and the other is blank'; Status = 'pass'; Name = $true; Url = $false; Extra = @{} }
        @{ What = 'two profiles exist and both are blank'; Status = 'fail'; Name = $false; Url = $false; Extra = @{} }
        @{ What = 'the default profile has neither and is the only one'; Status = 'fail'; Name = $false; Url = $false; Extra = $null }
    ) {
        $p = $script:Default.Clone(); $p.HasDisplayName = $Name; $p.HasPrivacyUrl = $Url
        $list = @($p); if ($null -ne $Extra) { $other = @{ Id = 'b1'; ProfileName = 'Sales'; IsDefault = $false; HasDisplayName = $false; HasPrivacyUrl = $false }; foreach ($k in $Extra.get_Keys()) { $other[$k] = $Extra[$k] }; $list += $other }
        $r = & $script:Branding $list
        $r.status | Should -Be $Status -Because $r.reason
    }

    It 'fails with no profile at all, or a single profile that is not the default' {
        (& $script:Branding @()).status | Should -Be 'fail'
        $p = $script:Default.Clone(); $p.IsDefault = $false; $p.HasDisplayName = $true
        (& $script:Branding @($p)).status | Should -Be 'fail' -Because 'Maester reads the default profile, and with one profile there is no other'
    }

    It 'judges the default profile among several, whatever the others say' {
        $named = $script:Default.Clone(); $named.HasDisplayName = $true
        $other = @{ Id = 'b1'; ProfileName = 'Sales'; IsDefault = $false; HasDisplayName = $false; HasPrivacyUrl = $false }
        foreach ($gone in 'HasDisplayName', 'HasPrivacyUrl', 'IsDefault') {
            $p = $other.Clone(); $p.Remove($gone)
            (& $script:Branding @($named, $p)).status | Should -Be 'pass' -Because "the default profile has it all, and $gone was not sent on another"
            (& $script:Branding @($script:Default, $p)).status | Should -Be 'fail' -Because 'the default profile has no name'
        }
        $unsaid = $named.Clone(); $unsaid.Remove('IsDefault')
        (& $script:Branding @($unsaid, $other)).status | Should -Be 'notEvaluated' -Because 'which profile is the default is not known'
    }

    It 'has no answer when the file was not collected, or the one profile does not say what Maester reads' {
        (& $script:Branding $null).status | Should -Be 'notEvaluated'
        $p = $script:Default.Clone(); $p.Remove('HasDisplayName')
        (& $script:Branding @($p)).status | Should -Be 'notEvaluated'
        $p = $script:Default.Clone(); $p.Remove('IsDefault')
        (& $script:Branding @($p)).status | Should -Be 'notEvaluated'
        $p = $script:Default.Clone(); $p.Remove('HasPrivacyUrl'); $p.HasDisplayName = $true
        (& $script:Branding @($p)).status | Should -Be 'pass' -Because 'the privacy statement link is not asked for beside the organisation name'
    }
}
