# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-email-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    # A tenant that holds every licence: this made-up evidence has no subscription list, and the checks are judged on
    # their facts, not on the licence gate.
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    $script:Licensed = Write-TestLicensedProfile -Folder (Join-Path $script:Root 'licensed')
    $script:Write = { param([string] $Dir, [string] $Name, $Data) New-Item -ItemType Directory -Path $Dir -Force | Out-Null; ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    $script:Facts = {
        param([string] $Dir, [hashtable] $Thresholds = @{}, [hashtable] $OrgProfile = @{})
        InModuleScope TenantKeep.Posture -Parameters @{ D = $Dir; T = $Thresholds; P = $OrgProfile } { Get-PostureEmailFact -Evidence $D -OrgProfile $P -Thresholds $T -AsOf ([datetime]::new(2026, 10, 14, 0, 0, 0, [System.DateTimeKind]::Utc)) }
    }
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Get-PostureEmailFact' {
    It 'is unavailable with a reason when no exo file exists' {
        $d = Join-Path $script:Root 'empty'; New-Item -ItemType Directory -Path $d | Out-Null
        $r = & $script:Facts $d
        $r.available | Should -BeFalse
        $r.reason | Should -Match 'Connect-ExchangeOnline'
    }

    It 'grades DMARC against the threshold and SPF against hard fail and the lookup limit' {
        $d = Join-Path $script:Root 'dns'
        & $script:Write $d 'exo-02-accepted-domains' @(@{ DomainName = 'a.example'; DomainType = 'Authoritative' })
        & $script:Write $d 'dns-01-mail-records' @(
            @{ Domain = 'a.example'; MX = '0 x'; SPF = 'v=spf1 include:one.example ~all'; DMARC = 'v=DMARC1; p=quarantine; rua=mailto:d@a.example'; MTASTS = ''; TLSRPT = '' }
            @{ Domain = 'b.example'; MX = '0 x'; SPF = 'v=spf1 include:1 include:2 include:3 include:4 include:5 include:6 include:7 include:8 include:9 a mx -all'; DMARC = 'v=DMARC1; p=reject'; MTASTS = 'v=STSv1; id=1'; TLSRPT = 'v=TLSRPTv1; rua=mailto:t@b.example' }
            @{ Domain = 'c.example'; MX = ''; SPF = ''; DMARC = ''; MTASTS = ''; TLSRPT = '' }
        )
        $strict = (& $script:Facts $d)
        $strict.facts.dmarcGaps | Should -Be 3 -Because 'quarantine is below reject, reject without rua, and none'
        $strict.facts.spfGaps | Should -Be 3 -Because 'soft fail, 11 lookups, missing'
        $strict.facts.mtaStsGaps | Should -Be 2
        @($strict.affected.spfGaps | Where-Object { $_.name -eq 'b.example' })[0].detail | Should -Match '11 lookup'
        $lenient = (& $script:Facts $d @{ minDmarcPolicy = 'quarantine'; spfRequireHardFail = $false })
        $lenient.facts.dmarcGaps | Should -Be 2
        $lenient.facts.spfGaps | Should -Be 2
    }

    It 'joins shared mailboxes to 06-users for the sign-in state and marks EM-018 when users are missing' {
        $d = Join-Path $script:Root 'shared'
        & $script:Write $d 'exo-02-accepted-domains' @(@{ DomainName = 'a.example'; DomainType = 'Authoritative' })
        & $script:Write $d 'exo-09-mailboxes' @(
            @{ UserPrincipalName = 's1@a.example'; RecipientTypeDetails = 'SharedMailbox'; ExternalDirectoryObjectId = 'id1'; ForwardingSmtpAddress = $null; ForwardingAddress = $null }
            @{ UserPrincipalName = 's2@a.example'; RecipientTypeDetails = 'SharedMailbox'; ExternalDirectoryObjectId = 'id2'; ForwardingSmtpAddress = $null; ForwardingAddress = $null }
            @{ UserPrincipalName = 'u@a.example'; RecipientTypeDetails = 'UserMailbox'; ExternalDirectoryObjectId = 'id3'; ForwardingSmtpAddress = 'smtp:x@a.example'; ForwardingAddress = $null }
        )
        $without = & $script:Facts $d
        $without.notEvaluated['EM-018'] | Should -Match '06-users'
        $without.facts.mailboxesForwardingExternally | Should -Be 0 -Because 'the forward targets an accepted domain'
        & $script:Write $d '06-users' @(@{ Id = 'id1'; AccountEnabled = $true }, @{ Id = 'id2'; AccountEnabled = $false }, @{ Id = 'id3'; AccountEnabled = $true })
        $with = & $script:Facts $d
        $with.facts.sharedMailboxesSignInEnabled | Should -Be 1
        $with.affected.sharedMailboxesSignInEnabled[0].name | Should -Be 's1@a.example'
    }

    It 'EM-018 says one row or several do not say what kind of mailbox it is or they are' {
        # Before 2026-12-09 one row read "does not say what kind of mailbox they are".
        $d = Join-Path $script:Root 'no-kind'
        $row = { param([string] $Upn, [string] $Id, $Kind) $m = @{ UserPrincipalName = $Upn; ExternalDirectoryObjectId = $Id; ForwardingSmtpAddress = $null; ForwardingAddress = $null }; if ($Kind) { $m.RecipientTypeDetails = $Kind }; $m }
        & $script:Write $d 'exo-02-accepted-domains' @(@{ DomainName = 'a.example'; DomainType = 'Authoritative' })
        & $script:Write $d '06-users' @(@{ Id = 'id1'; AccountEnabled = $true }, @{ Id = 'id2'; AccountEnabled = $true }, @{ Id = 'id3'; AccountEnabled = $true })
        & $script:Write $d 'exo-09-mailboxes' @((& $row 's1@a.example' 'id1' 'SharedMailbox'), (& $row 'x@a.example' 'id2' $null))
        (& $script:Facts $d).notEvaluated['EM-018'] | Should -Match '^1 row of exo-09-mailboxes\.json does not say what kind of mailbox it is, so which are shared is not known\.$'
        & $script:Write $d 'exo-09-mailboxes' @((& $row 's1@a.example' 'id1' 'SharedMailbox'), (& $row 'x@a.example' 'id2' $null), (& $row 'y@a.example' 'id3' $null))
        (& $script:Facts $d).notEvaluated['EM-018'] | Should -Match '^2 rows of exo-09-mailboxes\.json do not say what kind of mailbox they are, so which are shared is not known\.$'
    }

    It 'counts a forward to a recipient as external only when the recipient is not one of the mailboxes' {
        # ForwardingAddress names a recipient in the directory: a mailbox of the organisation, or a contact or mail
        # user that may deliver outside. Only the mailbox list is collected, so a recipient it does not hold is not
        # known to be either.
        $mailbox = { param([string] $Upn, [string] $Name, $Smtp = $null, $Recipient = $null) @{ UserPrincipalName = $Upn; DisplayName = $Name; RecipientTypeDetails = 'UserMailbox'; ExternalDirectoryObjectId = "id-$Name"; ForwardingSmtpAddress = $Smtp; ForwardingAddress = $Recipient } }
        $d = Join-Path $script:Root 'forward-internal'
        & $script:Write $d 'exo-02-accepted-domains' @(@{ DomainName = 'a.example'; DomainType = 'Authoritative' })
        & $script:Write $d 'exo-09-mailboxes' @((& $mailbox 'u@a.example' 'User' $null 'id-Billing Team'), (& $mailbox 'billing@a.example' 'Billing Team'), (& $mailbox 'v@a.example' 'Vera' $null 'billing@a.example'))
        $r = & $script:Facts $d
        $r.facts.mailboxesForwardingExternally | Should -Be 0 -Because 'both forwards go to a mailbox of the organisation, by directory id and by address'
        $r.notEvaluated.Contains('EM-016') | Should -BeFalse

        # A display name is not unique: a contact for a personal address can carry the same name as a mailbox.
        $d = Join-Path $script:Root 'forward-same-name'
        & $script:Write $d 'exo-02-accepted-domains' @(@{ DomainName = 'a.example'; DomainType = 'Authoritative' })
        & $script:Write $d 'exo-09-mailboxes' @((& $mailbox 'jane@a.example' 'Jane Doe' $null 'Jane Doe'))
        $r = & $script:Facts $d
        $r.facts.mailboxesForwardingExternally | Should -BeNullOrEmpty -Because 'a recipient known only by a display name a mailbox shares is not known to be that mailbox'
        $r.notEvaluated['EM-016'] | Should -Match 'Jane Doe'

        $d = Join-Path $script:Root 'forward-unknown'
        & $script:Write $d 'exo-02-accepted-domains' @(@{ DomainName = 'a.example'; DomainType = 'Authoritative' })
        & $script:Write $d 'exo-09-mailboxes' @((& $mailbox 'u@a.example' 'User' $null 'Vendor Contact'), (& $mailbox 'billing@a.example' 'Billing Team'))
        $r = & $script:Facts $d
        $r.facts.mailboxesForwardingExternally | Should -BeNullOrEmpty -Because 'a recipient that is not a mailbox may be a contact outside, or not'
        $r.notEvaluated['EM-016'] | Should -Match 'Vendor Contact'

        $d = Join-Path $script:Root 'forward-mixed'
        & $script:Write $d 'exo-02-accepted-domains' @(@{ DomainName = 'a.example'; DomainType = 'Authoritative' })
        & $script:Write $d 'exo-09-mailboxes' @((& $mailbox 'u@a.example' 'User' $null 'Vendor Contact'), (& $mailbox 'w@a.example' 'Wes' 'smtp:wes@mail.example'), (& $mailbox 'x@a.example' 'Xan' $null 'xan@elsewhere.example'))
        $r = & $script:Facts $d
        $r.facts.mailboxesForwardingExternally | Should -Be 2 -Because 'an address outside the accepted domains is outside, whichever field holds it'
        @($r.affected.mailboxesForwardingExternally.name) | Should -Be @('w@a.example', 'x@a.example')
        $r.notes['EM-016'] | Should -Match 'Vendor Contact'
    }

    It 'expects Safe Documents with E5 in the profile, and with no subscription list has no answer from any other profile' {
        $d = Join-Path $script:Root 'mdo'
        & $script:Write $d 'exo-02-accepted-domains' @()
        & $script:Write $d 'exo-05-mdo-safelinks' @(@{ Name = 'p'; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true; EnableSafeLinksForOffice = $true })
        & $script:Write $d 'exo-05-mdo-safeattachments' @(@{ Name = 'p'; Enable = $true; Action = 'DynamicDelivery' })
        & $script:Write $d 'exo-05-mdo-global' @{ EnableATPForSPOTeamsODB = $true; EnableSafeDocs = $false }
        # A profile can only confirm Safe Documents, so a list without a licence that brings it cannot say it is not
        # held. A bare E5, written before the suite names, confirms it as it did before them.
        (& $script:Facts $d @{} @{ present = $true; licenses = @('BusinessPremium', 'MDO1') }).facts.safeDocumentsExpected | Should -BeNullOrEmpty
        (& $script:Facts $d @{} @{ present = $true; licenses = @('E5') }).facts.safeDocumentsExpected | Should -BeTrue
        # Microsoft's Safe Documents page: the SAFEDOCS plan is in Microsoft 365 A5, E5, G5 and Microsoft Defender
        # Suite, and users don't need Defender for Endpoint.
        (& $script:Facts $d @{} @{ present = $true; licenses = @('MDE2') }).facts.safeDocumentsExpected | Should -BeNullOrEmpty
        (& $script:Facts $d).facts.safeAttachmentsEnabled | Should -BeTrue
    }

    Context 'Safe Documents expected, read from the licences the engine''s gate reads (EM-005)' {
        BeforeAll {
            # Evidence where everything EM-005 asks for is on except Safe Documents, judged with a profile that is
            # there and names no licence: the engine then reads what the tenant holds from 01-subscribed-skus.
            $script:SafeDocs = {
                param([string] $Name, $Skus)
                $d = Join-Path $script:Root "safedocs-$Name"
                & $script:Write $d 'exo-02-accepted-domains' @()
                & $script:Write $d 'exo-05-mdo-safelinks' @(@{ Name = 'p'; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true; EnableSafeLinksForOffice = $true })
                & $script:Write $d 'exo-05-mdo-safeattachments' @(@{ Name = 'p'; Enable = $true; Action = 'Block' })
                & $script:Write $d 'exo-05-mdo-global' @{ EnableATPForSPOTeamsODB = $true; EnableSafeDocs = $false }
                if ($null -ne $Skus) { & $script:Write $d '01-subscribed-skus' @($Skus) }
                $d
            }
            $script:Sku = { param([string] $Part, [string[]] $Plans) [ordered]@{ skuPartNumber = $Part; skuId = [guid]::NewGuid().ToString(); capabilityStatus = 'Enabled'; prepaidUnits = @{ enabled = 10 }; servicePlans = @(foreach ($n in $Plans) { [ordered]@{ servicePlanId = [guid]::NewGuid().ToString(); servicePlanName = $n; provisioningStatus = 'Success' } }) } }
            $script:NoLicences = Write-TestLicensedProfile -Folder (Join-Path $script:Root 'safedocs-profile') -Licenses @()
            $script:Em005 = {
                param([string] $Dir)
                InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
                @((Invoke-PostureChecks -Evidence $Dir -Domain email -ProfilePath $script:NoLicences -PassThru).results | Where-Object { $_.id -eq 'EM-005' })[0]
            }
            $script:Present = @{ present = $true; licenses = @() }
        }

        It 'fails with Safe Documents off when the profile names no licence and the subscriptions carry Microsoft 365 E5' {
            $d = & $script:SafeDocs 'e5' @(& $script:Sku 'SPE_E5' @('AAD_PREMIUM', 'AAD_PREMIUM_P2', 'ATP_ENTERPRISE', 'THREAT_INTELLIGENCE', 'WINDEFATP', 'SAFEDOCS'))
            $r = & $script:Em005 $d
            $r.status | Should -Be 'fail' -Because "the subscriptions carry E5, which includes Safe Documents ($($r.reason))"
            @($r.affected | ForEach-Object { $_.name }) | Should -Contain 'Safe Documents'
            (& $script:Facts $d @{} $script:Present).facts.safeDocumentsExpected | Should -BeTrue
        }

        It 'expects Safe Documents where an enabled subscription carries the SAFEDOCS plan, and not on Defender for Endpoint P2 alone' {
            # Standalone Defender for Endpoint P2 carries WINDEFATP and no SAFEDOCS: Safe Documents off is no gap.
            $d = & $script:SafeDocs 'mde2' @((& $script:Sku 'WIN_DEF_ATP' @('MDE_LITE', 'WINDEFATP')), (& $script:Sku 'ATP_ENTERPRISE' @('ATP_ENTERPRISE')))
            (& $script:Facts $d @{} $script:Present).facts.safeDocumentsExpected | Should -BeFalse
            (& $script:Em005 $d).status | Should -Be 'pass' -Because 'Defender for Endpoint P2 does not include Safe Documents'
            # The plan read by its id where the row carries that, on Microsoft Defender Suite.
            $suite = & $script:Sku 'IDENTITY_THREAT_PROTECTION' @('WINDEFATP', 'THREAT_INTELLIGENCE', 'X')
            $suite.servicePlans[2].servicePlanName = 'Office 365 SafeDocs'; $suite.servicePlans[2].servicePlanId = 'bf6f5520-59e3-4f82-974b-7dbbc4fd27c7'
            $d = & $script:SafeDocs 'suite-by-id' @($suite)
            (& $script:Facts $d @{} $script:Present).facts.safeDocumentsExpected | Should -BeTrue
            (& $script:Em005 $d).status | Should -Be 'fail'
            # On a suspended subscription the plan brings nothing.
            $gone = & $script:Sku 'SPE_E5' @('SAFEDOCS'); $gone.capabilityStatus = 'Suspended'
            (& $script:Facts (& $script:SafeDocs 'suspended' @($gone, (& $script:Sku 'SPB' @('AAD_PREMIUM')))) @{} $script:Present).facts.safeDocumentsExpected | Should -BeFalse
            $d = & $script:SafeDocs 'spb' @(& $script:Sku 'SPB' @('AAD_PREMIUM', 'INTUNE_A', 'ATP_ENTERPRISE', 'MDE_SMB'))
            (& $script:Facts $d @{} $script:Present).facts.safeDocumentsExpected | Should -BeFalse
            $r = & $script:Em005 $d
            $r.status | Should -Be 'pass' -Because "Business Premium does not include Safe Documents ($($r.reason))"
            # Office 365 E5 carries Defender for Office 365 Plan 2 and no SAFEDOCS plan: from the subscriptions, its E5
            # token does not make Safe Documents expected.
            $d = & $script:SafeDocs 'o365e5' @(& $script:Sku 'ENTERPRISEPREMIUM' @('ATP_ENTERPRISE', 'THREAT_INTELLIGENCE', 'EXCHANGE_S_ENTERPRISE'))
            (& $script:Facts $d @{} $script:Present).facts.safeDocumentsExpected | Should -BeFalse
            (& $script:Em005 $d).status | Should -Be 'pass'
        }

        It 'reads Safe Documents from the suite a detected profile names, when no subscription list was read' {
            # Profiles made with New-PostureProfile -Evidence from one subscription each, then EM-005 judged on a folder
            # without 01-subscribed-skus.json (an Exchange-only collection), where only the profile can say. Microsoft
            # 365 E5, A5 and Microsoft Defender Suite carry the SAFEDOCS plan; Office 365 E5 does not, and a profile
            # cannot say the tenant holds nothing else that does, so Safe Documents off is neither a fail nor a pass.
            $exchangeOnly = & $script:SafeDocs 'suite-names-exchange-only' $null
            foreach ($c in @(@('SPE_E5', 'M365E5', 'fail'), @('ENTERPRISEPREMIUM', 'O365E5', 'notEvaluated'), @('M365EDU_A5_FACULTY', 'M365A5', 'fail'), @('IDENTITY_THREAT_PROTECTION', 'DefenderSuite', 'fail'))) {
                $d = & $script:SafeDocs "suite-name-$($c[0])" @(& $script:Sku $c[0] @('ATP_ENTERPRISE', 'THREAT_INTELLIGENCE', 'EXCHANGE_S_ENTERPRISE'))
                $profilePath = Join-Path $d 'profile.json'
                New-PostureProfile -Path $profilePath -Evidence $d -NonInteractive | Out-Null
                $licences = @((Get-Content -Raw -LiteralPath $profilePath | ConvertFrom-Json).licenses)
                $licences | Should -Contain $c[1] -Because "detection names $($c[0]) by its suite"
                $licences | Should -Not -Contain 'E5' -Because 'the bare E5 stands for both E5 suites'
                InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
                $r = @((Invoke-PostureChecks -Evidence $exchangeOnly -Domain email -ProfilePath $profilePath -PassThru).results | Where-Object { $_.id -eq 'EM-005' })[0]
                $r.status | Should -Be $c[2] -Because "a profile that lists $($c[1]) with Safe Documents off ($($r.reason))"
            }
            # A profile written by hand before the suite names, with E5: read as before, Safe Documents is expected.
            $handE5 = Write-TestLicensedProfile -Folder (Join-Path $script:Root 'safedocs-hand-e5') -Licenses @('E5', 'MDO2')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            @((Invoke-PostureChecks -Evidence $exchangeOnly -Domain email -ProfilePath $handE5 -PassThru).results | Where-Object { $_.id -eq 'EM-005' })[0].status | Should -Be 'fail'
        }

        It 'lets a subscription list read whole decide alone, whatever the profile lists' {
            # The documented flow: a profile made with New-PostureProfile -Evidence from the same folder. It names the
            # suite exactly (DefenderSuite, M365A5) and never the bare E5, and the SAFEDOCS plan still decides.
            $cases = @(
                @{ Name = 'e3-defender-suite'; Skus = @((& $script:Sku 'SPE_E3' @('AAD_PREMIUM', 'INTUNE_A', 'RMS_S_PREMIUM', 'EXCHANGE_S_ENTERPRISE')), (& $script:Sku 'IDENTITY_THREAT_PROTECTION' @('AAD_PREMIUM_P2', 'WINDEFATP', 'THREAT_INTELLIGENCE', 'ATA', 'ADALLOM_S_STANDALONE', 'SAFEDOCS'))) }
                @{ Name = 'a5-faculty'; Skus = @(& $script:Sku 'M365EDU_A5_FACULTY' @('AAD_PREMIUM_P2', 'WINDEFATP', 'THREAT_INTELLIGENCE', 'EXCHANGE_S_ENTERPRISE', 'SAFEDOCS')) }
            )
            foreach ($c in $cases) {
                $d = & $script:SafeDocs "detected-$($c.Name)" $c.Skus
                $profilePath = Join-Path $d 'profile.json'
                New-PostureProfile -Path $profilePath -Evidence $d -NonInteractive | Out-Null
                @((Get-Content -Raw -LiteralPath $profilePath | ConvertFrom-Json).licenses) | Should -Not -Contain 'E5'
                InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
                $r = @((Invoke-PostureChecks -Evidence $d -Domain email -ProfilePath $profilePath -PassThru).results | Where-Object { $_.id -eq 'EM-005' })[0]
                $r.status | Should -Be 'fail' -Because "$($c.Name) carries the SAFEDOCS plan ($($r.reason))"
                @($r.affected | ForEach-Object { $_.name }) | Should -Contain 'Safe Documents'
            }
            # The same tenants judged with that profile on a folder without the subscription list (an Exchange-only
            # collection), or where the suite's row does not list its plans: the profile cannot say, so no pass.
            foreach ($c in $cases) {
                $profilePath = Join-Path (Join-Path $script:Root "safedocs-detected-$($c.Name)") 'profile.json'
                $silentSkus = @($c.Skus | ForEach-Object { $x = [ordered]@{}; foreach ($k in $_.Keys) { $x[$k] = $_[$k] }; if (@($x.servicePlans | Where-Object { $_.servicePlanName -eq 'SAFEDOCS' }).Count) { $x.Remove('servicePlans') }; $x })
                foreach ($d in @((& $script:SafeDocs "exchange-only-$($c.Name)" $null), (& $script:SafeDocs "silent-suite-$($c.Name)" $silentSkus))) {
                    InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
                    $r = @((Invoke-PostureChecks -Evidence $d -Domain email -ProfilePath $profilePath -PassThru).results | Where-Object { $_.id -eq 'EM-005' })[0]
                    $r.status | Should -Not -Be 'pass' -Because "the profile made from $($c.Name) cannot say Safe Documents is not held ($(Split-Path -Leaf $d): $($r.reason))"
                }
            }
            # Office 365 E5 read whole, with no SAFEDOCS plan: a profile's E5 does not make Safe Documents expected.
            $d = & $script:SafeDocs 'o365e5-profile-e5' @(& $script:Sku 'ENTERPRISEPREMIUM' @('ATP_ENTERPRISE', 'THREAT_INTELLIGENCE', 'EXCHANGE_S_ENTERPRISE'))
            $f = & $script:Facts $d @{} @{ present = $true; licenses = @('E5') }
            $f.facts.safeDocumentsExpected | Should -BeFalse
            @($f.affected.mdoProtectionGaps | ForEach-Object { $_.name }) | Should -Not -Contain 'Safe Documents'
            # No subscription list: the profile's E5 decides.
            (& $script:Facts (& $script:SafeDocs 'profile-e5-only' $null) @{} @{ present = $true; licenses = @('E5') }).facts.safeDocumentsExpected | Should -BeTrue
            # A list not read whole (a row that does not list its plans): the SAFEDOCS plan seen on another row is
            # still expected, though the profile lists no E5.
            $silent = & $script:Sku 'SPB' @('AAD_PREMIUM'); $silent.Remove('servicePlans')
            $d = & $script:SafeDocs 'plan-beside-silent' @((& $script:Sku 'IDENTITY_THREAT_PROTECTION' @('WINDEFATP', 'SAFEDOCS')), $silent)
            (& $script:Facts $d @{} @{ present = $true; licenses = @('MDO1') }).facts.safeDocumentsExpected | Should -BeTrue
            # The same list without the plan: only a profile's E5 can confirm, and one without it is no answer.
            $d = & $script:SafeDocs 'no-plan-beside-silent' @((& $script:Sku 'ATP_ENTERPRISE' @('ATP_ENTERPRISE')), $silent)
            (& $script:Facts $d @{} @{ present = $true; licenses = @('MDO1') }).facts.safeDocumentsExpected | Should -BeNullOrEmpty -Because 'the silent row could be Defender Suite or A5, which the profile has no token for'
            (& $script:Facts $d @{} @{ present = $true; licenses = @('E5') }).facts.safeDocumentsExpected | Should -BeTrue
            (& $script:Facts $d @{} $script:Present).facts.safeDocumentsExpected | Should -BeNullOrEmpty -Because 'neither the list nor the profile says'
            # The plan on a row that does not say its state confirms nothing: that subscription could be suspended.
            $unstated = & $script:Sku 'SPE_E5' @('SAFEDOCS'); $unstated.Remove('capabilityStatus')
            $f = & $script:Facts (& $script:SafeDocs 'plan-unstated' @($unstated)) @{} @{ present = $true; licenses = @('MDO1') }
            $f.facts.safeDocumentsExpected | Should -BeNullOrEmpty
            @($f.affected.mdoProtectionGaps | ForEach-Object { $_.name }) | Should -Not -Contain 'Safe Documents'
        }

        It 'does not know whether Safe Documents is expected when nothing says, or the subscriptions cannot show its plan' {
            # No profile licences and no subscription list: unknown, never "not expected".
            $d = & $script:SafeDocs 'none' $null
            (& $script:Facts $d @{} $script:Present).facts.safeDocumentsExpected | Should -BeNullOrEmpty
            (& $script:Facts $d).facts.safeDocumentsExpected | Should -BeNullOrEmpty -Because 'no profile at all says no more'
            # The SAFEDOCS plan under a name with a suffix the report does not list (a government cloud's): the
            # subscriptions cannot show whether the tenant holds it.
            $d = & $script:SafeDocs 'suffixed-plan' @(& $script:Sku 'SPE_E5_GOV_X' @('ATP_ENTERPRISE', 'AAD_PREMIUM', 'SAFEDOCS_GOV'))
            $f = & $script:Facts $d @{} $script:Present
            $f.facts.safeDocumentsExpected | Should -BeNullOrEmpty
            @($f.affected.mdoProtectionGaps | ForEach-Object { $_.name }) | Should -Not -Contain 'Safe Documents' -Because 'a setting not known is not listed'
            $r = & $script:Em005 $d
            $r.status | Should -Be 'notEvaluated' -Because $r.reason
            $r.reason | Should -Match 'safeDocumentsExpected|Safe Documents licensed'
        }
    }

    It 'names each Safe Links, Safe Attachments and Safe Documents setting EM-005 finds off' {
        $d = Join-Path $script:Root 'mdo-gaps'
        & $script:Write $d 'exo-02-accepted-domains' @()
        & $script:Write $d 'exo-05-mdo-safelinks' @(@{ Name = 'p'; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $false; EnableSafeLinksForOffice = $true })
        & $script:Write $d 'exo-05-mdo-safeattachments' @(@{ Name = 'p'; Enable = $true; Action = 'Block' })
        & $script:Write $d 'exo-05-mdo-global' @{ EnableATPForSPOTeamsODB = $false; EnableSafeDocs = $false }
        @((& $script:Facts $d).affected.mdoProtectionGaps.name) | Should -Be @('Safe Links for email, Teams and Office apps', 'Safe Attachments for SharePoint, OneDrive and Teams') -Because 'Safe Documents is not known to be expected without a licence named'
        @((& $script:Facts $d @{} @{ present = $true; licenses = @('E5') }).affected.mdoProtectionGaps.name) | Should -Contain 'Safe Documents'
    }

    It 'says which of email, Teams and Office apps no policy turns Safe Links on for' {
        # EM-005 stands for Maester's ORCA.236, 237 and 238, one test each, so its line names the part that is off.
        $d = Join-Path $script:Root 'mdo-safelinks-parts'
        & $script:Write $d 'exo-02-accepted-domains' @()
        & $script:Write $d 'exo-05-mdo-safeattachments' @(@{ Name = 'p'; Enable = $true; Action = 'Block' })
        & $script:Write $d 'exo-05-mdo-global' @{ EnableATPForSPOTeamsODB = $true; EnableSafeDocs = $false }
        $detail = {
            param([object[]] $Policies)
            & $script:Write $d 'exo-05-mdo-safelinks' $Policies
            @((& $script:Facts $d).affected.mdoProtectionGaps | Where-Object { $_.name -eq 'Safe Links for email, Teams and Office apps' } | ForEach-Object { $_.detail })
        }
        & $detail @(@{ Name = 'p'; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $false; EnableSafeLinksForOffice = $true }) | Should -Be @('no enabled policy turns on Safe Links for Teams')
        & $detail @(@{ Name = 'p'; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $false; EnableSafeLinksForOffice = $false }) | Should -Be @('no enabled policy turns on Safe Links for Teams or Office apps')
        & $detail @(@{ Name = 'p'; EnableSafeLinksForEmail = $false; EnableSafeLinksForTeams = $false; EnableSafeLinksForOffice = $false }) | Should -Be @('no enabled policy turns on Safe Links for email, Teams or Office apps')
        & $detail @(@{ Name = 'p'; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true; EnableSafeLinksForOffice = $false }, @{ Name = 'q'; EnableSafeLinksForEmail = $false; EnableSafeLinksForTeams = $false; EnableSafeLinksForOffice = $true }) | Should -Be @('each is on in one policy or another, and no enabled policy turns on all three') -Because 'the fact asks for one policy with all three on'
        & $detail @(@{ Name = 'p'; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true; EnableSafeLinksForOffice = $true }) | Should -BeNullOrEmpty
    }

    It 'does not count a preset rule with exceptions as covering everyone' {
        # Rules as the collector writes them: an unset condition is an empty list.
        $rule = { param([hashtable] $Except = @{}) $r = [ordered]@{ Name = 'Standard Preset Security Policy'; State = 'Enabled'; Priority = 0; SentTo = @(); SentToMemberOf = @(); RecipientDomainIs = @(); ExceptIfSentTo = @(); ExceptIfSentToMemberOf = @(); ExceptIfRecipientDomainIs = @() }; foreach ($k in $Except.get_Keys()) { $r[$k] = $Except[$k] }; , @($r) }
        $judge = { param([string] $Dir) InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }; $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $Dir -Domain email -ProfilePath $script:Licensed -PassThru).results) { $by[$x.id] = $x }; $by }
        $d = Join-Path $script:Root 'preset-except'
        & $script:Write $d 'exo-02-accepted-domains' @()
        & $script:Write $d 'exo-04-preset-rules-eop' (& $rule)
        & $script:Write $d 'exo-04-preset-rules-mdo' (& $rule @{ ExceptIfRecipientDomainIs = @('subsidiary.example') })
        $f = (& $script:Facts $d).facts
        $f.presetEopAllUsers | Should -BeTrue
        $f.presetMdoAllUsers | Should -BeFalse -Because 'the people of the excluded domain do not get the preset'
        $by = & $judge $d
        $by['EM-001'].status | Should -Be 'pass'
        $by['EM-002'].status | Should -Be 'fail'
        & $script:Write $d 'exo-04-preset-rules-eop' (& $rule @{ ExceptIfSentToMemberOf = @('Executives') })
        (& $judge $d)['EM-001'].status | Should -Be 'fail' -Because 'a Standard preset that excludes a group does not cover everyone'
        # A rule that does not carry its exceptions cannot say whom it leaves out.
        $old = (& $rule)[0]; $old.Remove('ExceptIfSentTo')
        & $script:Write $d 'exo-04-preset-rules-eop' @($old)
        (& $script:Facts $d).facts.presetEopAllUsers | Should -BeNullOrEmpty
        (& $judge $d)['EM-001'].status | Should -Be 'notEvaluated'
    }

    Context 'Automatic external forwarding (EM-008)' {
        BeforeAll {
            # Outbound spam policies as the collector writes them: the mode is the enum's name, a string.
            $script:ForwardCase = {
                param([string] $Name, [object[]] $Policies, $Rules = $null)
                $d = Join-Path $script:Root "fwd-$Name"
                & $script:Write $d 'exo-02-accepted-domains' @()
                & $script:Write $d 'exo-04-outbound-spam' $Policies
                if ($null -ne $Rules) { & $script:Write $d 'exo-04-outbound-spam-rules' @($Rules) }
                InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
                $facts = & $script:Facts $d
                $results = @((Invoke-PostureChecks -Evidence $d -Domain email -PassThru).results)
                @{ facts = $facts; result = @($results | Where-Object { $_.id -eq 'EM-008' })[0]; em022 = @($results | Where-Object { $_.id -eq 'EM-022' })[0] }
            }
            # A policy, and the rule that applies one, as the collector writes them. A test changes what it is about.
            $script:Policy = { param([string] $Name, [string] $Mode, [bool] $IsDefault = $false) @{ Name = $Name; IsDefault = $IsDefault; AutoForwardingMode = $Mode } }
            $script:SpamRule = {
                param([string] $Policy, [string] $State = 'Enabled', [hashtable] $Set = @{})
                $r = @{ Name = "$Policy rule"; State = $State; HostedOutboundSpamFilterPolicy = $Policy; From = @('finance@contoso.example'); FromMemberOf = @(); SenderDomainIs = $null; ExceptIfFrom = @(); ExceptIfFromMemberOf = @(); ExceptIfSenderDomainIs = @() }
                foreach ($k in $Set.get_Keys()) { if ($null -eq $Set[$k]) { $r.Remove($k) } else { $r[$k] = $Set[$k] } }
                $r
            }
        }

        It 'passes when every outbound spam policy says Off' {
            $r = & $script:ForwardCase 'off' @(@{ Name = 'Default'; AutoForwardingMode = 'Off' }, @{ Name = 'Sales'; AutoForwardingMode = 'Off' })
            $r.facts.facts.outboundPoliciesAllowingAutoForward | Should -Be 0
            $r.result.status | Should -Be 'pass'
            $r.result.title | Should -Be 'Automatic external forwarding set to Off'
        }

        It 'fails on On, naming the policy' {
            $r = & $script:ForwardCase 'on' @((& $script:Policy 'Default' 'Off' $true), (& $script:Policy 'Allow forward for finance' 'On')) @(& $script:SpamRule 'Allow forward for finance')
            $r.result.status | Should -Be 'fail'
            @($r.result.affected.name) | Should -Be @('Allow forward for finance')
            $r.result.affected[0].detail | Should -Be 'AutoForwardingMode On, for 1 sender (rule Allow forward for finance rule)'
            $r.result.reason | Should -BeNullOrEmpty
        }

        It 'judges the policies in use: the default always, a custom one when an enabled rule applies it' {
            $default = & $script:Policy 'Default' 'Off' $true
            $finance = & $script:Policy 'Finance' 'On'
            foreach ($case in @(
                    @{ n = 'norule'; rules = @(); why = 'no rule applies it' }
                    @{ n = 'disabled'; rules = @(& $script:SpamRule 'Finance' 'Disabled'); why = 'its rule is off' }
                    @{ n = 'other'; rules = @(& $script:SpamRule 'Sales'); why = 'the enabled rule applies another policy' }
                )) {
                $r = & $script:ForwardCase "unused-$($case.n)" @($default, $finance, (& $script:Policy 'Sales' 'Off')) $case.rules
                $r.result.status | Should -Be 'pass' -Because $case.why
                $r.result.reason | Should -Match 'Finance' -Because 'a policy left out of the judgement is named'
                $r.result.reason | Should -Match 'no enabled rule'
                $r.result.reason | Should -Match 'Secure Score may still count it\.'
                $r.result.judgedOnPart | Should -BeNullOrEmpty
            }
            # The default has no rule and always applies.
            $on = & $script:ForwardCase 'default-on' @((& $script:Policy 'Default' 'On' $true), $finance) @()
            $on.result.status | Should -Be 'fail'
            @($on.result.affected.name) | Should -Be @('Default')
            # A custom Automatic one in use fails with its reason, as D7 says.
            $auto = & $script:ForwardCase 'custom-auto' @($default, (& $script:Policy 'Finance' 'Automatic')) @(& $script:SpamRule 'finance')
            $auto.result.status | Should -Be 'fail' -Because 'Exchange names are not case sensitive'
            $auto.result.reason | Should -Match '^1 outbound spam policy says Automatic'
            # A mode nobody can read on a policy nobody is under does not matter.
            (& $script:ForwardCase 'unused-odd' @($default, (& $script:Policy 'Old' 'Sometimes')) @(& $script:SpamRule 'Old' 'Disabled')).result.status | Should -Be 'pass'
        }

        It 'without the rules, gives no answer only where they could change it' {
            $default = & $script:Policy 'Default' 'Off' $true
            $r = & $script:ForwardCase 'old-custom-on' @($default, (& $script:Policy 'Finance' 'On'))
            $r.result.status | Should -Be 'notEvaluated'
            $r.facts.facts.outboundPoliciesAllowingAutoForward | Should -BeNullOrEmpty
            $r.result.reason | Should -Match 'exo-04-outbound-spam-rules\.json'
            $r.result.reason | Should -Match 'Finance'
            (& $script:ForwardCase 'old-off' @($default, (& $script:Policy 'Finance' 'Off'))).result.status | Should -Be 'pass' -Because 'nothing forwards, whatever the rules apply'
            $on = & $script:ForwardCase 'old-default-on' @((& $script:Policy 'Default' 'On' $true), (& $script:Policy 'Finance' 'On'))
            $on.result.status | Should -Be 'fail' -Because 'the default applies whatever the rules say'
            @($on.result.affected.name) | Should -Be @('Default')
            $on.result.reason | Should -Match 'Finance' -Because 'what is not known is said beside the finding'
        }

        It 'takes a rule without its policy name or its state, and a policy without its name or IsDefault, as unknown' {
            $default = & $script:Policy 'Default' 'Off' $true
            $finance = & $script:Policy 'Finance' 'On'
            foreach ($case in @(
                    @{ n = 'rule-policy'; rule = (& $script:SpamRule 'Finance' 'Enabled' @{ HostedOutboundSpamFilterPolicy = $null }) }
                    @{ n = 'rule-policy-empty'; rule = (& $script:SpamRule 'Finance' 'Enabled' @{ HostedOutboundSpamFilterPolicy = '' }) }
                    @{ n = 'rule-state'; rule = (& $script:SpamRule 'Finance' 'Enabled' @{ State = $null }) }
                    @{ n = 'rule-state-odd'; rule = (& $script:SpamRule 'Finance' 'Paused') }
                )) {
                (& $script:ForwardCase "unk-$($case.n)" @($default, $finance) @($case.rule)).result.status | Should -Be 'notEvaluated' -Because $case.n
            }
            # A rule that is off applies nothing, whichever policy it names; one for another policy does not either.
            (& $script:ForwardCase 'unk-off' @($default, $finance) @(& $script:SpamRule 'Finance' 'Disabled' @{ HostedOutboundSpamFilterPolicy = $null })).result.status | Should -Be 'pass'
            (& $script:ForwardCase 'unk-other' @($default, $finance, (& $script:Policy 'Sales' 'Off')) @(& $script:SpamRule 'Sales' 'Enabled' @{ State = $null })).result.status | Should -Be 'pass'
            $noName = & $script:Policy 'Finance' 'On'; $noName.Remove('Name')
            (& $script:ForwardCase 'unk-name' @($default, $noName) @(& $script:SpamRule 'Finance')).result.status | Should -Be 'notEvaluated'
            (& $script:ForwardCase 'unk-name-norule' @($default, $noName) @()).result.status | Should -Be 'pass' -Because 'with no rule at all, no custom policy applies'
            $noDefault = & $script:Policy 'Default' 'On'; $noDefault.Remove('IsDefault')
            (& $script:ForwardCase 'unk-default' @($noDefault) @()).result.status | Should -Be 'notEvaluated' -Because 'a policy that does not say whether it is the default may be it'
        }

        It 'has no answer when an enabled rule names a policy that was not read and a forwarding custom policy has no rule of its own' {
            # That a rule's HostedOutboundSpamFilterPolicy is the policy's Name has not been seen on a tenant (verify).
            $default = & $script:Policy 'Default' 'Off' $true
            $finance = & $script:Policy 'Finance' 'On'
            foreach ($case in @(
                    @{ n = 'on'; mode = 'On'; state = 'Enabled' }
                    @{ n = 'auto'; mode = 'Automatic'; state = 'Enabled' }
                    @{ n = 'nostate'; mode = 'On'; state = $null }
                )) {
                $r = & $script:ForwardCase "orphan-$($case.n)" @($default, (& $script:Policy 'Finance' $case.mode)) @(& $script:SpamRule 'a1b2' 'Enabled' @{ State = $case.state })
                $r.result.status | Should -Be 'notEvaluated' -Because $case.n
                $r.result.reason | Should -Match 'Finance'
                $r.result.reason | Should -Match 'a1b2 rule' -Because 'the rule is named'
            }
            # A rule that is off applies nothing, and a policy with a rule of its own is matched by name.
            (& $script:ForwardCase 'orphan-off' @($default, $finance) @(& $script:SpamRule 'a1b2' 'Disabled')).result.status | Should -Be 'pass'
            (& $script:ForwardCase 'orphan-own' @($default, $finance) @((& $script:SpamRule 'a1b2'), (& $script:SpamRule 'Finance' 'Disabled'))).result.status | Should -Be 'pass'
            (& $script:ForwardCase 'orphan-alloff' @($default, (& $script:Policy 'Finance' 'Off')) @(& $script:SpamRule 'a1b2')).result.status | Should -Be 'pass' -Because 'nothing forwards'
            # The names are compared trimmed and in any case.
            (& $script:ForwardCase 'orphan-trim' @($default, $finance, (& $script:Policy 'Sales ' 'Off')) @(& $script:SpamRule ' SALES')).result.status | Should -Be 'pass' -Because 'the rule names a policy that was read'
            (& $script:ForwardCase 'orphan-trim-own' @($default, $finance) @(& $script:SpamRule ' finance ')).result.status | Should -Be 'fail' -Because 'the rule names this policy'
            # A finding stands, with what is not known beside it.
            $r = & $script:ForwardCase 'orphan-default-on' @((& $script:Policy 'Default' 'On' $true), $finance) @(& $script:SpamRule 'a1b2')
            $r.result.status | Should -Be 'fail'
            $r.result.reason | Should -Match 'Finance'
        }

        It 'counts for EM-022 the policies in use, as EM-008 does' {
            $act = { param([string] $Name, $Action, [bool] $IsDefault = $false) $p = @{ Name = $Name; IsDefault = $IsDefault; AutoForwardingMode = 'Off' }; if ($null -ne $Action) { $p.ActionWhenThresholdReached = $Action }; $p }
            $default = & $act 'Default' 'BlockUser' $true
            $sales = & $act 'Sales' 'Alert'
            $r = (& $script:ForwardCase 'limit-unused' @($default, $sales) @(& $script:SpamRule 'Sales' 'Disabled')).em022
            $r.status | Should -Be 'pass' -Because 'no enabled rule applies the policy'
            $r.reason | Should -Match 'no enabled rule applies it: outbound spam policy Sales\.'
            $r.judgedOnPart | Should -BeNullOrEmpty
            $r = (& $script:ForwardCase 'limit-used' @($default, $sales) @(& $script:SpamRule 'Sales')).em022
            $r.status | Should -Be 'fail'
            @($r.affected.name) | Should -Be @('Sales')
            $r.affected[0].detail | Should -Match '^when limits are reached: Alert'
            # The default always applies, with or without rules.
            $r = (& $script:ForwardCase 'limit-default' @((& $act 'Default' 'Alert' $true), $sales) @()).em022
            $r.status | Should -Be 'fail'
            @($r.affected.name) | Should -Be @('Default')
            # Without the rules, or with one that does not say enough, no answer where it could matter.
            $r = (& $script:ForwardCase 'limit-old' @($default, $sales)).em022
            $r.status | Should -Be 'notEvaluated'
            $r.reason | Should -Match 'exo-04-outbound-spam-rules\.json'
            $r.reason | Should -Match 'Sales'
            (& $script:ForwardCase 'limit-old-safe' @($default, (& $act 'Sales' 'BlockUserForToday'))).em022.status | Should -Be 'pass' -Because 'every policy stops the mailbox, whatever the rules apply'
            (& $script:ForwardCase 'limit-state' @($default, $sales) @(& $script:SpamRule 'Sales' 'Enabled' @{ State = $null })).em022.status | Should -Be 'notEvaluated'
            (& $script:ForwardCase 'limit-stray' @($default, $sales) @(& $script:SpamRule 'a1b2')).em022.reason | Should -Match 'a1b2 rule'
            # A policy that does not say its action: no answer where it may be in use, and no matter where it is not.
            (& $script:ForwardCase 'limit-unsaid' @($default, (& $act 'Sales' $null)) @(& $script:SpamRule 'Sales')).em022.status | Should -Be 'notEvaluated'
            (& $script:ForwardCase 'limit-unsaid-off' @($default, (& $act 'Sales' $null)) @(& $script:SpamRule 'Sales' 'Disabled')).em022.status | Should -Be 'pass'
            (& $script:ForwardCase 'limit-unsaid-found' @((& $act 'Default' 'Alert' $true), (& $act 'Sales' $null)) @(& $script:SpamRule 'Sales')).em022.status | Should -Be 'fail' -Because 'a policy in use that only alerts is a finding whatever the others say'
        }

        It 'keeps a scoped custom policy set to On a fail, and says in the remediation to record the exception' {
            $check = @((InModuleScope TenantKeep.Posture { (Import-PostureCheckCatalog).checks }) | Where-Object { $_.id -eq 'EM-008' })[0]
            ($check.remediation -join ' ') | Should -Match 'exception'
            ($check.remediation -join ' ') | Should -Not -Match 'Allow it per user only through' -Because 'the check fails that policy'
        }

        It 'fails on Automatic and says why Microsoft advises On or Off' {
            $r = & $script:ForwardCase 'automatic' @(& $script:Policy 'Default' 'Automatic' $true)
            $r.result.status | Should -Be 'fail'
            @($r.result.affected.name) | Should -Be @('Default')
            $detail = [string]$r.result.affected[0].detail
            $detail | Should -Match 'Automatic'
            $detail | Should -Match 'before 2021' -Because 'Microsoft says Automatic can stay equivalent to On in an organisation that used it before the 2021 change'
            $detail | Should -Match 'Set it to Off \(or On, if forwarding is meant to be allowed\)'
            $detail | Should -Not -Match ([char]0x2014) -Because 'user-facing text has no em dash'
            $r.result.judgedOnPart | Should -BeNullOrEmpty -Because 'the whole policy list was read; this is not an answer on part of the data'
            # The result itself says why, as well as the policy's row.
            $r.result.reason | Should -Match '^1 outbound spam policy says Automatic'
            $r.result.reason | Should -Match 'before 2021'
            $r.result.reason | Should -Not -Match ([char]0x2014)
            (& $script:ForwardCase 'on-only' @(& $script:Policy 'Default' 'On' $true)).result.reason | Should -BeNullOrEmpty -Because 'On is plainly forwarding; nothing to explain'
        }

        It 'has no answer when a policy does not say its mode, or says one Microsoft does not document' {
            $gone = & $script:ForwardCase 'gone' @(@{ Name = 'Default'; AutoForwardingMode = 'Off' }, @{ Name = 'Sales' })
            $gone.facts.facts.outboundPoliciesAllowingAutoForward | Should -BeNullOrEmpty
            $gone.result.status | Should -Be 'notEvaluated'
            (& $script:ForwardCase 'null' @(@{ Name = 'Default'; AutoForwardingMode = $null })).result.status | Should -Be 'notEvaluated'
            $odd = & $script:ForwardCase 'odd' @(@{ Name = 'Default'; AutoForwardingMode = 'Off' }, @{ Name = 'Sales'; AutoForwardingMode = 'Sometimes' })
            $odd.facts.facts.outboundPoliciesAllowingAutoForward | Should -BeNullOrEmpty -Because 'a value outside Off, On and Automatic is not known to forward or not'
            $odd.result.status | Should -Be 'notEvaluated'
            $odd.result.reason | Should -Match 'Sales'
            $odd.result.reason | Should -Match 'Sometimes'
            $empty = & $script:ForwardCase 'empty' @(@{ Name = 'Default'; AutoForwardingMode = 'Off' }, @{ Name = 'Sales'; AutoForwardingMode = '' })
            $empty.result.status | Should -Be 'notEvaluated'
            $empty.result.reason | Should -Not -Match 'AutoForwardingMode ,' -Because 'an empty mode is no value, not a value outside the three'
            $empty.result.reason | Should -Not -Match 'which is not Off, On or Automatic'
            $empty.result.reason | Should -Match 'outboundPoliciesAllowingAutoForward' -Because 'the ordinary no-value reason names the fact'
        }
    }

    Context 'ARC trusted sealers (EM-021)' {
        BeforeAll {
            # An MX at a gateway, as the collector writes it: EM-021 then turns on the sealers. Without, the MX is at Microsoft.
            $script:ArcCase = {
                param([string] $Name, $Arc, $Org, [bool] $Partner = $true)
                $d = Join-Path $script:Root "arc-$Name"
                & $script:Write $d 'exo-02-accepted-domains' @()
                & $script:Write $d 'dns-01-mail-records' @(@{ Domain = 'contoso.example'; MX = $(if ($Partner) { 'mx1.gateway.example' } else { 'contoso-example.mail.protection.outlook.com' }); LookupFailed = '' })
                & $script:Write $d 'exo-03-inbound-connectors' @(@{ Name = 'Gateway inbound'; Enabled = $Partner; ConnectorType = 'Partner'; EFSkipLastIP = $true; EFSkipIPs = @(); RestrictDomainsToIPAddresses = $true; RestrictDomainsToCertificate = $false; SenderIPAddresses = @('203.0.113.10') })
                if ($null -ne $Arc) { & $script:Write $d 'exo-01-arc-config' $Arc }
                if ($null -ne $Org) { & $script:Write $d 'exo-01-orgconfig' $Org }
                InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
                $facts = & $script:Facts $d
                $result = @((Invoke-PostureChecks -Evidence $d -Domain email -PassThru).results | Where-Object { $_.id -eq 'EM-021' })[0]
                @{ facts = $facts; result = $result }
            }
        }

        It 'judges on the sealers in exo-01-arc-config, whatever the organisation config says' {
            $r = & $script:ArcCase 'arc' @{ Identity = 'default'; ArcTrustedSealers = 'gateway.example' } @{ Name = 'contoso.example'; AuditDisabled = $false }
            $r.facts.facts.arcTrustedSealers | Should -Be 1
            $r.result.status | Should -Be 'pass'
            $r.result.reason | Should -BeNullOrEmpty -Because 'judged on the file Microsoft keeps the sealers in, nothing to explain'
            $two = & $script:ArcCase 'arc-two' @{ ArcTrustedSealers = 'gateway.example, relay.example' } @{ Name = 'contoso.example'; ArcTrustedSealers = @() }
            $two.facts.facts.arcTrustedSealers | Should -Be 2 -Because 'the domains are one value separated by commas, and the old property is not read when the ARC config is there'
            (& $script:ArcCase 'arc-list' @{ ArcTrustedSealers = @('gateway.example', 'relay.example') } $null).facts.facts.arcTrustedSealers | Should -Be 2
        }

        It 'reads an empty value in exo-01-arc-config as no sealer, and a value that is not there as no answer' {
            $none = & $script:ArcCase 'arc-none' @{ Identity = 'default'; ArcTrustedSealers = $null } @{ Name = 'contoso.example' }
            $none.facts.facts.arcTrustedSealers | Should -Be 0
            $none.result.status | Should -Be 'fail'
            (& $script:ArcCase 'arc-empty' @{ ArcTrustedSealers = '' } $null).result.status | Should -Be 'fail'
            $gone = & $script:ArcCase 'arc-gone' @{ Identity = 'default' } @{ Name = 'contoso.example'; ArcTrustedSealers = @('gateway.example') }
            $gone.facts.facts.arcTrustedSealers | Should -BeNullOrEmpty
            $gone.result.status | Should -Be 'notEvaluated'
            $gone.result.reason | Should -Match 'exo-01-arc-config'
        }

        It 'has no answer on a run older than the ARC config read whose organisation config does not carry the sealers' {
            $old = & $script:ArcCase 'old-none' $null @{ Name = 'contoso.example'; AuditDisabled = $false }
            $old.facts.facts.arcTrustedSealers | Should -BeNullOrEmpty
            $old.result.status | Should -Be 'notEvaluated'
            $old.result.reason | Should -Match 'Collect Exchange again'
            # The collector before 0.4.1 wrote a property it did not get as null.
            (& $script:ArcCase 'old-null' $null @{ Name = 'contoso.example'; ArcTrustedSealers = $null }).result.status | Should -Be 'notEvaluated'
            (& $script:ArcCase 'old-no-partner' $null @{ Name = 'contoso.example' } $false).result.status | Should -Be 'pass' -Because 'with the MX at Microsoft there is nothing to seal for'
            (& $script:ArcCase 'nothing' $null $null).result.status | Should -Be 'notEvaluated'
        }

        It 'judges an older run on the organisation config when it carries the sealers, and says so' {
            $old = & $script:ArcCase 'old-has' $null @{ Name = 'contoso.example'; ArcTrustedSealers = @('gateway.example') }
            $old.facts.facts.arcTrustedSealers | Should -Be 1
            $old.result.status | Should -Be 'pass'
            $old.result.reason | Should -Match 'organisation configuration'
            $old.result.judgedOnPart | Should -BeNullOrEmpty -Because 'judged on another source, not on part of the data: Run Health does not list it there'
            $empty = & $script:ArcCase 'old-empty' $null @{ Name = 'contoso.example'; ArcTrustedSealers = @() }
            $empty.result.status | Should -Be 'fail'
            $empty.result.reason | Should -Match 'Collect Exchange again'
        }

        It 'puts the reason for that pass in front of every reader: the page, printed or static, and report.md' {
            # The interactive panel and the CSV export show a result's reason. The static page and report.md list
            # passes by title only, so Run Health lists the passes that carry one.
            $null = & $script:ArcCase 'old-has-report' $null @{ Name = 'contoso.example'; ArcTrustedSealers = @('gateway.example') }
            $d = Join-Path $script:Root 'arc-old-has-report'
            @{ tenantId = '11111111-2222-3333-4444-555555555555' } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $d 'metadata.json')
            $r = New-PostureReport -Evidence $d -PassThru 6>$null 3>$null
            $listed = @($r.Report.runHealth.passReasons | Where-Object { $_.id -eq 'EM-021' })
            $listed.Count | Should -Be 1
            $listed[0].reason | Should -Match "^Judged on the organisation configuration's ArcTrustedSealers\..*Collect Exchange again"
            $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
            $html | Should -Match '<h3>Passed, With a Reason</h3>'
            $html | Should -Match '<tr data-check="EM-021"><td><code>EM-021</code></td><td>[^<]+</td><td>Judged on the organisation configuration&#39;s ArcTrustedSealers\.[^<]*Collect Exchange again'
            $md = Get-Content -Raw (@($r.Files) -like '*.md')[0]
            $md | Should -Match '### Passed, with a reason'
            $md | Should -Match "\| EM-021 \| [^|]+ \| Judged on the organisation configuration's ArcTrustedSealers\.[^|]*Collect Exchange again[^|]*\|"
        }

        It 'names both causes of a run with no exo-01-arc-config: an older version, or a Get-ArcConfig step that failed' {
            # A 0.4.1 run whose Get-ArcConfig was refused has the same shape as a run from before 0.4.1, so neither
            # sentence says which it was, and both point to Run Health.
            $cause = 'This run has no exo-01-arc-config\.json \(collected before 0\.4\.1, or the Get-ArcConfig step failed: see Run Health\)'
            $none = & $script:ArcCase 'cause-none' $null @{ Name = 'contoso.example'; AuditDisabled = $false }
            $none.result.reason | Should -Match $cause
            $none.result.reason | Should -Not -Match 'This run was collected before'
            $has = & $script:ArcCase 'cause-has' $null @{ Name = 'contoso.example'; ArcTrustedSealers = @('gateway.example') }
            $has.result.reason | Should -Match $cause
            $has.result.reason | Should -Not -Match 'this run was collected before'
        }
    }

    Context 'EM-023 and the file types CISA names' {
        It 'asks only for the filter by default, and for .exe, .cmd and .vbe in its list under fileFilterTypes cisa' {
            $d = Join-Path $script:Root 'filetypes'
            & $script:Write $d 'exo-04-eop-malware' @(@{ Name = 'Default'; EnableFileFilter = $true; ZapEnabled = $true; FileTypes = @('exe', 'cmd', 'bat') })
            (& $script:Facts $d).facts.malwarePolicyGaps | Should -Be 0 -Because 'the standard reading does not look at the list'
            $r = & $script:Facts $d @{ fileFilterTypes = 'cisa' }
            $r.facts.malwarePolicyGaps | Should -Be 1
            $r.affected.malwarePolicyGaps[0].detail | Should -Be 'common attachment filter on, without vbe'
            & $script:Write $d 'exo-04-eop-malware' @(@{ Name = 'Default'; EnableFileFilter = $true; ZapEnabled = $true; FileTypes = @('.EXE', 'cmd', 'vbe') })
            (& $script:Facts $d @{ fileFilterTypes = 'cisa' }).facts.malwarePolicyGaps | Should -Be 0 -Because 'a type is matched without its dot and whatever its case'
        }

        It 'has no answer under fileFilterTypes cisa when a policy with the filter on does not carry its list' {
            $d = Join-Path $script:Root 'filetypes-missing'
            & $script:Write $d 'exo-04-eop-malware' @(@{ Name = 'Default'; EnableFileFilter = $true; ZapEnabled = $true })
            (& $script:Facts $d @{ fileFilterTypes = 'cisa' }).facts.malwarePolicyGaps | Should -BeNullOrEmpty
            (& $script:Facts $d).facts.malwarePolicyGaps | Should -Be 0 -Because 'the standard reading never needed the list'
        }
    }

    Context 'EM-041, internal sender notifications in the anti-malware policies' {
        It 'counts every policy that tells an internal sender about malware, and has no answer when one does not say' {
            $d = Join-Path $script:Root 'em041'
            & $script:Write $d 'exo-04-eop-malware' @(@{ Name = 'Default'; EnableInternalSenderNotifications = $false; EnableFileFilter = $true }, @{ Name = 'Finance'; EnableInternalSenderNotifications = $true; EnableFileFilter = $true })
            $r = & $script:Facts $d
            $r.facts.malwarePoliciesNotifyingInternalSenders | Should -Be 1
            $r.affected.malwarePoliciesNotifyingInternalSenders[0].name | Should -Be 'Finance'
            & $script:Write $d 'exo-04-eop-malware' @(@{ Name = 'Default'; EnableInternalSenderNotifications = $false }, @{ Name = 'Old'; EnableFileFilter = $true })
            (& $script:Facts $d).facts.malwarePoliciesNotifyingInternalSenders | Should -BeNullOrEmpty -Because 'a policy that does not carry the setting cannot say'
        }

        It 'does not apply where no policy carries the setting, as Exchange Online sends none (M148)' {
            # Shaped like Get-MalwareFilterPolicy on Exchange Online: the admin notices, no EnableInternalSenderNotifications,
            # which Microsoft documents for on-premises Exchange only.
            $d = Join-Path $script:Root 'em041-online'
            & $script:Write $d 'exo-04-eop-malware' @(@{ Name = 'Default'; IsDefault = $true; EnableFileFilter = $true; ZapEnabled = $true; EnableInternalSenderAdminNotifications = $true; InternalSenderAdminAddress = 'alerts@contoso.example'; EnableExternalSenderAdminNotifications = $false; CustomNotifications = $false })
            $r = & $script:Facts $d
            $r.facts.malwarePoliciesNotifyingInternalSenders | Should -BeNullOrEmpty -Because 'there is no count to give, and none is made up'
            $r.notApplicable['EM-041'] | Should -Match 'on-premises Exchange only'
            $r.notEvaluated.ContainsKey('EM-041') | Should -BeFalse
            # An empty list of policies is no policy to judge either way.
            & $script:Write $d 'exo-04-eop-malware' @()
            (& $script:Facts $d).notApplicable.ContainsKey('EM-041') | Should -BeFalse
        }
    }

    Context 'EM-023 and zero-hour auto purge in the anti-malware policies (Zero Trust 41029)' {
        It 'counts a policy without the filter, without auto purge, or without both, once each' {
            $d = Join-Path $script:Root 'em023zap'
            & $script:Write $d 'exo-04-eop-malware' @(@{ Name = 'Default'; EnableFileFilter = $true; ZapEnabled = $true }, @{ Name = 'No purge'; EnableFileFilter = $true; ZapEnabled = $false }, @{ Name = 'Neither'; EnableFileFilter = $false; ZapEnabled = $false })
            $r = & $script:Facts $d
            $r.facts.malwarePolicyGaps | Should -Be 2
            @($r.affected.malwarePolicyGaps | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('No purge: zero-hour auto purge off', 'Neither: common attachment filter off, zero-hour auto purge off')
        }

        It 'has no answer when no gap is seen and a policy does not say whether auto purge is on' {
            $d = Join-Path $script:Root 'em023zap2'
            & $script:Write $d 'exo-04-eop-malware' @(@{ Name = 'Default'; EnableFileFilter = $true })
            (& $script:Facts $d).facts.malwarePolicyGaps | Should -BeNullOrEmpty
            & $script:Write $d 'exo-04-eop-malware' @(@{ Name = 'Default'; EnableFileFilter = $false })
            (& $script:Facts $d).facts.malwarePolicyGaps | Should -Be 1 -Because 'one gap seen is a finding whatever another setting does not say'
        }
    }

    Context 'EM-046, allow entries of the Tenant Allow/Block List (Zero Trust 41040)' {
        BeforeAll {
            $script:AllowEntry = { param([hashtable] $Set = @{}) $row = @{ ListType = 'Sender'; Value = 'vendor.example'; Action = 'Allow'; ListSubType = 'Tenant'; ExpirationDate = $null; HasNotes = $false; LastModifiedDateTime = '2026-01-01T00:00:00Z' }; foreach ($k in @($Set.get_Keys())) { if ("$($Set[$k])" -eq 'gone') { $row.Remove($k) } else { $row[$k] = $Set[$k] } }; $row }
            $script:Tabl = { param([string] $Name, $Entries) $d = Join-Path $script:Root "em046-$Name"; & $script:Write $d 'exo-14-allow-block-list' @($Entries); & $script:Facts $d }
        }

        It 'counts an allow entry an administrator made with no end date and no note' {
            $r = & $script:Tabl 'bad' @((& $script:AllowEntry), (& $script:AllowEntry @{ Value = 'b.example'; HasNotes = $true }), (& $script:AllowEntry @{ Value = 'c.example'; ExpirationDate = '2027-01-01T00:00:00Z' }))
            $r.facts.allowEntriesWithoutEndOrNote | Should -Be 1
            "$($r.affected.allowEntriesWithoutEndOrNote[0].name): $($r.affected.allowEntriesWithoutEndOrNote[0].detail)" | Should -Be 'vendor.example: Sender allow entry, no end date and no note, last changed 2026-01-01'
        }

        It 'passes with <What>' -ForEach @(
            @{ What = 'no entry'; Set = $null }
            @{ What = 'a note'; Set = @{ HasNotes = $true } }
            @{ What = 'an end date'; Set = @{ ExpirationDate = '2027-01-01T00:00:00Z' } }
            @{ What = 'an advanced delivery entry'; Set = @{ ListSubType = 'AdvancedDelivery' } }
            @{ What = 'an entry from a submission'; Set = @{ ListSubType = 'Submission' } }
            @{ What = 'a block entry'; Set = @{ Action = 'Block' } }
        ) {
            $r = & $script:Tabl ([guid]::NewGuid().ToString('n')) $(if ($null -ne $Set) { & $script:AllowEntry $Set } else { @() })
            $r.facts.allowEntriesWithoutEndOrNote | Should -Be 0
        }

        It 'has no answer when an entry that could be one does not carry <_>' -ForEach 'ExpirationDate', 'HasNotes', 'ListSubType', 'Action' {
            $r = & $script:Tabl "gone-$_" @(& $script:AllowEntry @{ $_ = 'gone' })
            $r.facts.allowEntriesWithoutEndOrNote | Should -BeNullOrEmpty
            $r.facts.Contains('allowEntriesWithoutEndOrNote') | Should -BeTrue
            (& $script:Tabl "gone2-$_" @((& $script:AllowEntry @{ $_ = 'gone' }), (& $script:AllowEntry))).facts.allowEntriesWithoutEndOrNote | Should -Be 1 -Because 'one found is a finding whatever another does not say'
        }

        It 'says the list was not collected' {
            $d = Join-Path $script:Root 'em046-none'
            & $script:Write $d 'exo-04-antiphish' @()
            (& $script:Facts $d).notEvaluated['EM-046'] | Should -Match 'exo-14-allow-block-list\.json was not collected'
        }
    }

    Context 'EM-045, exceptions to the built-in protection rule' {
        It 'counts every recipient, group and domain the rule leaves out, as Maester does, and passes a rule with none' {
            $d = Join-Path $script:Root 'em045'
            $rule = @{ Identity = 'ATP Built-In Protection Rule'; State = 'Enabled'; ExceptIfSentTo = @('ceo@contoso.example'); ExceptIfSentToMemberOf = @('Executives', 'Finance'); ExceptIfRecipientDomainIs = @('subsidiary.example') }
            & $script:Write $d 'exo-04-builtin-protection-rule' @($rule)
            $r = & $script:Facts $d
            $r.facts.builtInProtectionExclusions | Should -Be 4
            @($r.affected.builtInProtectionExclusions | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('ceo@contoso.example: recipient left out', 'Executives: group left out', 'Finance: group left out', 'subsidiary.example: domain left out')
            & $script:Write $d 'exo-04-builtin-protection-rule' @(@{ Identity = 'ATP Built-In Protection Rule'; State = 'Enabled'; ExceptIfSentTo = @(); ExceptIfSentToMemberOf = $null; ExceptIfRecipientDomainIs = @() })
            (& $script:Facts $d).facts.builtInProtectionExclusions | Should -Be 0 -Because 'an exception list Exchange leaves empty (null) holds nobody, as Maester reads it'
        }

        It 'has no answer when the read found no rule, since Defender for Office 365 always has one' {
            $d = Join-Path $script:Root 'em045c'
            & $script:Write $d 'exo-04-builtin-protection-rule' @()
            $r = & $script:Facts $d
            $r.facts.Contains('builtInProtectionExclusions') | Should -BeFalse -Because 'an empty read must not pass'
            $r.notEvaluated['EM-045'] | Should -Match '^The read returned no built-in protection rule, which a tenant with Defender for Office 365 always has\. If the tenant has Defender for Office 365, collect Exchange again \(Resume-PostureRun -Path \{run} -Collector Exchange\)\.$'
        }

        It 'fails an exception it found even when the rule does not carry every exception list' {
            # A list that is not there could only add exceptions: one found is already a finding.
            $d = Join-Path $script:Root 'em045d'
            & $script:Write $d 'exo-04-builtin-protection-rule' @(@{ Identity = 'ATP Built-In Protection Rule'; State = 'Enabled'; ExceptIfSentTo = @('ceo@contoso.example'); ExceptIfSentToMemberOf = @() })
            $r = & $script:Facts $d
            $r.facts.builtInProtectionExclusions | Should -Be 1
            @($r.affected.builtInProtectionExclusions | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('ceo@contoso.example: recipient left out')
        }

        It 'has no answer when the rule does not carry an exception list, or the file was not collected' {
            $d = Join-Path $script:Root 'em045b'
            & $script:Write $d 'exo-04-builtin-protection-rule' @(@{ Identity = 'ATP Built-In Protection Rule'; ExceptIfSentTo = @(); ExceptIfSentToMemberOf = @() })
            $r = & $script:Facts $d
            $r.facts.Contains('builtInProtectionExclusions') -and $null -ne $r.facts.builtInProtectionExclusions | Should -BeFalse
            Remove-Item -LiteralPath (Join-Path $d 'exo-04-builtin-protection-rule.json')
            & $script:Write $d 'exo-04-antiphish' @()
            (& $script:Facts $d).notEvaluated['EM-045'] | Should -Match 'exo-04-builtin-protection-rule\.json was not collected'
        }
    }

    Context 'EM-042, modern authentication for Exchange Online' {
        It 'reads OAuth2ClientProfileEnabled, and a configuration without it is no answer' {
            $d = Join-Path $script:Root 'em042'
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x'; OAuth2ClientProfileEnabled = $false }
            (& $script:Facts $d).facts.exoModernAuthEnabled | Should -BeFalse
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x'; OAuth2ClientProfileEnabled = $true }
            (& $script:Facts $d).facts.exoModernAuthEnabled | Should -BeTrue
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x' }
            (& $script:Facts $d).facts.exoModernAuthEnabled | Should -BeNullOrEmpty
        }
    }

    Context 'EM-043, delicensing resiliency above 5,000 Exchange licences' {
        BeforeAll {
            $script:Exo = { param([int] $Seats, [string] $Status = 'Enabled', [string] $Plan = 'efb87545-963c-4e0d-99df-69c6916d9eb0') @{ skuPartNumber = 'X'; capabilityStatus = $Status; prepaidUnits = @{ enabled = $Seats }; servicePlans = @(@{ servicePlanId = $Plan; servicePlanName = 'EXCHANGE_S_ENTERPRISE' }) + @($(if ($Plan -like 'efb87545*') { @{ servicePlanId = '9aaf7827-d63c-4b61-89c3-182f06f82e5c'; servicePlanName = 'EXCHANGE_S_STANDARD' } })) } }
        }

        It 'is not applicable at 5,000 Exchange licences or fewer, counting a subscription once and only an enabled one' {
            $d = Join-Path $script:Root 'em043-small'
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x'; DelayedDelicensingEnabledState = 'Enabled: False' }
            & $script:Write $d '01-subscribed-skus' @((& $script:Exo 3000), (& $script:Exo 2000), (& $script:Exo 9000 'Suspended'), (& $script:Exo 9000 'Enabled' 'other-plan'))
            $r = & $script:Facts $d
            $r.notApplicable['EM-043'] | Should -Match '5,000'
            $r.notApplicable['EM-043'] | Should -Match '5000 Exchange licences' -Because 'the two enabled subscriptions with an Exchange plan, each counted once'
        }

        It 'judges the setting above 5,000, as Maester reads it, and has no answer when the configuration does not carry it' {
            $d = Join-Path $script:Root 'em043-large'
            & $script:Write $d '01-subscribed-skus' @((& $script:Exo 4000), (& $script:Exo 1001))
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x'; DelayedDelicensingEnabledState = 'Enabled: True, EffectiveDate: 2026-01-01' }
            $r = & $script:Facts $d
            $r.notApplicable.Contains('EM-043') | Should -BeFalse
            $r.facts.delicensingResiliencyEnabled | Should -BeTrue
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x'; DelayedDelicensingEnabledState = 'Enabled: False' }
            (& $script:Facts $d).facts.delicensingResiliencyEnabled | Should -BeFalse
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x' }
            (& $script:Facts $d).notEvaluated['EM-043'] | Should -Match 'DelayedDelicensingEnabledState'
        }

        It 'has no answer when a subscription row does not say its state, its plans or its licences' -ForEach @(
            @{ Drop = 'capabilityStatus' }, @{ Drop = 'servicePlans' }, @{ Drop = 'prepaidUnits' }
        ) {
            $d = Join-Path $script:Root "em043-no-$Drop"
            $row = & $script:Exo 6000; $row.Remove($Drop)
            & $script:Write $d '01-subscribed-skus' @($row)
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x'; DelayedDelicensingEnabledState = 'Enabled: False' }
            $r = & $script:Facts $d
            $r.notApplicable.Contains('EM-043') | Should -BeFalse
            $r.facts['delicensingResiliencyEnabled'] | Should -BeNullOrEmpty
            $r.notEvaluated['EM-043'] | Should -Match ([regex]::Escape($(if ($Drop -eq 'prepaidUnits') { 'prepaidUnits.enabled' } else { $Drop })))
        }

        It 'has no answer when a plan that could be Exchange has no id, and one is enough where another plan has Exchange''s (EM-043, EM-044)' {
            $d = Join-Path $script:Root 'em043-no-plan-id'
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x'; DelayedDelicensingEnabledState = 'Enabled: False' }
            & $script:Write $d 'exo-09-mailboxes-summary' @{ Mailboxes = 5; OnMicrosoftPrimary = 0; PrimaryNotSaid = 0; OnMicrosoftPrimaryListed = @() }
            $row = & $script:Exo 6000 'Enabled' 'other-plan'; $row.servicePlans = @(@{ servicePlanName = 'EXCHANGE_S_ENTERPRISE' })
            & $script:Write $d '01-subscribed-skus' @($row)
            $r = & $script:Facts $d
            $r.notApplicable.Contains('EM-043') | Should -BeFalse -Because 'a plan without an id is not a plan other than Exchange'
            foreach ($id in 'EM-043', 'EM-044') { $r.notEvaluated[$id] | Should -Match 'servicePlanId' -Because $id }
            $known = & $script:Exo 6000; $known.servicePlans = @($known.servicePlans) + @{ servicePlanName = 'SOMETHING' }
            & $script:Write $d '01-subscribed-skus' @($known)
            (& $script:Facts $d).facts.delicensingResiliencyEnabled | Should -BeFalse -Because 'the subscription has an Exchange plan whatever the other is'
        }

        It 'has no answer without the subscriptions' {
            $d = Join-Path $script:Root 'em043-noskus'
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x'; DelayedDelicensingEnabledState = 'Enabled: False' }
            (& $script:Facts $d).notEvaluated['EM-043'] | Should -Match '01-subscribed-skus'
        }

        It 'says a subscription list read whole and empty was read, and does not send the admin to collect it again' {
            # Collecting again reads the same empty list, and the profile has no licence that counts Exchange seats.
            $d = Join-Path $script:Root 'em043-empty'
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x'; DelayedDelicensingEnabledState = 'Enabled: False' }
            & $script:Write $d '01-subscribed-skus' @()
            $why = (& $script:Facts $d @{} @{ present = $true; licenses = @('E5') }).notEvaluated['EM-043']
            $why | Should -Match '01-subscribed-skus\.json was read and lists no subscription'
            $why | Should -Match 'the profile has no licence that says how many Exchange licences'
            $why | Should -Not -Match 'Collect Entra again|every tenant has one'
            # Not collected, or read in part: collecting again is the answer.
            Remove-Item -LiteralPath (Join-Path $d '01-subscribed-skus.json')
            (& $script:Facts $d).notEvaluated['EM-043'] | Should -Match 'was not collected \(Resume-PostureRun'
            & $script:Write $d '01-subscribed-skus' @()
            # The journal says the step wrote the file and then failed (Get-PosturePartialEvidence).
            Set-Content -LiteralPath (Join-Path $d 'journal.jsonl') -Value @(@(
                    @{ kind = 'step'; state = 'started'; collector = 'Made-up'; step = 'Made-up step' }
                    @{ kind = 'file'; name = '01-subscribed-skus.json'; rows = 0; bytes = 2; collector = 'Made-up'; step = 'Made-up step' }
                    @{ kind = 'step'; state = 'failed'; collector = 'Made-up'; step = 'Made-up step'; cause = 'permission'; message = 'Subscriptions not read.' }
                ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress })
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false; foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
            $why = (& $script:Facts $d).notEvaluated['EM-043']
            $why | Should -Match 'was read in part'
            $why | Should -Not -Match 'lists no subscription'
        }
    }

    Context 'EM-044, mail from the onmicrosoft.com domain' {
        BeforeAll {
            $script:NoP2 = @(@{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; prepaidUnits = @{ enabled = 20 }; servicePlans = @(@{ servicePlanId = 'f20fedf3-f3c3-43c3-8267-2bfdd51c0939'; servicePlanName = 'ATP_ENTERPRISE' }) })
            $script:P2 = @(@{ skuPartNumber = 'SPE_E5'; capabilityStatus = 'Enabled'; prepaidUnits = @{ enabled = 20 }; servicePlans = @(@{ servicePlanId = '8e0c0a52-6a6c-4d40-8370-dd62790dcd70'; servicePlanName = 'THREAT_INTELLIGENCE' }) })
        }

        It 'without Defender for Office 365 Plan 2, counts the mailboxes whose primary address is on onmicrosoft.com' {
            $d = Join-Path $script:Root 'em044-mbx'
            & $script:Write $d '01-subscribed-skus' $script:NoP2
            & $script:Write $d 'exo-09-mailboxes-summary' @{ Mailboxes = 5; OnMicrosoftPrimary = 2; PrimaryNotSaid = 0; OnMicrosoftPrimaryListed = @(@{ PrimarySmtpAddress = 'a@contoso.onmicrosoft.com'; RecipientTypeDetails = 'UserMailbox' }, @{ PrimarySmtpAddress = 'b@contoso.onmicrosoft.com'; RecipientTypeDetails = 'SharedMailbox' }) }
            $r = & $script:Facts $d
            $r.facts.onMicrosoftMailUse | Should -Be 2
            @($r.affected.onMicrosoftMailUse | ForEach-Object { $_.name }) | Should -Be @('a@contoso.onmicrosoft.com', 'b@contoso.onmicrosoft.com')
            $r.reasons['EM-044'] | Should -Match 'primary address'
            & $script:Write $d 'exo-09-mailboxes-summary' @{ Mailboxes = 5; OnMicrosoftPrimary = 0; PrimaryNotSaid = 0; OnMicrosoftPrimaryListed = @() }
            (& $script:Facts $d).facts.onMicrosoftMailUse | Should -Be 0
        }

        It 'has no answer on the mailbox reading when a mailbox does not say its address, or the summary was not collected' {
            $d = Join-Path $script:Root 'em044-unknown'
            & $script:Write $d '01-subscribed-skus' $script:NoP2
            & $script:Write $d 'exo-09-mailboxes-summary' @{ Mailboxes = 5; OnMicrosoftPrimary = 0; PrimaryNotSaid = 3; OnMicrosoftPrimaryListed = @() }
            $r = & $script:Facts $d
            $r.facts['onMicrosoftMailUse'] | Should -BeNullOrEmpty
            $r.notEvaluated['EM-044'] | Should -Match '3 mailbox'
            Remove-Item -LiteralPath (Join-Path $d 'exo-09-mailboxes-summary.json')
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x' }
            (& $script:Facts $d).notEvaluated['EM-044'] | Should -Match 'exo-09-mailboxes-summary'
        }

        It 'with Defender for Office 365 Plan 2, counts the days a domain sent 100 or more, whatever the mailboxes say' {
            $d = Join-Path $script:Root 'em044-hunt'
            & $script:Write $d '01-subscribed-skus' $script:P2
            & $script:Write $d 'exo-09-mailboxes-summary' @{ Mailboxes = 5; OnMicrosoftPrimary = 0; PrimaryNotSaid = 0; OnMicrosoftPrimaryListed = @() }
            & $script:Write $d 'def-07-onmicrosoft-outbound' @{ Days = 14; Threshold = 100; Rows = @(@{ SenderMailFromDomain = 'contoso.onmicrosoft.com'; Day = '2026-10-10T00:00:00Z'; Count = 140 }) }
            $r = & $script:Facts $d
            $r.facts.onMicrosoftMailUse | Should -Be 1
            $r.affected.onMicrosoftMailUse[0].name | Should -Be 'contoso.onmicrosoft.com'
            $r.affected.onMicrosoftMailUse[0].detail | Should -Match '140'
            Remove-Item -LiteralPath (Join-Path $d 'def-07-onmicrosoft-outbound.json')
            $r = & $script:Facts $d
            $r.facts['onMicrosoftMailUse'] | Should -BeNullOrEmpty -Because 'with Plan 2 Maester reads the outbound mail, not the mailboxes'
            $r.notEvaluated['EM-044'] | Should -Match 'def-07-onmicrosoft-outbound'
        }

        It 'has no answer on either reading when a subscription row does not say its state or its plans' -ForEach @(@{ Drop = 'capabilityStatus' }, @{ Drop = 'servicePlans' }) {
            $d = Join-Path $script:Root "em044-no-$Drop"
            $row = $script:NoP2[0].Clone(); $row.Remove($Drop)
            & $script:Write $d '01-subscribed-skus' @($row)
            & $script:Write $d 'exo-09-mailboxes-summary' @{ Mailboxes = 5; OnMicrosoftPrimary = 0; PrimaryNotSaid = 0; OnMicrosoftPrimaryListed = @() }
            $r = & $script:Facts $d
            $r.facts['onMicrosoftMailUse'] | Should -BeNullOrEmpty -Because 'without knowing whether Plan 2 is held, the mailbox reading is not the one Maester takes'
            $r.notEvaluated['EM-044'] | Should -Match $Drop
        }

        It 'has no answer on the mailbox reading when the summary does not say how many mailboxes left out their address' {
            $d = Join-Path $script:Root 'em044-no-notsaid'
            & $script:Write $d '01-subscribed-skus' $script:NoP2
            & $script:Write $d 'exo-09-mailboxes-summary' @{ Mailboxes = 5; OnMicrosoftPrimary = 0; OnMicrosoftPrimaryListed = @() }
            $r = & $script:Facts $d
            $r.facts['onMicrosoftMailUse'] | Should -BeNullOrEmpty
            $r.notEvaluated['EM-044'] | Should -Match 'did not give their primary address'
        }

        It 'with a subscription list read whole and empty, takes Plan 2 from the profile, and says so when the profile names none' {
            $d = Join-Path $script:Root 'em044-empty'
            & $script:Write $d '01-subscribed-skus' @()
            & $script:Write $d 'exo-09-mailboxes-summary' @{ Mailboxes = 5; OnMicrosoftPrimary = 1; PrimaryNotSaid = 0; OnMicrosoftPrimaryListed = @(@{ PrimarySmtpAddress = 'a@contoso.onmicrosoft.com'; RecipientTypeDetails = 'UserMailbox' }) }
            $none = & $script:Facts $d @{} @{ present = $true; licenses = @() }
            $none.notEvaluated['EM-044'] | Should -Match '01-subscribed-skus\.json was read and lists no subscription'
            $none.notEvaluated['EM-044'] | Should -Match 'the profile names no licences'
            $none.notEvaluated['EM-044'] | Should -Not -Match 'Collect Entra again|every tenant has one'
            $r = & $script:Facts $d @{} @{ present = $true; licenses = @('BusinessPremium') }
            $r.facts.onMicrosoftMailUse | Should -Be 1 -Because 'the profile names licences without Plan 2, so the mailboxes are read'
            $r.reasons['EM-044'] | Should -Match 'taken from the profile''s licences'
            $r = & $script:Facts $d @{} @{ present = $true; licenses = @('E5') }
            $r.notEvaluated['EM-044'] | Should -Match 'def-07-onmicrosoft-outbound' -Because 'E5 carries Plan 2, so the outbound mail is the reading'
        }

        It 'does not take a suspended Plan 2 subscription for Plan 2, and has no answer without the subscriptions' {
            $d = Join-Path $script:Root 'em044-suspended'
            $suspended = @($script:P2 | ForEach-Object { $c = $_.Clone(); $c.capabilityStatus = 'Suspended'; $c })
            & $script:Write $d '01-subscribed-skus' $suspended
            & $script:Write $d 'exo-09-mailboxes-summary' @{ Mailboxes = 5; OnMicrosoftPrimary = 1; PrimaryNotSaid = 0; OnMicrosoftPrimaryListed = @(@{ PrimarySmtpAddress = 'a@contoso.onmicrosoft.com'; RecipientTypeDetails = 'UserMailbox' }) }
            (& $script:Facts $d).facts.onMicrosoftMailUse | Should -Be 1
            Remove-Item -LiteralPath (Join-Path $d '01-subscribed-skus.json')
            (& $script:Facts $d).notEvaluated['EM-044'] | Should -Match '01-subscribed-skus'
        }
    }

    Context 'EM-040, automatic forwarding by remote domain' {
        It 'counts every remote domain that allows it, the default one by its name' {
            $d = Join-Path $script:Root 'remote'
            & $script:Write $d 'exo-06-remote-domains' @(@{ DomainName = '*'; AutoForwardEnabled = $true }, @{ DomainName = 'partner.example'; AutoForwardEnabled = $false })
            $r = & $script:Facts $d
            $r.facts.remoteDomainsAllowingAutoForward | Should -Be 1
            $r.affected.remoteDomainsAllowingAutoForward[0].name | Should -Be 'Default (*)'
            & $script:Write $d 'exo-06-remote-domains' @(@{ DomainName = '*'; AutoForwardEnabled = $false })
            (& $script:Facts $d).facts.remoteDomainsAllowingAutoForward | Should -Be 0
        }

        It 'has no answer when a remote domain does not say, when the list is empty, or when the file was not collected' {
            $d = Join-Path $script:Root 'remote-unknown'
            & $script:Write $d 'exo-06-remote-domains' @(@{ DomainName = '*' }, @{ DomainName = 'partner.example'; AutoForwardEnabled = $false })
            $r = & $script:Facts $d
            $r.facts.remoteDomainsAllowingAutoForward | Should -BeNullOrEmpty
            & $script:Write $d 'exo-06-remote-domains' @()
            $r = & $script:Facts $d
            $r.facts.Contains('remoteDomainsAllowingAutoForward') | Should -BeFalse
            $r.notEvaluated['EM-040'] | Should -Match 'default one'
            Remove-Item -LiteralPath (Join-Path $d 'exo-06-remote-domains.json')
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x' }
            (& $script:Facts $d).notEvaluated['EM-040'] | Should -Match 'exo-06-remote-domains.json was not collected'
        }
    }

    It 'counts attack simulations inside the window' {
        $d = Join-Path $script:Root 'sim'
        & $script:Write $d 'exo-02-accepted-domains' @()
        & $script:Write $d 'exo-11-attack-simulations' @(
            @{ DisplayName = 'old'; Status = 'succeeded'; LaunchDateTime = '2026-01-01T00:00:00Z'; CompletionDateTime = '2026-01-10T00:00:00Z' }
            @{ DisplayName = 'recent'; Status = 'running'; LaunchDateTime = '2026-09-01T00:00:00Z'; CompletionDateTime = $null }
        )
        $f = (& $script:Facts $d).facts
        $f.attackSimulations | Should -Be 2
        $f.attackSimulationsInWindow | Should -Be 1
    }
}

Describe 'Email catalog' {
    It 'ships 51 email checks with coverage only on the delivery checks' {
        $cat = @(Get-PostureCheckCatalog -Domain email -Full)
        $cat.Count | Should -Be 51
        @($cat | Where-Object { $_.CoveredBy -contains 'email:*' } | ForEach-Object { $_.Id }) | Should -Be @('EM-001', 'EM-002', 'EM-003', 'EM-004', 'EM-005', 'EM-006', 'EM-007', 'EM-022', 'EM-023', 'EM-030', 'EM-032', 'EM-034', 'EM-035', 'EM-036', 'EM-037', 'EM-045', 'EM-048')
        @($cat | Where-Object { $_.License -contains 'MDO2' } | ForEach-Object { $_.Id }) | Should -Be @('EM-002', 'EM-004', 'EM-005', 'EM-020', 'EM-027', 'EM-030', 'EM-032', 'EM-036', 'EM-037', 'EM-038', 'EM-045', 'EM-048', 'EM-049')
    }
}
