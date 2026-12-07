# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Maester tests on hybrid identity, Exchange, Azure and Intune (MT.1084, MT.1147, MT.1183, AD-DC-02, AD-DC-04,
# AD-KRBTGT-03, MT.1041, MT.1064, MT.1100) and CISA's MS.SECURITYSUITE.2.3: what each check fails, and where it gives
# no answer. HY-042 is here too: it judged Maester's AD-DCOMP-06 until Maester 3.0.0 stopped failing that test (it
# marks stale computers for investigation), and the check still fails them. Every value is made up.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-mtb-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root -Force | Out-Null
    $script:Write = { param([string] $Folder, [string] $Name, $Data) [System.IO.File]::WriteAllText((Join-Path $Folder "$Name.json"), (ConvertTo-Json -InputObject $Data -Depth 10)) }
    # One domain judged on the files given, with the profile given.
    $script:Judge = {
        param([string] $Domain, [System.Collections.IDictionary] $Files, [System.Collections.IDictionary] $OrgProfile = @{})
        $folder = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $folder | Out-Null
        foreach ($name in @($Files.get_Keys())) { if ($null -ne $Files[$name]) { & $script:Write $folder $name $Files[$name] } }
        $p = @{ version = 1; identityModel = 'hybrid-connect'; azure = 'workloads'; licenses = @('E5', 'P1', 'P2', 'Intune', 'MDO1', 'MDO2') }
        foreach ($k in @($OrgProfile.get_Keys())) { $p[$k] = $OrgProfile[$k] }
        $profilePath = Join-Path $folder 'profile-used.json'
        [System.IO.File]::WriteAllText($profilePath, (ConvertTo-Json -InputObject $p -Depth 5))
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $by = @{}; foreach ($r in @((Invoke-PostureChecks -Evidence $folder -ProfilePath $profilePath -Domain $Domain -OutputPath $folder -PassThru).results)) { $by[$r.id] = $r }
        $by
    }
}

AfterAll {
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'Hybrid identity and Active Directory' {
    BeforeAll {
        $script:Forest = @{ ForestName = 'contoso.example'; DomainName = 'contoso.example'; DomainCount = 1; ForestDomains = @('contoso.example'); DomainsCollected = @('contoso.example'); CollectedUtc = '2026-11-20T08:00:00Z' }
        $script:Hy = { param([hashtable] $Files) $all = @{ 'ad-01-forest-domain' = $script:Forest }; foreach ($k in @($Files.get_Keys())) { $all[$k] = $Files[$k] }; & $script:Judge 'hybrid' $all }
        $script:Dc = { param([string] $Name, $Smb1 = $false, $Enable = $true, $Require = $true, [bool] $Read = $true) @{ Name = $Name; Read = $Read; EnableSMB1Protocol = $Smb1; EnableSecuritySignature = $Enable; RequireSecuritySignature = $Require } }
    }

    It 'HY-037 fails where the Seamless SSO account exists, passes where it does not, and has no answer where the file does not say (MT.1084)' {
        (& $script:Hy @{ 'ad-10-entra-accounts' = @{ SeamlessSsoPresent = $true; SeamlessSsoKeyAgeDays = 3 } })['HY-037'].status | Should -Be 'fail' -Because 'a fresh key is what HY-028 asks; the account is still there'
        $off = & $script:Hy @{ 'ad-10-entra-accounts' = @{ LookedUpBy = 'filter'; SeamlessSsoPresent = $false; SeamlessSsoKeyAgeDays = $null } }
        $off['HY-037'].status | Should -Be 'pass'
        $off['HY-028'].status | Should -Be 'notEvaluated'
        # A collector before 0.4.1 wrote false for a read that failed, so its false is no answer; its true is the account.
        foreach ($old in @{ SeamlessSsoPresent = $false }, @{ SeamlessSsoPresent = $false; LookedUpBy = 'name' }) {
            $by = & $script:Hy @{ 'ad-10-entra-accounts' = $old }
            $by['HY-037'].status | Should -Be 'notEvaluated'
            $by['HY-037'].reason | Should -Match 'Export-PostureCollector -Kind ActiveDirectory'
            $by['HY-028'].status | Should -Be 'notEvaluated'
            $by['HY-028'].reason | Should -Not -Match 'is not deployed' -Because 'that is not known'
        }
        (& $script:Hy @{ 'ad-10-entra-accounts' = @{ SeamlessSsoKeyAgeDays = 3 } })['HY-037'].status | Should -Be 'notEvaluated'
        (& $script:Hy @{})['HY-037'].status | Should -Be 'notEvaluated'
    }

    It 'HY-038 fails a synced krbtgt_AzureAD by any of the five names, and nothing else whose name starts with krbtgt (MT.1147)' {
        $row = { param([hashtable] $Set) $x = @{ Id = 'u1'; DisplayName = 'krbtgt other'; UserPrincipalName = 'krbtgt.other@contoso.example'; MailNickname = 'krbtgtother'; OnPremisesSamAccountName = 'krbtgtother'; OnPremisesDistinguishedName = 'CN=krbtgt other,OU=Svc,DC=contoso,DC=example' }; foreach ($k in @($Set.get_Keys())) { $x[$k] = $Set[$k] }; $x }
        foreach ($set in @{ DisplayName = 'krbtgt_AzureAD' }, @{ UserPrincipalName = 'KRBTGT_AzureAD@contoso.example' }, @{ MailNickname = 'krbtgt_azuread' }, @{ OnPremisesSamAccountName = 'krbtgt_AzureAD' }, @{ OnPremisesDistinguishedName = 'CN=krbtgt_AzureAD,CN=Users,DC=contoso,DC=example' }) {
            (& $script:Hy @{ '01-krbtgt-azuread-synced' = @((& $row $set)) })['HY-038'].status | Should -Be 'fail' -Because "$(@($set.get_Keys())[0]) names it"
        }
        (& $script:Hy @{ '01-krbtgt-azuread-synced' = @((& $row @{})) })['HY-038'].status | Should -Be 'pass'
        (& $script:Hy @{ '01-krbtgt-azuread-synced' = @((& $row @{ MailNickname = $null; OnPremisesDistinguishedName = $null })) })['HY-038'].status | Should -Be 'pass' -Because 'Graph sent the name as empty'
        (& $script:Hy @{ '01-krbtgt-azuread-synced' = @() })['HY-038'].status | Should -Be 'pass'
        $short = & $row @{}; $short.Remove('MailNickname')
        (& $script:Hy @{ '01-krbtgt-azuread-synced' = @($short) })['HY-038'].status | Should -Be 'notEvaluated' -Because 'the name not sent could be the one'
        (& $script:Hy @{})['HY-038'].status | Should -Be 'notEvaluated'
    }

    It 'HY-039 fails the open bypass and has no answer where the feature is not in the file (MT.1183)' {
        foreach ($c in @(@{ v = $true; s = 'fail' }, @{ v = $false; s = 'pass' }, @{ v = $null; s = 'notEvaluated' })) {
            $f = @{ passwordSyncEnabled = $true; blockSoftMatchEnabled = $true; blockCloudObjectTakeoverThroughHardMatchEnabled = $true }
            if ($null -ne $c.v) { $f.allowOnPremUpdateOfOnPremisesObjectIdentifierEnabled = $c.v }
            $by = & $script:Hy @{ '01-onprem-sync-features' = @(@{ id = 't'; features = $f }) }
            $by['HY-039'].status | Should -Be $c.s
            $by['HY-002'].status | Should -Be 'pass' -Because 'the bypass has a check of its own'
        }
        (& $script:Hy @{ '01-onprem-sync-features' = @() })['HY-039'].status | Should -Be 'notEvaluated'
    }

    It 'HY-040 fails a domain controller with SMB 1 on, and has no answer while one was not read (AD-DC-02)' {
        $fail = & $script:Hy @{ 'ad-02-dc-smb' = @((& $script:Dc 'DC01'), (& $script:Dc 'DC02' $true)) }
        $fail['HY-040'].status | Should -Be 'fail'
        @($fail['HY-040'].affected | ForEach-Object { $_.name }) | Should -Be @('DC02')
        (& $script:Hy @{ 'ad-02-dc-smb' = @((& $script:Dc 'DC01'), (& $script:Dc 'DC02')) })['HY-040'].status | Should -Be 'pass'
        $part = & $script:Hy @{ 'ad-02-dc-smb' = @((& $script:Dc 'DC01'), (& $script:Dc 'DC02' $null $null $null $false)) }
        $part['HY-040'].status | Should -Be 'notEvaluated'
        $part['HY-040'].reason | Should -Match 'DC02'
        $part['HY-041'].status | Should -Be 'notEvaluated'
        (& $script:Hy @{ 'ad-02-dc-smb' = @((& $script:Dc 'DC01' $true), (& $script:Dc 'DC02' $null $null $null $false)) })['HY-040'].status | Should -Be 'fail' -Because 'the one that was read has it on'
        (& $script:Hy @{ 'ad-02-dc-smb' = @() })['HY-040'].status | Should -Be 'notEvaluated'
        (& $script:Hy @{})['HY-040'].status | Should -Be 'notEvaluated'
    }

    It 'HY-041 fails a domain controller that does not offer signing or does not require it (AD-DC-04)' {
        (& $script:Hy @{ 'ad-02-dc-smb' = @((& $script:Dc 'DC01'), (& $script:Dc 'DC02' $false $false $true)) })['HY-041'].status | Should -Be 'fail' -Because 'this is what Maester fails'
        $optional = & $script:Hy @{ 'ad-02-dc-smb' = @((& $script:Dc 'DC01' $false $true $false), (& $script:Dc 'DC02')) }
        $optional['HY-041'].status | Should -Be 'fail' -Because 'signing that is only offered can be declined'
        $optional['HY-041'].affected[0].detail | Should -Match 'not required'
        (& $script:Hy @{ 'ad-02-dc-smb' = @((& $script:Dc 'DC01'), (& $script:Dc 'DC02')) })['HY-041'].status | Should -Be 'pass'
        (& $script:Hy @{ 'ad-02-dc-smb' = @((& $script:Dc 'DC01' $false $null $true)) })['HY-041'].status | Should -Be 'notEvaluated'
    }

    It 'HY-042 fails an enabled computer with no sign-in for 180 days or ever, counted from the day the domain was read' {
        $pc = { param([string] $Name, $Last) @{ Name = $Name; OperatingSystem = 'Windows 11 Enterprise'; IsServer = $false; IsDomainController = $false; LastLogon = $Last; Stale = $false } }
        (& $script:Hy @{ 'ad-06-computers' = @((& $pc 'A' '2026-11-19T08:00:00Z'), (& $pc 'B' '2026-06-01T08:00:00Z')) })['HY-042'].status | Should -Be 'pass' -Because 'both signed in within the 180 days before 2026-11-20'
        $old = & $script:Hy @{ 'ad-06-computers' = @((& $pc 'A' '2026-11-19T08:00:00Z'), (& $pc 'B' '2026-05-20T08:00:00Z')) }
        $old['HY-042'].status | Should -Be 'fail'
        @($old['HY-042'].affected | ForEach-Object { $_.name }) | Should -Be @('B')
        (& $script:Hy @{ 'ad-06-computers' = @((& $pc 'A' $null)) })['HY-042'].status | Should -Be 'fail' -Because 'it never signed in'
        $short = & $pc 'A' 'x'; $short.Remove('LastLogon')
        (& $script:Hy @{ 'ad-06-computers' = @($short, (& $pc 'B' '2026-11-19T08:00:00Z')) })['HY-042'].status | Should -Be 'notEvaluated'
        (& $script:Hy @{ 'ad-06-computers' = @((& $pc 'A' 'not a date')) })['HY-042'].status | Should -Be 'notEvaluated'
        (& $script:Hy @{ 'ad-06-computers' = @() })['HY-042'].status | Should -Be 'notEvaluated' -Because 'a domain has computers'
        $undated = @{}; foreach ($k in @($script:Forest.get_Keys())) { if ($k -ne 'CollectedUtc') { $undated[$k] = $script:Forest[$k] } }
        (& $script:Hy @{ 'ad-01-forest-domain' = $undated; 'ad-06-computers' = @((& $pc 'A' '2026-11-19T08:00:00Z')) })['HY-042'].status | Should -Be 'notEvaluated'
        (& $script:Hy @{})['HY-042'].status | Should -Be 'notEvaluated'
    }

    It 'HY-043 passes only the flags of a disabled, normal krbtgt, and evidence without them has no answer (AD-KRBTGT-03)' {
        foreach ($c in @(@{ v = 514; s = 'pass' }, @{ v = 512; s = 'fail' }, @{ v = 66050; s = 'fail' }, @{ v = $null; s = 'notEvaluated' })) {
            $b = @{ KrbtgtPasswordAgeDays = 10; BuiltinAdministratorEnabled = $false; GuestEnabled = $false }
            if ($null -ne $c.v) { $b.KrbtgtUserAccountControl = $c.v }
            $by = & $script:Hy @{ 'ad-04-builtin-accounts' = $b }
            $by['HY-043'].status | Should -Be $c.s
            $by['HY-014'].status | Should -Be 'pass'
        }
    }

    It 'has no answer for the forest where only one of its domains was read and nothing was found' {
        $three = @{}; foreach ($k in @($script:Forest.get_Keys())) { $three[$k] = $script:Forest[$k] }; $three.DomainCount = 3; $three.ForestDomains = @('contoso.example', 'a.contoso.example', 'b.contoso.example')
        $by = & $script:Hy @{ 'ad-01-forest-domain' = $three; 'ad-10-entra-accounts' = @{ LookedUpBy = 'filter'; SeamlessSsoPresent = $false }; 'ad-02-dc-smb' = @((& $script:Dc 'DC01')); 'ad-04-builtin-accounts' = @{ KrbtgtUserAccountControl = 514 }; 'ad-06-computers' = @(@{ Name = 'A'; LastLogon = '2026-11-19T08:00:00Z' }) }
        foreach ($id in 'HY-037', 'HY-040', 'HY-041', 'HY-042', 'HY-043') { $by[$id].status | Should -Be 'notEvaluated' -Because $id; $by[$id].reason | Should -Match 'the forest has 3 domains' }
    }
}

Describe 'Outlook add-ins people install themselves (EM-047, MT.1041)' {
    BeforeAll {
        $script:Ra = { param($Policies) (& $script:Judge 'email' @{ 'exo-01-orgconfig' = @{ Name = 'contoso' }; 'exo-08-role-assignment-policies' = $Policies })['EM-047'] }
        $script:Policy = { param([string] $Name, $IsDefault, [string[]] $Roles) @{ Name = $Name; IsDefault = $IsDefault; Roles = @($Roles) } }
    }

    It 'fails each of the three app roles on the Default Role Assignment Policy, and on the default policy whatever its name' {
        foreach ($role in 'My Custom Apps', 'My Marketplace Apps', 'My ReadWriteMailbox Apps') {
            $r = & $script:Ra @((& $script:Policy 'Default Role Assignment Policy' $true @('MyBaseOptions', $role)))
            $r.status | Should -Be 'fail' -Because $role
            $r.affected[0].detail | Should -Match $role
        }
        (& $script:Ra @((& $script:Policy 'Default Role Assignment Policy' $false @('My Custom Apps')), (& $script:Policy 'Staff' $true @('MyBaseOptions')))).status | Should -Be 'fail' -Because 'Maester judges the policy of that name, default or not'
        (& $script:Ra @((& $script:Policy 'Default Role Assignment Policy' $false @('MyBaseOptions')), (& $script:Policy 'Staff' $true @('My Marketplace Apps')))).status | Should -Be 'fail' -Because 'new mailboxes get the default one'
    }

    It 'passes without them, leaves another policy to the administrator, and has no answer where the roles are not there' {
        (& $script:Ra @((& $script:Policy 'Default Role Assignment Policy' $true @('MyBaseOptions', 'MyContactInformation')))).status | Should -Be 'pass'
        (& $script:Ra @((& $script:Policy 'Default Role Assignment Policy' $true @('MyBaseOptions')), (& $script:Policy 'Developers' $false @('My Custom Apps')))).status | Should -Be 'pass'
        (& $script:Ra @(@{ Name = 'Default Role Assignment Policy'; IsDefault = $true })).status | Should -Be 'notEvaluated'
        (& $script:Ra @(@{ Name = 'Staff'; Roles = @('My Custom Apps') })).status | Should -Be 'notEvaluated' -Because 'whether it is the default policy is not said'
        (& $script:Ra @()).status | Should -Be 'notEvaluated' -Because 'every organisation has a role assignment policy'
        (& $script:Ra $null).status | Should -Be 'notEvaluated'
    }
}

Describe 'Impersonation protection for partner domains (EM-048, MS.SECURITYSUITE.2.3)' {
    BeforeAll {
        $script:Phish = { param([hashtable] $Set = @{}) $x = @{ Name = 'Office365 AntiPhish Default'; Identity = 'Office365 AntiPhish Default'; IsDefault = $true; Enabled = $true; RecommendedPolicyType = 'Custom'; EnableTargetedDomainsProtection = $true; TargetedDomainsToProtect = @('partner.example', 'supplier.example'); TargetedDomainProtectionAction = 'Quarantine' }; foreach ($k in @($Set.get_Keys())) { if ($null -eq $Set[$k]) { $x.Remove($k) } else { $x[$k] = $Set[$k] } }; $x }
        $script:Off = & $script:Phish @{ EnableTargetedDomainsProtection = $false }
        $script:Rule = { param([hashtable] $Set = @{}) $x = @{ Name = 'All staff'; State = 'Enabled'; Priority = 0; AntiPhishPolicy = 'All staff'; SentTo = $null; SentToMemberOf = $null; RecipientDomainIs = @('contoso.example', 'contoso.onmicrosoft.com'); ExceptIfSentTo = $null; ExceptIfSentToMemberOf = $null; ExceptIfRecipientDomainIs = $null }; foreach ($k in @($Set.get_Keys())) { if ($Set[$k] -eq 'gone') { $x.Remove($k) } else { $x[$k] = $Set[$k] } }; $x }
        $script:Preset = { param([hashtable] $Set = @{}) $x = @{ Name = 'Standard Preset Security Policy'; State = 'Enabled'; Priority = 1; SentTo = @(); SentToMemberOf = @(); RecipientDomainIs = @(); ExceptIfSentTo = @(); ExceptIfSentToMemberOf = @(); ExceptIfRecipientDomainIs = @() }; foreach ($k in @($Set.get_Keys())) { $x[$k] = $Set[$k] }; $x }
        $script:Partner = {
            param($Policies, [hashtable] $Files = @{}, $Domains = @('partner.example', 'supplier.example'))
            $all = @{ 'exo-01-orgconfig' = @{ Name = 'contoso' }; 'exo-04-antiphish' = $Policies; 'exo-02-accepted-domains' = @(@{ DomainName = 'contoso.example'; DomainType = 'Authoritative' }, @{ DomainName = 'contoso.onmicrosoft.com'; DomainType = 'Authoritative' }) }
            foreach ($k in @($Files.get_Keys())) { $all[$k] = $Files[$k] }
            (& $script:Judge 'email' $all @{ partnerDomains = @($Domains) })['EM-048']
        }
    }

    It 'has no answer until the profile names a partner domain, and a profile written before the key loads as before' {
        $none = & $script:Partner @((& $script:Phish)) @{} @()
        $none.status | Should -Be 'notEvaluated'
        $none.reason | Should -Match 'partnerDomains'
        $old = Join-Path $script:Root 'old-profile.json'
        '{ "version": 1, "clientName": "Old" }' | Set-Content -LiteralPath $old
        InModuleScope TenantKeep.Posture -Parameters @{ P = $old } { param($P) $m = Import-PostureProfile -Path $P; $m.clientName | Should -Be 'Old'; @($m.partnerDomains).Count | Should -Be 0 }
    }

    It 'passes when the default policy protects every named domain and quarantines' {
        (& $script:Partner @((& $script:Phish))).status | Should -Be 'pass'
        (& $script:Partner @((& $script:Phish)) @{} @(' @Partner.Example ')).status | Should -Be 'pass' -Because 'a domain is a domain however it is typed'
    }

    It 'fails a domain left out, protection off, and an action that does not quarantine' {
        $r = & $script:Partner @((& $script:Phish @{ TargetedDomainsToProtect = @('partner.example') }))
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { "$($_.name) $($_.detail)" }) -join '; ' | Should -Match 'Office365 AntiPhish Default.*supplier\.example'
        (& $script:Partner @($script:Off)).status | Should -Be 'fail'
        (& $script:Partner @((& $script:Phish @{ TargetedDomainProtectionAction = 'MoveToJmf' }))).status | Should -Be 'fail'
        (& $script:Partner @((& $script:Phish @{ TargetedDomainsToProtect = @('partner.example') }), (& $script:Phish @{ Name = 'All staff'; IsDefault = $false; TargetedDomainsToProtect = @('supplier.example') })) @{ 'exo-04-antiphish-rules' = @((& $script:Rule)) }).status | Should -Be 'fail' -Because 'one policy has to hold them all, as ScubaGear reads it'
    }

    It 'counts a custom policy only when its rule is on and covers every accepted domain with nobody left out' {
        $custom = & $script:Phish @{ Name = 'All staff'; IsDefault = $false }
        (& $script:Partner @($script:Off, $custom) @{ 'exo-04-antiphish-rules' = @((& $script:Rule)) }).status | Should -Be 'pass'
        foreach ($set in @{ State = 'Disabled' }, @{ RecipientDomainIs = @('contoso.example') }, @{ SentToMemberOf = @('Pilot') }, @{ ExceptIfSentTo = @('ceo@contoso.example') }, @{ AntiPhishPolicy = 'Another' }) {
            (& $script:Partner @($script:Off, $custom) @{ 'exo-04-antiphish-rules' = @((& $script:Rule $set)) }).status | Should -Be 'fail' -Because "$(@($set.get_Keys())[0]) leaves someone out"
        }
        (& $script:Partner @($script:Off, (& $script:Phish @{ Name = 'All staff'; IsDefault = $false; Enabled = $false })) @{ 'exo-04-antiphish-rules' = @((& $script:Rule)) }).status | Should -Be 'fail'
    }

    It 'counts a preset policy only when both of its rules are on for everyone' {
        $preset = & $script:Phish @{ Name = 'Standard Preset Security Policy1234'; IsDefault = $false; RecommendedPolicyType = 'Standard' }
        $rules = { param($Eop, $Mdo) @{ 'exo-04-preset-rules-eop' = @($Eop); 'exo-04-preset-rules-mdo' = @($Mdo) } }
        (& $script:Partner @($script:Off, $preset) (& $rules (& $script:Preset) (& $script:Preset))).status | Should -Be 'pass'
        (& $script:Partner @($script:Off, $preset) (& $rules (& $script:Preset) (& $script:Preset @{ SentToMemberOf = @('Pilot') }))).status | Should -Be 'fail'
        (& $script:Partner @($script:Off, $preset) (& $rules (& $script:Preset @{ State = 'Disabled' }) (& $script:Preset))).status | Should -Be 'fail'
        (& $script:Partner @($script:Off, $preset) (& $rules (& $script:Preset @{ Name = 'Strict Preset Security Policy' }) (& $script:Preset @{ Name = 'Strict Preset Security Policy' }))).status | Should -Be 'fail' -Because 'the Strict rules do not apply the Standard policy'
    }

    It 'takes an empty list of protected domains as nobody, and a list Exchange sent as null as not known' {
        (& $script:Partner @((& $script:Phish @{ TargetedDomainsToProtect = @() }))).status | Should -Be 'fail'
        $null0 = & $script:Phish; $null0.TargetedDomainsToProtect = $null
        (& $script:Partner @($null0)).status | Should -Be 'notEvaluated'
    }

    It 'says when a preset that protects them was left out because its rule names domains' {
        $preset = & $script:Phish @{ Name = 'Standard Preset Security Policy1234'; IsDefault = $false; RecommendedPolicyType = 'Standard' }
        $r = & $script:Partner @($script:Off, $preset) @{ 'exo-04-preset-rules-eop' = @((& $script:Preset @{ RecipientDomainIs = @('contoso.example') })); 'exo-04-preset-rules-mdo' = @((& $script:Preset)) }
        $r.status | Should -Be 'fail'
        @($r.affected | Where-Object { $_.name -eq 'Standard Preset Security Policy1234' })[0].detail | Should -Match 'rule.*domains'
    }

    It 'leaves the partner domains out of the copies made to share' {
        $made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $script:Root 'share-demo')
        $profileFile = Join-Path $made.Client 'profile.json'
        $doc = Get-Content -Raw -LiteralPath $profileFile | ConvertFrom-Json -AsHashtable
        $doc['partnerDomains'] = @('Quillmere-Freight.example', 'harrowgate-steel.example')
        [System.IO.File]::WriteAllText($profileFile, (ConvertTo-Json -InputObject $doc -Depth 6))
        $out = Join-Path $script:Root 'share-out'
        $r = New-PostureReport -Evidence $made.Evidence -ProfilePath $profileFile -Format Html, Markdown -Redact -OutputPath $out -PassThru 6>$null
        @($r.Report.results | Where-Object { $_['id'] -eq 'EM-048' })[0]['status'] | Should -Be 'fail'
        @($r.Report.appendix.profileAnswers.partnerDomains).Count | Should -Be 2
        (Get-Content -Raw (Join-Path $out 'report.html')) | Should -Match '(?i)quillmere-freight\.example' -Because 'the private copy names it, or this test shows nothing'
        $share = @(Get-ChildItem -LiteralPath (Join-Path $out 'share') -Recurse -File)
        $share.Count | Should -BeGreaterThan 1
        foreach ($f in $share) { (Get-Content -Raw -LiteralPath $f.FullName) | Should -Not -Match '(?i)quillmere|harrowgate' -Because $f.Name }
    }

    It 'replaces a partner domain wherever it stands as one, a subdomain of it included, and no name it is only part of' {
        $said = 'partner.example; PARTNER.example; mail.partner.example; @partner.example; (partner.example), notpartner.example, not-partner.example, partner.example-labs and partner.examples'
        $made = InModuleScope TenantKeep.Posture -Parameters @{ Said = $said } {
            param($Said)
            ConvertTo-PostureRedactedReport -Report @{ charts = $null; results = @(@{ title = 'T'; affected = @(); reason = $Said }); catalogText = @{}; admins = @(); tenantId = $null; tenantName = $null; clientName = $null; appendix = @{ profileAnswers = @{ partnerDomains = @('partner.example') } } }
        }
        [string]@($made.report.results)[0].reason | Should -Be 'domain-001; domain-001; mail.domain-001; @domain-001; (domain-001), notpartner.example, not-partner.example, partner.example-labs and partner.examples'
        @($made.key | Where-Object { $_.Kind -eq 'domain' } | ForEach-Object { "$($_.Value) is $($_.Placeholder)" }) | Should -Be @('partner.example is domain-001')
    }

    It 'lists each partner domain once in the appendix, as a domain, however the profile has it typed' {
        $made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $script:Root 'typed-demo')
        $profileFile = Join-Path $made.Client 'profile.json'
        $doc = Get-Content -Raw -LiteralPath $profileFile | ConvertFrom-Json -AsHashtable
        $doc['partnerDomains'] = @(' @Quillmere-Freight.example ', 'quillmere-freight.example', '', 'harrowgate-steel.example')
        [System.IO.File]::WriteAllText($profileFile, (ConvertTo-Json -InputObject $doc -Depth 6))
        $r = New-PostureReport -Evidence $made.Evidence -ProfilePath $profileFile -Format Markdown -OutputPath (Join-Path $script:Root 'typed-out') -PassThru 6>$null
        @($r.Report.appendix.profileAnswers.partnerDomains) | Should -Be @('quillmere-freight.example', 'harrowgate-steel.example')
    }

    It 'has no answer where what it needs is not there' {
        $custom = & $script:Phish @{ Name = 'All staff'; IsDefault = $false }
        (& $script:Partner @($script:Off, $custom)).status | Should -Be 'notEvaluated' -Because 'the anti-phishing rules were not collected'
        (& $script:Partner @($script:Off, $custom) @{ 'exo-04-antiphish-rules' = @((& $script:Rule @{ ExceptIfSentTo = 'gone' })) }).status | Should -Be 'notEvaluated'
        (& $script:Partner @($script:Off, $custom) @{ 'exo-04-antiphish-rules' = @((& $script:Rule)); 'exo-02-accepted-domains' = @() }).status | Should -Be 'notEvaluated'
        foreach ($p in 'TargetedDomainsToProtect', 'TargetedDomainProtectionAction', 'EnableTargetedDomainsProtection', 'IsDefault', 'Enabled') { (& $script:Partner @((& $script:Phish @{ $p = $null }))).status | Should -Be 'notEvaluated' -Because $p }
        (& $script:Partner @()).status | Should -Be 'notEvaluated' -Because 'every organisation has the default policy'
    }
}

Describe 'Management group creation (AZ-054, MT.1064)' {
    It 'fails without the write permission asked for, and has no answer where the setting was not read' {
        $az = { param($Setting) (& $script:Judge 'azure' @{ 'az-01-subscriptions' = @(@{ SubscriptionId = 's1'; Name = 'One'; State = 'Enabled'; DetailRead = $true }); 'az-01-management-group-settings' = $Setting })['AZ-054'] }
        (& $az @{ RootGroup = 't'; SettingsFound = $true; RequireAuthorizationForGroupCreation = $true }).status | Should -Be 'pass'
        (& $az @{ RootGroup = 't'; SettingsFound = $true; RequireAuthorizationForGroupCreation = $false }).status | Should -Be 'fail'
        (& $az @{ RootGroup = 't'; SettingsFound = $true }).status | Should -Be 'notEvaluated'
        $none = & $az @{ RootGroup = 't'; SettingsFound = $false }
        $none.status | Should -Be 'notEvaluated'
        $none.reason | Should -Match '404'
        (& $az @{ RootGroup = $null; SettingsFound = $false }).reason | Should -Match 'root management group'
        (& $az $null).status | Should -Be 'notEvaluated'
    }
}

Describe 'Intune audit logs kept (DEV-048, MT.1100)' {
    It 'fails unless a setting sends AuditLogs, and has no answer where a setting does not say what it sends' {
        $dev = { param($Settings) (& $script:Judge 'devices' @{ '08-entra-devices' = @(); 'az-24-intune-diagnostic-settings' = $Settings })['DEV-048'] }
        (& $dev @(@{ Name = 'a'; Categories = @('OperationalLogs') }, @{ Name = 'b'; Categories = @('AuditLogs', 'Devices') })).status | Should -Be 'pass'
        (& $dev @(@{ Name = 'a'; Categories = @('OperationalLogs') })).status | Should -Be 'fail'
        (& $dev @()).status | Should -Be 'fail' -Because 'no diagnostic setting keeps no log'
        (& $dev @(@{ Name = 'a' })).status | Should -Be 'notEvaluated'
        (& $dev @(@{ Name = 'a'; Categories = @('') })).status | Should -Be 'notEvaluated' -Because 'a log that is on with no category could be any'
        (& $dev $null).status | Should -Be 'notEvaluated'
    }
}
