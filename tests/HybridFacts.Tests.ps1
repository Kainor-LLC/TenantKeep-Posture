# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-hybrid-$([guid]::NewGuid().ToString('n'))"
    $script:Ev = Join-Path $script:Root 'evidence'
    New-Item -ItemType Directory -Path $script:Ev -Force | Out-Null
    $w = { param([string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $script:Ev "$Name.json") }
    # Entra side
    & $w '01-onprem-sync-features' @(@{ id = 't'; features = @{ passwordSyncEnabled = $true; blockSoftMatchEnabled = $false; blockCloudObjectTakeoverThroughHardMatchEnabled = $true; passwordWritebackEnabled = $false } })
    & $w '01-domains' @(@{ Id = 'contoso.example'; AuthenticationType = 'Managed' })
    & $w 'az-08-entra-connect-health' @(@{ Name = 'AadSyncService-contoso'; Type = 'AadSyncService'; Health = 'Healthy'; ActiveAlerts = 2 })
    # AD side, as the Windows collector writes it. Every value is made up.
    & $w 'ad-01-forest-domain' @{ ForestFunctionalLevel = 'Windows2016Forest'; DomainFunctionalLevel = 'Windows2012R2Domain'; RecycleBinEnabled = $true; MachineAccountQuota = 10; PasswordPolicy = @{ MaxPasswordAgeDays = 42; MinPasswordLength = 8; LockoutThreshold = 10; ReversibleEncryptionEnabled = $false } }
    & $w 'ad-01-trusts' @(@{ Name = 'partner.example'; Direction = 'Outbound'; TrustType = 'Uplevel'; TrustAttributes = 0; SidFilteringQuarantined = $false; SidFilteringForestAware = $false; IntraForest = $false }, @{ Name = 'child.contoso.example'; Direction = 'BiDirectional'; TrustType = 'Uplevel'; TrustAttributes = 32; SidFilteringQuarantined = $false; SidFilteringForestAware = $false; IntraForest = $true })
    & $w 'ad-02-domain-controllers' @(@{ Name = 'DC01'; OperatingSystem = 'Windows Server 2022 Standard'; Supported = $true }, @{ Name = 'DC02'; OperatingSystem = 'Windows Server 2012 R2 Standard'; Supported = $false })
    & $w 'ad-03-privileged-groups' @(
        @{ Group = 'Domain Admins'; SamAccountName = 'adm-alice'; ObjectClass = 'user' }, @{ Group = 'Domain Admins'; SamAccountName = 'adm-bob'; ObjectClass = 'user' }, @{ Group = 'Domain Admins'; SamAccountName = 'svc-backup'; ObjectClass = 'user' }, @{ Group = 'Domain Admins'; SamAccountName = 'adm-carol'; ObjectClass = 'user' }, @{ Group = 'Domain Admins'; SamAccountName = 'adm-dave'; ObjectClass = 'user' }, @{ Group = 'Domain Admins'; SamAccountName = 'adm-erin'; ObjectClass = 'user' }
        @{ Group = 'Schema Admins'; SamAccountName = 'adm-alice'; ObjectClass = 'user' }, @{ Group = 'DnsAdmins'; SamAccountName = 'svc-dns'; ObjectClass = 'user' }
    )
    & $w 'ad-03-privileged-groups-summary' @(foreach ($g in 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Server Operators', 'Print Operators', 'Backup Operators', 'DnsAdmins', 'Group Policy Creator Owners') { @{ Group = $g; FoundName = $g; State = 'read' } })
    & $w 'ad-03-admin-accounts' @(@{ SamAccountName = 'adm-alice'; Enabled = $true; PasswordAgeDays = 900; HasSpn = $false; AccountNotDelegated = $true; InProtectedUsers = $true; HasMailbox = $false }, @{ SamAccountName = 'adm-bob'; Enabled = $true; PasswordAgeDays = 30; HasSpn = $false; AccountNotDelegated = $false; InProtectedUsers = $false; HasMailbox = $true }, @{ SamAccountName = 'krbtgt'; Enabled = $false; PasswordAgeDays = 400; HasSpn = $true; AccountNotDelegated = $false; InProtectedUsers = $false; HasMailbox = $false })
    & $w 'ad-04-builtin-accounts' @{ KrbtgtPasswordAgeDays = 400; BuiltinAdministratorEnabled = $true; GuestEnabled = $false }
    & $w 'ad-05-delegation' @(@{ Name = 'DC01'; ObjectClass = 'computer'; IsDomainController = $true; Unconstrained = $true }, @{ Name = 'APP01'; ObjectClass = 'computer'; IsDomainController = $false; Unconstrained = $true })
    & $w 'ad-05-kerberoastable' @(@{ SamAccountName = 'svc-sql'; Enabled = $true; Spns = 2; PasswordAgeDays = 1200; AesOnly = $false; Privileged = $false })
    & $w 'ad-05-asrep-roastable' @()
    & $w 'ad-06-computers-summary' @{ EnabledComputers = 120; ActiveWindowsNonDc = 100; WindowsLaps = 80; LegacyLaps = 10 }
    & $w '02-device-registration-policy' @{ id = 'deviceRegistrationPolicy'; localAdminPassword = @{ isEnabled = $false } }
    & $w 'ad-07-users-summary' @{ Users = 700; Enabled = 600; StaleEnabled = 40; PasswordNeverExpiresEnabledHumans = 3 }
    & $w 'ad-08-gpos' @(@{ Name = 'Default Domain Policy'; Links = 1; HasCpassword = $false }, @{ Name = 'Old drive maps'; Links = 0; HasCpassword = $true })
    & $w 'ad-09-adcs' @{ Present = $true; EnrollmentServices = @(@{ Name = 'contoso-CA' }) }
    & $w 'ad-09-adcs-templates' @(@{ Name = 'User'; Published = $true; Esc1Candidate = $false }, @{ Name = 'VPN-Legacy'; Published = $true; Esc1Candidate = $true })
    & $w 'ad-10-entra-accounts' @{ SeamlessSsoPresent = $true; SeamlessSsoKeyAgeDays = 400; CloudKerberosTrustPresent = $false }
    $script:ProfilePath = Join-Path $script:Root 'profile.json'
    '{ "version": 1, "identityModel": "hybrid-connect", "licenses": ["E5", "P1", "P2"] }' | Set-Content -LiteralPath $script:ProfilePath
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Hybrid checks from the Windows collector files' {
    BeforeAll {
        $script:Run = Invoke-PostureChecks -Evidence $script:Ev -ProfilePath $script:ProfilePath -Domain hybrid -PassThru
        $script:By = @{}; foreach ($r in $script:Run.results) { $script:By[$r.id] = $r }
    }

    It 'evaluates 38 checks' { $script:Run.results.Count | Should -Be 38 }

    It 'gives <Id> status <Status>' -ForEach @(
        @{ Id = 'HY-001'; Status = 'pass' }
        @{ Id = 'HY-002'; Status = 'fail' }
        @{ Id = 'HY-003'; Status = 'pass' }
        @{ Id = 'HY-004'; Status = 'fail' }
        @{ Id = 'HY-010'; Status = 'fail' }
        @{ Id = 'HY-011'; Status = 'fail' }
        @{ Id = 'HY-012'; Status = 'fail' }
        @{ Id = 'HY-013'; Status = 'fail' }
        @{ Id = 'HY-014'; Status = 'fail' }
        @{ Id = 'HY-015'; Status = 'fail' }
        @{ Id = 'HY-016'; Status = 'fail' }
        @{ Id = 'HY-017'; Status = 'fail' }
        @{ Id = 'HY-018'; Status = 'fail' }
        @{ Id = 'HY-019'; Status = 'pass' }
        @{ Id = 'HY-020'; Status = 'fail' }
        @{ Id = 'HY-021'; Status = 'fail' }
        @{ Id = 'HY-022'; Status = 'fail' }
        @{ Id = 'HY-023'; Status = 'pass' }
        @{ Id = 'HY-024'; Status = 'fail' }
        @{ Id = 'HY-025'; Status = 'fail' }
        @{ Id = 'HY-026'; Status = 'fail' }
        @{ Id = 'HY-027'; Status = 'fail' }
        @{ Id = 'HY-028'; Status = 'fail' }
        @{ Id = 'HY-029'; Status = 'fail' }
        @{ Id = 'HY-030'; Status = 'fail' }
        @{ Id = 'HY-031'; Status = 'fail' }
    ) { $script:By[$Id].status | Should -Be $Status -Because ($script:By[$Id].reason) }

    It 'names the affected objects' {
        $script:By['HY-010'].affectedCount | Should -Be 6
        $script:By['HY-013'].affectedCount | Should -Be 2 -Because 'alice has an old password, bob lacks protection; krbtgt is left out'
        $script:By['HY-017'].affected[0].name | Should -Be 'APP01'
        $script:By['HY-027'].affected[0].name | Should -Be 'partner.example' -Because 'the intra-forest trust is not counted'
        $script:By['HY-029'].affected[0].name | Should -Be 'VPN-Legacy'
    }

    It 'is not applicable on a cloud-only profile but for federation, and not evaluated without the AD files' {
        $cloud = Join-Path $script:Root 'cloud.json'
        '{ "version": 1, "identityModel": "cloud-only" }' | Set-Content -LiteralPath $cloud
        $r = Invoke-PostureChecks -Evidence $script:Ev -ProfilePath $cloud -Domain hybrid -PassThru
        @($r.results | Where-Object { $_.status -ne 'notApplicable' } | ForEach-Object { "$($_.id) $($_.status)" }) | Should -Be @('HY-003 pass') -Because 'a cloud-only tenant can be federated with another identity provider'
        $entraOnly = Join-Path $script:Root 'entra-only'
        New-Item -ItemType Directory -Path $entraOnly | Out-Null
        Copy-Item (Join-Path $script:Ev '01-onprem-sync-features.json') $entraOnly
        $r2 = Invoke-PostureChecks -Evidence $entraOnly -ProfilePath $script:ProfilePath -Domain hybrid -PassThru
        $by2 = @{}; foreach ($x in $r2.results) { $by2[$x.id] = $x }
        $by2['HY-001'].status | Should -Be 'pass'
        $by2['HY-014'].status | Should -Be 'notEvaluated'
        $by2['HY-014'].reason | Should -Match 'Get-ADBaseline.ps1'
    }

    It 'fails HY-003 on a federated domain with nothing but the domain list, hybrid or cloud-only' {
        $domainsOnly = Join-Path $script:Root 'domains-only'
        New-Item -ItemType Directory -Path $domainsOnly | Out-Null
        ConvertTo-Json -InputObject @(@{ Id = 'contoso.example'; AuthenticationType = 'Managed' }, @{ Id = 'fabrikam.example'; AuthenticationType = 'Federated' }) | Set-Content -LiteralPath (Join-Path $domainsOnly '01-domains.json')
        foreach ($model in 'hybrid-connect', 'cloud-only') {
            $path = Join-Path $script:Root "domains-only-$model.json"
            "{ `"version`": 1, `"identityModel`": `"$model`" }" | Set-Content -LiteralPath $path
            $hy003 = @((Invoke-PostureChecks -Evidence $domainsOnly -ProfilePath $path -Domain hybrid -PassThru).results | Where-Object { $_.id -eq 'HY-003' })[0]
            $hy003.status | Should -Be 'fail' -Because "$model, reason: $($hy003.reason)"
            @($hy003.affected | ForEach-Object { $_.name }) | Should -Be @('fabrikam.example')
        }
    }

    It 'passes HY-026 once the domain stops expiring passwords, so it never contradicts HY-031' {
        $nist = Join-Path $script:Root 'nist'
        Copy-Item -LiteralPath $script:Ev -Destination $nist -Recurse
        $forest = Get-Content -Raw (Join-Path $nist 'ad-01-forest-domain.json') | ConvertFrom-Json -AsHashtable
        $forest.PasswordPolicy.MaxPasswordAgeDays = 0
        $forest | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $nist 'ad-01-forest-domain.json')
        $r = Invoke-PostureChecks -Evidence $nist -ProfilePath $script:ProfilePath -Domain hybrid -PassThru
        $by = @{}; foreach ($x in $r.results) { $by[$x.id] = $x }
        $by['HY-031'].status | Should -Be 'pass'
        $by['HY-026'].status | Should -Be 'pass' -Because 'the flag changes nothing when no password expires'
    }
}

Describe 'A forest with more domains than the one that was read' {
    BeforeAll {
        # The same evidence, from a forest of three domains: the collector reads one for each run.
        $script:Multi = Join-Path $script:Root 'multi'
        Copy-Item -LiteralPath $script:Ev -Destination $script:Multi -Recurse
        $file = Join-Path $script:Multi 'ad-01-forest-domain.json'
        $forest = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable -Depth 10
        $forest.DomainName = 'emea.contoso.example'; $forest.DomainCount = 3; $forest.ForestDomains = @('contoso.example', 'emea.contoso.example', 'apac.contoso.example'); $forest.DomainsCollected = @('emea.contoso.example')
        ConvertTo-Json -InputObject $forest -Depth 10 | Set-Content -LiteralPath $file
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $run = Invoke-PostureChecks -Evidence $script:Multi -ProfilePath $script:ProfilePath -Domain hybrid -PassThru
        $script:MultiBy = @{}; foreach ($r in $run.results) { $script:MultiBy[$r.id] = $r }
    }

    It 'keeps what it found in that domain as a finding, and says which domain it judged' {
        foreach ($id in @($script:By.get_Keys() | Where-Object { $script:By[$_].status -eq 'fail' -and $_ -match '^HY-0(1\d|2[0-24-8]|3[01])$' })) {
            $script:MultiBy[$id].status | Should -Be 'fail' -Because "$id failed on the domain that was read"
            $script:MultiBy[$id].reason | Should -Match '^Judged on the domain emea\.contoso\.example, one of 3 in the forest; the other 2 were not read\.'
        }
        $script:MultiBy['HY-010'].status | Should -Be 'fail'
    }

    It 'has no answer for the forest where it found nothing in that domain' {
        $passing = @($script:By.get_Keys() | Where-Object { $script:By[$_].status -eq 'pass' -and $_ -match '^HY-0(1\d|2[0-24-8]|3[01])$' })
        $passing.Count | Should -BeGreaterThan 0
        foreach ($id in $passing) {
            $script:MultiBy[$id].status | Should -Be 'notEvaluated' -Because "$id passed on one domain of three, which says nothing about the other two"
            $script:MultiBy[$id].reason | Should -Match 'the forest has 3 domains and the other 2 were not read'
        }
    }

    It 'still judges what belongs to the forest as a whole' {
        $script:MultiBy['HY-023'].status | Should -Be $script:By['HY-023'].status -Because 'the Recycle Bin is a forest feature'
        $script:MultiBy['HY-029'].status | Should -Be $script:By['HY-029'].status -Because 'certificate templates live in the forest''s configuration'
        $script:MultiBy['HY-023'].reason | Should -Not -Match 'one of 3'
    }
}

Describe 'Passwords stored in Group Policy when SYSVOL could not be read' {
    It 'has no answer instead of "none", and still fails on one it saw' {
        $d = Join-Path $script:Root 'sysvol'
        Copy-Item -LiteralPath $script:Ev -Destination $d -Recurse
        $write = { param([string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $d "$Name.json") }
        & $write 'ad-08-gpos' @(@{ Name = 'Default Domain Policy'; Links = 1; HasCpassword = $null }, @{ Name = 'Workstations'; Links = 2; HasCpassword = $null })
        & $write 'ad-08-gpos-summary' @{ Gpos = 2; Linked = 2; SysvolScanned = $false; WithStoredPassword = $null }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $r = @((Invoke-PostureChecks -Evidence $d -ProfilePath $script:ProfilePath -Domain hybrid -PassThru).results | Where-Object { $_.id -eq 'HY-030' })[0]
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'SYSVOL could not be read'
        $script:By['HY-030'].status | Should -Be 'fail' -Because 'the evidence that did read the files found a stored password'
    }
}

Describe 'The Windows collector script' {
    It 'parses, is Windows-only by location, reads only, and writes the ad-* files the facts expect' {
        $path = Join-Path $PSScriptRoot '..' 'collectors' 'windows' 'Get-ADBaseline.ps1'
        $tokens = $null; $errors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors) | Out-Null
        @($errors).Count | Should -Be 0
        $src = Get-Content -Raw $path
        $src | Should -Not -Match '(^|[;{|(&])\s*(Set|New|Remove|Add|Move|Rename|Enable|Disable|Reset|Unlock|Grant|Revoke)-AD' -Because 'the collector reads only'
        $src | Should -Not -Match 'Set-GPO|Set-GPRegistryValue|New-GPO|Remove-GPO'
        # The directory is read through the pipeline, never into a variable: a large domain's users are gigabytes there.
        $src | Should -Not -Match '\$\w+\s*=\s*Get-ADUser\s+-Filter\s+\*' -Because 'every user of the domain in one variable does not fit a jump box'
        $src | Should -Not -Match '\$\w+\s*=\s*Get-ADComputer\s+-Filter'
        $src | Should -Not -Match 'Get-GPOReport' -Because 'a report per GPO is hours in a domain with thousands; links come from gPLink and stored passwords from SYSVOL'
        # Windows PowerShell 5.1 runs it: none of the operators that came later.
        $src | Should -Not -Match '\?\?|\?\.|\s\?\s[^:]+\s:\s' -Because 'null-coalescing, null-conditional and ternary operators are PowerShell 7'
        foreach ($n in 'ad-08-gpos-summary', 'ForestDomains', 'DomainsCollected', 'upnSuffixes') { $src | Should -Match ([regex]::Escape($n)) }
        foreach ($n in 'ad-01-forest-domain', 'ad-01-trusts', 'ad-02-domain-controllers', 'ad-03-privileged-groups', 'ad-03-admin-accounts', 'ad-04-builtin-accounts', 'ad-05-delegation', 'ad-05-kerberoastable', 'ad-05-asrep-roastable', 'ad-06-computers-summary', 'ad-07-users-summary', 'ad-08-gpos', 'ad-09-adcs', 'ad-09-adcs-templates', 'ad-10-entra-accounts') { $src | Should -Match ([regex]::Escape("'$n'")) }
    }
}

Describe 'The hybrid scorecard and when Active Directory was read' {
    It 'says the date of the read, and how long before the run it was' {
        # The same evidence in a folder of its own, with the record an import leaves and the run's manifest.
        $ev = Join-Path $script:Root 'dated'
        Copy-Item -LiteralPath $script:Ev -Destination $ev -Recurse
        ConvertTo-Json -InputObject @(@{ kind = 'ad'; label = 'Active Directory'; collector = 'Get-ADBaseline.ps1'; collectedUtc = '2026-10-15T15:00:00Z'; importedUtc = '2026-11-21T10:05:00Z'; checked = 'sha256'; tenantCheck = 'matched: contoso.example is a verified domain of the tenant'; files = @('ad-01-forest-domain.json') }) -Depth 5 | Set-Content (Join-Path $ev 'imports.json')
        @{ tenantId = '33333333-3333-3333-3333-333333333333'; collectors = @('Entra'); timestampUtc = '2026-11-21T10:00:00Z' } | ConvertTo-Json | Set-Content (Join-Path $ev 'collection.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $r = New-PostureReport -Evidence $ev -OutputPath (Join-Path $script:Root 'dated-out') -PassThru 6>$null
        $hybrid = @($r.Report.domains | Where-Object { $_.key -eq 'hybrid' })[0]
        $hybrid.evidenceNote | Should -Be 'Active Directory was read on 2026-10-15, 36 days before the rest of this run.'
        $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
        $html | Should -Match '<p class="hint">Active Directory was read on 2026-10-15, 36 days before the rest of this run\.</p>'
        $html | Should -Match 'Tenant: matched: contoso\.example is a verified domain of the tenant'
        Get-Content -Raw (@($r.Files) -like '*.md')[0] | Should -Match 'Active Directory was read on 2026-10-15, 36 days before the rest of this run\.'
        @($r.Report.domains | Where-Object { $_.key -ne 'hybrid' -and $_.Contains('evidenceNote') -and $_.evidenceNote }) | Should -BeNullOrEmpty
    }
}

Describe 'SID filtering by what a trust is set to (HY-027)' {
    BeforeAll {
        $script:TrustRun = {
            param([object[]] $Trusts)
            $d = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            Copy-Item -LiteralPath $script:Ev -Destination $d -Recurse
            ConvertTo-Json -InputObject $Trusts -Depth 5 | Set-Content -LiteralPath (Join-Path $d 'ad-01-trusts.json')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $run = Invoke-PostureChecks -Evidence $d -ProfilePath $script:ProfilePath -Domain hybrid -PassThru
            @($run.results | Where-Object { $_.id -eq 'HY-027' })[0]
        }
        $script:Trust = {
            param($Attributes, [string] $Type = 'Uplevel', [string] $Name = 'partner.example')
            $row = [ordered]@{ Name = $Name; Direction = 'BiDirectional'; TrustType = $Type; SidFilteringQuarantined = ($null -ne $Attributes -and ($Attributes -band 4) -ne 0); SidFilteringForestAware = ($null -ne $Attributes -and ($Attributes -band 0x40) -ne 0); IntraForest = $false }
            if ($null -ne $Attributes) { $row.TrustAttributes = $Attributes }
            $row
        }
    }

    It 'gives <Status> on <Case>' -ForEach @(
        @{ Case = 'a forest trust as it is made (0x8), which is filtered by default'; Attributes = 0x8; Type = 'Uplevel'; Status = 'pass' }
        @{ Case = 'a forest trust treated as external (0x8, 0x40)'; Attributes = 0x48; Type = 'Uplevel'; Status = 'fail' }
        @{ Case = 'a forest trust treated as external and quarantined too (0x8, 0x4, 0x40)'; Attributes = 0x4C; Type = 'Uplevel'; Status = 'fail' }
        @{ Case = 'an external trust that is quarantined (0x4)'; Attributes = 0x4; Type = 'Uplevel'; Status = 'pass' }
        @{ Case = 'an external trust that is not'; Attributes = 0; Type = 'Uplevel'; Status = 'fail' }
        @{ Case = 'an external trust to a Windows NT 4 domain that is not'; Attributes = 0; Type = 'Downlevel'; Status = 'fail' }
        @{ Case = 'a trust to a Kerberos realm, which SID filtering does not apply to'; Attributes = 0; Type = 'MIT'; Status = 'pass' }
        @{ Case = 'a kind of trust this version does not know'; Attributes = 0; Type = 'AAD'; Status = 'notEvaluated' }
        @{ Case = 'a forest trust of a kind this version does not know'; Attributes = 0x8; Type = 'AAD'; Status = 'pass' }
        @{ Case = 'evidence from before the attributes were read'; Attributes = $null; Type = 'Uplevel'; Status = 'notEvaluated' }
    ) {
        $r = & $script:TrustRun @((& $script:Trust $Attributes $Type))
        $r.status | Should -Be $Status -Because $r.reason
    }

    It 'says whether SID filtering applies to it, for one trust of a kind it does not know, or to them, for two' {
        # Before 2026-12-09 one trust read "whether SID filtering applies to them".
        (& $script:TrustRun @(, (& $script:Trust 0 'AAD' 'odd.example'))).reason | Should -Match '^1 trust is of a kind this version does not know \(AAD\), so whether SID filtering applies to it is not known\.$'
        (& $script:TrustRun @((& $script:Trust 0 'AAD' 'odd.example'), (& $script:Trust 0 'AAD' 'odder.example'))).reason | Should -Match '^2 trusts are of a kind this version does not know \(AAD\), so whether SID filtering applies to them is not known\.$'
    }

    It 'names the weak trust and how it is weak, and still fails beside one that does not say' {
        $r = & $script:TrustRun @((& $script:Trust 0x8 'Uplevel' 'sound.example'), (& $script:Trust 0x48 'Uplevel' 'relaxed.example'), (& $script:Trust $null 'Uplevel' 'old.example'))
        $r.status | Should -Be 'fail'
        @($r.affected).name | Should -Be @('relaxed.example')
        @($r.affected)[0].detail | Should -Match 'treated as external'
    }
}

Describe 'Privileged groups that were read, and those that were not (HY-010, HY-011, HY-012)' {
    BeforeAll {
        $script:AllGroups = 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Server Operators', 'Print Operators', 'Backup Operators', 'DnsAdmins', 'Group Policy Creator Owners'
        $script:GroupRun = {
            param([object[]] $Members, [System.Collections.IDictionary] $State)
            $d = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            Copy-Item -LiteralPath $script:Ev -Destination $d -Recurse
            ConvertTo-Json -InputObject @($Members) -Depth 5 | Set-Content -LiteralPath (Join-Path $d 'ad-03-privileged-groups.json')
            $file = Join-Path $d 'ad-03-privileged-groups-summary.json'
            if ($null -eq $State) { Remove-Item -LiteralPath $file } else { ConvertTo-Json -InputObject @($script:AllGroups | ForEach-Object { @{ Group = $_; State = $(if ($State.Contains($_)) { $State[$_] } else { 'read' }) } }) | Set-Content -LiteralPath $file }
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $d -ProfilePath $script:ProfilePath -Domain hybrid -PassThru).results) { $by[$x.id] = $x }; $by
        }
        $script:OneAdmin = @(@{ Group = 'Domain Admins'; SamAccountName = 'adm-alice'; ObjectClass = 'user' })
    }

    It 'passes on groups that were read, and on a domain with no DnsAdmins group' {
        $by = & $script:GroupRun $script:OneAdmin @{ DnsAdmins = 'absent' }
        foreach ($id in 'HY-010', 'HY-011', 'HY-012') { $by[$id].status | Should -Be 'pass' -Because "$id $($by[$id].reason)" }
        $by['HY-012'].reason | Should -Match 'No group is named DnsAdmins.*renamed' -Because 'it is looked up by name, so a renamed one looks absent'
        (& $script:GroupRun $script:OneAdmin @{})['HY-012'].reason | Should -Not -Match 'DnsAdmins'
    }

    It 'has no answer on evidence from before the groups were looked up by SID, where no member was listed' {
        $by = & $script:GroupRun @() $null
        foreach ($id in 'HY-010', 'HY-011', 'HY-012') { $by[$id].status | Should -Be 'notEvaluated' -Because "${id}: a renamed or translated group was skipped and looked empty" }
        (& $script:GroupRun $script:OneAdmin $null)['HY-010'].status | Should -Be 'pass' -Because 'a member listed shows that the group was read'
    }

    It 'has no answer for a group that was not found or could not be read, and keeps a member that was seen' {
        $by = & $script:GroupRun $script:OneAdmin @{ 'Domain Admins' = 'failed'; 'Schema Admins' = 'absent'; 'Backup Operators' = 'failed' }
        foreach ($id in 'HY-010', 'HY-011', 'HY-012') { $by[$id].status | Should -Be 'notEvaluated' -Because $id }
        $by['HY-011'].reason | Should -Match 'Schema Admins'
        $by = & $script:GroupRun @(@{ Group = 'Enterprise Admins'; SamAccountName = 'adm-bob'; ObjectClass = 'user' }) @{ 'Schema Admins' = 'failed' }
        $by['HY-011'].status | Should -Be 'fail'
        $by['HY-011'].reason | Should -Match 'Schema Admins'
    }
}
