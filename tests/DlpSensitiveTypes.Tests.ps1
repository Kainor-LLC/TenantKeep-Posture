# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# What a DLP rule looks for, as CISA's MS.SECURITYSUITE.3.1 asks (ScubaGear v2.0.0,
# PowerShell/ScubaGear/Rego/SecuritySuiteConfig.rego): a DLP policy that blocks credit card numbers, U.S. Individual
# Taxpayer Identification Numbers and U.S. Social Security numbers.
#   The collector: the sensitive information types of each rule, from the Get-DlpComplianceRule response it already
#                  reads (ContentContainsSensitiveInformation, or AdvancedRule for a rule built in the advanced editor).
#   PV-014:        each of the three is in a rule that is on, blocks, and belongs to a policy that is on and enforced.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-dlp-types-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    # Microsoft's built-in names and ids (verify the ids against Microsoft's sensitive information type definitions).
    $script:Card = @{ Name = 'Credit Card Number'; Id = '50842eb7-edc8-4019-85dd-5a5c1f2bb085' }
    $script:Itin = @{ Name = 'U.S. Individual Taxpayer Identification Number (ITIN)'; Id = 'e55e2a32-f92d-4985-a35d-a0b269eb687b' }
    $script:Ssn = @{ Name = 'U.S. Social Security Number (SSN)'; Id = 'a44669fe-0d48-453d-a9b1-2cc83f2cba77' }
    $script:Bank = @{ Name = 'U.S. Bank Account Number'; Id = 'a2ce32a8-f935-4bb6-8e96-2a5157672e2c' }

    # Rows as the collector saves them.
    $script:Policy = { param([string] $Name, [bool] $Enabled = $true, [string] $Mode = 'Enable') [ordered]@{ Name = $Name; Enabled = $Enabled; Mode = $Mode; Workload = 'Exchange'; ExchangeLocation = @('All'); SharePointLocation = @(); OneDriveLocation = @(); TeamsLocation = @(); EndpointDlpLocation = @() } }
    $script:Rule = {
        param([string] $Name, [string] $Policy, [object[]] $Types, [bool] $Block = $true, [bool] $Disabled = $false, [switch] $NoTypes)
        $row = [ordered]@{ Name = $Name; ParentPolicyName = $Policy; Disabled = $Disabled; BlockAccess = $Block; BlockAccessScope = $(if ($Block) { 'All' } else { $null }); NotifyUser = @('LastModifier'); IsAdvancedRule = $false }
        if (-not $NoTypes) { $row['SensitiveInformationTypes'] = @($Types | ForEach-Object { [ordered]@{ Name = $_.Name; Id = $_.Id } }) }
        $row
    }
    $script:Judge = {
        param([object[]] $Policies, [object[]] $Rules, [switch] $NoRules, [string[]] $PartFiles = @())
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        ConvertTo-Json -InputObject @($Policies) -Depth 8 | Set-Content (Join-Path $dir 'pv-02-dlp-policies.json')
        if (-not $NoRules) { ConvertTo-Json -InputObject @($Rules) -Depth 8 | Set-Content (Join-Path $dir 'pv-02-dlp-rules.json') }
        if ($PartFiles.Count -gt 0) {
            # The journal says the step wrote the file and then failed.
            $logs = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { (Get-PostureRunLayout -Folder $D).logs }
            New-Item -ItemType Directory -Path $logs -Force | Out-Null
            @(
                @{ kind = 'step'; state = 'started'; collector = 'Purview'; step = 'DLP rules' }
                foreach ($f in $PartFiles) { @{ kind = 'file'; name = $f; rows = 1; bytes = 100; collector = 'Purview'; step = 'DLP rules' } }
                @{ kind = 'step'; state = 'failed'; collector = 'Purview'; step = 'DLP rules'; cause = 'throttled'; message = 'The rules after the first page could not be read.' }
            ) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath (Join-Path $logs 'journal.jsonl')
        }
        '{ "version": 1, "licenses": ["E5"] }' | Set-Content (Join-Path $dir 'profile.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache; foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } } }
        $run = Invoke-PostureChecks -Evidence $dir -Domain purview -ProfilePath (Join-Path $dir 'profile.json') -OutputPath (Join-Path $dir 'out') -PassThru
        @($run.results | Where-Object id -EQ 'PV-014')[0]
    }
    $script:Three = @($script:Card, $script:Itin, $script:Ssn)
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'The sensitive information types of a DLP rule, as the Purview collector saves them' {
    It 'reads the types of a plain condition, of a grouped one, and of a rule built in the advanced editor, by name and id' {
        InModuleScope TenantKeep.Posture {
            # A plain condition: one entry per type. A grouped one: the types under groups, sensitivetypes (verify the
            # casing Microsoft sends; the reader takes any).
            $plain = [pscustomobject]@{ Name = 'r1'; IsAdvancedRule = $false; ContentContainsSensitiveInformation = @(@{ name = 'Credit Card Number'; id = '50842eb7-edc8-4019-85dd-5a5c1f2bb085'; mincount = '1' }, @{ Name = 'U.S. Bank Account Number' }) }
            $types = ConvertTo-PostureDlpSensitiveType -Rule $plain
            @($types | ForEach-Object { "$($_.Name)|$($_.Id)" }) | Should -Be @('Credit Card Number|50842eb7-edc8-4019-85dd-5a5c1f2bb085', 'U.S. Bank Account Number|')
            $grouped = [pscustomobject]@{ Name = 'r2'; IsAdvancedRule = $false; ContentContainsSensitiveInformation = @(@{ operator = 'And'; groups = @(@{ name = 'Default'; operator = 'Or'; sensitivetypes = @(@{ name = 'U.S. Social Security Number (SSN)'; id = 'a44669fe-0d48-453d-a9b1-2cc83f2cba77' }); labels = @(@{ name = 'Confidential' }) }) }) }
            $types = ConvertTo-PostureDlpSensitiveType -Rule $grouped
            @($types | ForEach-Object { $_.Name }) | Should -Be @('U.S. Social Security Number (SSN)') -Because 'a sensitivity label in the group is not a sensitive information type'
            $text = '{ "Version": "1.0", "Condition": { "Operator": "And", "SubConditions": [ { "ConditionName": "ContentContainsSensitiveInformation", "Value": [ { "Groups": [ { "Name": "Default", "Operator": "Or", "Sensitivetypes": [ { "Name": "U.S. Individual Taxpayer Identification Number (ITIN)", "Id": "e55e2a32-f92d-4985-a35d-a0b269eb687b", "Mincount": 1 } ] } ], "Operator": "And" } ] }, { "Operator": "Not", "SubConditions": [ { "ConditionName": "ContentContainsSensitiveInformation", "Value": [ { "Groups": [ { "Name": "Except", "Sensitivetypes": [ { "Name": "Credit Card Number" } ] } ] } ] } ] } ] } }'
            $advanced = [pscustomobject]@{ Name = 'r3'; IsAdvancedRule = $true; ContentContainsSensitiveInformation = $null; AdvancedRule = $text }
            $types = ConvertTo-PostureDlpSensitiveType -Rule $advanced
            @($types | ForEach-Object { "$($_.Name)|$($_.Id)" }) | Should -Be @('U.S. Individual Taxpayer Identification Number (ITIN)|e55e2a32-f92d-4985-a35d-a0b269eb687b') -Because 'a type named under Not is an exception, not what the rule looks for'
        }
    }

    It 'reads the types of an advanced rule whose condition lists them under Value without a Groups wrapper, and beside one that has it' {
        InModuleScope TenantKeep.Posture {
            # ScubaGear v2.0.0's tests give the types under Value, Groups, Sensitivetypes. A Value entry that is a type
            # itself, as a plain ContentContainsSensitiveInformation entry is, must not be dropped (verify which
            # shapes Microsoft sends in AdvancedRule; the reader takes both).
            $bare = '{ "Version": "1.0", "Condition": { "Operator": "And", "SubConditions": [ { "ConditionName": "ContentContainsSensitiveInformation", "Value": [ { "Name": "U.S. Social Security Number (SSN)", "Id": "a44669fe-0d48-453d-a9b1-2cc83f2cba77", "Mincount": 1 } ] } ] } }'
            $types = ConvertTo-PostureDlpSensitiveType -Rule ([pscustomobject]@{ Name = 'r4'; IsAdvancedRule = $true; AdvancedRule = $bare })
            @($types | ForEach-Object { "$($_.Name)|$($_.Id)" }) | Should -Be @('U.S. Social Security Number (SSN)|a44669fe-0d48-453d-a9b1-2cc83f2cba77') -Because 'a type straight under Value is what the rule looks for'
            $mixed = '{ "Version": "1.0", "Condition": { "Operator": "And", "SubConditions": [ { "ConditionName": "ContentContainsSensitiveInformation", "Value": [ { "Name": "Credit Card Number", "Id": "50842eb7-edc8-4019-85dd-5a5c1f2bb085" }, { "Groups": [ { "Name": "Default", "Operator": "Or", "Sensitivetypes": [ { "Name": "U.S. Individual Taxpayer Identification Number (ITIN)", "Id": "e55e2a32-f92d-4985-a35d-a0b269eb687b" } ] } ], "Operator": "And" } ] } ] } }'
            $types = ConvertTo-PostureDlpSensitiveType -Rule ([pscustomobject]@{ Name = 'r5'; IsAdvancedRule = $true; AdvancedRule = $mixed })
            @($types | ForEach-Object { $_.Name }) | Should -Be @('Credit Card Number', 'U.S. Individual Taxpayer Identification Number (ITIN)')
        }
    }

    It 'answers an empty list for a rule with no such condition, and nothing it could take for an answer when the rule does not say' {
        InModuleScope TenantKeep.Posture {
            $none = ConvertTo-PostureDlpSensitiveType -Rule ([pscustomobject]@{ Name = 'r'; IsAdvancedRule = $false; ContentContainsSensitiveInformation = $null })
            Test-PostureNotReturned $none | Should -BeFalse
            , $none | Should -BeOfType [object[]]
            @($none).Count | Should -Be 0 -Because 'the property was sent, empty: the rule looks for no sensitive information type'
            Test-PostureNotReturned (ConvertTo-PostureDlpSensitiveType -Rule ([pscustomobject]@{ Name = 'r'; BlockAccess = $true })) | Should -BeTrue -Because 'neither property was sent, so what the rule looks for is not known'
            Test-PostureNotReturned (ConvertTo-PostureDlpSensitiveType -Rule ([pscustomobject]@{ Name = 'r'; IsAdvancedRule = $true; AdvancedRule = 'not json' })) | Should -BeTrue -Because 'an advanced rule that cannot be read is not a rule with no types'
        }
    }
}

Describe 'Credit card numbers, ITINs and Social Security numbers blocked by DLP (PV-014, MS.SECURITYSUITE.3.1)' {
    It 'passes when an enforced policy has rules that block the three, by name or by id, in one rule or several' {
        (& $script:Judge @((& $script:Policy 'PII')) @((& $script:Rule 'All three' 'PII' $script:Three))).status | Should -Be 'pass'
        $byId = @(@{ Name = 'Credit card'; Id = $script:Card.Id }, @{ Name = $script:Itin.Name; Id = $null })
        $r = & $script:Judge @((& $script:Policy 'Cards'), (& $script:Policy 'Tax ids')) @((& $script:Rule 'Cards' 'Cards' $byId), (& $script:Rule 'SSN' 'Tax ids' @($script:Ssn)))
        $r.status | Should -Be 'pass' -Because 'a type matches by Microsoft''s id when its name is localised, and the three may be split over rules and policies'
    }

    It 'fails a type no blocking rule of an enforced policy looks for, and names it' {
        $r = & $script:Judge @((& $script:Policy 'Financial')) @((& $script:Rule 'Financial' 'Financial' @($script:Card, $script:Bank)))
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @(
            'U.S. Individual Taxpayer Identification Number (ITIN): no rule that blocks it in a DLP policy that is on and enforced'
            'U.S. Social Security Number (SSN): no rule that blocks it in a DLP policy that is on and enforced'
        )
    }

    It 'does not count a rule that only reports, a rule that is off, or a policy that is off or in simulation' {
        (& $script:Judge @((& $script:Policy 'PII')) @((& $script:Rule 'Reports' 'PII' $script:Three -Block $false))).status | Should -Be 'fail'
        (& $script:Judge @((& $script:Policy 'PII')) @((& $script:Rule 'Off' 'PII' $script:Three -Disabled $true))).status | Should -Be 'fail'
        (& $script:Judge @((& $script:Policy 'PII' -Mode 'TestWithNotifications')) @((& $script:Rule 'All three' 'PII' $script:Three))).status | Should -Be 'fail'
        (& $script:Judge @((& $script:Policy 'PII' -Enabled $false)) @((& $script:Rule 'All three' 'PII' $script:Three))).status | Should -Be 'fail'
        (& $script:Judge @((& $script:Policy 'PII')) @((& $script:Rule 'All three' 'Other policy' $script:Three))).status | Should -Be 'fail' -Because 'a rule counts for the policy it belongs to'
    }

    It 'has no answer for rules collected before their types were saved, and says to collect Purview again' {
        $r = & $script:Judge @((& $script:Policy 'PII')) @((& $script:Rule 'All three' 'PII' @() -NoTypes))
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'collected before TenantKeep read which sensitive information types a rule looks for\. Collect Purview again'
    }

    It 'stands by a pass the rules that do not say their types cannot change, and has no answer when they could' {
        $rules = @((& $script:Rule 'All three' 'PII' $script:Three), (& $script:Rule 'Unsaid' 'PII' @() -NoTypes))
        (& $script:Judge @((& $script:Policy 'PII')) $rules).status | Should -Be 'pass' -Because 'the three are blocked whatever the other rule looks for'
        $rules = @((& $script:Rule 'Cards' 'PII' @($script:Card)), (& $script:Rule 'Unsaid' 'PII' @() -NoTypes))
        $r = & $script:Judge @((& $script:Policy 'PII')) $rules
        $r.status | Should -Be 'notEvaluated' -Because 'the rule that does not say could be the one that blocks ITINs and SSNs'
        $r.reason | Should -Match '^2 of the 3 sensitive information types are not blocked by a rule that says what it looks for, but 1 blocking rule\(s\) of an enforced DLP policy do not say which types they look for \(Unsaid\)'
        # A rule that does not say its types and could not count anyway (it reports only) leaves the fail as it is.
        $rules = @((& $script:Rule 'Cards' 'PII' @($script:Card)), (& $script:Rule 'Unsaid' 'PII' @() -NoTypes -Block $false))
        (& $script:Judge @((& $script:Policy 'PII')) $rules).status | Should -Be 'fail'
    }

    It 'has no answer when a policy or a rule does not say whether it is on, which policy it belongs to, or whether it blocks' {
        $vaguePolicy = & $script:Policy 'PII'; $vaguePolicy.Remove('Mode')
        (& $script:Judge @($vaguePolicy) @((& $script:Rule 'Cards' 'PII' @($script:Card)))).status | Should -Be 'notEvaluated'
        $vagueRule = & $script:Rule 'Cards' 'PII' @($script:Card); $vagueRule.Remove('BlockAccess')
        $r = & $script:Judge @((& $script:Policy 'PII')) @($vagueRule)
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'does not say its name, its policy, whether it is on, or whether it blocks'
    }

    It 'has no answer without the rules, or with the rules read in part' {
        $r = & $script:Judge @((& $script:Policy 'PII')) @() -NoRules
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'pv-02-dlp-rules'
        $r = & $script:Judge @((& $script:Policy 'PII')) @((& $script:Rule 'All three' 'PII' $script:Three)) -PartFiles 'pv-02-dlp-rules'
        $r.status | Should -Be 'notEvaluated' -Because 'the check does not say its findings stand on part of the rules'
        $r.reason | Should -Match '^Read in part: pv-02-dlp-rules'
    }
}
