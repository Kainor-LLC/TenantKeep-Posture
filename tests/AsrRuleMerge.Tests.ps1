# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# EP-008 and how Intune combines attack surface reduction rules from several assigned policies. Microsoft's page
# "Manage attack surface reduction settings with Microsoft Intune" (learn.microsoft.com/intune/device-configuration/
# endpoint-security/attack-surface-reduction, dated 2026-03-06), under "Merge behavior for Attack surface reduction
# rules in Intune": "Settings that aren't in conflict are merged, while settings that are in conflict aren't added to
# the superset of rules", and "When two or more policies have conflicting settings, the conflicting settings aren't
# added to the combined policy". So a rule two assigned policies set to different states is held back, which leaves it
# not configured on a device that gets both; the strongest state does not win. A rule set the same way in every policy
# that sets it, or set in one policy only, is merged and keeps its state.
# Whether two policies reach the same devices is not in the evidence. So a rule they set differently fails when one of
# its states would fail on its own (off, warn on a rule of the Standard Protection baseline, audit beyond
# maxAsrRulesAudit), whichever devices they share, and otherwise has no answer: with the groups apart every device holds
# a state the check accepts, and with a device in both Intune applies neither. A value the provider does not read
# (empty, or a state it does not know) beside one it accepts is no answer either, never a pass.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-asrmerge-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null

    $script:AsrPrefix = 'device_vendor_msft_policy_config_defender_attacksurfacereductionrules_'
    $script:AsrRules = @('blockabuseofexploitedvulnerablesigneddrivers', 'blockadobereaderfromcreatingchildprocesses', 'blockallofficeapplicationsfromcreatingchildprocesses', 'blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem', 'blockexecutablecontentfromemailclientandwebmail', 'blockexecutablefilesrunningunlesstheymeetprevalenceagetrustedlistcriterion', 'blockexecutionofpotentiallyobfuscatedscripts', 'blockjavascriptorvbscriptfromlaunchingdownloadedexecutablecontent', 'blockofficeapplicationsfromcreatingexecutablecontent', 'blockofficeapplicationsfrominjectingcodeintootherprocesses', 'blockofficecommunicationappfromcreatingchildprocesses', 'blockpersistencethroughwmieventsubscription', 'blockprocesscreationsfrompsexecandwmicommands', 'blockrebootingmachineinsafemode', 'blockuntrustedunsignedprocessesthatrunfromusb', 'blockuseofcopiedorimpersonatedsystemtools', 'blockwebshellcreationforservers', 'blockwin32apicallsfromofficemacros', 'useadvancedprotectionagainstransomware')
    $script:Rule = 'blockexecutionofpotentiallyobfuscatedscripts'

    # An assigned Windows ASR policy named $Name that sets each rule of $Rules to the state $States gives it (block by
    # default).
    $script:AsrPolicy = {
        param([string] $Id, [string] $Name, [string[]] $Rules, [hashtable] $States = @{})
        @{
            policy   = [ordered]@{ Id = $Id; Name = $Name; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = 'endpointSecurityAttackSurfaceReduction'; TemplateDisplayName = 'Attack Surface Reduction Rules'; Assignments = 1; Targets = @('group') }
            # A state of '' writes an empty value, as the collector does for a choice Graph left out.
            settings = @($Rules | ForEach-Object { $s = $(if ($States.ContainsKey($_)) { $States[$_] } else { 'block' }); [ordered]@{ PolicyId = $Id; PolicyName = $Name; Platforms = 'windows10'; SettingDefinitionId = "$($script:AsrPrefix)$_"; Value = $(if ($s) { "$($script:AsrPrefix)$($_)_$s" } else { '' }) } })
        }
    }
    # EP-008 judged on the policies given and nothing else.
    $script:Judge = {
        param([object[]] $Policies, [hashtable] $Thresholds = @{})
        $files = [ordered]@{
            '09-intune-config-profiles-settings-catalog' = @($Policies | ForEach-Object { $_.policy })
            '09-intune-policy-settings'                  = @($Policies | ForEach-Object { $_.settings })
            '09-intune-unassigned-policy-settings'       = @()
        }
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($k in $files.Keys) { ConvertTo-Json -InputObject $files[$k] -Depth 10 | Set-Content -LiteralPath (Join-Path $dir "$k.json") }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed') -Extra @{ platforms = @('windows'); thresholds = $Thresholds }
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $dir -Domain 'endpoint' -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results) { $by[[string]$x.id] = $x }
        $by['EP-008']
    }
    # Every rule blocked by "ASR baseline", and $Rule set to $State by a second assigned policy, "ASR pilot".
    $script:Pair = {
        param([string] $State, [string] $Rule = $script:Rule, [hashtable] $Thresholds = @{})
        & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules), (& $script:AsrPolicy 'asr-2' 'ASR pilot' @($Rule) @{ $Rule = $State })) $Thresholds
    }
}

AfterAll { if (Test-Path -LiteralPath $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'A rule two assigned policies set differently (EP-008)' {
    It 'fails on block in one policy and audit in another with no audit allowed, and names the rule and both policies' {
        $r = & $script:Pair 'audit'
        $r.status | Should -Be 'fail' -Because "the devices of ASR pilot alone are in audit, and on a device that gets both Intune applies neither ($($r.reason))"
        @($r.affected.name) | Should -Be @($script:Rule)
        $detail = [string]@($r.affected)[0].detail
        $detail | Should -Match 'block in ASR baseline'
        $detail | Should -Match 'audit in ASR pilot'
        $detail | Should -Match 'on a device that gets policies that disagree, Intune applies none of them'
    }

    It 'has no answer on block in one policy and audit in another when one rule may be in audit' {
        $r = & $script:Pair 'audit' -Thresholds @{ maxAsrRulesAudit = 1 }
        $r.status | Should -Be 'notEvaluated' -Because "audit alone would pass with one rule allowed, and with a device in both the rule is not applied ($($r.reason))"
        $r.reason | Should -Match ([regex]::Escape("$($script:Rule) is set differently by the assigned policies (block in ASR baseline; audit in ASR pilot)"))
    }

    It 'fails on block in one policy and off in another' {
        $r = & $script:Pair 'off'
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected.name) | Should -Be @($script:Rule)
        [string]@($r.affected)[0].detail | Should -Match 'off in ASR pilot'
    }

    It 'has no answer on block in one policy and warn in another, warn being accepted for that rule' {
        $r = & $script:Pair 'warn'
        $r.status | Should -Be 'notEvaluated' -Because "with the groups apart every device holds a state the check accepts, and with a device in both Intune applies neither ($($r.reason))"
        # A check with no answer lists no rows, so the reason names the rule and the policies, and does not send the
        # reader to collect again.
        $r.reason | Should -Match ([regex]::Escape("$($script:Rule) is set differently by the assigned policies (block in ASR baseline; warn in ASR pilot)"))
        $r.reason | Should -Not -Match 'collects again|Data missing'
    }

    It 'fails on block in one policy and warn in another on a rule of the Standard Protection baseline' {
        $rule = 'blockpersistencethroughwmieventsubscription'
        $r = & $script:Pair 'warn' $rule
        $r.status | Should -Be 'fail' -Because "warn alone fails on that rule ($($r.reason))"
        @($r.affected.name) | Should -Be @($rule)
    }

    It 'fails on block, warn and off across three policies' {
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules), (& $script:AsrPolicy 'asr-2' 'ASR pilot' @($script:Rule) @{ $script:Rule = 'warn' }), (& $script:AsrPolicy 'asr-3' 'ASR lab' @($script:Rule) @{ $script:Rule = 'off' }))
        $r.status | Should -Be 'fail' -Because $r.reason
        [string]@($r.affected)[0].detail | Should -Match 'block in ASR baseline; warn in ASR pilot; off in ASR lab'
    }

    It 'passes on block in both policies, which is no conflict' {
        $r = & $script:Pair 'block'
        $r.status | Should -Be 'pass' -Because $r.reason
    }
}

Describe 'A rule EP-008 does not judge (EP-008)' {
    It 'passes when policies disagree on a rule id that is not one of the nineteen' {
        $unknown = 'blocksomethingmicrosoftaddslater'
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' @($script:AsrRules + $unknown)), (& $script:AsrPolicy 'asr-2' 'ASR pilot' @($unknown) @{ $unknown = 'warn' }))
        $r.status | Should -Be 'pass' -Because "the nineteen rules it judges are all blocked ($($r.reason))"
    }
}

Describe 'A rule beside a value EP-008 does not read (EP-008)' {
    It 'has no answer on block in one policy and a state it does not know in another' {
        $r = & $script:Pair 'quarantine'
        $r.status | Should -Be 'notEvaluated' -Because "the other value could disagree with block ($($r.reason))"
        $r.reason | Should -Match 'ASR pilot sets it to a value TenantKeep does not read'
    }

    It 'has no answer on block in one policy and an empty value in another' {
        $r = & $script:Pair ''
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
    }

    It 'keeps the fail of another rule beside a value it does not read' {
        $other = 'blockrebootingmachineinsafemode'
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules @{ $other = 'off' }), (& $script:AsrPolicy 'asr-2' 'ASR pilot' @($script:Rule) @{ $script:Rule = 'quarantine' }))
        $r.status | Should -Be 'fail' -Because "a rule that is off fails whatever the unread value is ($($r.reason))"
        # A check with no answer lists nothing, so the rule beside the unread value is named here, beside the fail.
        $named = @($r.affected | Where-Object { $_.name -eq $script:Rule })
        [string]$named[0].detail | Should -Match 'set to block in ASR baseline, and ASR pilot sets it to a value TenantKeep does not read'
    }
}

Describe 'A rule set in one assigned policy only (EP-008)' {
    It 'passes when one policy blocks every rule but one and another policy blocks that one' {
        $rest = @($script:AsrRules | Where-Object { $_ -ne $script:Rule })
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $rest), (& $script:AsrPolicy 'asr-2' 'ASR pilot' @($script:Rule)))
        $r.status | Should -Be 'pass' -Because "settings that do not conflict are merged ($($r.reason))"
    }

    It 'fails when the one policy that sets the rule sets it to audit, and says audit' {
        $rest = @($script:AsrRules | Where-Object { $_ -ne $script:Rule })
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $rest), (& $script:AsrPolicy 'asr-2' 'ASR pilot' @($script:Rule) @{ $script:Rule = 'audit' }))
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected.name) | Should -Be @($script:Rule)
        [string]@($r.affected)[0].detail | Should -Be 'audit'
    }

    It 'still fails a rule of the Standard Protection baseline in warn, set in one policy only' {
        $rule = 'blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem'
        $rest = @($script:AsrRules | Where-Object { $_ -ne $rule })
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $rest), (& $script:AsrPolicy 'asr-2' 'ASR pilot' @($rule) @{ $rule = 'warn' }))
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected.name) | Should -Be @($rule)
    }
}
