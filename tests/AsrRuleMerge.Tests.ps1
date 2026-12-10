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
        param([string] $Id, [string] $Name, [string[]] $Rules, [hashtable] $States = @{}, [string[]] $Targets = @('group'))
        @{
            policy   = [ordered]@{ Id = $Id; Name = $Name; Platforms = 'windows10'; Technologies = 'mdm,microsoftSense'; TemplateFamily = 'endpointSecurityAttackSurfaceReduction'; TemplateDisplayName = 'Attack Surface Reduction Rules'; Assignments = 1; Targets = $Targets }
            # A state of '' writes an empty value, as the collector does for a choice Graph left out.
            settings = @($Rules | ForEach-Object { $s = $(if ($States.ContainsKey($_)) { $States[$_] } else { 'block' }); [ordered]@{ PolicyId = $Id; PolicyName = $Name; Platforms = 'windows10'; SettingDefinitionId = "$($script:AsrPrefix)$_"; Value = $(if ($s) { "$($script:AsrPrefix)$($_)_$s" } else { '' }) } })
        }
    }
    # EP-008 judged on the policies given and nothing else.
    # -Legacy adds Endpoint protection profiles ($script:Legacy); -Leave names files not to write, as a run that did not
    # collect them.
    $script:Judge = {
        param([object[]] $Policies, [hashtable] $Thresholds = @{}, [object[]] $Legacy = @(), [string[]] $Leave = @())
        $files = [ordered]@{
            '09-intune-config-profiles-settings-catalog' = @($Policies | ForEach-Object { $_.policy })
            '09-intune-policy-settings'                  = @($Policies | ForEach-Object { $_.settings })
            '09-intune-unassigned-policy-settings'       = @()
            '09-intune-config-profiles-templates'        = @($Legacy | ForEach-Object { $_.profile } | Where-Object { $_ })
            '09-intune-config-profile-settings'          = @($Legacy | ForEach-Object { $_.settings })
        }
        foreach ($name in $Leave) { $files.Remove($name) }
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        $script:LastEvidence = $dir
        foreach ($k in $files.Keys) { ConvertTo-Json -InputObject $files[$k] -Depth 10 | Set-Content -LiteralPath (Join-Path $dir "$k.json") }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed') -Extra @{ platforms = @('windows'); thresholds = $Thresholds }
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $dir -Domain 'endpoint' -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results) { $by[[string]$x.id] = $x }
        $by['EP-008']
    }
    # The ASR properties of the legacy Endpoint protection profile (Graph beta, windows10EndpointProtectionConfiguration,
    # read from msgraph-metadata 2026-12-08): each rule has a property of the type defenderProtectionType (userDefined,
    # enable, auditMode, warn, notConfigured), and most a second one, named ...Type, of defenderAttackSurfaceType
    # (userDefined, block, auditMode, warn, disable). Graph sends every one of them on a profile of that kind.
    $script:LegacyProperties = @('defenderAdobeReaderLaunchChildProcess', 'defenderAdvancedRansomewareProtectionType', 'defenderBlockPersistenceThroughWmiType', 'defenderEmailContentExecution', 'defenderEmailContentExecutionType', 'defenderOfficeAppsExecutableContentCreationOrLaunch', 'defenderOfficeAppsExecutableContentCreationOrLaunchType', 'defenderOfficeAppsLaunchChildProcess', 'defenderOfficeAppsLaunchChildProcessType', 'defenderOfficeAppsOtherProcessInjection', 'defenderOfficeAppsOtherProcessInjectionType', 'defenderOfficeCommunicationAppsLaunchChildProcess', 'defenderOfficeMacroCodeAllowWin32Imports', 'defenderOfficeMacroCodeAllowWin32ImportsType', 'defenderPreventCredentialStealingType', 'defenderProcessCreation', 'defenderProcessCreationType', 'defenderScriptDownloadedPayloadExecution', 'defenderScriptDownloadedPayloadExecutionType', 'defenderScriptObfuscatedMacroCode', 'defenderScriptObfuscatedMacroCodeType', 'defenderUntrustedExecutable', 'defenderUntrustedExecutableType', 'defenderUntrustedUSBProcess', 'defenderUntrustedUSBProcessType')
    # A legacy Endpoint protection profile as the collector writes it: its row in 09-intune-config-profiles-templates
    # and a row per property in 09-intune-config-profile-settings, every property userDefined unless $Set says
    # otherwise. -Reach group is assigned to a group, cm to a Configuration Manager collection alone, unknown leaves
    # Assignments and Targets out of the row, as the collector does when Graph does not say whom it reaches. -Drop
    # leaves properties out, as a run whose collector did not keep them.
    $script:Legacy = {
        param([string] $Id, [string] $Name, [hashtable] $Set = @{}, [string] $Reach = 'group', [string[]] $Drop = @())
        $profileRow = [ordered]@{ Id = $Id; DisplayName = $Name; Type = 'windows10EndpointProtectionConfiguration' }
        if ($Reach -eq 'group') { $profileRow.Assignments = 1; $profileRow.Targets = @('group') }
        elseif ($Reach -eq 'cm') { $profileRow.Assignments = 1; $profileRow.Targets = @('configurationManagerCollection') }
        @{
            profile  = $profileRow
            settings = @($script:LegacyProperties | Where-Object { $_ -notin $Drop } | ForEach-Object { [ordered]@{ PolicyId = $Id; PolicyName = $Name; Type = 'windows10EndpointProtectionConfiguration'; Setting = $_; Value = $(if ($Set.ContainsKey($_)) { $Set[$_] } else { 'userDefined' }) } })
        }
    }
    $script:Rest = @($script:AsrRules | Where-Object { $_ -ne $script:Rule })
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
        $r.cause | Should -Be 'asrSettings' -Because 'the AI brief asks the person which state each policy sets'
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

Describe 'A rule whose only value EP-008 does not read (EP-008)' {
    It 'has no answer, and names the rule, the policy and that the value was not read' {
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:Rest), (& $script:AsrPolicy 'asr-2' 'ASR pilot' @($script:Rule) @{ $script:Rule = 'quarantine' }))
        $r.status | Should -Be 'notEvaluated' -Because "a value not read is not a rule left unset ($($r.reason))"
        $r.reason | Should -Match ([regex]::Escape("$($script:Rule) is set by ASR pilot to a value TenantKeep does not read"))
    }

    It 'has no answer on an empty value set in one policy only' {
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:Rest), (& $script:AsrPolicy 'asr-2' 'ASR pilot' @($script:Rule) @{ $script:Rule = '' }))
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
    }

    It 'keeps the fail of a rule nobody sets beside it' {
        $other = 'blockrebootingmachineinsafemode'
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' @($script:Rest | Where-Object { $_ -ne $other })), (& $script:AsrPolicy 'asr-2' 'ASR pilot' @($script:Rule) @{ $script:Rule = 'quarantine' }))
        $r.status | Should -Be 'fail' -Because "a rule no policy sets is not configured whatever the unread value is ($($r.reason))"
        @($r.affected | Where-Object { $_.name -eq $other })[0].detail | Should -Be 'not configured'
        [string]@($r.affected | Where-Object { $_.name -eq $script:Rule })[0].detail | Should -Match 'ASR pilot to a value TenantKeep does not read'
    }
}

Describe 'The reason when a value is not read (EP-008)' {
    It 'does not say that each device holds an accepted state, and sends the reader to the policy' {
        $r = & $script:Pair 'quarantine'
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Not -Match 'each device holds a state this check accepts' -Because 'a value not read may be one the check does not accept'
        $r.reason | Should -Match ([regex]::Escape('Check in Intune what that policy sets the rule to.') + '$')
    }

    It 'still says it where every value was read' {
        $r = & $script:Pair 'warn'
        $r.reason | Should -Match 'each device holds a state this check accepts'
        $r.reason | Should -Not -Match 'Check in Intune what that policy sets'
    }
}

Describe 'A policy assigned to a Configuration Manager collection alone (EP-008)' {
    It 'fails when it sets off a rule an assigned policy blocks' {
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules), (& $script:AsrPolicy 'asr-cm' 'ASR ConfigMgr' @($script:Rule) @{ $script:Rule = 'off' } @('configurationManagerCollection')))
        $r.status | Should -Be 'fail' -Because "the devices of the collection get the rule off ($($r.reason))"
        @($r.affected.name) | Should -Be @($script:Rule)
        [string]@($r.affected)[0].detail | Should -Match 'off in ASR ConfigMgr'
    }

    It 'has no answer when it sets warn on a rule an assigned policy blocks' {
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules), (& $script:AsrPolicy 'asr-cm' 'ASR ConfigMgr' @($script:Rule) @{ $script:Rule = 'warn' } @('configurationManagerCollection')))
        $r.status | Should -Be 'notEvaluated' -Because "which devices the collection shares with the group is not known ($($r.reason))"
        $r.reason | Should -Match 'warn in ASR ConfigMgr'
    }

    It 'gives its block no credit for a rule no assigned policy sets' {
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:Rest), (& $script:AsrPolicy 'asr-cm' 'ASR ConfigMgr' @($script:Rule) @{} @('configurationManagerCollection')))
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected.name) | Should -Be @($script:Rule)
    }
}

Describe 'A legacy Endpoint protection profile (EP-008)' {
    It 'fails when an assigned profile sets off a rule a settings catalog policy blocks' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderScriptObfuscatedMacroCodeType = 'disable' }))
        $r.status | Should -Be 'fail' -Because "Intune merges the Exploit Guard rules with the endpoint security ones, and a conflict is held back ($($r.reason))"
        @($r.affected.name) | Should -Be @($script:Rule)
        [string]@($r.affected)[0].detail | Should -Match 'off in Exploit Guard'
    }

    It 'passes when it blocks, by either property, the one rule the settings catalog does not set' {
        foreach ($set in @{ defenderScriptObfuscatedMacroCodeType = 'block' }, @{ defenderScriptObfuscatedMacroCode = 'enable' }) {
            $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:Rest)) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' $set))
            $r.status | Should -Be 'pass' -Because "the rule is merged from the profile ($($r.reason))"
        }
    }

    It 'passes beside a profile that leaves every rule userDefined' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Legacy @(, (& $script:Legacy 'ep-1' 'Firewall only'))
        $r.status | Should -Be 'pass' -Because "userDefined sets nothing ($($r.reason))"
    }

    It 'fails a rule a profile sets to audit with no audit allowed' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:Rest)) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderScriptObfuscatedMacroCodeType = 'auditMode' }))
        $r.status | Should -Be 'fail' -Because $r.reason
        [string]@($r.affected)[0].detail | Should -Be 'audit'
    }

    It 'has no answer on notConfigured, whose meaning on the older property is not documented, beside block' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderScriptObfuscatedMacroCode = 'notConfigured' }))
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'Exploit Guard sets it to a value TenantKeep does not read'
    }

    It 'has no answer when the profile has no row for a rule, as a run before this version kept none for the script payload rule' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' -Drop 'defenderScriptDownloadedPayloadExecution', 'defenderScriptDownloadedPayloadExecutionType'))
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'blockjavascriptorvbscriptfromlaunchingdownloadedexecutablecontent'
    }

    It 'fails when a profile assigned to a Configuration Manager collection alone sets off a rule the settings catalog blocks' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderScriptObfuscatedMacroCodeType = 'disable' } 'cm'))
        $r.status | Should -Be 'fail' -Because $r.reason
    }

    It 'has no answer when a profile that does not say whom it reaches sets off a rule the settings catalog blocks' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderScriptObfuscatedMacroCodeType = 'disable' } 'unknown'))
        $r.status | Should -Be 'notEvaluated' -Because "it passes if the profile reaches nobody and fails if it reaches somebody ($($r.reason))"
        $r.reason | Should -Match 'Exploit Guard'
        $r.cause | Should -Be 'unknownReach' -Because 'the AI brief asks the person whom the profile reaches'
    }

    It 'has no answer when such a profile blocks the one rule nothing else sets' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:Rest)) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderScriptObfuscatedMacroCodeType = 'block' } 'unknown'))
        $r.status | Should -Be 'notEvaluated' -Because "the rule is blocked if the profile reaches somebody ($($r.reason))"
    }

    It 'fails when such a profile sets off a rule nothing else sets, which fails either way' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:Rest)) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderScriptObfuscatedMacroCodeType = 'disable' } 'unknown'))
        $r.status | Should -Be 'fail' -Because $r.reason
    }

    It 'takes a profile the template list does not have as one whose reach is not known' {
        $legacy = & $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderScriptObfuscatedMacroCodeType = 'disable' }
        $legacy.profile = $null
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Legacy @(, $legacy)
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
    }

    It 'has no answer when the profile settings were not collected and the settings catalog alone would pass' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Leave '09-intune-config-profile-settings'
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match '09-intune-config-profile-settings'
    }

    It 'keeps the fail of a settings catalog rule that is off when the profile settings were not collected' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules @{ $script:Rule = 'off' })) -Leave '09-intune-config-profile-settings', '09-intune-config-profiles-templates'
        $r.status | Should -Be 'fail' -Because "a profile can add a state to a rule, never take off away ($($r.reason))"
    }
}

Describe 'The Intune collector keeps the legacy profile''s rules (EP-008)' {
    BeforeAll {
        Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementRBAC.Read.All') } }
        Mock -ModuleName TenantKeep.Posture Start-Transcript { }
        Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
        Mock -ModuleName TenantKeep.Posture Test-PostureAzureSession { $false }
        . (Join-Path $PSScriptRoot 'Fixtures' 'GraphFixture.ps1')
        $script:BaseRoute = $script:GraphRoute
        # The synthetic tenant, with one legacy Endpoint protection profile in place of its template profiles. The
        # script payload rule's name holds "Payload", which the collector reads as a secret's.
        Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest {
            if ([string]$Uri -match '/beta/deviceManagement/deviceConfigurations') {
                return @{ value = @(@{ id = 'ep-1'; displayName = 'Exploit Guard'; '@odata.type' = '#microsoft.graph.windows10EndpointProtectionConfiguration'; defenderScriptDownloadedPayloadExecution = 'userDefined'; defenderScriptDownloadedPayloadExecutionType = 'disable'; defenderScriptObfuscatedMacroCodeType = 'block'; assignments = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) }) }
            }
            & $script:BaseRoute $Uri $PesterBoundParameters['Body']
        }
        $script:Collected = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'collected') -Collector Intune -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null
    }

    It 'writes the script payload rule of an Endpoint protection profile, which is an enumeration and no secret' {
        $rows = @(Get-Content -Raw -LiteralPath (Join-Path $script:Collected.Folder '09-intune-config-profile-settings.json') | ConvertFrom-Json | Where-Object { $_.PolicyId -eq 'ep-1' })
        @($rows | Where-Object { $_.Setting -eq 'defenderScriptDownloadedPayloadExecutionType' })[0].Value | Should -Be 'disable'
        @($rows | Where-Object { $_.Setting -eq 'defenderScriptDownloadedPayloadExecution' })[0].Value | Should -Be 'userDefined'
        @($rows | Where-Object { $_.Setting -eq 'defenderScriptObfuscatedMacroCodeType' })[0].Value | Should -Be 'block'
    }
}

Describe 'The ASR chart beside a rule whose state is not certain' {
    It 'counts a rule set to block and warn by policies that disagree apart from Block, beside a rule not configured' {
        $other = 'blockrebootingmachineinsafemode'
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' @($script:AsrRules | Where-Object { $_ -ne $other })), (& $script:AsrPolicy 'asr-2' 'ASR pilot' @($script:Rule) @{ $script:Rule = 'warn' }))
        $r.status | Should -Be 'fail' -Because "$other is not configured ($($r.reason))"
        $evidence = $script:LastEvidence
        $chart = InModuleScope TenantKeep.Posture -Parameters @{ Evidence = $evidence } {
            param($Evidence)
            Clear-PostureEvidenceCache -Confirm:$false
            $endpoint = (Get-PostureEndpointFact -Evidence $Evidence -OrgProfile @{ platforms = @('windows') }).facts
            Get-PostureChartData -Evidence $Evidence -DomainFacts @{ endpoint = $endpoint }
        }
        $by = @{}; foreach ($s in $chart.asr.segment) { $by[[string]$s.label] = $s.value }
        $by['Block'] | Should -Be 17 -Because 'the rule the policies disagree on is not counted as blocking'
        $by['Not certain'] | Should -Be 1
        $by['Not configured'] | Should -Be 1
        $chart.asr.takeaway | Should -Match '1 more is set by policies that disagree'
    }

    It 'works out the rules not configured when EP-008 leaves that count with no answer' {
        $null = & $script:Pair 'warn'
        $evidence = $script:LastEvidence
        $chart = InModuleScope TenantKeep.Posture -Parameters @{ Evidence = $evidence } {
            param($Evidence)
            Clear-PostureEvidenceCache -Confirm:$false
            $endpoint = (Get-PostureEndpointFact -Evidence $Evidence -OrgProfile @{ platforms = @('windows') }).facts
            Get-PostureChartData -Evidence $Evidence -DomainFacts @{ endpoint = $endpoint }
        }
        $by = @{}; foreach ($s in $chart.asr.segment) { $by[[string]$s.label] = $s.value }
        $by['Block'] | Should -Be 18
        $by['Not certain'] | Should -Be 1
        $by['Not configured'] | Should -Be 0
    }
}

Describe 'The ASR chart where EP-008 does not know whom a profile reaches, or did not read the profiles (EP-008)' {
    BeforeAll {
        # The chart drawn from the evidence of the last judge.
        $script:ChartOfLast = {
            InModuleScope TenantKeep.Posture -Parameters @{ Evidence = $script:LastEvidence } {
                param($Evidence)
                Clear-PostureEvidenceCache -Confirm:$false
                $endpoint = (Get-PostureEndpointFact -Evidence $Evidence -OrgProfile @{ platforms = @('windows') }).facts
                Get-PostureChartData -Evidence $Evidence -DomainFacts @{ endpoint = $endpoint }
            }
        }
        $script:Segments = { param($Chart) $by = @{}; foreach ($s in $Chart.asr.segment) { $by[[string]$s.label] = $s.value }; $by }
    }

    It 'gives no firm counts when a profile of unknown reach blocks the one rule nothing else sets' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:Rest)) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderScriptObfuscatedMacroCodeType = 'block' } 'unknown'))
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $chart = & $script:ChartOfLast
        $by = & $script:Segments $chart
        $by['Block'] | Should -Be 18 -Because 'the rule only that profile blocks is not counted as blocking on a guess about its reach'
        $by['Not configured'] | Should -BeNullOrEmpty
        $chart.asr.takeaway | Should -Match 'read in part'
    }

    It 'counts no rule off on a guess when such a profile sets a blocked rule off' {
        $null = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderScriptObfuscatedMacroCodeType = 'disable' } 'unknown'))
        $chart = & $script:ChartOfLast
        (& $script:Segments $chart)['Off'] | Should -Be 0
        $chart.asr.takeaway | Should -Match 'read in part'
    }

    It 'gives no firm counts when the profile settings were not collected' {
        $null = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Leave '09-intune-config-profile-settings'
        $chart = & $script:ChartOfLast
        (& $script:Segments $chart)['Not configured'] | Should -BeNullOrEmpty
        $chart.asr.takeaway | Should -Match 'read in part'
    }
}

Describe 'The reason for legacy profiles of unknown reach (EP-008)' {
    It 'says reach, not reaches, for several profiles' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Legacy @((& $script:Legacy 'ep-1' 'Exploit Guard 1' @{ defenderScriptObfuscatedMacroCodeType = 'disable' } 'unknown'), (& $script:Legacy 'ep-2' 'Exploit Guard 2' @{ defenderProcessCreationType = 'disable' } 'unknown'))
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'Whom the legacy Endpoint protection profiles Exploit Guard 1, Exploit Guard 2 reach is not in'
    }

    It 'does not say the answer turns on the profile when every way has no answer' {
        # The known policies already disagree on the rule (block and warn), so the check has no answer whoever the profile reaches.
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules), (& $script:AsrPolicy 'asr-2' 'ASR pilot' @($script:Rule) @{ $script:Rule = 'warn' })) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderProcessCreationType = 'block' } 'unknown'))
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Not -Match 'the answer turns on it'
    }
}
