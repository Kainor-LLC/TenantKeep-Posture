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
    # -Legacy adds Endpoint protection profiles ($script:Legacy); -Intents adds template intents ($script:Intent);
    # -Leave names files not to write, as a run that did not collect them.
    $script:Judge = {
        param([object[]] $Policies, [hashtable] $Thresholds = @{}, [object[]] $Legacy = @(), [string[]] $Leave = @(), [object[]] $Intents = @())
        $files = [ordered]@{
            '09-intune-config-profiles-settings-catalog' = @($Policies | ForEach-Object { $_.policy })
            '09-intune-policy-settings'                  = @($Policies | ForEach-Object { $_.settings })
            '09-intune-unassigned-policy-settings'       = @()
            '09-intune-config-profiles-templates'        = @($Legacy | ForEach-Object { $_.profile } | Where-Object { $_ })
            '09-intune-config-profile-settings'          = @($Legacy | ForEach-Object { $_.settings })
            '09-intune-intents'                          = @($Intents | ForEach-Object { $_.intent })
            '09-intune-intent-settings'                  = @($Intents | ForEach-Object { $_.settings })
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
    # A template intent (Graph beta deviceManagement/intents) as the collector writes it: its row in 09-intune-intents
    # and a row in 09-intune-intent-settings for each ASR setting it carries, every one userDefined unless $Set says
    # otherwise. A setting's definition id is the legacy profile's property behind
    # deviceConfiguration--windows10EndpointProtectionConfiguration_, as exported intents show it (verify on a tenant).
    # -Type and -Subtype are the template's templateType and templateSubtype; the default is the older Defender for
    # Endpoint baseline. -Reach as for $script:Legacy. -NotRead leaves SettingCount out and writes no settings, as for
    # an intent whose settings were not read; -Drop leaves settings out; -Extra adds settings of other properties (the
    # collector keeps one of the Defender family whose value is a rule state word), each with its value.
    $script:Intent = {
        param([string] $Id, [string] $Name, [hashtable] $Set = @{}, [string] $Reach = 'group', [string] $Type = 'advancedThreatProtectionSecurityBaseline', [string] $Subtype = 'none', [switch] $NotRead, [string[]] $Drop = @(), [hashtable] $Extra = @{})
        $props = @(@($script:LegacyProperties | Where-Object { $_ -notin $Drop }) + @($Extra.Keys))
        foreach ($k in $Extra.Keys) { $Set[$k] = $Extra[$k] }
        $row = [ordered]@{ Id = $Id; DisplayName = $Name; TemplateId = "tpl-$Id"; TemplateDisplayName = 'Microsoft Defender for Endpoint baseline'; TemplateType = $Type; TemplateSubtype = $Subtype }
        if ($Reach -eq 'group') { $row.Assignments = 1; $row.Targets = @('group') }
        elseif ($Reach -eq 'cm') { $row.Assignments = 1; $row.Targets = @('configurationManagerCollection') }
        if (-not $NotRead) { $row.SettingCount = $props.Count + 3 }
        @{
            intent   = $row
            settings = @(if (-not $NotRead) { $props | ForEach-Object { [ordered]@{ IntentId = $Id; IntentName = $Name; DefinitionId = "deviceConfiguration--windows10EndpointProtectionConfiguration_$_"; Value = $(if ($Set.ContainsKey($_)) { $Set[$_] } else { 'userDefined' }) } } })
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

# The older security baselines (the Defender for Endpoint baseline among them) and the endpoint security profiles made
# from templates before the settings catalog are Graph's deviceManagement/intents (beta). Intune merges their rules with
# the others, as it does a legacy Endpoint protection profile's.
Describe 'A security baseline or endpoint security profile made from a template (EP-008)' {
    It 'fails when an assigned Defender for Endpoint baseline sets a Standard Protection rule off that a settings catalog policy blocks' {
        $rule = 'blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem'
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020' @{ defenderPreventCredentialStealingType = 'disable' }))
        $r.status | Should -Be 'fail' -Because "the baseline's rule is merged with the endpoint security ones, and a conflict is held back ($($r.reason))"
        @($r.affected.name) | Should -Be @($rule)
        [string]@($r.affected)[0].detail | Should -Match 'off in MDE baseline 2020'
    }

    It 'fails when the baseline sets that rule to warn, which this check does not accept for it' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' @($script:AsrRules | Where-Object { $_ -ne 'blockpersistencethroughwmieventsubscription' }))) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020' @{ defenderBlockPersistenceThroughWmiType = 'warn' }))
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected.name) | Should -Be @('blockpersistencethroughwmieventsubscription')
    }

    It 'passes when it blocks, by either property, the one rule the settings catalog does not set' {
        foreach ($set in @{ defenderScriptObfuscatedMacroCodeType = 'block' }, @{ defenderScriptObfuscatedMacroCode = 'enable' }) {
            $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:Rest)) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020' $set))
            $r.status | Should -Be 'pass' -Because "the rule is merged from the baseline ($($r.reason))"
        }
    }

    It 'fails when a baseline assigned to a Configuration Manager collection alone sets off a rule the settings catalog blocks' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020' @{ defenderScriptObfuscatedMacroCodeType = 'disable' } 'cm'))
        $r.status | Should -Be 'fail' -Because "the devices of the collection get the rule off ($($r.reason))"
    }

    It 'has no answer when a baseline that does not say whom it reaches sets off a rule the settings catalog blocks, and names it' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020' @{ defenderScriptObfuscatedMacroCodeType = 'disable' } 'unknown'))
        $r.status | Should -Be 'notEvaluated' -Because "it passes if the baseline reaches nobody and fails if it reaches somebody ($($r.reason))"
        $r.reason | Should -Match 'MDE baseline 2020'
        $r.reason | Should -Match '09-intune-intents\.json'
    }

    It 'has no answer on a value it does not read beside block' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020' @{ defenderScriptObfuscatedMacroCodeType = 'quarantine' }))
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'MDE baseline 2020 sets it to a value TenantKeep does not read'
    }

    It 'passes beside a baseline that leaves every rule userDefined' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020'))
        $r.status | Should -Be 'pass' -Because "userDefined sets nothing ($($r.reason))"
    }
}

Describe 'A template intent whose rules are not read (EP-008)' {
    It 'has no answer when a Defender for Endpoint baseline''s settings were not read, and names it' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020' -NotRead))
        $r.status | Should -Be 'notEvaluated' -Because "the baseline could set a rule off ($($r.reason))"
        $r.reason | Should -Match 'MDE baseline 2020'
        $r.cause | Should -BeNullOrEmpty -Because 'collecting again settles it, which is no question for the person'
    }

    It 'has no answer when a Defender for Endpoint baseline carries no rule TenantKeep knows, as when Microsoft names them otherwise' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020' -Drop $script:LegacyProperties))
        $r.status | Should -Be 'notEvaluated' -Because "a baseline of that kind sets the rules, so none found is none read ($($r.reason))"
        $r.reason | Should -Match 'MDE baseline 2020'
    }

    It 'has no answer when an intent of a template TenantKeep does not know was not read' {
        $intent = & $script:Intent 'in-1' 'Old profile' -NotRead
        $intent.intent.Remove('TemplateType'); $intent.intent.Remove('TemplateSubtype')
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, $intent)
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'Old profile'
    }

    It 'passes beside an antivirus profile made from a template, whose settings carry no rule' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, (& $script:Intent 'in-1' 'Antivirus (template)' -Type 'securityTemplate' -Subtype 'antivirus' -NotRead))
        $r.status | Should -Be 'pass' -Because "an antivirus profile sets no attack surface reduction rule ($($r.reason))"
    }

    It 'keeps the fail of a rule that is off when a baseline was not read' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules @{ $script:Rule = 'off' })) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020' -NotRead))
        $r.status | Should -Be 'fail' -Because "an intent can add a state to a rule, never take off away ($($r.reason))"
    }

    It 'has no answer when the intents were not collected and the settings catalog alone would pass' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Leave '09-intune-intents', '09-intune-intent-settings'
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match '09-intune-intents'
        $r.cause | Should -BeNullOrEmpty -Because 'collecting again settles it, which is no question for the person'
    }

    It 'says first what collecting again settles, before what the person is asked' {
        # The AI brief keeps the start of a reason under a cause and cuts the rest, so the collect-again sentences lead.
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderScriptObfuscatedMacroCodeType = 'disable' } 'unknown')) -Leave '09-intune-intents', '09-intune-intent-settings'
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.cause | Should -Be 'unknownReach'
        $intents = $r.reason.IndexOf('09-intune-intents.json was not collected'); $reach = $r.reason.IndexOf('Exploit Guard')
        $intents | Should -BeGreaterOrEqual 0 -Because $r.reason
        $reach | Should -BeGreaterOrEqual 0 -Because $r.reason
        $intents | Should -BeLessThan $reach -Because $r.reason
        # Two policies that disagree on a rule (asrSettings), beside the legacy profiles not collected.
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules), (& $script:AsrPolicy 'asr-2' 'ASR pilot' @($script:Rule) @{ $script:Rule = 'audit' })) @{ maxAsrRulesAudit = 1 } -Leave '09-intune-config-profile-settings'
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.cause | Should -Be 'asrSettings'
        $legacy = $r.reason.IndexOf('09-intune-config-profile-settings.json was not collected'); $differ = $r.reason.IndexOf('is set differently by the assigned policies')
        $differ | Should -BeGreaterOrEqual 0 -Because $r.reason
        $legacy | Should -Be 0 -Because $r.reason
    }

    It 'has no answer when the intents were collected and their settings were not, beside a baseline' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020')) -Leave '09-intune-intent-settings'
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'MDE baseline 2020'
    }

    It 'keeps the fail of a rule that is off when the intents were not collected' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules @{ $script:Rule = 'off' })) -Leave '09-intune-intents', '09-intune-intent-settings'
        $r.status | Should -Be 'fail' -Because $r.reason
    }
}

Describe 'The Intune collector reads the template intents (EP-008)' {
    BeforeAll {
        Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementManagedDevices.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementRBAC.Read.All') } }
        Mock -ModuleName TenantKeep.Posture Start-Transcript { }
        Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
        Mock -ModuleName TenantKeep.Posture Test-PostureAzureSession { $false }
        . (Join-Path $PSScriptRoot 'Fixtures' 'GraphFixture.ps1')
        $script:IntentBase = $script:GraphRoute
        $script:IntentAsked = [System.Collections.Generic.List[string]]::new()
        # Two intents: an older Defender for Endpoint baseline assigned to a group, with an ASR rule, a setting that is no
        # rule and a rule Graph sends only as valueJson; and one assigned to nobody, whose settings are not read. The
        # fixture's route is wrapped, so that the requests it answers inside a $batch reach these answers too.
        $script:GraphRoute = {
            param([string] $Uri, $Body)
            $script:IntentAsked.Add([string]$Uri)
            $path = [uri]::UnescapeDataString(([uri]$Uri).PathAndQuery) -replace '^/(v1\.0|beta)/', ''
            if ($path -match '^deviceManagement/(templates|intents)' -and $Uri -notmatch '/beta/') { throw 'The intents are read on beta.' }
            switch -Regex ($path) {
                '^deviceManagement/templates' { return @{ value = @(@{ id = 'tpl-mde'; displayName = 'Microsoft Defender for Endpoint baseline'; templateType = 'advancedThreatProtectionSecurityBaseline'; templateSubtype = 'none'; platformType = 'windows10AndLater' }) } }
                '^deviceManagement/intents/in-1/assignments' { return @{ value = @(@{ id = 'a1'; target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = 'FIXTURE-GROUP' } }) } }
                '^deviceManagement/intents/in-2/assignments' { return @{ value = @() } }
                '^deviceManagement/intents/in-1/settings' {
                    $settings = @(
                        @{ '@odata.type' = '#microsoft.graph.deviceManagementStringSettingInstance'; id = 's1'; definitionId = 'deviceConfiguration--windows10EndpointProtectionConfiguration_defenderOfficeAppsLaunchChildProcessType'; valueJson = '"block"'; value = 'block' },
                        @{ '@odata.type' = '#microsoft.graph.deviceManagementStringSettingInstance'; id = 's2'; definitionId = 'deviceConfiguration--windows10EndpointProtectionConfiguration_defenderScanType'; valueJson = '"quick"'; value = 'quick' },
                        @{ '@odata.type' = '#microsoft.graph.deviceManagementSettingInstance'; id = 's3'; definitionId = 'deviceConfiguration--windows10EndpointProtectionConfiguration_defenderPreventCredentialStealingType'; valueJson = '"auditMode"' },
                        @{ '@odata.type' = '#microsoft.graph.deviceManagementStringSettingInstance'; id = 's4'; definitionId = 'deviceConfiguration--windows10EndpointProtectionConfiguration_defenderBlockSomethingNewType'; valueJson = '"block"'; value = 'block' },
                        # A rule the collector knows, its id in another case and its value no rule state word, so that only
                        # the case-insensitive match of the rule's id keeps it.
                        @{ '@odata.type' = '#microsoft.graph.deviceManagementStringSettingInstance'; id = 's5'; definitionId = 'DEVICECONFIGURATION--Windows10EndpointProtectionConfiguration_DefenderUntrustedUSBProcessType'; valueJson = '"notConfigured"'; value = 'notConfigured' }
                    )
                    return @{ value = $settings }
                }
                '^deviceManagement/intents/in-2/settings' { throw 'The settings of an intent assigned to nobody are not read.' }
                '^deviceManagement/intents' { return @{ value = @(@{ id = 'in-1'; displayName = 'MDE baseline 2020'; templateId = 'tpl-mde'; isAssigned = $true; lastModifiedDateTime = '2026-06-01T00:00:00Z' }, @{ id = 'in-2'; displayName = 'Draft baseline'; templateId = 'tpl-gone'; isAssigned = $false }) } }
            }
            & $script:IntentBase $Uri $Body
        }
        Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest { & $script:GraphRoute $Uri $PesterBoundParameters['Body'] }
        $script:IntentRun = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'intents') -Collector Intune -SkipCaSnapshot -PassThru -WarningAction SilentlyContinue 6>$null
        $script:ReadIntent = { param([string] $Name) @(Get-Content -Raw -LiteralPath (Join-Path $script:IntentRun.Folder "$Name.json") | ConvertFrom-Json -AsHashtable) }
    }

    AfterAll { $script:GraphRoute = $script:IntentBase }

    It 'writes each intent with its template''s kind, whom it reaches and how many settings were read, on beta' {
        $rows = & $script:ReadIntent '09-intune-intents'
        $mde = @($rows | Where-Object { $_.Id -eq 'in-1' })[0]
        $mde.TemplateType | Should -Be 'advancedThreatProtectionSecurityBaseline'
        $mde.TemplateSubtype | Should -Be 'none'
        $mde.TemplateDisplayName | Should -Be 'Microsoft Defender for Endpoint baseline'
        $mde.Assignments | Should -Be 1
        @($mde.Targets) | Should -Be @('group')
        $mde.SettingCount | Should -Be 5
        $draft = @($rows | Where-Object { $_.Id -eq 'in-2' })[0]
        $draft.Assignments | Should -Be 0
        $draft.Contains('SettingCount') | Should -BeFalse -Because 'the settings of an intent assigned to nobody are not read'
        $draft.Contains('TemplateType') | Should -BeFalse -Because 'its template is not in the list, so its kind is not known'
        Test-Path -LiteralPath (Join-Path $script:IntentRun.Folder '09-intune-intents.csv') | Should -BeTrue
        @($script:IntentAsked | Where-Object { $_ -match 'deviceManagement/intents' -and $_ -notmatch '/beta/' }) | Should -BeNullOrEmpty
    }

    It 'keeps only the attack surface reduction settings, and a Defender setting whose value is a rule state, with their values, from value or valueJson' {
        $rows = & $script:ReadIntent '09-intune-intent-settings'
        @($rows.DefinitionId | Sort-Object) | Should -Be @('deviceConfiguration--windows10EndpointProtectionConfiguration_defenderBlockSomethingNewType', 'deviceConfiguration--windows10EndpointProtectionConfiguration_defenderOfficeAppsLaunchChildProcessType', 'deviceConfiguration--windows10EndpointProtectionConfiguration_defenderPreventCredentialStealingType', 'DEVICECONFIGURATION--Windows10EndpointProtectionConfiguration_DefenderUntrustedUSBProcessType')
        @($rows | Where-Object { $_.DefinitionId -like '*UntrustedUSBProcessType' })[0].Value | Should -Be 'notConfigured' -Because 'a rule is matched whatever the case of its id'
        @($rows | Where-Object { $_.DefinitionId -like '*LaunchChildProcessType' })[0].Value | Should -Be 'block'
        @($rows | Where-Object { $_.DefinitionId -like '*CredentialStealingType' })[0].Value | Should -Be 'auditMode'
        @($rows)[0].IntentId | Should -Be 'in-1'
        @($rows)[0].IntentName | Should -Be 'MDE baseline 2020'
    }
}

Describe 'The ASR chart where a settings catalog policy does not say whom it reaches (EP-008)' {
    It 'draws no firm count when EP-008 has no answer because of such a policy' {
        # Every rule but one blocked by a policy known to reach a group; the last blocked only by a policy whose row does
        # not say its targets. At best it reaches somebody and the check passes; at worst the rule is not configured.
        $unknown = & $script:AsrPolicy 'asr-2' 'ASR pilot' @($script:Rule)
        $unknown.policy.Remove('Targets')
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:Rest), $unknown)
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $chart = InModuleScope TenantKeep.Posture -Parameters @{ Evidence = $script:LastEvidence } {
            param($Evidence)
            Clear-PostureEvidenceCache -Confirm:$false
            $endpoint = (Get-PostureEndpointFact -Evidence $Evidence -OrgProfile @{ platforms = @('windows') }).facts
            Get-PostureChartData -Evidence $Evidence -DomainFacts @{ endpoint = $endpoint }
        }
        $by = @{}; foreach ($s in $chart.asr.segment) { $by[[string]$s.label] = $s.value }
        $by['Not configured'] | Should -BeNullOrEmpty -Because 'whether the last rule is configured turns on whom that policy reaches'
        $chart.asr.takeaway | Should -Match 'read in part'
    }
}

Describe 'The ASR chart beside a rule in warn (EP-008)' {
    BeforeAll {
        $script:ChartOf = {
            InModuleScope TenantKeep.Posture -Parameters @{ Evidence = $script:LastEvidence } {
                param($Evidence)
                Clear-PostureEvidenceCache -Confirm:$false
                $endpoint = (Get-PostureEndpointFact -Evidence $Evidence -OrgProfile @{ platforms = @('windows') }).facts
                Get-PostureChartData -Evidence $Evidence -DomainFacts @{ endpoint = $endpoint }
            }
        }
        $script:SegmentsOf = { param($Chart) $by = [ordered]@{}; foreach ($s in $Chart.asr.segment) { $by[[string]$s.label] = $s }; $by }
    }

    It 'counts a Standard Protection rule in warn, which EP-008 fails, under Warn and not under Block' {
        $rule = 'blockpersistencethroughwmieventsubscription'
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules @{ $rule = 'warn' }))
        $r.status | Should -Be 'fail' -Because $r.reason
        $chart = & $script:ChartOf
        $by = & $script:SegmentsOf $chart
        $by['Block'].value | Should -Be 18
        $by['Warn'].value | Should -Be 1
        $by['Warn'].tone | Should -Be 'warn'
        $by['Not configured'].value | Should -Be 0
        $chart.asr.takeaway | Should -Not -Match '^19 '
        $chart.asr.takeaway | Should -Match '^18 attack surface reduction rules block'
        $chart.asr.takeaway | Should -Match '1 only warns'
    }

    It 'counts a rule in warn that EP-008 accepts under Warn too' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules @{ blockwin32apicallsfromofficemacros = 'warn' }))
        $r.status | Should -Be 'pass' -Because $r.reason
        $by = & $script:SegmentsOf (& $script:ChartOf)
        $by['Block'].value | Should -Be 18
        $by['Warn'].value | Should -Be 1
    }

    It 'draws facts from a run before asrRulesWarn as it did, with warn under Block' {
        $old = [ordered]@{ asrRulesKnown = 19; asrRulesBlock = 17; asrRulesAudit = 1; asrRulesOff = 0; asrRulesNotConfigured = 1; asrRulesUncertain = 0 }
        $chart = InModuleScope TenantKeep.Posture -Parameters @{ Facts = $old; Evidence = $script:LastEvidence } { param($Facts, $Evidence) Get-PostureChartData -Evidence $Evidence -DomainFacts @{ endpoint = $Facts } }
        @($chart.asr.segment.label) | Should -Not -Contain 'Warn'
        $chart.asr.takeaway | Should -Match '^17 attack surface reduction rules block; 2 do not\.'
    }
}

Describe 'A fail every way agrees on, with a legacy profile of unknown reach (EP-008)' {
    It 'publishes no firm count of uncertain rules, and names the profile beside the rule it sets' {
        # Two rules no policy known to reach anybody sets: the profile blocks one, so the check fails whoever it reaches,
        # on the other; whether the first is configured turns on its reach.
        $other = 'blockrebootingmachineinsafemode'
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' @($script:Rest | Where-Object { $_ -ne $other }))) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderScriptObfuscatedMacroCodeType = 'block' } 'unknown'))
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected | Where-Object { $_.name -eq $other })[0].detail | Should -Be 'not configured'
        $detail = [string]@($r.affected | Where-Object { $_.name -eq $script:Rule })[0].detail
        $detail | Should -Not -Be 'not configured'
        $detail | Should -Match 'Exploit Guard'
        $facts = InModuleScope TenantKeep.Posture -Parameters @{ Evidence = $script:LastEvidence } {
            param($Evidence)
            Clear-PostureEvidenceCache -Confirm:$false
            (Get-PostureEndpointFact -Evidence $Evidence -OrgProfile @{ platforms = @('windows') }).facts
        }
        $facts['asrRulesUncertain'] | Should -BeNullOrEmpty -Because 'the counts differ with whom the profile reaches'
    }
}

Describe 'Round 2 of step M123 (EP-008)' {
    BeforeAll {
        $script:FactsOfLast = {
            InModuleScope TenantKeep.Posture -Parameters @{ Evidence = $script:LastEvidence } {
                param($Evidence)
                Clear-PostureEvidenceCache -Confirm:$false
                (Get-PostureEndpointFact -Evidence $Evidence -OrgProfile @{ platforms = @('windows') }).facts
            }
        }
    }

    It 'keeps a fail every way agrees on when a settings catalog policy does not say whom it reaches, with its rows' {
        # Ten rules blocked by a policy known to reach a group, three more by one whose row does not say its targets,
        # six set by nobody: nine unset at worst, six at best, so the check fails either way.
        $ten = @($script:AsrRules | Select-Object -First 10)
        $three = @($script:AsrRules | Select-Object -Skip 10 -First 3)
        $unknown = & $script:AsrPolicy 'asr-2' 'ASR pilot' $three
        $unknown.policy.Remove('Targets')
        $r = & $script:Judge @((& $script:AsrPolicy 'asr-1' 'ASR baseline' $ten), $unknown)
        $r.status | Should -Be 'fail' -Because $r.reason
        $r.reason | Should -Not -Match 'Data missing'
        @($r.affected).Count | Should -Be 9
        $facts = & $script:FactsOfLast
        $facts['asrRulesNotConfigured'] | Should -Be 9 -Because 'a rule is unset in every way'
        $facts['asrRulesUncertain'] | Should -BeNullOrEmpty -Because 'the counts differ with whom the policy reaches'
    }

    It 'maps a rule whose id differs in case, and fails on it' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020' -Drop 'defenderPreventCredentialStealingType' -Extra @{ defenderPreventCredentialStealingtype = 'disable' }))
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected.name) | Should -Be @('blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem')
    }

    It 'has no answer when an intent sets a rule state under an id TenantKeep does not know, and names it' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020' -Extra @{ defenderBlockSomethingNewType = 'disable' }))
        $r.status | Should -Be 'notEvaluated' -Because "the unknown setting could be a rule set off ($($r.reason))"
        $r.reason | Should -Match 'MDE baseline 2020'
    }

    It 'passes beside network protection, controlled folder access, the scan type and the scheduled scan day, which take those words and are no rule' {
        # defenderScheduledScanDay is a weeklySchedule, whose values include userDefined (Graph beta,
        # windows10EndpointProtectionConfiguration, ms.date 2024-08-01, read 2026-12-08).
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, (& $script:Intent 'in-1' 'MDE baseline 2020' -Extra @{ defenderNetworkProtectionType = 'enable'; defenderGuardMyFoldersType = 'auditMode'; defenderScanType = 'userDefined'; defenderPotentiallyUnwantedAppAction = 'enable'; defenderScheduledScanDay = 'userDefined' }))
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It 'has no answer on a Windows security baseline whose settings hold no rule it knows' {
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules)) -Intents @(, (& $script:Intent 'in-1' 'Windows baseline 2019' -Type 'securityBaseline' -Drop $script:LegacyProperties))
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'Windows baseline 2019'
    }

    It 'keeps the fail and gives no firm count of uncertain rules when the intents or the legacy profiles were not read' {
        foreach ($case in @{ leave = @('09-intune-intents', '09-intune-intent-settings') }, @{ leave = @('09-intune-config-profile-settings') }) {
            $leave = [string[]]$case.leave
            $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' $script:AsrRules @{ $script:Rule = 'off' })) -Leave $leave
            $r.status | Should -Be 'fail' -Because $r.reason
            (& $script:FactsOfLast)['asrRulesUncertain'] | Should -BeNullOrEmpty -Because "$($leave -join ', ') not read could configure a rule"
        }
    }

    It 'calls one profile that sets a rule through both its properties it, not they' {
        $other = 'blockrebootingmachineinsafemode'
        $r = & $script:Judge @(, (& $script:AsrPolicy 'asr-1' 'ASR baseline' @($script:Rest | Where-Object { $_ -ne $other }))) -Legacy @(, (& $script:Legacy 'ep-1' 'Exploit Guard' @{ defenderScriptObfuscatedMacroCode = 'enable'; defenderScriptObfuscatedMacroCodeType = 'auditMode' } 'unknown'))
        $r.status | Should -Be 'fail' -Because $r.reason
        [string]@($r.affected | Where-Object { $_.name -eq $script:Rule })[0].detail | Should -Match 'whom it reaches is not known'
    }

    It 'counts a Standard Protection rule that policies set to block and warn once, under Warn, and fails on it' {
        $rule = 'blockpersistencethroughwmieventsubscription'
        $r = & $script:Pair 'warn' $rule
        $r.status | Should -Be 'fail' -Because "warn alone fails on that rule ($($r.reason))"
        $facts = & $script:FactsOfLast
        $facts['asrStandardRulesWarn'] | Should -Be 1
        $facts['asrRulesWarn'] | Should -Be 1
        $facts['asrRulesUncertain'] | Should -Be 0
        $facts['asrRulesBlock'] | Should -Be 18
        $chart = InModuleScope TenantKeep.Posture -Parameters @{ Facts = $facts; Evidence = $script:LastEvidence } { param($Facts, $Evidence) Get-PostureChartData -Evidence $Evidence -DomainFacts @{ endpoint = $Facts } }
        $by = @{}; foreach ($seg in $chart.asr.segment) { $by[[string]$seg.label] = $seg.value }
        $by['Warn'] | Should -Be 1
        $by['Not certain'] | Should -Be 0
        $by['Not configured'] | Should -Be 0 -Because 'the rule is counted once, under Warn'
    }
}
