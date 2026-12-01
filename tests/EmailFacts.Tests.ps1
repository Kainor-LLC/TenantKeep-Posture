# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-email-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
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

    It 'expects Safe Documents only with E5 or Defender for Endpoint P2 in the profile' {
        $d = Join-Path $script:Root 'mdo'
        & $script:Write $d 'exo-02-accepted-domains' @()
        & $script:Write $d 'exo-05-mdo-safelinks' @(@{ Name = 'p'; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $true; EnableSafeLinksForOffice = $true })
        & $script:Write $d 'exo-05-mdo-safeattachments' @(@{ Name = 'p'; Enable = $true; Action = 'DynamicDelivery' })
        & $script:Write $d 'exo-05-mdo-global' @{ EnableATPForSPOTeamsODB = $true; EnableSafeDocs = $false }
        (& $script:Facts $d @{} @{ licenses = @('BusinessPremium', 'MDO1') }).facts.safeDocumentsExpected | Should -BeFalse
        (& $script:Facts $d @{} @{ licenses = @('E5') }).facts.safeDocumentsExpected | Should -BeTrue
        (& $script:Facts $d).facts.safeAttachmentsEnabled | Should -BeTrue
    }

    It 'names each Safe Links, Safe Attachments and Safe Documents setting EM-005 finds off' {
        $d = Join-Path $script:Root 'mdo-gaps'
        & $script:Write $d 'exo-02-accepted-domains' @()
        & $script:Write $d 'exo-05-mdo-safelinks' @(@{ Name = 'p'; EnableSafeLinksForEmail = $true; EnableSafeLinksForTeams = $false; EnableSafeLinksForOffice = $true })
        & $script:Write $d 'exo-05-mdo-safeattachments' @(@{ Name = 'p'; Enable = $true; Action = 'Block' })
        & $script:Write $d 'exo-05-mdo-global' @{ EnableATPForSPOTeamsODB = $false; EnableSafeDocs = $false }
        @((& $script:Facts $d).affected.mdoProtectionGaps.name) | Should -Be @('Safe Links for email, Teams and Office apps', 'Safe Attachments for SharePoint, OneDrive and Teams') -Because 'Safe Documents is not expected without E5 or Defender for Endpoint P2'
        @((& $script:Facts $d @{} @{ licenses = @('E5') }).affected.mdoProtectionGaps.name) | Should -Contain 'Safe Documents'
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
        $judge = { param([string] $Dir) InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }; $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $Dir -Domain email -PassThru).results) { $by[$x.id] = $x }; $by }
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
                param([string] $Name, [object[]] $Policies)
                $d = Join-Path $script:Root "fwd-$Name"
                & $script:Write $d 'exo-02-accepted-domains' @()
                & $script:Write $d 'exo-04-outbound-spam' $Policies
                InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
                $facts = & $script:Facts $d
                $result = @((Invoke-PostureChecks -Evidence $d -Domain email -PassThru).results | Where-Object { $_.id -eq 'EM-008' })[0]
                @{ facts = $facts; result = $result }
            }
        }

        It 'passes when every outbound spam policy says Off' {
            $r = & $script:ForwardCase 'off' @(@{ Name = 'Default'; AutoForwardingMode = 'Off' }, @{ Name = 'Sales'; AutoForwardingMode = 'Off' })
            $r.facts.facts.outboundPoliciesAllowingAutoForward | Should -Be 0
            $r.result.status | Should -Be 'pass'
            $r.result.title | Should -Be 'Automatic external forwarding set to Off'
        }

        It 'fails on On, naming the policy' {
            $r = & $script:ForwardCase 'on' @(@{ Name = 'Default'; AutoForwardingMode = 'Off' }, @{ Name = 'Allow forward for finance'; AutoForwardingMode = 'On' })
            $r.result.status | Should -Be 'fail'
            @($r.result.affected.name) | Should -Be @('Allow forward for finance')
            $r.result.affected[0].detail | Should -Match '^AutoForwardingMode On'
        }

        It 'fails on Automatic and says why Microsoft advises On or Off' {
            $r = & $script:ForwardCase 'automatic' @(@{ Name = 'Default'; AutoForwardingMode = 'Automatic' })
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
            (& $script:ForwardCase 'on-only' @(@{ Name = 'Default'; AutoForwardingMode = 'On' })).result.reason | Should -BeNullOrEmpty -Because 'On is plainly forwarding; nothing to explain'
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
            # One enabled partner connector, as the collector writes it: EM-021 then turns on the sealers.
            $script:ArcCase = {
                param([string] $Name, $Arc, $Org, [bool] $Partner = $true)
                $d = Join-Path $script:Root "arc-$Name"
                & $script:Write $d 'exo-02-accepted-domains' @()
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
            (& $script:ArcCase 'old-no-partner' $null @{ Name = 'contoso.example' } $false).result.status | Should -Be 'pass' -Because 'with no partner connector there is nothing to seal for'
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
            (& $script:Facts $d).facts.malwarePoliciesWithoutFileFilter | Should -Be 0 -Because 'the standard reading does not look at the list'
            $r = & $script:Facts $d @{ fileFilterTypes = 'cisa' }
            $r.facts.malwarePoliciesWithoutFileFilter | Should -Be 1
            $r.affected.malwarePoliciesWithoutFileFilter[0].detail | Should -Be 'common attachment filter on, without vbe'
            & $script:Write $d 'exo-04-eop-malware' @(@{ Name = 'Default'; EnableFileFilter = $true; ZapEnabled = $true; FileTypes = @('.EXE', 'cmd', 'vbe') })
            (& $script:Facts $d @{ fileFilterTypes = 'cisa' }).facts.malwarePoliciesWithoutFileFilter | Should -Be 0 -Because 'a type is matched without its dot and whatever its case'
        }

        It 'has no answer under fileFilterTypes cisa when a policy with the filter on does not carry its list' {
            $d = Join-Path $script:Root 'filetypes-missing'
            & $script:Write $d 'exo-04-eop-malware' @(@{ Name = 'Default'; EnableFileFilter = $true; ZapEnabled = $true })
            (& $script:Facts $d @{ fileFilterTypes = 'cisa' }).facts.malwarePoliciesWithoutFileFilter | Should -BeNullOrEmpty
            (& $script:Facts $d).facts.malwarePoliciesWithoutFileFilter | Should -Be 0 -Because 'the standard reading never needed the list'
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

        It 'has no answer without the subscriptions' {
            $d = Join-Path $script:Root 'em043-noskus'
            & $script:Write $d 'exo-01-orgconfig' @{ Name = 'x'; DelayedDelicensingEnabledState = 'Enabled: False' }
            (& $script:Facts $d).notEvaluated['EM-043'] | Should -Match '01-subscribed-skus'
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
            @{ DisplayName = 'old'; LaunchDateTime = '2026-01-01T00:00:00Z'; CompletionDateTime = '2026-01-10T00:00:00Z' }
            @{ DisplayName = 'recent'; LaunchDateTime = '2026-09-01T00:00:00Z'; CompletionDateTime = $null }
        )
        $f = (& $script:Facts $d).facts
        $f.attackSimulations | Should -Be 2
        $f.attackSimulationsInWindow | Should -Be 1
    }
}

Describe 'Email catalog' {
    It 'ships 44 email checks with coverage only on the delivery checks' {
        $cat = @(Get-PostureCheckCatalog -Domain email -Full)
        $cat.Count | Should -Be 44
        @($cat | Where-Object { $_.CoveredBy -contains 'email:*' } | ForEach-Object { $_.Id }) | Should -Be @('EM-001', 'EM-002', 'EM-003', 'EM-004', 'EM-005', 'EM-006', 'EM-007', 'EM-022', 'EM-023', 'EM-030', 'EM-032', 'EM-034', 'EM-035', 'EM-036', 'EM-037')
        @($cat | Where-Object { $_.License -contains 'MDO2' } | ForEach-Object { $_.Id }) | Should -Be @('EM-002', 'EM-004', 'EM-005', 'EM-020', 'EM-027', 'EM-030', 'EM-032', 'EM-036', 'EM-037', 'EM-038')
    }
}
