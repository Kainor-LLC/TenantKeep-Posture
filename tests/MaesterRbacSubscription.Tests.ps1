# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Two checks from Maester 3.0.0's candidates: an app scoped to some mailboxes by Exchange RBAC for Applications that
# also holds an overlapping permission for every mailbox in Entra ID (EM-050, MT.1252), and the tenant's Azure
# subscription policy letting subscriptions leave or enter the tenant (AZ-060, MT.1227). Each check is judged on made-up
# evidence one change at a time, and the two reads they rest on are collected from the made-up Exchange and Azure
# answers of tests/Fixtures/ExchangeFixture.ps1 and tests/Fixtures/AzureFixture.ps1.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-mtrs-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Write = { param([string] $Dir, [string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 20 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    # Files alone, judged in one domain, in a tenant that holds every licence. -Extra goes into the profile.
    $script:JudgeFiles = {
        param([string] $Domain, [hashtable] $Files, [hashtable] $Extra = @{})
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($k in $Files.Keys) { & $script:Write $dir $k $Files[$k] }
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed') -Extra $Extra
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $dir -Domain $Domain -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results) { $by[[string]$x.id] = $x }
        $by
    }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'Apps scoped by Exchange RBAC for Applications that hold an overlapping permission tenant-wide (EM-050, MT.1252)' {
    BeforeAll {
        # Two enterprise applications: Archiver (service principal sp-arch, app id app-arch) and Reports (sp-rep).
        $script:Sps = @(@{ Id = 'sp-arch'; AppId = 'app-arch'; DisplayName = 'Archiver' }, @{ Id = 'sp-rep'; AppId = 'app-rep'; DisplayName = 'Reports' })
        # One Exchange management role assignment to an application, as the collector writes it. -Scope names which of
        # the scope properties holds the scope's name; every scope property is in the row, as Exchange returns them. A
        # property given as $null in -Drop is left out of the row, as the collector leaves out what Exchange did not send.
        $script:Assignment = {
            param([string] $Role, [string] $App = 'sp-arch', [string] $Scope = 'CustomResourceScope', [string] $ScopeName = 'Archive mailboxes', $Enabled = $true, [string[]] $Drop = @())
            $row = [ordered]@{ Name = "$Role-$App"; Role = $Role; App = $App; RoleAssigneeName = $App; RoleAssigneeType = 'ServicePrincipal'; Enabled = $Enabled; CustomResourceScope = $null; RecipientAdministrativeUnitScope = $null; RecipientGroupScope = $null; RecipientOrganizationalUnitScope = $null }
            if ($Scope) { $row[$Scope] = $ScopeName }
            foreach ($d in $Drop) { $row.Remove($d) }
            $row
        }
        $script:Grant = { param([string] $Permission, [string] $Principal = 'sp-arch', [string] $Name = 'Archiver') [ordered]@{ PrincipalDisplayName = $Name; PrincipalId = $Principal; PrincipalType = 'ServicePrincipal'; Permission = $Permission; CreatedDateTime = '2026-01-01T00:00:00Z' } }
        $script:ExoGrant = { param([string] $Permission, [string] $Principal = 'sp-arch') [ordered]@{ Resource = 'Office 365 Exchange Online'; PrincipalDisplayName = 'Archiver'; PrincipalId = $Principal; PrincipalType = 'ServicePrincipal'; Permission = $Permission; CreatedDateTime = '2026-01-01T00:00:00Z' } }
        # One Exchange application access policy, as the collector writes it (Get-ApplicationAccessPolicy). A property
        # named in -Drop is left out of the row, as the collector leaves out what Exchange did not send.
        $script:Policy = {
            param([string] $AccessRight, [string] $AppId = 'app-arch', [string] $ScopeName = 'Archive staff', [string[]] $Drop = @())
            $row = [ordered]@{ AppId = $AppId; AccessRight = $AccessRight; ScopeName = $ScopeName; ScopeIdentity = $ScopeName }
            foreach ($d in $Drop) { $row.Remove($d) }
            $row
        }
        # The files EM-050 reads. -Without leaves files out; -ExoGrants are the grants on Office 365 Exchange Online;
        # -Policies the application access policies (none by default: the read was made and found none).
        $script:JudgeApps = {
            param([object[]] $Assignments, [object[]] $Grants = @(), [object[]] $ExoGrants = @(), [string[]] $Without = @(), [object[]] $Policies = @(), [object[]] $Sps = $script:Sps)
            # Another Exchange file, so that the email domain is judged when the one EM-050 reads is left out.
            $files = @{ 'exo-01-orgconfig' = @{ Name = 'contoso.example' }; 'exo-08-app-role-assignments' = @($Assignments); '10-graph-app-permissions' = @($Grants); '10-exchange-sharepoint-app-permissions' = @($ExoGrants); '10-service-principals' = @($Sps); 'exo-08-app-access-policies' = @($Policies) }
            foreach ($f in $Without) { $files.Remove($f) }
            (& $script:JudgeFiles 'email' $files)['EM-050']
        }
    }

    It 'fails an app scoped to <What>' -ForEach @(
        @{ What = 'a mailbox group that holds the same permission tenant-wide'; Role = 'Application Mail.Read'; Scope = 'RecipientGroupScope'; Grant = 'Mail.Read'; Exo = $null; Detail = 'Mail.Read' }
        @{ What = 'a management scope that holds the same permission tenant-wide'; Role = 'Application Mail.Read'; Scope = 'CustomResourceScope'; Grant = 'Mail.Read'; Exo = $null; Detail = 'Mail.Read' }
        @{ What = 'an administrative unit that holds the same permission tenant-wide'; Role = 'Application Mail.Read'; Scope = 'RecipientAdministrativeUnitScope'; Grant = 'Mail.Read'; Exo = $null; Detail = 'Mail.Read' }
        @{ What = 'some mailboxes for Mail.Read that holds Mail.ReadWrite tenant-wide, which includes it'; Role = 'Application Mail.Read'; Scope = 'CustomResourceScope'; Grant = 'Mail.ReadWrite'; Exo = $null; Detail = 'Mail.ReadWrite' }
        @{ What = 'some mailboxes for Mail.ReadBasic that holds Mail.ReadBasic.All tenant-wide'; Role = 'Application Mail.ReadBasic'; Scope = 'CustomResourceScope'; Grant = 'Mail.ReadBasic.All'; Exo = $null; Detail = 'Mail.ReadBasic.All' }
        @{ What = 'some mailboxes with Mail Full Access that holds Mail.Send tenant-wide'; Role = 'Application Mail Full Access'; Scope = 'CustomResourceScope'; Grant = 'Mail.Send'; Exo = $null; Detail = 'Mail.Send' }
        @{ What = 'some mailboxes with Exchange Full Access that holds Calendars.ReadWrite tenant-wide'; Role = 'Application Exchange Full Access'; Scope = 'CustomResourceScope'; Grant = 'Calendars.ReadWrite'; Exo = $null; Detail = 'Calendars.ReadWrite' }
        @{ What = 'some mailboxes for MailboxItem.Read that holds MailboxItem.Read.All tenant-wide'; Role = 'Application MailboxItem.Read'; Scope = 'CustomResourceScope'; Grant = 'MailboxItem.Read.All'; Exo = $null; Detail = 'MailboxItem.Read.All' }
        @{ What = 'some mailboxes for MailboxSettings.Read that holds MailboxSettings.ReadWrite tenant-wide'; Role = 'Application MailboxSettings.Read'; Scope = 'CustomResourceScope'; Grant = 'MailboxSettings.ReadWrite'; Exo = $null; Detail = 'MailboxSettings.ReadWrite' }
        @{ What = 'some mailboxes for Mail.ReadWrite that reads every mailbox with Mail.Read tenant-wide, which Maester passes'; Role = 'Application Mail.ReadWrite'; Scope = 'CustomResourceScope'; Grant = 'Mail.Read'; Exo = $null; Detail = 'Mail.Read' }
        @{ What = 'some mailboxes for Mail.Read that holds full_access_as_app on Exchange Online, which Maester does not read'; Role = 'Application Mail.Read'; Scope = 'CustomResourceScope'; Grant = $null; Exo = 'full_access_as_app'; Detail = 'full_access_as_app' }
        @{ What = 'some mailboxes for EWS that holds full_access_as_app on Exchange Online'; Role = 'Application EWS.AccessAsApp'; Scope = 'CustomResourceScope'; Grant = $null; Exo = 'full_access_as_app'; Detail = 'full_access_as_app' }
    ) {
        $grants = @($(if ($Grant) { & $script:Grant $Grant }))
        $exo = @($(if ($Exo) { & $script:ExoGrant $Exo }))
        $r = & $script:JudgeApps @((& $script:Assignment $Role 'sp-arch' $Scope)) $grants $exo
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected).Count | Should -Be 1
        $r.affected[0].name | Should -Match 'Archiver'
        $r.affected[0].name | Should -Match ([regex]::Escape($Role))
        $r.affected[0].detail | Should -Match ([regex]::Escape($Detail))
        $r.affected[0].detail | Should -Match 'Archive mailboxes'
    }

    It 'says the tenant-wide grant reaches every mailbox, and that no application access policy limits it, on <What>' -ForEach @(
        @{ What = 'Microsoft Graph'; Grant = 'Mail.Read'; Exo = $null; Detail = 'Mail.Read on Microsoft Graph' }
        @{ What = 'Office 365 Exchange Online'; Grant = $null; Exo = 'full_access_as_app'; Detail = 'full_access_as_app on Office 365 Exchange Online' }
    ) {
        # The application access policies were read (an empty list: none), so the detail can say the grant reaches every mailbox.
        $grants = @($(if ($Grant) { & $script:Grant $Grant }))
        $exo = @($(if ($Exo) { & $script:ExoGrant $Exo }))
        $r = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) $grants $exo
        $r.status | Should -Be 'fail' -Because $r.reason
        $said = [string]$r.affected[0].detail
        $said | Should -Match ([regex]::Escape("holds $Detail in Entra, for every mailbox; no application access policy limits it"))
        $said | Should -Not -Match 'not read'
    }

    Context 'Exchange application access policies, which limit only the grants in Entra' {
        It 'passes an app whose overlapping Graph grant an application access policy restricts to a group, for <Grant>' -ForEach @(
            @{ Grant = 'Mail.Read'; Role = 'Application Mail.Read' }
            @{ Grant = 'Mail.ReadWrite'; Role = 'Application Mail.Read' }
            @{ Grant = 'Calendars.ReadWrite'; Role = 'Application Calendars.Read' }
            @{ Grant = 'Contacts.Read'; Role = 'Application Contacts.Read' }
            @{ Grant = 'MailboxSettings.ReadWrite'; Role = 'Application MailboxSettings.Read' }
            @{ Grant = 'Mail.Send'; Role = 'Application Mail Full Access' }
        ) {
            # RestrictAccess: the app reaches only the members of the policy's group, so the Entra grant no longer reaches every mailbox.
            $r = & $script:JudgeApps @((& $script:Assignment $Role)) @((& $script:Grant $Grant)) -Policies @((& $script:Policy 'RestrictAccess'))
            $r.status | Should -Be 'pass' -Because $r.reason
        }

        It 'matches the policy to the app by its application id, whatever its case, and also when the assignment names the app by that id' {
            (& $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) @((& $script:Grant 'Mail.Read')) -Policies @((& $script:Policy 'restrictaccess' 'APP-ARCH'))).status | Should -Be 'pass'
            (& $script:JudgeApps @((& $script:Assignment 'Application Mail.Read' 'app-arch')) @((& $script:Grant 'Mail.Read')) -Policies @((& $script:Policy 'RestrictAccess'))).status | Should -Be 'pass'
        }

        It 'passes when the app has a policy that restricts it and one that denies it a group' {
            # Microsoft's order: a deny wins for its group, and any restrict leaves only the restricted group's members.
            $r = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) @((& $script:Grant 'Mail.Read')) -Policies @((& $script:Policy 'RestrictAccess'), (& $script:Policy 'DenyAccess' 'app-arch' 'Board'))
            $r.status | Should -Be 'pass' -Because $r.reason
        }

        It 'fails an app whose only policy denies it a group, since it still reaches every other mailbox, and says so' {
            $r = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) @((& $script:Grant 'Mail.Read')) -Policies @((& $script:Policy 'DenyAccess' 'app-arch' 'Board'))
            $r.status | Should -Be 'fail' -Because $r.reason
            $r.affected[0].detail | Should -Match 'only denies it the mailboxes in Board'
        }

        It 'fails an app when the restricting policy is for <What>' -ForEach @(
            @{ What = 'another app'; AppId = 'app-rep' }
            @{ What = 'every app (*), which is not counted (verify)'; AppId = '*' }
        ) {
            $r = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) @((& $script:Grant 'Mail.Read')) -Policies @((& $script:Policy 'RestrictAccess' $AppId))
            $r.status | Should -Be 'fail' -Because $r.reason
        }

        It 'says a policy for every app (*) was not counted, rather than that no policy limits the app' {
            # Microsoft's New-ApplicationAccessPolicy page allows * for all applications and Maester counts it; this check
            # keeps the stricter fail (verify), and the detail must not state that no policy limits the app.
            $r = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) @((& $script:Grant 'Mail.Read')) -Policies @((& $script:Policy 'RestrictAccess' '*'))
            $r.status | Should -Be 'fail' -Because $r.reason
            $r.affected[0].detail | Should -Match ([regex]::Escape('for every mailbox; no application access policy names it, and a policy for every app (*) is not counted'))
            $r.affected[0].detail | Should -Not -Match 'no application access policy limits it'
        }

        It 'says a deny policy for every app (*) was not counted as limiting, rather than that no policy limits the app' {
            # A DenyAccess policy for * keeps every app from its group's members and leaves every other mailbox reached:
            # the app still fails, and the detail must not state that no policy names it.
            $r = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) @((& $script:Grant 'Mail.Read')) -Policies @((& $script:Policy 'DenyAccess' '*' 'Board'))
            $r.status | Should -Be 'fail' -Because $r.reason
            $r.affected[0].detail | Should -Match ([regex]::Escape('for every mailbox; no application access policy names it, and a deny policy for every app (*) is not counted as limiting it'))
            $r.affected[0].detail | Should -Not -Match 'no application access policy limits it'
        }

        It 'names the app''s own deny and a restrict policy for every app (*) in one sentence' {
            $r = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) @((& $script:Grant 'Mail.Read')) -Policies @((& $script:Policy 'DenyAccess' 'app-arch' 'Board'), (& $script:Policy 'RestrictAccess' '*' 'Everyone'))
            $r.status | Should -Be 'fail' -Because $r.reason
            $r.affected[0].detail | Should -Match ([regex]::Escape('for every mailbox; its application access policy only denies it the mailboxes in Board, and a policy for every app (*) is not counted'))
        }

        It 'keeps a restricted app on the list for <Detail>, which an application access policy is not counted as limiting' -ForEach @(
            @{ Role = 'Application Mail.Read'; Grant = $null; Exo = 'full_access_as_app'; Detail = 'full_access_as_app' }
            @{ Role = 'Application MailboxItem.Read'; Grant = 'MailboxItem.Read.All'; Exo = $null; Detail = 'MailboxItem.Read.All' }
        ) {
            # Microsoft lists the Graph mail, calendar, contacts and mailbox settings permissions as those a policy limits.
            # Whether it limits full_access_as_app (EWS) its pages disagree, so the stricter reading is kept (verify).
            $grants = [System.Collections.Generic.List[object]]::new(); $grants.Add((& $script:Grant 'Mail.Read'))
            if ($Grant) { $grants.Add((& $script:Grant $Grant)) }
            $exo = @($(if ($Exo) { & $script:ExoGrant $Exo }))
            $r = & $script:JudgeApps @((& $script:Assignment $Role)) $grants.ToArray() $exo -Policies @((& $script:Policy 'RestrictAccess'))
            $r.status | Should -Be 'fail' -Because $r.reason
            $r.affected[0].detail | Should -Match ([regex]::Escape($Detail))
            $r.affected[0].detail | Should -Not -Match 'Mail\.Read on' -Because 'the policy limits the Mail.Read grant'
            $r.affected[0].detail | Should -Match 'an application access policy is not counted as limiting'
        }

        It 'has no answer without the policies where a policy could limit every grant found' {
            $none = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) @((& $script:Grant 'Mail.Read')) -Without 'exo-08-app-access-policies'
            $none.status | Should -Be 'notEvaluated' -Because $none.reason
            $none.reason | Should -Match 'exo-08-app-access-policies'
            $none.reason | Should -Match 'Archiver'
        }

        It 'keeps a fail without the policies where a grant found is one no policy is counted as limiting, and says what it could not judge' {
            $r = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read'), (& $script:Assignment 'Application Mail.Read' 'sp-rep')) @((& $script:Grant 'Mail.Read' 'sp-rep' 'Reports')) @((& $script:ExoGrant 'full_access_as_app')) -Without 'exo-08-app-access-policies'
            $r.status | Should -Be 'fail' -Because $r.reason
            @($r.affected).Count | Should -Be 1
            $r.affected[0].name | Should -Match 'Archiver'
            "$($r.judgedOnPart)" | Should -Match 'exo-08-app-access-policies'
            "$($r.judgedOnPart)" | Should -Match 'Reports'
        }

        It 'has no answer when <What>' -ForEach @(
            @{ What = 'a policy for the app does not say whether it restricts or denies'; Policies = { , @(& $script:Policy 'RestrictAccess' -Drop 'AccessRight') }; Sps = $null; Match = 'restricts or denies' }
            @{ What = 'a policy does not say which app it is for'; Policies = { , @(& $script:Policy 'RestrictAccess' -Drop 'AppId') }; Sps = $null; Match = 'which app' }
            @{ What = 'the app''s service principal does not say its application id, and a policy restricts some app'; Policies = { , @(& $script:Policy 'RestrictAccess' 'app-rep') }; Sps = @(@{ Id = 'sp-arch'; DisplayName = 'Archiver' }, @{ Id = 'sp-rep'; AppId = 'app-rep'; DisplayName = 'Reports' }); Match = 'application id' }
        ) {
            $sps = $(if ($Sps) { $Sps } else { $script:Sps })
            $r = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) @((& $script:Grant 'Mail.Read')) -Policies (& $Policies) -Sps $sps
            $r.status | Should -Be 'notEvaluated' -Because $r.reason
            $r.reason | Should -Match $Match
        }

        It 'judges an app whose service principal does not say its application id where no policy restricts any app' {
            $sps = @(@{ Id = 'sp-arch'; DisplayName = 'Archiver' })
            $r = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) @((& $script:Grant 'Mail.Read')) -Policies @((& $script:Policy 'DenyAccess' 'app-rep')) -Sps $sps
            $r.status | Should -Be 'fail' -Because $r.reason
        }
    }

    It 'counts only full_access_as_app among the permissions on Office 365 Exchange Online, for <Role> beside <Exo>' -ForEach @(
        @{ Role = 'Application Mail.Read'; Exo = 'Mail.Read' }
        @{ Role = 'Application Mail.Read'; Exo = 'Mail.ReadWrite' }
        @{ Role = 'Application Calendars.Read'; Exo = 'Calendars.ReadWrite' }
    ) {
        # Whether Exchange Online still honours its own Mail.Read and the like for mailbox data is not seen (verify):
        # until it is, a same-name permission on that API is no evidence that the scope is undone.
        $r = & $script:JudgeApps @((& $script:Assignment $Role)) @((& $script:Grant 'User.Read.All')) @((& $script:ExoGrant $Exo))
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It 'finds the app when the assignment names it by its application id' {
        $r = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read' 'app-arch')) @((& $script:Grant 'Mail.Read'))
        $r.status | Should -Be 'fail' -Because $r.reason
        $r.affected[0].name | Should -Match 'Archiver'
    }

    It 'reads role and permission names whatever their case' {
        (& $script:JudgeApps @((& $script:Assignment 'application mail.read')) @((& $script:Grant 'mail.readwrite'))).status | Should -Be 'fail'
    }

    It 'passes <What>' -ForEach @(
        @{ What = 'a scoped app whose tenant-wide grants are of another kind'; Assignments = { , @(& $script:Assignment 'Application Mail.Read') }; Grants = { , @(& $script:Grant 'User.Read.All') }; Exo = { , @(& $script:ExoGrant 'IMAP.AccessAsApp') } }
        @{ What = 'a scoped app beside another app that holds the permission tenant-wide'; Assignments = { , @(& $script:Assignment 'Application Mail.Read') }; Grants = { , @(& $script:Grant 'Mail.Read' 'sp-rep' 'Reports') }; Exo = { , @() } }
        @{ What = 'a scoped Calendars.Read beside a tenant-wide Mail.Read'; Assignments = { , @(& $script:Assignment 'Application Calendars.Read') }; Grants = { , @(& $script:Grant 'Mail.Read') }; Exo = { , @() } }
        @{ What = 'a scoped Mail.Send beside a tenant-wide Mail.Read'; Assignments = { , @(& $script:Assignment 'Application Mail.Send') }; Grants = { , @(& $script:Grant 'Mail.Read') }; Exo = { , @() } }
        @{ What = 'a scoped app beside an unscoped one that holds the permission tenant-wide too'; Assignments = { @((& $script:Assignment 'Application Mail.Read'), (& $script:Assignment 'Application Mail.Read' 'sp-rep' '')) }; Grants = { , @(& $script:Grant 'Mail.Read' 'sp-rep' 'Reports') }; Exo = { , @() } }
    ) {
        $r = & $script:JudgeApps (& $Assignments) (& $Grants) (& $Exo)
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It 'is not applicable with <What>' -ForEach @(
        @{ What = 'no Exchange role assigned to an app'; Assignments = { , @() } }
        @{ What = 'only roles that are not RBAC for Applications'; Assignments = { , @(& $script:Assignment 'Mail Recipients') } }
        @{ What = 'only an assignment with no scope, which covers every mailbox in Exchange already'; Assignments = { , @(& $script:Assignment 'Application Mail.Read' 'sp-arch' '') } }
        @{ What = 'only a disabled assignment'; Assignments = { , @(& $script:Assignment 'Application Mail.Read' 'sp-arch' 'CustomResourceScope' 'Archive mailboxes' $false) } }
    ) {
        $r = & $script:JudgeApps (& $Assignments) @((& $script:Grant 'Mail.Read'))
        $r.status | Should -Be 'notApplicable' -Because $r.reason
    }

    It 'has no answer when <What>' -ForEach @(
        @{ What = 'an assignment does not say its role'; Assignments = { , @(& $script:Assignment 'Application Mail.Read' -Drop 'Role') }; Grants = { , @() }; Match = 'role' }
        @{ What = 'an assignment does not say which app holds it'; Assignments = { , @(& $script:Assignment 'Application Mail.Read' -Drop 'App') }; Grants = { , @() }; Match = 'app' }
        @{ What = 'an assignment does not say whether it is on'; Assignments = { , @(& $script:Assignment 'Application Mail.Read' -Drop 'Enabled') }; Grants = { , @() }; Match = 'on' }
        @{ What = 'an assignment does not say its scope'; Assignments = { , @(& $script:Assignment 'Application Mail.Read' -Drop 'CustomResourceScope', 'RecipientAdministrativeUnitScope', 'RecipientGroupScope', 'RecipientOrganizationalUnitScope') }; Grants = { , @() }; Match = 'scope' }
        @{ What = 'the app of an assignment is not among the service principals'; Assignments = { , @(& $script:Assignment 'Application Mail.Read' 'Some Exchange name') }; Grants = { , @(& $script:Grant 'Mail.Read') }; Match = 'Some Exchange name' }
        @{ What = 'a tenant-wide grant does not say what it grants'; Assignments = { , @(& $script:Assignment 'Application Mail.Read') }; Grants = { , @([ordered]@{ PrincipalDisplayName = 'Archiver'; PrincipalId = 'sp-arch'; PrincipalType = 'ServicePrincipal' }) }; Match = 'grant' }
    ) {
        $r = & $script:JudgeApps (& $Assignments) (& $Grants)
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match $Match
    }

    It 'keeps a fail where another assignment cannot be judged, and says so' {
        $r = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read'), (& $script:Assignment 'Application Calendars.Read' 'sp-rep' -Drop 'Enabled')) @((& $script:Grant 'Mail.Read'))
        $r.status | Should -Be 'fail' -Because $r.reason
        "$($r.judgedOnPart)" | Should -Match 'Judged on'
    }

    It 'has no answer without the Exchange Online grants unless a Graph grant already fails it' {
        $none = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) @((& $script:Grant 'User.Read.All')) -Without '10-exchange-sharepoint-app-permissions'
        $none.status | Should -Be 'notEvaluated' -Because $none.reason
        $none.reason | Should -Match '10-exchange-sharepoint-app-permissions'
        $hit = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) @((& $script:Grant 'Mail.Read')) -Without '10-exchange-sharepoint-app-permissions'
        $hit.status | Should -Be 'fail' -Because $hit.reason
    }

    It 'has no answer without <File>' -ForEach @(@{ File = 'exo-08-app-role-assignments' }, @{ File = '10-graph-app-permissions' }, @{ File = '10-service-principals' }) {
        $r = & $script:JudgeApps @((& $script:Assignment 'Application Mail.Read')) @((& $script:Grant 'Mail.Read')) -Without @($File)
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match ([regex]::Escape($File))
    }
}

Describe 'Subscriptions blocked from leaving and entering the tenant (AZ-060, MT.1227)' {
    BeforeAll {
        $script:JudgePolicy = {
            param($Policy, [switch] $NoFile)
            $files = @{ 'az-01-subscriptions' = @(@{ SubscriptionId = 's1'; Name = 'One'; State = 'Enabled'; DetailRead = $true }) }
            if (-not $NoFile) { $files['az-01-subscription-policy'] = $Policy }
            (& $script:JudgeFiles 'azure' $files)['AZ-060']
        }
    }

    It 'passes a saved policy that blocks both directions' {
        $r = & $script:JudgePolicy @{ PolicySaved = $true; BlockSubscriptionsLeavingTenant = $true; BlockSubscriptionsIntoTenant = $true }
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It 'passes a tenant that never saved a policy, on Microsoft''s default since 1 May 2026, and says so' {
        $r = & $script:JudgePolicy @{ PolicySaved = $false }
        $r.status | Should -Be 'pass' -Because $r.reason
        $r.reason | Should -Match 'never saved'
        $r.reason | Should -Match '1 May 2026'
    }

    It 'fails a policy that lets subscriptions <What>' -ForEach @(
        @{ What = 'leave the tenant'; Leaving = $false; Into = $true; Names = @('Subscriptions leaving the tenant') }
        @{ What = 'enter the tenant'; Leaving = $true; Into = $false; Names = @('Subscriptions entering the tenant') }
        @{ What = 'leave and enter the tenant'; Leaving = $false; Into = $false; Names = @('Subscriptions leaving the tenant', 'Subscriptions entering the tenant') }
    ) {
        $r = & $script:JudgePolicy @{ PolicySaved = $true; BlockSubscriptionsLeavingTenant = $Leaving; BlockSubscriptionsIntoTenant = $Into }
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected | ForEach-Object { $_.name }) | Should -Be $Names
        foreach ($a in $r.affected) { $a.detail | Should -Match 'Allow all users' }
    }

    It 'keeps the fail of one direction when the other is not said' {
        $r = & $script:JudgePolicy @{ PolicySaved = $true; BlockSubscriptionsLeavingTenant = $false }
        $r.status | Should -Be 'fail' -Because $r.reason
    }

    It 'has no answer when <What>' -ForEach @(
        @{ What = 'a saved policy does not say whether subscriptions may leave'; Policy = @{ PolicySaved = $true; BlockSubscriptionsIntoTenant = $true } }
        @{ What = 'a saved policy does not say whether subscriptions may enter'; Policy = @{ PolicySaved = $true; BlockSubscriptionsLeavingTenant = $true } }
        @{ What = 'a saved policy says neither with a value'; Policy = @{ PolicySaved = $true; BlockSubscriptionsLeavingTenant = $null; BlockSubscriptionsIntoTenant = $null } }
        @{ What = 'the file does not say whether a policy was saved'; Policy = @{ BlockSubscriptionsLeavingTenant = $true; BlockSubscriptionsIntoTenant = $true } }
    ) {
        $r = & $script:JudgePolicy $Policy
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        $r.reason | Should -Match 'az-01-subscription-policy'
    }

    It 'has no answer without the file' {
        $r = & $script:JudgePolicy $null -NoFile
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'az-01-subscription-policy'
    }
}

Describe 'The reads the two checks rest on' {
    Context 'Exchange RBAC for Applications' {
        BeforeAll {
            . (Join-Path $PSScriptRoot 'Fixtures' 'ExchangeFixture.ps1')
            $env:TKP_EXO_FIXTURE = (Join-Path $PSScriptRoot 'Fixtures' 'ExchangeFixture.ps1')
            Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All') } }
            Mock -ModuleName TenantKeep.Posture Start-Transcript { }
            Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
            Mock -ModuleName TenantKeep.Posture Test-PostureExoSession { $true }
            Mock -ModuleName TenantKeep.Posture Resolve-PostureDnsRecord { @() }
            # Every cmdlet answers from the fixture. TKP_TEST_APPRBAC=refused: the read of the applications' assignments is refused;
            # policies-refused: the read of the application access policies is. policies-none-type and policies-none-message:
            # it fails as Maester 3.0.0 expects in an organisation with no policy, by the remote error's type name or by
            # Exchange's message that the object couldn't be found.
            Mock -ModuleName TenantKeep.Posture Invoke-PostureExoCommand {
                . $env:TKP_EXO_FIXTURE
                $p = $(if ($PesterBoundParameters.ContainsKey('Parameters')) { $PesterBoundParameters['Parameters'] } else { @{} })
                if ($Name -eq 'Get-ManagementRoleAssignment' -and $p['RoleAssigneeType'] -eq 'ServicePrincipal' -and $env:TKP_TEST_APPRBAC -eq 'refused') { throw 'Access denied: the role assignments of applications' }
                if ($Name -eq 'Get-ApplicationAccessPolicy' -and $env:TKP_TEST_APPRBAC -eq 'policies-refused') { throw 'Access denied: the application access policies' }
                if ($Name -eq 'Get-ApplicationAccessPolicy' -and $env:TKP_TEST_APPRBAC -eq 'policies-none-type') {
                    $e = [System.Exception]::new('Localised text that names no object')
                    $e.Data['RemoteException'] = [pscustomobject]@{ TypeName = 'Microsoft.Exchange.Configuration.Tasks.ManagementObjectNotFoundException' }
                    throw $e
                }
                if ($Name -eq 'Get-ApplicationAccessPolicy' -and $env:TKP_TEST_APPRBAC -eq 'policies-other-type') {
                    $e = [System.Exception]::new("The operation couldn't be performed because object 'Archive staff' couldn't be found on 'EXCH01.contoso.example'.")
                    $e.Data['RemoteException'] = [pscustomobject]@{ TypeName = 'Microsoft.Exchange.Configuration.Tasks.ManagementObjectNotReadableException' }
                    throw $e
                }
                if ($Name -eq 'Get-ApplicationAccessPolicy' -and $env:TKP_TEST_APPRBAC -eq 'policies-no-object') { throw "The tenant's directory couldn't be found." }
                if ($Name -eq 'Get-ApplicationAccessPolicy' -and $env:TKP_TEST_APPRBAC -eq 'policies-none-message') { throw "The operation couldn't be performed because object 'contoso.onmicrosoft.com\\*' couldn't be found on 'EXCH01.contoso.example'." }
                $items = @(Get-ExchangeFixtureObject -Name $Name -Parameters $p)
                if ($PesterBoundParameters.ContainsKey('OnItem')) { foreach ($i in $items) { & $PesterBoundParameters['OnItem'] $i }; return }
                $items
            }
            $script:CollectExo = {
                param([string] $Name)
                $f = Join-Path $script:Root $Name
                Invoke-PostureCollection -Collector Exchange -SkipCaSnapshot -SkipMailboxEnumeration -OutputFolder $f -PassThru -WarningAction SilentlyContinue
            }
            $script:ExoRun = & $script:CollectExo 'exo'
        }

        AfterAll { Remove-Item Env:TKP_EXO_FIXTURE, Env:TKP_TEST_APPRBAC -ErrorAction SilentlyContinue }

        It 'reads the management role assignments of applications and writes each with its scope, leaving out what Exchange did not send' {
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -ParameterFilter { $Name -eq 'Get-ManagementRoleAssignment' -and $null -ne $Parameters -and $Parameters['RoleAssigneeType'] -eq 'ServicePrincipal' } -Scope Context
            $rows = @(Get-Content -Raw -LiteralPath (Join-Path $script:ExoRun.Folder 'exo-08-app-role-assignments.json') | ConvertFrom-Json -AsHashtable)
            @($rows | ForEach-Object { "$($_['Role'])|$($_['App'])|$($_['Enabled'])|$($_['CustomResourceScope'])" }) | Should -Be @('Application Mail.Read|sp-fixture-1|True|Finance mailboxes', 'Application Calendars.Read|sp-fixture-2|False|')
            $rows[0]['RoleAssigneeType'] | Should -Be 'ServicePrincipal'
            $rows[1].Contains('CustomResourceScope') | Should -BeTrue -Because 'a scope Exchange returns empty is written as null, which is no scope'
            $rows[1].Contains('RecipientGroupScope') | Should -BeFalse -Because 'a property Exchange did not send is left out, so it reads as unknown'
            Join-Path $script:ExoRun.Folder 'exo-08-app-role-assignments.csv' | Should -Exist
            @($script:ExoRun.Errors | Where-Object { $_ -like 'Exchange application role assignments*' }) | Should -BeNullOrEmpty
        }

        It 'writes no file when the read is refused, and the check has no answer' {
            $env:TKP_TEST_APPRBAC = 'refused'
            try { $r = & $script:CollectExo 'exo-refused' }
            finally { Remove-Item Env:TKP_TEST_APPRBAC -ErrorAction SilentlyContinue }
            @($r.Errors | Where-Object { $_ -like 'Exchange application role assignments ::*Access denied*' }).Count | Should -Be 1
            Join-Path $r.Folder 'exo-08-app-role-assignments.json' | Should -Not -Exist
            $run = Invoke-PostureChecks -Evidence $r.Folder -Domain email -OutputPath (Join-Path $r.Folder 'out') -PassThru
            $em = @($run.results | Where-Object { $_.id -eq 'EM-050' })[0]
            $em.status | Should -Be 'notEvaluated'
            $em.reason | Should -Match 'exo-08-app-role-assignments'
        }
        It 'reads the application access policies and writes each with its app, access right and group, leaving out what Exchange did not send' {
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureExoCommand -ParameterFilter { $Name -eq 'Get-ApplicationAccessPolicy' } -Scope Context
            $rows = @(Get-Content -Raw -LiteralPath (Join-Path $script:ExoRun.Folder 'exo-08-app-access-policies.json') | ConvertFrom-Json -AsHashtable)
            @($rows | ForEach-Object { "$($_['AppId'])|$($_['AccessRight'])|$($_['ScopeName'])" }) | Should -Be @('app-fixture-1|RestrictAccess|Finance staff', 'app-fixture-2|DenyAccess|Board')
            $rows[0]['ScopeIdentity'] | Should -Be 'Finance staff'
            $rows[1].Contains('ScopeIdentity') | Should -BeFalse -Because 'a property Exchange did not send is left out, so it reads as unknown'
            @($rows | Where-Object { $_.Contains('Description') }) | Should -BeNullOrEmpty -Because 'a policy''s description is free text the check does not need'
            @($script:ExoRun.Errors | Where-Object { $_ -like 'Application access policies*' }) | Should -BeNullOrEmpty
        }

        It 'writes no policy file when that read is refused, and keeps the other reads' {
            $env:TKP_TEST_APPRBAC = 'policies-refused'
            try { $r = & $script:CollectExo 'exo-policies-refused' }
            finally { Remove-Item Env:TKP_TEST_APPRBAC -ErrorAction SilentlyContinue }
            @($r.Errors | Where-Object { $_ -like 'Application access policies ::*Access denied*' }).Count | Should -Be 1
            Join-Path $r.Folder 'exo-08-app-access-policies.json' | Should -Not -Exist
            Join-Path $r.Folder 'exo-08-app-role-assignments.json' | Should -Exist
        }

        It 'fails the step and writes no policy file on <What>' -ForEach @(
            @{ What = 'a remote error of another type whose message says couldn''t be found'; Mode = 'policies-other-type' }
            @{ What = 'an untyped couldn''t be found that names no object'; Mode = 'policies-no-object' }
        ) {
            # A wrong empty list would be a whole file, and every app would read as limited by no policy.
            $env:TKP_TEST_APPRBAC = $Mode
            try { $r = & $script:CollectExo "exo-$Mode" }
            finally { Remove-Item Env:TKP_TEST_APPRBAC -ErrorAction SilentlyContinue }
            @($r.Errors | Where-Object { $_ -like "Application access policies ::*couldn't be found*" }).Count | Should -Be 1
            Join-Path $r.Folder 'exo-08-app-access-policies.json' | Should -Not -Exist
        }

        It 'writes an empty policy list when Exchange answers that no policy exists, by <What>' -ForEach @(
            @{ What = 'the type name of the remote error'; Mode = 'policies-none-type' }
            @{ What = 'the message that the object couldn''t be found'; Mode = 'policies-none-message' }
        ) {
            $env:TKP_TEST_APPRBAC = $Mode
            try { $r = & $script:CollectExo "exo-$Mode" }
            finally { Remove-Item Env:TKP_TEST_APPRBAC -ErrorAction SilentlyContinue }
            @($r.Errors | Where-Object { $_ -like 'Application access policies*' }) | Should -BeNullOrEmpty
            $file = Join-Path $r.Folder 'exo-08-app-access-policies.json'
            $file | Should -Exist
            @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable).Count | Should -Be 0
        }
    }

    Context 'Azure subscription policy' {
        BeforeAll {
            $env:TKP_AZ_FIXTURE = (Join-Path $PSScriptRoot 'Fixtures' 'AzureFixture.ps1')
            Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All') } }
            Mock -ModuleName TenantKeep.Posture Start-Transcript { }
            Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
            Mock -ModuleName TenantKeep.Posture Test-PostureAzureSession { $true }
            Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery { . $env:TKP_AZ_FIXTURE; @(Get-AzureFixtureQuery -Query $Query) }
            Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureRequest { & (Get-Module TenantKeep.Posture) { param($p) Add-PostureAzureApiVersion -Target $p } $Path; . $env:TKP_AZ_FIXTURE; @(Get-AzureFixtureRequest -Path $Path) }
            Mock -ModuleName TenantKeep.Posture Invoke-PostureCostQuery { @() }
            Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest -ParameterFilter { $Uri -like 'solutions/backupRestore*' } { @() }
            $script:CollectAz = {
                param([string] $Name, [string] $Mode = '')
                $env:TKP_AZ_SUBPOLICY = $Mode
                try { Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder (Join-Path $script:Root $Name) -PassThru -WarningAction SilentlyContinue }
                finally { Remove-Item Env:TKP_AZ_SUBPOLICY -ErrorAction SilentlyContinue }
            }
            $script:PolicyOf = { param($Run) $p = Join-Path $Run.Folder 'az-01-subscription-policy.json'; if (Test-Path -LiteralPath $p) { Get-Content -Raw -LiteralPath $p | ConvertFrom-Json -AsHashtable } else { $null } }
            $script:AzErrors = { param($Run) @($Run.Errors | Where-Object { $_ -like 'Azure subscription policy*' }) }
        }

        AfterAll { Remove-Item Env:TKP_AZ_FIXTURE, Env:TKP_AZ_SUBPOLICY -ErrorAction SilentlyContinue }

        It 'reads the tenant''s subscription policy on a pinned version and writes both settings' {
            $run = & $script:CollectAz 'az-saved'
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-PostureAzureRequest -ParameterFilter { $Path -eq '/providers/Microsoft.Subscription/policies/default?api-version=2021-10-01' } -Scope It
            $policy = & $script:PolicyOf $run
            $policy['PolicySaved'] | Should -BeTrue
            $policy['BlockSubscriptionsLeavingTenant'] | Should -BeFalse
            $policy['BlockSubscriptionsIntoTenant'] | Should -BeTrue
            & $script:AzErrors $run | Should -BeNullOrEmpty
            @((Get-Content -Raw -LiteralPath (Join-Path $run.Folder 'collection.json') | ConvertFrom-Json -AsHashtable)['azureApiVersions']) | Should -Contain 'Microsoft.Subscription 2021-10-01'
            $r = @((Invoke-PostureChecks -Evidence $run.Folder -Domain azure -OutputPath (Join-Path $run.Folder 'out') -PassThru).results | Where-Object { $_.id -eq 'AZ-060' })[0]
            $r.status | Should -Be 'fail' -Because $r.reason
        }

        It 'records a policy Azure says was never saved, with no setting in it' {
            $run = & $script:CollectAz 'az-unset' 'unset'
            $policy = & $script:PolicyOf $run
            $policy['PolicySaved'] | Should -BeFalse
            $policy.ContainsKey('BlockSubscriptionsLeavingTenant') | Should -BeFalse
            & $script:AzErrors $run | Should -BeNullOrEmpty
        }

        It 'leaves out a setting Azure did not send' {
            $policy = & $script:PolicyOf (& $script:CollectAz 'az-partial' 'partial')
            $policy['PolicySaved'] | Should -BeTrue
            $policy.ContainsKey('BlockSubscriptionsIntoTenant') | Should -BeFalse
            $policy['BlockSubscriptionsLeavingTenant'] | Should -BeTrue
        }

        It 'writes no file and logs the step when Azure answers <What>, and the check has no answer' -ForEach @(@{ What = 'a refusal'; Mode = 'refuse' }, @{ What = 'a 404 that does not say the policy was never saved'; Mode = 'notfound' }) {
            $run = & $script:CollectAz "az-$Mode" $Mode
            & $script:PolicyOf $run | Should -BeNullOrEmpty
            @(& $script:AzErrors $run).Count | Should -Be 1
            $r = @((Invoke-PostureChecks -Evidence $run.Folder -Domain azure -OutputPath (Join-Path $run.Folder 'out') -PassThru).results | Where-Object { $_.id -eq 'AZ-060' })[0]
            $r.status | Should -Be 'notEvaluated'
            $r.reason | Should -Match 'az-01-subscription-policy'
        }
    }
}
