# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# EM-051, filed under Maester's MT.1058: every app granted a Microsoft Graph mail, mailbox settings, calendar or contacts
# application permission in Entra has an Exchange application access policy that restricts it. As Maester 3.0.0 reads
# it (Test-MtSpExchangeAppAccessPolicy): a RestrictAccess policy for the app's own application id, nothing else. A
# DenyAccess policy, a policy for every app (*) and an Exchange RBAC for Applications assignment do not take the app
# off the list; the last is decided by Connor (2026-12-08), and the detail says it is the weaker finding. Judged on
# made-up evidence one change at a time.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    . (Join-Path $PSScriptRoot 'Fixtures' 'LicensedProfile.ps1')
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-mtaap-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Write = { param([string] $Dir, [string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 20 | Set-Content -LiteralPath (Join-Path $Dir "$Name.json") }
    # Two enterprise applications: Archiver (service principal sp-arch, app id app-arch) and Reports (sp-rep, app-rep).
    $script:Sps = @(@{ Id = 'sp-arch'; AppId = 'app-arch'; DisplayName = 'Archiver' }, @{ Id = 'sp-rep'; AppId = 'app-rep'; DisplayName = 'Reports' })
    $script:Grant = { param([string] $Permission, [string] $Principal = 'sp-arch', [string] $Name = 'Archiver') [ordered]@{ PrincipalDisplayName = $Name; PrincipalId = $Principal; PrincipalType = 'ServicePrincipal'; Permission = $Permission; CreatedDateTime = '2026-01-01T00:00:00Z' } }
    $script:Policy = {
        param([string] $AccessRight, [string] $AppId = 'app-arch', [string] $ScopeName = 'Archive staff', [string[]] $Drop = @())
        $row = [ordered]@{ AppId = $AppId; AccessRight = $AccessRight; ScopeName = $ScopeName; ScopeIdentity = $ScopeName }
        foreach ($d in $Drop) { $row.Remove($d) }
        $row
    }
    $script:Assignment = { param([string] $Role, [string] $App = 'sp-arch', [string] $ScopeName = 'Archive mailboxes') [ordered]@{ Name = "$Role-$App"; Role = $Role; App = $App; RoleAssigneeName = $App; RoleAssigneeType = 'ServicePrincipal'; Enabled = $true; CustomResourceScope = $ScopeName; RecipientAdministrativeUnitScope = $null; RecipientGroupScope = $null; RecipientOrganizationalUnitScope = $null } }
    # The files EM-051 reads, judged in the email domain in a tenant that holds every licence. -Without leaves files out.
    $script:Judge = {
        param([object[]] $Grants = @(), [object[]] $Policies = @(), [object[]] $Assignments = @(), [string[]] $Without = @(), [object[]] $Sps = $script:Sps, [string[]] $Partial = @())
        $files = @{ 'exo-01-orgconfig' = @{ Name = 'contoso.example' }; '10-graph-app-permissions' = @($Grants); 'exo-08-app-access-policies' = @($Policies); '10-service-principals' = @($Sps); 'exo-08-app-role-assignments' = @($Assignments) }
        foreach ($f in $Without) { $files.Remove($f) }
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($k in $files.Keys) { & $script:Write $dir $k $files[$k] }
        # -Partial: the journal says the step that wrote each of these files wrote it and then failed.
        if ($Partial.Count -gt 0) {
            $logs = InModuleScope TenantKeep.Posture -Parameters @{ D = $dir } { param($D) (Get-PostureRunLayout -Folder $D).logs }
            New-Item -ItemType Directory -Path $logs -Force | Out-Null
            $lines = @(foreach ($f in $Partial) {
                    @{ kind = 'step'; state = 'started'; collector = 'Made-up'; step = "Read $f" }
                    @{ kind = 'file'; name = $f; rows = 1; bytes = 100; collector = 'Made-up'; step = "Read $f" }
                    @{ kind = 'step'; state = 'failed'; collector = 'Made-up'; step = "Read $f"; cause = 'permission'; message = '1 of 3 pages could not be read: 403 Forbidden.' }
                }) | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress }
            Set-Content -LiteralPath (Join-Path $logs 'journal.jsonl') -Value $lines
        }
        InModuleScope TenantKeep.Posture {
            Clear-PostureEvidenceCache -Confirm:$false
            foreach ($c in 'PosturePartialCache', 'PostureStaleCache') { $held = Get-Variable -Scope Script -Name $c -ValueOnly -ErrorAction SilentlyContinue; if ($held) { $held.Clear() } }
        }
        $pf = Write-TestLicensedProfile -Folder (Join-Path $dir 'licensed')
        @((Invoke-PostureChecks -Evidence $dir -Domain 'email' -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results | Where-Object { $_.id -eq 'EM-051' })[0]
    }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'Apps with a mail permission in Entra restricted by an Exchange application access policy (EM-051, MT.1058)' {
    It 'fails an app granted <Permission> with no application access policy, and names the permission' -ForEach @(
        @{ Permission = 'Mail.Read' }; @{ Permission = 'Mail.ReadBasic' }; @{ Permission = 'Mail.ReadBasic.All' }; @{ Permission = 'Mail.ReadWrite' }; @{ Permission = 'Mail.Send' }
        @{ Permission = 'MailboxSettings.Read' }; @{ Permission = 'MailboxSettings.ReadWrite' }; @{ Permission = 'Calendars.Read' }; @{ Permission = 'Calendars.ReadWrite' }
        @{ Permission = 'Contacts.Read' }; @{ Permission = 'Contacts.ReadWrite' }
    ) {
        $r = & $script:Judge -Grants @((& $script:Grant $Permission))
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected).Count | Should -Be 1
        $r.affected[0].name | Should -Be 'Archiver'
        $r.affected[0].detail | Should -Match ([regex]::Escape("holds $Permission on Microsoft Graph in Entra, for every mailbox; no application access policy limits it"))
    }

    It 'passes an app whose application access policy restricts it to a group, matched by application id whatever its case' {
        (& $script:Judge -Grants @((& $script:Grant 'Mail.Read'), (& $script:Grant 'Calendars.ReadWrite')) -Policies @((& $script:Policy 'RestrictAccess'))).status | Should -Be 'pass'
        (& $script:Judge -Grants @((& $script:Grant 'Mail.Read')) -Policies @((& $script:Policy 'restrictaccess' 'APP-ARCH'))).status | Should -Be 'pass'
    }

    It 'passes an app restricted and also denied a group' {
        $r = & $script:Judge -Grants @((& $script:Grant 'Mail.Read')) -Policies @((& $script:Policy 'RestrictAccess'), (& $script:Policy 'DenyAccess' 'app-arch' 'Board'))
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It 'fails an app whose only policy denies it a group, as Maester 3.0.0 does, and says so' {
        $r = & $script:Judge -Grants @((& $script:Grant 'Mail.Read')) -Policies @((& $script:Policy 'DenyAccess' 'app-arch' 'Board'))
        $r.status | Should -Be 'fail' -Because $r.reason
        $r.affected[0].detail | Should -Match 'only denies it the mailboxes in Board'
    }

    It 'fails an app when the only restricting policy is for <What>, and says what was not counted' -ForEach @(
        @{ What = 'another app'; AppId = 'app-rep'; Said = 'no application access policy limits it' }
        @{ What = 'every app (*), which Maester does not match either'; AppId = '*'; Said = 'no application access policy names it, and a policy for every app (*) is not counted' }
    ) {
        $r = & $script:Judge -Grants @((& $script:Grant 'Mail.Read')) -Policies @((& $script:Policy 'RestrictAccess' $AppId))
        $r.status | Should -Be 'fail' -Because $r.reason
        $r.affected[0].detail | Should -Match ([regex]::Escape($Said))
    }

    It 'fails an app scoped by Exchange RBAC for Applications alone, as Maester does, and says it is the weaker finding' {
        # Decided 2026-12-08: the grant in Entra still reaches every mailbox, and Maester fails the app; the detail names
        # the assignment and says Microsoft recommends RBAC for Applications, so the reader can tell the two apart.
        $r = & $script:Judge -Grants @((& $script:Grant 'Calendars.Read')) -Assignments @((& $script:Assignment 'Application Calendars.Read' 'sp-arch' 'Project managers'))
        $r.status | Should -Be 'fail' -Because $r.reason
        $r.affected[0].detail | Should -Match ([regex]::Escape('Exchange RBAC for Applications (Application Calendars.Read, scoped to Project managers)'))
        $r.affected[0].detail | Should -Match 'which Microsoft recommends'
        $r.affected[0].detail | Should -Match ([regex]::Escape('where the Exchange role covers what the app needs, remove the permission in Entra'))
        # The assignment can name the app by its application id too.
        $byAppId = & $script:Judge -Grants @((& $script:Grant 'Calendars.Read')) -Assignments @((& $script:Assignment 'Application Calendars.Read' 'app-arch'))
        $byAppId.affected[0].detail | Should -Match 'RBAC for Applications'
    }

    It 'does not name an RBAC for Applications assignment with no scope, which limits nothing' {
        $r = & $script:Judge -Grants @((& $script:Grant 'Mail.Read')) -Assignments @((& $script:Assignment 'Application Mail.Read' 'sp-arch' ''))
        $r.status | Should -Be 'fail' -Because $r.reason
        $r.affected[0].detail | Should -Not -Match 'RBAC for Applications'
    }

    It 'lists only the apps with no restricting policy, each once with all its mail permissions' {
        $r = & $script:Judge -Grants @((& $script:Grant 'Mail.Read'), (& $script:Grant 'Mail.Send'), (& $script:Grant 'Contacts.Read' 'sp-rep' 'Reports')) -Policies @((& $script:Policy 'RestrictAccess' 'app-rep'))
        $r.status | Should -Be 'fail'
        @($r.affected).Count | Should -Be 1
        $r.affected[0].name | Should -Be 'Archiver'
        $r.affected[0].detail | Should -Match ([regex]::Escape('holds Mail.Read, Mail.Send on Microsoft Graph'))
    }

    It 'does not count a permission no application access policy limits, such as <Permission>' -ForEach @(@{ Permission = 'MailboxItem.Read.All' }, @{ Permission = 'User.Read.All' }) {
        # Maester 3.0.0 reads the eleven Graph permissions its page lists, and so does this check.
        (& $script:Judge -Grants @((& $script:Grant $Permission))).status | Should -Be 'notApplicable'
    }

    It 'is not applicable when no app holds a mail, mailbox settings, calendar or contacts permission' {
        $r = & $script:Judge -Grants @()
        $r.status | Should -Be 'notApplicable'
        $r.reason | Should -Match 'No app holds'
    }

    It 'has no answer without <File>' -ForEach @(@{ File = '10-graph-app-permissions' }, @{ File = 'exo-08-app-access-policies' }, @{ File = '10-service-principals' }) {
        $r = & $script:Judge -Grants @((& $script:Grant 'Mail.Read')) -Without @($File)
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match ([regex]::Escape($File))
    }

    It 'is judged without the RBAC for Applications assignments, which only add to the detail' {
        $r = & $script:Judge -Grants @((& $script:Grant 'Mail.Read')) -Without @('exo-08-app-role-assignments')
        $r.status | Should -Be 'fail' -Because $r.reason
        $r.affected[0].detail | Should -Not -Match 'RBAC for Applications \('
    }

    It 'has no answer when <What>' -ForEach @(
        @{ What = 'the app''s policy does not say whether it restricts or denies'; Policies = @(@{ AppId = 'app-arch'; ScopeName = 'Archive staff' }); Grants = $null; Sps = $null }
        @{ What = 'a policy does not say which app it is for'; Policies = @(@{ AccessRight = 'RestrictAccess'; ScopeName = 'Archive staff' }); Grants = $null; Sps = $null }
        @{ What = 'a grant does not say what it is'; Policies = @(); Grants = @(@{ PrincipalId = 'sp-arch'; PrincipalType = 'ServicePrincipal' }); Sps = $null }
        @{ What = 'the service principal does not say its application id and some policy restricts an app'; Policies = @(@{ AppId = 'app-rep'; AccessRight = 'RestrictAccess'; ScopeName = 'Reports staff' }); Grants = $null; Sps = @(@{ Id = 'sp-arch'; DisplayName = 'Archiver' }) }
        @{ What = 'the app is not among the service principals and some policy restricts an app'; Policies = @(@{ AppId = 'app-rep'; AccessRight = 'RestrictAccess'; ScopeName = 'Reports staff' }); Grants = $null; Sps = @(@{ Id = 'sp-rep'; AppId = 'app-rep'; DisplayName = 'Reports' }) }
    ) {
        $grants = $(if ($null -ne $Grants) { $Grants } else { @((& $script:Grant 'Mail.Read')) })
        $sps = $(if ($null -ne $Sps) { $Sps } else { $script:Sps })
        $r = & $script:Judge -Grants $grants -Policies $Policies -Sps $sps
        $r.status | Should -Be 'notEvaluated' -Because "$What ($($r.status) $($r.reason))"
    }

    It 'keeps a fail where another app cannot be judged, and says so' {
        $r = & $script:Judge -Grants @((& $script:Grant 'Mail.Read'), (& $script:Grant 'Mail.Read' 'sp-rep' 'Reports')) -Policies @(@{ AppId = 'app-rep'; ScopeName = 'Reports staff' })
        $r.status | Should -Be 'fail' -Because $r.reason
        @($r.affected).Count | Should -Be 1
        $r.affected[0].name | Should -Be 'Archiver'
    }

    It 'has no answer when the application access policies were read in part, though no policy read restricts the app' {
        # The engine lets a fail found in part of the data stand (findingsStand); a policy not read could restrict the app.
        $r = & $script:Judge -Grants @((& $script:Grant 'Mail.Read')) -Partial @('exo-08-app-access-policies')
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        [string]$r.reason | Should -Match 'exo-08-app-access-policies'
    }

    It 'says the grants were read in part when none of those read is a mail permission' {
        # Without its own sentence the engine's reason would point at an older collector.
        $r = & $script:Judge -Grants @((& $script:Grant 'User.Read.All')) -Partial @('10-graph-app-permissions')
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
        [string]$r.reason | Should -Match ([regex]::Escape('10-graph-app-permissions.json was read in part'))
    }

    It 'keeps the fail of an app with no restricting policy when the grants were read in part' {
        $r = & $script:Judge -Grants @((& $script:Grant 'Mail.Read')) -Partial @('10-graph-app-permissions')
        $r.status | Should -Be 'fail' -Because $r.reason
    }

    It 'judges an app whose service principal does not say its application id where no policy restricts any app' {
        $r = & $script:Judge -Grants @((& $script:Grant 'Mail.Read')) -Sps @(@{ Id = 'sp-arch'; DisplayName = 'Archiver' })
        $r.status | Should -Be 'fail' -Because $r.reason
    }
}
