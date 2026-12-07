# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The Maester tests on access packages (GV-015 to GV-017), Global Secure Access assignments (NET-026, NET-027), exposure
# management (EP-041 to EP-043), PIM's alert on unused roles (ID-081) and linked accounts (ID-082): the evidence as the
# collectors write it, broken one way at a time, and what the collectors write.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-upkeep-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $script:Made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $script:Root 'demo')
    $script:DomainOf = @{ GV = 'governance'; NET = 'network'; EP = 'endpoint'; ID = 'identity' }
    # The demo tenant with Private Access added, and one file replaced, or taken away with $null.
    $script:Judge = {
        param([string] $Id, [hashtable] $With)
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        Copy-Item -LiteralPath $script:Made.Evidence -Destination $dir -Recurse
        $files = @{
            'gsa-01-forwarding-profiles'  = @(@{ Name = 'Private'; TrafficForwardingType = 'private'; State = 'enabled'; AssignmentRequired = $true; Assigned = $true; NestedGroups = 0 })
            'gsa-07-private-apps'         = @(@{ Name = 'Payroll'; AppId = 'a1'; QuickAccess = $false; Enabled = $false; AssignmentRequired = $true; Assigned = $true; NestedGroups = 0 })
            'gsa-07-private-apps-summary' = @{ Read = 1; Total = 1; Truncated = $false; Limit = 500 }
        }
        foreach ($k in $With.get_Keys()) { $files[$k] = $With[$k] }
        foreach ($k in $files.get_Keys()) {
            $path = Join-Path $dir "$k.json"
            if ($null -eq $files[$k]) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path } } else { ConvertTo-Json -InputObject $files[$k] -Depth 20 | Set-Content -LiteralPath $path }
        }
        $pf = Join-Path $dir 'p.json'
        $orgProfile = Get-Content -Raw -LiteralPath (Join-Path $script:Made.Path 'client' 'profile.json') | ConvertFrom-Json -AsHashtable
        $orgProfile['licenses'] = @($orgProfile['licenses']) + 'PrivateAccess'
        $orgProfile | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $pf
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        @((Invoke-PostureChecks -Evidence $dir -Domain $script:DomainOf[($Id -split '-')[0]] -ProfilePath $pf -OutputPath (Join-Path $dir 'out') -PassThru).results | Where-Object { $_.id -eq $Id })[0]
    }
    $script:Approval = {
        param([hashtable] $With = @{}, [string[]] $Without = @())
        $p = [ordered]@{ PolicyId = 'p1'; PolicyName = 'Partners'; AccessPackageName = 'Workspace'; ApprovalRequired = $true; Stages = 1; StagesWithoutApprover = 0; PeopleAndGroups = 2; WithoutId = 0; PeopleGone = 0; PeopleOff = 0; GroupsGone = 0; GroupsEmpty = 0; NotRead = 0 }
        foreach ($k in $With.get_Keys()) { $p[$k] = $With[$k] }
        foreach ($k in $Without) { $p.Remove($k) }
        $p
    }
    # One catalog with one package that hands out its one group.
    $script:Held = {
        param([scriptblock] $Change = { })
        $doc = @{
            SharePointSitesListed = $true
            Packages              = @(@{ Id = 'k1'; Name = 'Workspace'; CatalogId = 'c1'; Read = $true; Resources = @(@{ OriginSystem = 'AadGroup'; OriginId = 'g1'; GroupExists = $true }) })
            Catalogs              = @(@{ Id = 'c1'; Name = 'General'; Read = $true; Resources = @(@{ DisplayName = 'Team'; OriginSystem = 'AadGroup'; OriginId = 'G1'; GroupExists = $true }) })
        }
        & $Change $doc
        $doc
    }
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
}

Describe 'A sound tenant, and one whose file was not collected' {
    It '<Id> passes, and has no answer without <File>' -ForEach @(
        @{ Id = 'GV-015'; File = 'gov-02-catalog-resources'; Good = $null }, @{ Id = 'GV-015'; File = 'gov-02-package-approvers'; Good = $null }, @{ Id = 'GV-016'; File = 'gov-02-package-approvers'; Good = $null }
        @{ Id = 'GV-017'; File = 'gov-02-catalog-resources'; Good = $null }, @{ Id = 'NET-026'; File = 'gsa-01-forwarding-profiles'; Good = $null }, @{ Id = 'NET-027'; File = 'gsa-07-private-apps'; Good = $null }
        @{ Id = 'EP-041'; File = 'def-09-exposed-devices'; Good = $null }, @{ Id = 'EP-042'; File = 'def-10-critical-credentials'; Good = $null }, @{ Id = 'EP-043'; File = 'def-08-critical-asset-approvals'; Good = @{ Rows = @() } }
        @{ Id = 'ID-081'; File = '04-pim-alerts'; Good = $null }, @{ Id = 'ID-084'; File = '04-pim-alert-stale'; Good = $null }, @{ Id = 'ID-085'; File = '04-pim-alert-outside'; Good = $null }, @{ Id = 'ID-083'; File = '04-pim-role-policies'; Good = $null }, @{ Id = 'ID-082'; File = 'def-11-linked-accounts'; Good = $null }
    ) {
        $r = & $script:Judge $Id $(if ($Good) { @{ $File = $Good } } else { @{} })
        $r.status | Should -Be 'pass' -Because $r.reason
        $r = & $script:Judge $Id @{ $File = $null }
        $r.status | Should -Be 'notEvaluated' -Because $r.reason
    }
}

Describe 'Access package approvers (GV-016, MT.1109)' {
    It '<What>' -ForEach @(
        @{ What = 'fails a stage with no approver'; With = @{ StagesWithoutApprover = 1 }; Without = @(); Status = 'fail' }
        @{ What = 'fails approval with no stage'; With = @{ Stages = 0 }; Without = @(); Status = 'fail' }
        @{ What = 'fails an approver with no id'; With = @{ WithoutId = 1 }; Without = @(); Status = 'fail' }
        @{ What = 'fails a person who is gone'; With = @{ PeopleGone = 1 }; Without = @(); Status = 'fail' }
        @{ What = 'fails a disabled account'; With = @{ PeopleOff = 1 }; Without = @(); Status = 'fail' }
        @{ What = 'fails a group that is gone'; With = @{ GroupsGone = 1 }; Without = @(); Status = 'fail' }
        @{ What = 'fails an empty group'; With = @{ GroupsEmpty = 1 }; Without = @(); Status = 'fail' }
        @{ What = 'fails on what was read when another approver was not'; With = @{ GroupsEmpty = 1; NotRead = 1 }; Without = @(); Status = 'fail' }
        @{ What = 'leaves out a policy that asks for no approval'; With = @{ ApprovalRequired = $false; PeopleGone = 1 }; Without = @(); Status = 'pass' }
        @{ What = 'has no answer when an approver was not read'; With = @{ NotRead = 1 }; Without = @(); Status = 'notEvaluated' }
        @{ What = 'has no answer when whether approval is required is not there'; With = @{}; Without = @('ApprovalRequired'); Status = 'notEvaluated' }
        @{ What = 'has no answer when the stages are not there'; With = @{}; Without = @('Stages'); Status = 'notEvaluated' }
        @{ What = 'has no answer when the disabled count is not there'; With = @{}; Without = @('PeopleOff'); Status = 'notEvaluated' }
    ) {
        $r = & $script:Judge 'GV-016' @{ 'gov-02-package-approvers' = @(& $script:Approval $With $Without) }
        $r.status | Should -Be $Status -Because $r.reason
    }

    It 'passes a tenant with no policies' {
        (& $script:Judge 'GV-016' @{ 'gov-02-package-approvers' = @() }).status | Should -Be 'pass'
    }
}

Describe 'Deleted groups in access packages (GV-015, MT.1107) and unused catalog resources (GV-017, MT.1110)' {
    It '<Id> <What>' -ForEach @(
        @{ Id = 'GV-015'; What = 'fails a package that hands out a deleted group'; Change = { param($d) $d.Packages[0].Resources[0].GroupExists = $false }; Status = 'fail' }
        @{ Id = 'GV-015'; What = 'fails a catalog that holds a deleted group'; Change = { param($d) $d.Catalogs[0].Resources[0].GroupExists = $false }; Status = 'fail' }
        @{ Id = 'GV-015'; What = 'has no answer when a group was not looked up'; Change = { param($d) $d.Packages[0].Resources[0].GroupExists = $null }; Status = 'notEvaluated' }
        @{ Id = 'GV-015'; What = 'has no answer when a package was not read'; Change = { param($d) $d.Packages[0].Read = $false }; Status = 'notEvaluated' }
        @{ Id = 'GV-015'; What = 'has no answer when a resource does not say its kind'; Change = { param($d) $d.Catalogs[0].Resources[0].Remove('OriginSystem') }; Status = 'notEvaluated' }
        @{ Id = 'GV-015'; What = 'fails on one group when another package was not read'; Change = { param($d) $d.Packages += @{ Id = 'k2'; Name = 'B'; CatalogId = 'c1'; Read = $false; Resources = @() }; $d.Catalogs[0].Resources[0].GroupExists = $false }; Status = 'fail' }
        @{ Id = 'GV-015'; What = 'passes a SharePoint site and an application'; Change = { param($d) $d.Packages[0].Resources += @{ OriginSystem = 'SharePointOnline'; OriginId = 'https://x' }, @{ OriginSystem = 'AadApplication'; OriginId = 'a1' } }; Status = 'pass' }
        @{ Id = 'GV-017'; What = 'fails a resource in no package'; Change = { param($d) $d.Catalogs[0].Resources += @{ DisplayName = 'Old'; OriginSystem = 'AadApplication'; OriginId = 'a9' } }; Status = 'fail' }
        @{ Id = 'GV-017'; What = 'fails a resource only a package of another catalog hands out'; Change = { param($d) $d.Packages += @{ Id = 'k2'; Name = 'B'; CatalogId = 'c2'; Read = $true; Resources = @(@{ OriginSystem = 'AadApplication'; OriginId = 'a9' }) }; $d.Catalogs[0].Resources += @{ DisplayName = 'Old'; OriginSystem = 'AadApplication'; OriginId = 'a9' } }; Status = 'fail' }
        @{ Id = 'GV-017'; What = 'leaves out a catalog with no package'; Change = { param($d) $d.Catalogs += @{ Id = 'c2'; Name = 'New'; Read = $true; Resources = @(@{ DisplayName = 'X'; OriginSystem = 'AadGroup'; OriginId = 'g9'; GroupExists = $true }) } }; Status = 'pass' }
        @{ Id = 'GV-017'; What = 'has no answer when a package of the catalog was not read'; Change = { param($d) $d.Packages += @{ Id = 'k2'; Name = 'B'; CatalogId = 'c1'; Read = $false; Resources = @() }; $d.Catalogs[0].Resources += @{ DisplayName = 'Old'; OriginSystem = 'AadApplication'; OriginId = 'a9' } }; Status = 'notEvaluated' }
        @{ Id = 'GV-017'; What = 'has no answer when a package does not say its catalog'; Change = { param($d) $d.Packages[0].Remove('CatalogId') }; Status = 'notEvaluated' }
        @{ Id = 'GV-017'; What = 'has no answer when a catalog was not read'; Change = { param($d) $d.Catalogs[0].Read = $false }; Status = 'notEvaluated' }
        @{ Id = 'GV-017'; What = 'has no answer for the sites a run by an application is not shown'; Change = { param($d) $d.SharePointSitesListed = $false }; Status = 'notEvaluated' }
        @{ Id = 'GV-017'; What = 'fails on an application it was shown all the same'; Change = { param($d) $d.SharePointSitesListed = $false; $d.Catalogs[0].Resources += @{ DisplayName = 'Old'; OriginSystem = 'AadApplication'; OriginId = 'a9' } }; Status = 'fail' }
        @{ Id = 'GV-017'; What = 'passes a tenant with no catalogs'; Change = { param($d) $d.Catalogs = @(); $d.Packages = @() }; Status = 'pass' }
        @{ Id = 'GV-017'; What = 'has no answer without the packages'; Change = { param($d) $d.Remove('Packages') }; Status = 'notEvaluated' }
    ) {
        $r = & $script:Judge $Id @{ 'gov-02-catalog-resources' = (& $script:Held $Change) }
        $r.status | Should -Be $Status -Because $r.reason
    }

    It 'GV-015 fails a deleted approver group, though the policy asks for no approval' {
        (& $script:Judge 'GV-015' @{ 'gov-02-package-approvers' = @(& $script:Approval @{ ApprovalRequired = $false; GroupsGone = 1 }) }).status | Should -Be 'fail'
    }

    It 'GV-015 has no answer when an approver was not read' {
        (& $script:Judge 'GV-015' @{ 'gov-02-package-approvers' = @(& $script:Approval @{ NotRead = 1 }) }).status | Should -Be 'notEvaluated'
    }
}

Describe 'Nested groups in Global Secure Access (NET-026, MT.1189; NET-027, MT.1192)' {
    It '<Id> <What>' -ForEach @(
        foreach ($set in @(@{ Id = 'NET-026'; File = 'gsa-01-forwarding-profiles' }, @{ Id = 'NET-027'; File = 'gsa-07-private-apps' })) {
            @{ Id = $set.Id; File = $set.File; What = 'fails one that is off with a group inside an assigned group'; Rows = @(@{ Name = 'A'; State = 'disabled'; Enabled = $false; Assigned = $true; AssignmentRequired = $true; NestedGroups = 1 }); Status = 'fail' }
            @{ Id = $set.Id; File = $set.File; What = 'fails on one when another is not known'; Rows = @(@{ Name = 'A'; Enabled = $true; NestedGroups = 1 }, @{ Name = 'B'; Enabled = $true; NestedGroups = $null }); Status = 'fail' }
            @{ Id = $set.Id; File = $set.File; What = 'has no answer when one is not known'; Rows = @(@{ Name = 'A'; Enabled = $true; NestedGroups = 0 }, @{ Name = 'B'; Enabled = $true; NestedGroups = $null }); Status = 'notEvaluated' }
            @{ Id = $set.Id; File = $set.File; What = 'has no answer from a file an earlier version wrote'; Rows = @(@{ Name = 'A'; Enabled = $true; Assigned = $true }); Status = 'notEvaluated' }
            @{ Id = $set.Id; File = $set.File; What = 'has no answer where there is none'; Rows = @(); Status = 'notEvaluated' }
        }
    ) {
        $r = & $script:Judge $Id @{ $File = $Rows }
        $r.status | Should -Be $Status -Because $r.reason
    }
}

Describe 'Exposure management (EP-041 to EP-043), linked accounts (ID-082) and the PIM alert (ID-081)' {
    It '<Id> fails on a row, and has no answer from a file without its rows' -ForEach @(
        @{ Id = 'EP-041'; File = 'def-09-exposed-devices'; Row = @{ DeviceName = 'PC-1'; CveList = @('CVE-2026-0001'); PublicOpenPortList = @(3389) } }
        @{ Id = 'EP-042'; File = 'def-10-critical-credentials'; Row = @{ DeviceName = 'PC-1'; CriticalUsers = 2 } }
        @{ Id = 'EP-043'; File = 'def-08-critical-asset-approvals'; Row = @{ Classification = 'Domain Controller'; PendingApproval = 2 } }
        @{ Id = 'ID-082'; File = 'def-11-linked-accounts'; Row = @{ AccountUpn = 'adm@contoso.example'; PrimaryUpn = 'old@contoso.example' } }
    ) {
        $r = & $script:Judge $Id @{ $File = @{ Rows = @($Row) } }
        $r.status | Should -Be 'fail' -Because $r.reason
        $r.affected[0].name | Should -BeIn 'PC-1', 'Domain Controller', 'adm@contoso.example'
        (& $script:Judge $Id @{ $File = @{ Other = 1 } }).status | Should -Be 'notEvaluated'
    }

    It '<Id> <What>' -ForEach @(
        foreach ($a in @{ Id = 'ID-081'; File = '04-pim-alerts' }, @{ Id = 'ID-084'; File = '04-pim-alert-stale' }, @{ Id = 'ID-085'; File = '04-pim-alert-outside' }) {
            $scan = '2026-11-14T00:00:00Z'
            @{ Id = $a.Id; File = $a.File; What = 'fails when the active alert names someone, whatever the role'; Alert = @{ IsActive = $true; IsEnabled = $true; LastScannedDateTime = $scan; Incidents = @(@{ AssigneeUserPrincipalName = 'a@contoso.example'; Role = 'Reports Reader' }) }; Status = 'fail' }
            @{ Id = $a.Id; File = $a.File; What = 'passes an alert that is on, has run and is not active'; Alert = @{ IsActive = $false; IsEnabled = $true; LastScannedDateTime = $scan; Incidents = @() }; Status = 'pass' }
            @{ Id = $a.Id; File = $a.File; What = 'has no answer from an alert that is off'; Alert = @{ IsActive = $false; IsEnabled = $false; LastScannedDateTime = $scan; Incidents = @() }; Status = 'notEvaluated' }
            @{ Id = $a.Id; File = $a.File; What = 'has no answer when whether it is on is not there'; Alert = @{ IsActive = $false; LastScannedDateTime = $scan; Incidents = @() }; Status = 'notEvaluated' }
            @{ Id = $a.Id; File = $a.File; What = 'has no answer when whether it is active is not there'; Alert = @{ IsEnabled = $true; LastScannedDateTime = $scan; Incidents = @() }; Status = 'notEvaluated' }
            @{ Id = $a.Id; File = $a.File; What = 'has no answer when whom an active alert names is not there'; Alert = @{ IsActive = $true; IsEnabled = $true; LastScannedDateTime = $scan }; Status = 'notEvaluated' }
            @{ Id = $a.Id; File = $a.File; What = 'has no answer from an active alert that names nobody'; Alert = @{ IsActive = $true; IsEnabled = $true; LastScannedDateTime = $scan; Incidents = @() }; Status = 'notEvaluated' }
            @{ Id = $a.Id; File = $a.File; What = 'has no answer from an alert that never ran'; Alert = @{ IsActive = $false; IsEnabled = $true; LastScannedDateTime = $null; Incidents = @() }; Status = 'notEvaluated' }
            @{ Id = $a.Id; File = $a.File; What = 'has no answer from an alert whose last run is the year 1'; Alert = @{ IsActive = $false; IsEnabled = $true; LastScannedDateTime = '0001-01-01T00:00:00Z'; Incidents = @() }; Status = 'notEvaluated' }
            @{ Id = $a.Id; File = $a.File; What = 'has no answer when when it last ran is not there'; Alert = @{ IsActive = $false; IsEnabled = $true; Incidents = @() }; Status = 'notEvaluated' }
        }
    ) {
        $r = & $script:Judge $Id @{ $File = $Alert }
        $r.status | Should -Be $Status -Because $r.reason
    }

    # A live run of 0.4.1 was on a tenant whose standalone Entra ID P2 is suspended and which holds P2 through a suite.
    # What decides is whether an enabled subscription carries the plan, not what the profile lists.
    It 'ID-081, ID-084 and ID-085 are not applicable where no enabled subscription carries Entra ID P2 or Governance, and judged where one does: <Case>' -ForEach @(
        @{ Case = 'Business Premium, and Entra ID P2 suspended'; Expect = 'notApplicable'; Skus = @((@{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }), (@{ skuPartNumber = 'AAD_PREMIUM_P2'; capabilityStatus = 'Suspended'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }) })) }
        @{ Case = 'Entra ID P2 in a suite, beside a suspended Entra ID P2'; Expect = 'pass'; Skus = @((@{ skuPartNumber = 'DEFENDER_SUITE_FOR_BUSINESS_PREMIUM_NEW'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }, @{ servicePlanName = 'ATA'; provisioningStatus = 'Success' }) }), (@{ skuPartNumber = 'AAD_PREMIUM_P2'; capabilityStatus = 'Suspended'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }) })) }
        # A subscription in Warning is in its grace period and still held, as the licence gate counts it (R1-3).
        @{ Case = 'Entra ID P2 in its grace period (Warning)'; Expect = 'pass'; Skus = @(@{ skuPartNumber = 'AAD_PREMIUM_P2'; capabilityStatus = 'Warning'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }) }) }
        @{ Case = 'Entra ID Governance'; Expect = 'pass'; Skus = @(@{ skuPartNumber = 'Microsoft_Entra_ID_Governance'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'Entra_Identity_Governance'; provisioningStatus = 'Success' }) }) }
        @{ Case = 'a subscription that does not list its plans'; Expect = 'notEvaluated'; Skus = @(@{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }, @{ skuPartNumber = 'X'; capabilityStatus = 'Enabled' }) }
        @{ Case = 'a subscription that does not say its state'; Expect = 'notEvaluated'; Skus = @(@{ skuPartNumber = 'AAD_PREMIUM_P2'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }) }) }
        # Without the list the alerts decide, as before: it is not what they are judged on.
        @{ Case = 'no subscription list'; Expect = 'pass'; Skus = $null }
    ) {
        foreach ($a in @{ Id = 'ID-081'; File = '04-pim-alerts' }, @{ Id = 'ID-084'; File = '04-pim-alert-stale' }, @{ Id = 'ID-085'; File = '04-pim-alert-outside' }) {
            $good = @{ IsActive = $false; IsEnabled = $true; LastScannedDateTime = '2026-11-14T00:00:00Z'; Incidents = @() }
            $r = & $script:Judge $a.Id @{ '01-subscribed-skus' = $Skus; $a.File = $good }
            $r.status | Should -Be $Expect -Because "$($a.Id): $($r.reason)"
            if ($Expect -eq 'notApplicable') {
                $r.reason | Should -Match '^No enabled subscription .* carries Entra ID P2 or Entra ID Governance'
                $r.reason | Should -Not -Match 'Open PIM'
                (& $script:Judge $a.Id @{ '01-subscribed-skus' = $Skus; $a.File = $null }).status | Should -Be 'notApplicable' -Because 'the alert was never scanned, and the subscriptions say why'
            }
            if ($Expect -eq 'notEvaluated') { $r.reason | Should -Match '^Whether the tenant holds Entra ID P2 or Entra ID Governance, .* is not known' }
        }
    }

    It 'names in Run Health a suite name the profile lists that no enabled subscription carries' {
        # A profile written by hand with M365E5, on a tenant whose only suite is Office 365 E5.
        $run = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        $made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path $run
        $o365 = @{ skuPartNumber = 'ENTERPRISEPREMIUM'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'THREAT_INTELLIGENCE'; provisioningStatus = 'Success' }, @{ servicePlanName = 'ATP_ENTERPRISE'; provisioningStatus = 'Success' }) }
        ConvertTo-Json -InputObject @($o365) -Depth 10 | Set-Content -LiteralPath (Join-Path $made.Evidence '01-subscribed-skus.json')
        $profilePath = Join-Path $made.Path 'client' 'profile.json'
        $p = Get-Content -Raw -LiteralPath $profilePath | ConvertFrom-Json -AsHashtable
        $p['licenses'] = @('M365E5', 'MDO2')
        $p | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $profilePath
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $note = (New-PostureReport -Evidence $made.Evidence -Client (Join-Path $made.Path 'client') -Format Markdown -OutputPath (Join-Path $run 'out') -PassThru 6>$null 3>$null).Report.runHealth.profileLicences
        @($note.notCarried) | Should -Contain 'M365E5' -Because 'Office 365 E5 is not Microsoft 365 E5'
        @($note.notCarried) | Should -Not -Contain 'MDO2'
    }

    It 'names in Run Health a licence the profile lists that no enabled subscription carries, and not one a suite carries' {
        $make = {
            param([object[]] $Skus)
            $run = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
            $made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path $run
            ConvertTo-Json -InputObject $Skus -Depth 10 | Set-Content -LiteralPath (Join-Path $made.Evidence '01-subscribed-skus.json')
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
            (New-PostureReport -Evidence $made.Evidence -Client (Join-Path $made.Path 'client') -Format Markdown -OutputPath (Join-Path $run 'out') -PassThru 6>$null 3>$null).Report.runHealth.profileLicences
        }
        $suite = @{ skuPartNumber = 'DEFENDER_SUITE_FOR_BUSINESS_PREMIUM_NEW'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }, @{ servicePlanName = 'ATA'; provisioningStatus = 'Success' }) }
        $p2Off = @{ skuPartNumber = 'AAD_PREMIUM_P2'; capabilityStatus = 'Suspended'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }) }
        $p1 = @{ skuPartNumber = 'AAD_PREMIUM'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }
        $with = & $make @($suite, $p2Off, $p1)
        $with | Should -Not -BeNullOrEmpty -Because 'the demo profile lists more than these carry'
        @($with.notCarried) | Should -Not -Contain 'P2' -Because 'the suite carries Entra ID P2, whatever the suspended subscription beside it says'
        @($with.notCarried) | Should -Not -Contain 'MDI'
        @($with.notCarried) | Should -Contain 'Intune'
        @($with.carried) | Should -Contain 'P2'
        $without = & $make @($p2Off, $p1)
        @($without.notCarried) | Should -Contain 'P2' -Because 'nothing enabled carries it'
        $without.say | Should -Match '^The profile lists .*P2.*, which no enabled subscription in 01-subscribed-skus\.json carries\. The subscriptions carry: .*P1'
        # R1-2: what the subscriptions cannot show is never one to remove. The demo profile lists SAM and E5.
        @($with.notCarried) + @($without.notCarried) | Should -Not -Contain 'SAM' -Because 'no service plan is known for SAM'
        $spb = @{ skuPartNumber = 'SPB'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }
        $edu = @{ skuPartNumber = 'M365EDU_A3_FACULTY'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'EXCHANGE_S_ENTERPRISE'; provisioningStatus = 'Success' }) }
        @((& $make @($spb)).notCarried) | Should -Contain 'E5' -Because 'every part number is one the report knows, and none is E5'
        @((& $make @($spb, $edu)).notCarried) | Should -Not -Contain 'E5' -Because 'a suite the report does not know may be E5 under a name of its own'
        # R2-1: a government tenant's plans, which the demo profile's Intune and MDO2 are carried by.
        $gcc = @((@{ skuPartNumber = 'M365_G5_GCC'; capabilityStatus = 'Enabled'; servicePlans = @('ATP_ENTERPRISE_GOV', 'THREAT_INTELLIGENCE_GOV', 'AAD_PREMIUM_P2' | ForEach-Object { @{ servicePlanName = $_; provisioningStatus = 'Success' } }) }), (@{ skuPartNumber = 'INTUNE_A_GOV'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = 'INTUNE_A_GOV'; provisioningStatus = 'Success' }) }))
        $gov = @((& $make $gcc).notCarried)
        foreach ($t in 'Intune', 'MDO1', 'MDO2', 'P2') { $gov | Should -Not -Contain $t -Because "a government plan carries $t" }
    }

    It 'ID-085 counts a break-glass account the alert names, and says why' {
        $bg = @((Get-Content -Raw -LiteralPath (Join-Path $script:Made.Path 'client' 'profile.json') | ConvertFrom-Json -AsHashtable)['breakGlass'])[0]
        $upn = $(if ($bg -is [string]) { $bg } else { [string]$bg['upn'] })
        $r = & $script:Judge 'ID-085' @{ '04-pim-alert-outside' = @{ IsActive = $true; IsEnabled = $true; LastScannedDateTime = '2026-11-14T00:00:00Z'; Incidents = @(@{ AssigneeUserPrincipalName = $upn; Role = 'Global Administrator' }) } }
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Match 'break-glass account, whose permanent assignment'
    }

    It 'ID-084 judges a break-glass account by its last sign-in, tested at least every 90 days (<Case>)' -ForEach @(
        @{ Case = 'tested 60 days ago'; Days = 60; Other = $false; Status = 'pass' }
        @{ Case = 'last tested 120 days ago'; Days = 120; Other = $false; Status = 'fail' }
        @{ Case = 'no date'; Days = $null; Other = $false; Status = 'notEvaluated' }
        @{ Case = 'the year 1'; Days = 'year1'; Other = $false; Status = 'notEvaluated' }
        @{ Case = 'no date, and another account is stale'; Days = $null; Other = $true; Status = 'fail' }
    ) {
        $bg = @((Get-Content -Raw -LiteralPath (Join-Path $script:Made.Path 'client' 'profile.json') | ConvertFrom-Json -AsHashtable)['breakGlass'])[0]
        $upn = $(if ($bg -is [string]) { $bg } else { [string]$bg['upn'] })
        $incident = @{ AssigneeUserPrincipalName = $upn; Role = 'Global Administrator' }
        if ($null -ne $Days) { $incident.LastSignInDateTime = $(if ($Days -eq 'year1') { '0001-01-01T00:00:00Z' } else { [datetime]::UtcNow.AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ') }) }
        $named = @($incident) + @(if ($Other) { @{ AssigneeUserPrincipalName = 'old@contoso.example'; Role = 'User Administrator'; LastSignInDateTime = '2026-01-01T00:00:00Z' } })
        $r = & $script:Judge 'ID-084' @{ '04-pim-alert-stale' = @{ IsActive = $true; IsEnabled = $true; LastScannedDateTime = '2026-11-14T00:00:00Z'; Window = 'P30D'; Incidents = $named } }
        $r.status | Should -Be $Status -Because $r.reason
        if ($Other) { @($r.affected.name) | Should -Be @('old@contoso.example: User Administrator'); $r.reason | Should -Match 'break-glass' }
        elseif ($Status -eq 'pass') { $r.reason | Should -Match '1 break-glass account.*left out.*30 days' -Because 'the result says what it left out, and the alert''s window' }
        elseif ($Status -eq 'fail') { $r.affected[0].detail | Should -Match 'break-glass account.*at least every 90 days' }
    }

    It 'ID-081 counts a break-glass account the alert names, and says it should hold its role permanently' {
        $bg = @((Get-Content -Raw -LiteralPath (Join-Path $script:Made.Path 'client' 'profile.json') | ConvertFrom-Json -AsHashtable)['breakGlass'])[0]
        $upn = $(if ($bg -is [string]) { $bg } else { [string]$bg['upn'] })
        $r = & $script:Judge 'ID-081' @{ '04-pim-alerts' = @{ IsActive = $true; IsEnabled = $true; LastScannedDateTime = '2026-11-14T00:00:00Z'; Incidents = @(@{ AssigneeUserPrincipalName = $upn; Role = 'Global Administrator' }) } }
        $r.status | Should -Be 'fail'
        $r.affected[0].detail | Should -Match 'break-glass account, which should hold its role permanently'
    }
}

Describe 'What the collectors write' {
    BeforeAll {
        . (Join-Path $PSScriptRoot 'Fixtures' 'GraphFixture.ps1')
        $env:TKP_TEST_PIM = 'ok'; $env:TKP_SKU_DEFENDER = 'WINDEFATP,ATA'
        Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All', 'Group.Read.All', 'User.Read.All', 'AuditLog.Read.All', 'ThreatHunting.Read.All', 'SecurityIncident.Read.All', 'SecurityEvents.Read.All') } }
        Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest { & $script:GraphRoute $Uri $PesterBoundParameters['Body'] }
        Mock -ModuleName TenantKeep.Posture Test-PostureAzureSession { $false }
        Mock -ModuleName TenantKeep.Posture Start-Transcript { }
        Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
        # A second run: approvers that cannot be read, a package whose list is cut, a PIM alert that is not active, and no
        # Defender licence.
        $env:TKP_TEST_APPROVERS = 'refused'; $env:TKP_TEST_PACKAGES = 'cut'; $env:TKP_TEST_PIMALERT = 'quiet'; Remove-Item Env:TKP_SKU_DEFENDER
        try { $script:Hard = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'hard') -Collector Entra, Defender -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue }
        finally { Remove-Item Env:TKP_TEST_APPROVERS, Env:TKP_TEST_PACKAGES, Env:TKP_TEST_PIMALERT; $env:TKP_SKU_DEFENDER = 'WINDEFATP,ATA' }
        $script:ReadHard = { param([string] $Name) Get-Content -Raw -LiteralPath (Join-Path $script:Hard.Folder "$Name.json") | ConvertFrom-Json -AsHashtable }
        $script:Run = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'run') -Collector Entra, Defender -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue
        $script:Read = { param([string] $Name) Get-Content -Raw -LiteralPath (Join-Path $script:Run.Folder "$Name.json") | ConvertFrom-Json -AsHashtable }
    }
    AfterAll { Remove-Item Env:TKP_TEST_PIM, Env:TKP_SKU_DEFENDER -ErrorAction SilentlyContinue }

    It 'keeps counts of the approvers of each policy, never who they are' {
        $rows = @(& $script:Read 'gov-02-package-approvers')
        $rows.Count | Should -Be 4
        $p = $rows[0]
        @($p.ApprovalRequired, $p.Stages, $p.StagesWithoutApprover, $p.PeopleAndGroups, $p.WithoutId, $p.PeopleGone, $p.PeopleOff, $p.GroupsGone, $p.GroupsEmpty, $p.NotRead) | Should -Be @($true, 3, 1, 6, 1, 1, 1, 1, 1, 0)
        $rows[1].ApprovalRequired | Should -BeFalse -Because 'null approval settings are no approval'
        @($rows[2].ApprovalRequired, $rows[2].Stages, $rows[2].GroupsGone, $rows[2].GroupsEmpty) | Should -Be @($true, 1, 0, 0)
        $rows[3].Contains('ApprovalRequired') | Should -BeFalse -Because 'Microsoft sent no approval settings'
        $rows[3].Contains('Stages') | Should -BeFalse
        $rows[3].NotRead | Should -Be 1
        foreach ($f in 'gov-02-package-approvers', 'gov-02-catalog-resources') { Get-Content -Raw (Join-Path $script:Run.Folder "$f.json") | Should -Not -Match 'person-|secret-member' }
        @($script:Run.Errors | Where-Object { $_ -like 'Access package approvers ::*' }).Count | Should -Be 0 -Because 'nothing was refused; what Microsoft did not send is in the row'
    }

    It 'counts an approver it could not read as not read, keeps the file, fails its step, and GV-016 and GV-015 have no answer' {
        $rows = @(& $script:ReadHard 'gov-02-package-approvers')
        @($rows | ForEach-Object { "$($_.PolicyName)=$($_.NotRead)/$($_.PeopleGone)/$($_.PeopleOff)/$($_.GroupsGone)/$($_.GroupsEmpty)" }) | Should -Be @('person-refused=1/0/0/0/0', 'person-unsaid=1/0/0/0/0', 'group-refused=1/0/0/0/0', 'group-unsaid=1/0/0/0/0', 'sound=0/0/0/0/0')
        @($script:Hard.Errors | Where-Object { $_ -like 'Access package approvers ::*4 approver(s) named by the access package policies could not be read*' }).Count | Should -Be 1
        $pf = Join-Path $script:Root 'hard-profile.json'
        '{ "version": 1, "identityModel": "cloud-only", "licenses": ["P2"] }' | Set-Content -LiteralPath $pf
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $script:Hard.Folder -Domain governance -ProfilePath $pf -OutputPath (Join-Path $script:Root 'hard-out') -PassThru).results) { $by[$x.id] = $x }
        $by['GV-016'].status | Should -Be 'notEvaluated' -Because $by['GV-016'].reason
        # GV-015 from these rows: the deleted group the cut package names is not read, so nothing is found.
        $by['GV-015'].status | Should -Be 'notEvaluated' -Because $by['GV-015'].reason
        # The rows alone, without the failed step: one kind of unread approver at a time.
        foreach ($name in 'person-refused', 'person-unsaid', 'group-refused', 'group-unsaid') {
            $r = & $script:Judge 'GV-016' @{ 'gov-02-package-approvers' = @($rows | Where-Object { $_.PolicyName -in $name, 'sound' }) }
            $r.status | Should -Be 'notEvaluated' -Because "$name $($r.reason)"
        }
        (& $script:Judge 'GV-016' @{ 'gov-02-package-approvers' = @($rows | Where-Object { $_.PolicyName -eq 'sound' }) }).status | Should -Be 'pass'
    }

    It 'takes a package whose list carries a next link as not read' {
        $doc = & $script:ReadHard 'gov-02-catalog-resources'
        $doc.Packages[0].Read | Should -BeFalse
        @($doc.Packages[0].Resources).Count | Should -Be 0
        $doc.Catalogs[0].Read | Should -BeTrue
        @($script:Hard.Errors | Where-Object { $_ -like 'Access package resources ::*What 1 access package(s) or catalog(s) hold*' }).Count | Should -Be 1
    }

    It 'says what each package hands out and each catalog holds, and whether each group is still there' {
        $doc = & $script:Read 'gov-02-catalog-resources'
        $doc.SharePointSitesListed | Should -BeTrue
        @($doc.Packages[0].Resources | ForEach-Object { "$($_.OriginSystem)/$($_.OriginId)/$($_.GroupExists)" }) | Should -Be @('AadGroup/grp-there/True', 'AadGroup/grp-gone/False')
        $doc.Packages[0].CatalogId | Should -Be 'cat1'
        $doc.Packages[0].Read | Should -BeTrue
        @($doc.Catalogs[0].Resources | ForEach-Object { "$($_.DisplayName)/$($_.OriginId)" }) | Should -Be @('Vendors/grp-there', 'Old app/app-old')
        @($script:Run.Errors | Where-Object { $_ -like 'Access package resources ::*' }).Count | Should -Be 0
    }

    It 'says the sites are not in it when an application reads, and fails its own step when the reads are refused' {
        $env:TKP_TEST_PACKAGES = 'refused'
        Mock -ModuleName TenantKeep.Posture Test-PostureAppOnlySignIn { $true }
        try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'refused') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue }
        finally { Remove-Item Env:TKP_TEST_PACKAGES -ErrorAction SilentlyContinue }
        $doc = Get-Content -Raw -LiteralPath (Join-Path $r.Folder 'gov-02-catalog-resources.json') | ConvertFrom-Json -AsHashtable
        $doc.SharePointSitesListed | Should -BeFalse
        $doc.Packages[0].Read | Should -BeFalse
        $doc.Catalogs[0].Read | Should -BeFalse
        @($r.Errors | Where-Object { $_ -like 'Access package resources ::*What 2 access package(s) or catalog(s) hold*' }).Count | Should -Be 1
        @($r.Errors | Where-Object { $_ -like 'Access packages ::*' }).Count | Should -Be 0
    }

    It 'writes the PIM alert with whom it names, and names nobody while it is not active' {
        $alert = & $script:Read '04-pim-alerts'
        @($alert.IsActive, $alert.IsEnabled) | Should -Be @($true, $true)
        @($alert.Incidents | ForEach-Object { "$($_.AssigneeUserPrincipalName)/$($_.Role)" }) | Should -Be @('admin3@contoso.example/Security Administrator')
    }

    It 'writes each of the other two PIM alerts in a file of its own, with its date' {
        $stale = & $script:Read '04-pim-alert-stale'
        "$($stale.Alert)/$($stale.IsActive)/$($stale.IsEnabled)" | Should -Be 'StaleSignInAlert/True/True'
        ([datetime]$stale.Incidents[0].LastSignInDateTime).ToUniversalTime().ToString('yyyy-MM-dd') | Should -Be '2026-02-03'
        $stale.Window | Should -Be 'P30D' -Because 'the number of days the tenant set'
        $outside = & $script:Read '04-pim-alert-outside'
        $outside.Alert | Should -Be 'RolesAssignedOutsidePimAlert'
        ([datetime]$outside.Incidents[0].AssignmentCreatedDateTime).ToUniversalTime().ToString('yyyy-MM-dd') | Should -Be '2026-01-05'
        foreach ($f in '04-pim-alert-stale', '04-pim-alert-outside') { @((& $script:ReadHard $f).Incidents).Count | Should -Be 0 -Because 'an alert that is not active names nobody' }
        @($script:Hard.Errors | Where-Object { $_ -match '^PIM (stale|outside)' }).Count | Should -Be 0
    }

    It 'writes no file and fails its own step for each alert whose incidents are refused, and its check has no answer' {
        $env:TKP_TEST_PIMALERT = 'refused'
        try { $r = Invoke-PostureCollection -OutputFolder (Join-Path $script:Root 'alert-refused') -Collector Entra -SkipCaSnapshot -SkipPerUserMfa -PassThru -WarningAction SilentlyContinue }
        finally { Remove-Item Env:TKP_TEST_PIMALERT }
        foreach ($f in '04-pim-alert-stale', '04-pim-alert-outside') { Join-Path $r.Folder "$f.json" | Should -Not -Exist }
        foreach ($step in 'PIM stale account alert', 'PIM outside assignment alert') { @($r.Errors | Where-Object { $_ -like "$step ::*" }).Count | Should -Be 1 }
        @($r.Errors | Where-Object { $_ -like 'PIM alerts ::*' }).Count | Should -Be 0 -Because 'each alert is a step of its own'
        Join-Path $r.Folder '04-pim-alerts.json' | Should -Exist
        $pf = Join-Path $script:Root 'alert-refused-profile.json'
        '{ "version": 1, "identityModel": "cloud-only", "licenses": ["P1", "P2"] }' | Set-Content -LiteralPath $pf
        # A tenant that holds Entra ID P2 by its subscriptions too: where none carries it, the alert checks are not
        # applicable whatever the profile lists, and the fixture's subscriptions carry no P2.
        ConvertTo-Json -InputObject @(@{ skuPartNumber = 'AAD_PREMIUM_P2'; capabilityStatus = 'Enabled'; prepaidUnits = @{ enabled = 5 }; servicePlans = @(@{ servicePlanName = 'AAD_PREMIUM_P2'; provisioningStatus = 'Success' }, @{ servicePlanName = 'AAD_PREMIUM'; provisioningStatus = 'Success' }) }) -Depth 5 | Set-Content -LiteralPath (Join-Path $r.Folder '01-subscribed-skus.json')
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $by = @{}; foreach ($x in (Invoke-PostureChecks -Evidence $r.Folder -Domain identity -ProfilePath $pf -OutputPath (Join-Path $script:Root 'alert-refused-out') -PassThru).results) { $by[$x.id] = $x }
        foreach ($id in 'ID-084', 'ID-085') { $by[$id].status | Should -Be 'notEvaluated'; $by[$id].reason | Should -Match '04-pim-alert-' }
        $by['ID-081'].status | Should -Be 'fail'
    }

    It 'does not read the incidents of an alert that is not active' {
        $alert = & $script:ReadHard '04-pim-alerts'
        $alert.IsActive | Should -BeFalse
        @($alert.Incidents).Count | Should -Be 0
        @($script:Hard.Errors | Where-Object { $_ -like 'PIM alerts ::*' }).Count | Should -Be 0 -Because 'reading them would be refused here'
    }

    It 'asks the exposure and linked account queries only of a tenant that holds the licence' {
        foreach ($f in 'def-08-critical-asset-approvals', 'def-09-exposed-devices', 'def-10-critical-credentials', 'def-11-linked-accounts') { Join-Path $script:Hard.Folder "$f.json" | Should -Not -Exist -Because 'the tenant holds neither licence' }
        @($script:Hard.Errors | Where-Object { $_ -match '^(Critical asset approvals|Devices exposed|Devices with critical|Linked accounts)' }).Count | Should -Be 0
        InModuleScope TenantKeep.Posture -Parameters @{ Root = $script:Root } {
            param($Root)
            $script:Asked = [System.Collections.Generic.List[string]]::new()
            Mock Invoke-PostureGraphRequest { if ($Uri -eq 'security/runHuntingQuery') { $script:Asked.Add(([string]$Body.Query).Split(' ')[0..1] -join ' ') }; @{ results = @() } }
            $plans = { param([string] $Plan) @(@{ skuPartNumber = 'X'; capabilityStatus = 'Enabled'; servicePlans = @(@{ servicePlanName = $Plan }) }) }
            foreach ($case in @(
                    @{ Name = 'identity'; Skus = (& $plans 'ATA'); Files = 'def-08-critical-asset-approvals', 'def-11-linked-accounts' }
                    @{ Name = 'endpoint'; Skus = (& $plans 'WINDEFATP'); Files = 'def-08-critical-asset-approvals', 'def-09-exposed-devices', 'def-10-critical-credentials' }
                    @{ Name = 'unsaid'; Skus = @(@{ skuPartNumber = 'X'; capabilityStatus = 'Enabled' }); Files = 'def-08-critical-asset-approvals', 'def-09-exposed-devices', 'def-10-critical-credentials', 'def-11-linked-accounts' }
                )) {
                $folder = Join-Path $Root "gate-$($case.Name)"
                New-Item -ItemType Directory -Path $folder | Out-Null
                ConvertTo-Json -InputObject @($case.Skus) -Depth 5 | Set-Content -LiteralPath (Join-Path $folder '01-subscribed-skus.json')
                Clear-PostureEvidenceCache -Confirm:$false
                $null = Invoke-PostureDefenderCollection -Folder $folder -WarningAction SilentlyContinue
                @(Get-ChildItem -LiteralPath $folder -Filter 'def-*.json' | Where-Object { $_.Name -match '^def-(08|09|10|11)' -and $_.Name -notlike 'def-08-alerts-*' } | ForEach-Object { $_.BaseName } | Sort-Object) | Should -Be @($case.Files) -Because $case.Name
            }
        }
    }

    It 'reads the CVEs and ports as a list or as the JSON text of one' {
        $folder = Join-Path $script:Root 'jsontext'
        New-Item -ItemType Directory -Path $folder | Out-Null
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = $folder } {
            param($Folder)
            # getschema names every column the exposed devices query asks for, so the query is sent.
            Mock Invoke-PostureGraphRequest {
                if ($Uri -eq 'security/runHuntingQuery' -and [string]$Body.Query -match '\| getschema \| where ColumnName in \((?<names>[^)]*)\)') { @{ results = @([regex]::Matches($Matches['names'], "'([^']+)'") | ForEach-Object { @{ ColumnName = $_.Groups[1].Value } }) } }
                elseif ($Uri -eq 'security/runHuntingQuery' -and [string]$Body.Query -match '^let epss') { @{ results = @(@{ DeviceName = 'PC-1'; CveList = '["CVE-2026-0001","CVE-2026-0002"]'; PublicOpenPortList = '[3389]' }) } }
                else { @{ results = @() } }
            }
            $null = Invoke-PostureDefenderCollection -Folder $Folder -WarningAction SilentlyContinue
        }
        $row = @((Get-Content -Raw -LiteralPath (Join-Path $folder 'def-09-exposed-devices.json') | ConvertFrom-Json -AsHashtable).Rows)[0]
        @($row.CveList) | Should -Be @('CVE-2026-0001', 'CVE-2026-0002')
        @($row.PublicOpenPortList) | Should -Be @(3389)
    }

    It 'writes what the exposure and linked account queries found, counts for the critical users' {
        (& $script:Read 'def-08-critical-asset-approvals').Rows[0].PendingApproval | Should -Be 2
        @((& $script:Read 'def-09-exposed-devices').Rows[0].CveList) | Should -Be @('CVE-2026-0001')
        (& $script:Read 'def-10-critical-credentials').Rows[0].CriticalUsers | Should -Be 1
        Get-Content -Raw (Join-Path $script:Run.Folder 'def-10-critical-credentials.json') | Should -Not -Match 'secret-admin'
        (& $script:Read 'def-11-linked-accounts').Rows[0].PrimaryUpn | Should -Be 'old@contoso.example'
    }

    It 'never takes a hunting answer without results for none' {
        $folder = Join-Path $script:Root 'noresults'
        New-Item -ItemType Directory -Path $folder | Out-Null
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = $folder } {
            param($Folder)
            Mock Invoke-PostureGraphRequest { @{} }
            $null = Invoke-PostureDefenderCollection -Folder $Folder -WarningAction SilentlyContinue
        }
        foreach ($f in 'def-08-critical-asset-approvals', 'def-09-exposed-devices', 'def-10-critical-credentials', 'def-11-linked-accounts') { Join-Path $folder "$f.json" | Should -Not -Exist }
    }
}
