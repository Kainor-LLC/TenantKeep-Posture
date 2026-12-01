# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-zterest-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    # One check's result on the files given, under the standard baseline.
    $script:Judge = {
        param([string] $Id, [System.Collections.IDictionary] $Files, [string] $Model = 'hybrid-connect', [string[]] $Licenses = @('P1'))
        $dir = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($name in @($Files.get_Keys())) { ConvertTo-Json -InputObject $Files[$name] -Depth 8 | Set-Content -LiteralPath (Join-Path $dir "$name.json") }
        $profilePath = Join-Path $dir 'profile.json'
        @{ version = 1; identityModel = $Model; licenses = $Licenses } | ConvertTo-Json | Set-Content -LiteralPath $profilePath
        $domain = $(if ($Id -like 'HY-*') { 'hybrid' } else { 'identity' })
        $run = Invoke-PostureChecks -Evidence $dir -ProfilePath $profilePath -Domain $domain -PassThru
        @($run.results | Where-Object { $_.id -eq $Id })[0]
    }
    $script:SyncRole = 'd29b2b05-8046-44ba-8758-1e26182fcf32'
    $script:Assignment = { param([string] $PrincipalId, [string] $Type = 'user', [string] $RoleId = $script:SyncRole) [ordered]@{ Role = 'Directory Synchronization Accounts'; RoleDefinitionId = $RoleId; AssignmentType = 'Assigned'; PrincipalType = $Type; PrincipalName = "Sync $PrincipalId"; PrincipalUpn = "sync_$PrincipalId@contoso.example"; PrincipalId = $PrincipalId } }
    $script:Hybrid = { param($Assignments, $Users) $f = [ordered]@{ '01-onprem-sync-features' = @(@{ id = 't'; features = @{ passwordSyncEnabled = $true } }); '04-role-assignments-active' = @($Assignments) }; if ($null -ne $Users) { $f['06-users'] = @($Users) }; $f }
    $script:Other = & $script:Assignment 'ga' 'user' '62e90394-69f5-4237-9190-012177145e10'
    $script:AllLogs = 'AuditLogs', 'SignInLogs', 'NonInteractiveUserSignInLogs', 'ServicePrincipalSignInLogs', 'ManagedIdentitySignInLogs', 'ProvisioningLogs', 'ADFSSignInLogs', 'RiskyUsers', 'UserRiskEvents', 'NetworkAccessTrafficLogs', 'RiskyServicePrincipals', 'ServicePrincipalRiskEvents', 'EnrichedOffice365AuditLogs', 'MicrosoftGraphActivityLogs', 'RemoteNetworkHealthLogs'
    $script:Setting = { param([string] $Name, [string[]] $Categories) [ordered]@{ Name = $Name; WorkspaceId = '/subscriptions/s/workspaces/law'; EventHub = $null; StorageAccountId = $null; Categories = @($Categories) } }
}

AfterAll {
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
    if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

Describe 'Every Entra log category Microsoft lists is exported (ID-073, Zero Trust 21860)' {
    It 'passes when the settings together export all fifteen' {
        $r = & $script:Judge 'ID-073' @{ 'az-09-entra-diagnostic-settings' = @((& $script:Setting 'a' $script:AllLogs[0..6]), (& $script:Setting 'b' $script:AllLogs[7..14])) }
        $r.status | Should -Be 'pass' -Because $r.reason
    }

    It 'fails when any one is missing, and names it: <_>' -ForEach 'AuditLogs', 'SignInLogs', 'NonInteractiveUserSignInLogs', 'ServicePrincipalSignInLogs', 'ManagedIdentitySignInLogs', 'ProvisioningLogs', 'ADFSSignInLogs', 'RiskyUsers', 'UserRiskEvents', 'NetworkAccessTrafficLogs', 'RiskyServicePrincipals', 'ServicePrincipalRiskEvents', 'EnrichedOffice365AuditLogs', 'MicrosoftGraphActivityLogs', 'RemoteNetworkHealthLogs' {
        $missing = $_
        $r = & $script:Judge 'ID-073' @{ 'az-09-entra-diagnostic-settings' = @((& $script:Setting 'a' @($script:AllLogs | Where-Object { $_ -ne $missing }))) }
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { $_.name }) | Should -Be @($missing)
    }

    It 'fails a tenant with no diagnostic setting, on all fifteen' {
        $r = & $script:Judge 'ID-073' @{ 'az-09-entra-diagnostic-settings' = @() }
        $r.status | Should -Be 'fail'
        $r.affectedCount | Should -Be 15
    }

    It 'has no answer when a setting does not say what it exports, unless the others export everything, and none without the file' {
        $silent = & $script:Setting 'b' @(); $silent.Remove('Categories')
        (& $script:Judge 'ID-073' @{ 'az-09-entra-diagnostic-settings' = @((& $script:Setting 'a' $script:AllLogs[0..3]), $silent) }).status | Should -Be 'notEvaluated'
        (& $script:Judge 'ID-073' @{ 'az-09-entra-diagnostic-settings' = @((& $script:Setting 'a' $script:AllLogs), $silent) }).status | Should -Be 'pass'
        $none = & $script:Judge 'ID-073' @{ '04-role-assignments-active' = @($script:Other) }
        $none.status | Should -Be 'notEvaluated'
        $none.reason | Should -Match 'az-09-entra-diagnostic-settings\.json'
    }
}

Describe 'Entra Connect signs in as an application (HY-035, Zero Trust 24570)' {
    It 'fails an enabled user account in a directory synchronization role, and names it' -ForEach @(
        @{ RoleId = 'd29b2b05-8046-44ba-8758-1e26182fcf32' }, @{ RoleId = 'a92aed5d-d78a-4d16-b381-09adb37eb3b0' }
    ) {
        $r = & $script:Judge 'HY-035' (& $script:Hybrid @($script:Other, (& $script:Assignment 'u1' 'user' $RoleId)) @(@{ Id = 'u1'; AccountEnabled = $true }))
        $r.status | Should -Be 'fail'
        @($r.affected | ForEach-Object { $_.name }) | Should -Be @('sync_u1@contoso.example')
    }

    It 'passes when only an application, or a disabled account, holds the role, and when nobody does' {
        (& $script:Judge 'HY-035' (& $script:Hybrid @($script:Other, (& $script:Assignment 'sp' 'servicePrincipal')) $null)).status | Should -Be 'pass' -Because 'no user holds the role, so the user list is not needed'
        (& $script:Judge 'HY-035' (& $script:Hybrid @($script:Other, (& $script:Assignment 'u1')) @(@{ Id = 'u1'; AccountEnabled = $false }))).status | Should -Be 'pass'
        (& $script:Judge 'HY-035' (& $script:Hybrid @($script:Other) $null)).status | Should -Be 'pass'
    }

    It 'counts an account that holds both roles once' {
        (& $script:Judge 'HY-035' (& $script:Hybrid @((& $script:Assignment 'u1'), (& $script:Assignment 'u1' 'user' 'a92aed5d-d78a-4d16-b381-09adb37eb3b0')) @(@{ Id = 'u1'; AccountEnabled = $true }))).affectedCount | Should -Be 1
    }

    It 'has no answer when whether the account is on is not known: <Case>' -ForEach @(
        @{ Case = 'users not collected'; Users = $null }
        @{ Case = 'the account is not in the list'; Users = @(@{ Id = 'someone'; AccountEnabled = $true }) }
        @{ Case = 'the row does not say'; Users = @(@{ Id = 'u1' }) }
    ) {
        $r = & $script:Judge 'HY-035' (& $script:Hybrid @((& $script:Assignment 'u1')) $Users)
        $r.status | Should -Be 'notEvaluated'
        $r.reason | Should -Match 'sync_u1@contoso\.example'
    }

    It 'has no answer when a row does not say which role or what holds it, and still fails on an account it knows' {
        foreach ($key in 'RoleDefinitionId', 'PrincipalType', 'PrincipalId') {
            $row = & $script:Assignment 'u2'; $row.Remove($key)
            (& $script:Judge 'HY-035' (& $script:Hybrid @($row) @(@{ Id = 'u1'; AccountEnabled = $true }))).status | Should -Be 'notEvaluated' -Because "$key is missing"
            (& $script:Judge 'HY-035' (& $script:Hybrid @($row, (& $script:Assignment 'u1')) @(@{ Id = 'u1'; AccountEnabled = $true }))).status | Should -Be 'fail' -Because "u1 is known, whatever the row without $key is"
        }
        (& $script:Judge 'HY-035' (& $script:Hybrid @() @())).status | Should -Be 'notEvaluated' -Because 'every tenant has a role assignment, so an empty list was not read whole'
    }

    It 'has no answer without the role assignments, and does not apply to a tenant that syncs with cloud sync or not at all' {
        (& $script:Judge 'HY-035' @{ '01-onprem-sync-features' = @(@{ id = 't'; features = @{} }) }).status | Should -Be 'notEvaluated'
        foreach ($model in 'hybrid-cloud-sync', 'cloud-only') { (& $script:Judge 'HY-035' (& $script:Hybrid @((& $script:Assignment 'u1')) @(@{ Id = 'u1'; AccountEnabled = $true })) $model).status | Should -Be 'notApplicable' -Because $model }
    }
}
