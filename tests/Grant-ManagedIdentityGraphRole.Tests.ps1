# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# deploy/automation/Grant-ManagedIdentityGraphRole.ps1: the tenant it acts in, and the roles it gives the scheduled
# run's identity. Graph is mocked; nothing is sent. The deployment's other tests are in AutomationDeploy.Tests.ps1.
BeforeAll {
    $script:GrantPath = Join-Path $PSScriptRoot '..' 'deploy' 'automation' 'Grant-ManagedIdentityGraphRole.ps1'
    $script:Tid = '11111111-1111-1111-1111-111111111111'
    $script:Graph = '00000003-0000-0000-c000-000000000000'
    # The grant script against a fake Graph in tenant $script:Tid that exposes every role asked of it. Returns the
    # application roles it granted on Microsoft Graph.
    $script:GrantedGraphRoles = {
        param([hashtable] $With = @{})
        # Plain variables, not script ones: the mocks run inside the grant script, whose script scope is its own.
        $graphSent = [System.Collections.Generic.List[object]]::new()
        # Every role name the script names, read from its source, so the fake Graph exposes each one.
        $askedRoles = @([regex]::Matches((Get-Content -Raw -LiteralPath $script:GrantPath), "'([A-Za-z-]+\.[A-Za-z.]+|application_access)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        Mock Get-MgContext { [pscustomobject]@{ TenantId = '11111111-1111-1111-1111-111111111111'; Scopes = @('AppRoleAssignment.ReadWrite.All', 'Application.Read.All', 'RoleManagement.ReadWrite.Directory') } }
        Mock Write-Host { }
        Mock Invoke-MgGraphRequest {
            $graphSent.Add([pscustomobject]@{ Method = [string]$Method; Uri = [string]$Uri; Body = $Body })
            if ($Method -ne 'GET') { return @{} }
            if ($Uri -match 'appRoleAssignments$') { return @{ value = @() } }
            if ($Uri -match "servicePrincipals\?\`$filter=appId eq '([^']+)'") {
                # Each role is answered under its own name, so the grant can be read back; whatever is asked for exists.
                return @{ value = @(@{ id = "sp-$($Matches[1])"; appRoles = @($askedRoles | ForEach-Object { @{ id = "role:$_"; value = $_; allowedMemberTypes = @('Application') } }) }) }
            }
            if ($Uri -match 'roleDefinitions') { return @{ value = @(@{ id = 'def-global-reader'; displayName = 'Global Reader' }) } }
            if ($Uri -match 'roleAssignments\?') { return @{ value = @() } }
            throw "unexpected request $Uri"
        }
        $null = & $script:GrantPath -TenantId $script:Tid -PrincipalId '00000000-0000-0000-0000-000000000001' @With -WarningAction SilentlyContinue
        @($graphSent | Where-Object { $_.Method -eq 'POST' -and $_.Uri -match 'appRoleAssignments$' -and [string]$_.Body.resourceId -eq "sp-$($script:Graph)" } | ForEach-Object { [string]$_.Body.appRoleId -replace '^role:', '' })
    }
}

Describe 'Grant-ManagedIdentityGraphRole.ps1' {
    It 'takes the tenant it is meant for and refuses a Graph session in any other, before it reads or grants anything' {
        (Get-Command -Name $script:GrantPath).Parameters['TenantId'].Attributes.Where({ $_ -is [System.Management.Automation.ParameterAttribute] }).Mandatory | Should -BeTrue
        Mock Get-MgContext { [pscustomobject]@{ TenantId = '22222222-2222-2222-2222-222222222222'; Scopes = @('AppRoleAssignment.ReadWrite.All', 'Application.Read.All', 'RoleManagement.ReadWrite.Directory') } }
        Mock Invoke-MgGraphRequest { throw 'nothing should be sent' }
        { & $script:GrantPath -TenantId $script:Tid -PrincipalId '00000000-0000-0000-0000-000000000001' -IncludePosture } | Should -Throw '*The Graph session is in tenant 22222222-2222-2222-2222-222222222222; this script only runs in 11111111-1111-1111-1111-111111111111.*'
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly -Scope It
        Mock Get-MgContext { $null }
        { & $script:GrantPath -TenantId $script:Tid -PrincipalId '00000000-0000-0000-0000-000000000001' } | Should -Throw '*Connect-MgGraph -TenantId 11111111-1111-1111-1111-111111111111 first*'
    }

    It 'grants no Graph role the module no longer reads with, and the company branding read in place of Organization.Read.All' {
        $default = & $script:GrantedGraphRoles @{}
        $default | Should -Be @('Policy.Read.All', 'Directory.Read.All') -Because 'Directory.Read.All reads the groups and members the Conditional Access snapshot looks up'
        $posture = & $script:GrantedGraphRoles @{ IncludePosture = $true }
        $posture | Should -Not -Contain 'Group.Read.All'
        $posture | Should -Not -Contain 'Organization.Read.All'
        $posture | Should -Contain 'OrganizationalBranding.Read.All' -Because 'company branding takes this role for an application (verify the logo stream)'
        $posture | Should -Contain 'Application.Read.All' -Because 'a blueprint''s federated credentials take no other read'
    }

    It 'gives the identity every role the Conditional Access snapshot and the collection require before they start' {
        Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
        foreach ($case in @(@{ With = @{}; Command = 'snapshot' }, @{ With = @{ IncludePosture = $true }; Command = 'collection' })) {
            $roles = & $script:GrantedGraphRoles $case.With
            InModuleScope TenantKeep.Posture -Parameters @{ Roles = $roles; Command = $case.Command } {
                param($Roles, $Command)
                # An application's token lists its roles where a person's lists scopes.
                $script:TkpGrantedRoles = $Roles
                try {
                    Mock Get-MgContext { [pscustomobject]@{ TenantId = '11111111-1111-1111-1111-111111111111'; Account = 'identity'; AuthType = 'ManagedIdentity'; Scopes = $script:TkpGrantedRoles } }
                    Mock Invoke-MgGraphRequest { throw 'nothing is read in this test' }
                    Mock New-PostureEvidenceFolder { throw 'past the scope check' }
                    Mock Import-PostureProfile { throw 'past the scope check' }
                    if ($Command -eq 'snapshot') { { Export-PostureCaSnapshot -OutRoot ([System.IO.Path]::GetTempPath()) } | Should -Throw 'past the scope check' }
                    else { { Invoke-PostureCollection -ProfilePath 'profile.json' } | Should -Throw 'past the scope check' }
                }
                finally { Remove-Variable -Name TkpGrantedRoles -Scope Script -ErrorAction SilentlyContinue }
            }
        }
    }
}
