# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# deploy/setup/Remove-PostureStaleGrant.ps1: in a tenant that approved the TenantKeep app when it asked for more than
# it does now, the permissions app.json lists as retired are taken away, and nothing else. Graph is a stub; nothing
# is called.
BeforeAll {
    $script:Script = Join-Path $PSScriptRoot '..' 'deploy' 'setup' 'Remove-PostureStaleGrant.ps1'
    $script:AppJson = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'app.json'
    $script:Tid = '11111111-1111-1111-1111-111111111111'
    . (Join-Path $PSScriptRoot 'Fixtures' 'PlainText.ps1')
    $script:GraphReads = @(@((Get-Content -LiteralPath $script:AppJson -Raw | ConvertFrom-Json -AsHashtable)['resources'] | Where-Object { $_['name'] -eq 'graph' })[0]['scopes'])
    # A tenant that approved the app before 2026-11-23 and again before 2026-11-24. Retired since: Azure, Teams and
    # Power Platform (2026-11-23), and Group.Read.All and Organization.Read.All on Graph (2026-11-24). Beside them the
    # Graph grant holds names this copy of app.json does not know: Mail.Send, and Future.Read.All as a newer release
    # might ask for. One account approved only a retired name for itself, and the app holds a grant on an API no
    # manifest names. The stub keeps the tenant in a file, so nothing is held in a global variable and a second
    # PowerShell sees the same tenant.
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-stalegrant-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $env:TKP_GRANT_STATE = Join-Path $script:Root 'tenant.json'
    $env:TKP_GRANT_LOG = Join-Path $script:Root 'requests.jsonl'
    $script:ReadState = { Get-Content -LiteralPath $env:TKP_GRANT_STATE -Raw | ConvertFrom-Json -AsHashtable -Depth 10 }
    $script:WriteState = { param($State) Set-Content -LiteralPath $env:TKP_GRANT_STATE -Value (ConvertTo-Json -InputObject $State -Depth 10) }
    $script:ReadRequests = { @(Get-Content -LiteralPath $env:TKP_GRANT_LOG -ErrorAction SilentlyContinue | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable -Depth 10 }) }
    $script:Writes = { @(& $script:ReadRequests | Where-Object { $_['Method'] -ne 'GET' }) }
    $script:ScopeOf = { param([string] $Id) @(@((& $script:ReadState)['grants'] | Where-Object { $_['id'] -eq $Id })[0]['scope'] -split ' ' | Where-Object { $_ }) }
    $script:NewTenant = {
        Remove-Item -LiteralPath $env:TKP_GRANT_LOG -ErrorAction SilentlyContinue
        & $script:WriteState @{
            scopes       = @('DelegatedPermissionGrant.ReadWrite.All', 'Application.Read.All')
            hasApp       = $true
            registration = @()
            addAfterList = @{}
            grants       = @(
                @{ id = 'g-graph'; consentType = 'AllPrincipals'; principalId = $null; resourceId = 'api-graph'; scope = " $($script:GraphReads -join ' ') Group.Read.All Organization.Read.All DeviceLocalCredential.Read.All Mail.Send Future.Read.All email" }
                @{ id = 'g-azure'; consentType = 'AllPrincipals'; principalId = $null; resourceId = 'api-azure'; scope = 'user_impersonation' }
                @{ id = 'g-teams'; consentType = 'AllPrincipals'; principalId = $null; resourceId = 'api-teams'; scope = 'user_impersonation' }
                @{ id = 'g-power'; consentType = 'AllPrincipals'; principalId = $null; resourceId = 'api-power'; scope = 'User' }
                @{ id = 'g-pbi'; consentType = 'AllPrincipals'; principalId = $null; resourceId = 'api-pbi'; scope = 'Tenant.Read.All' }
                @{ id = 'g-user'; consentType = 'Principal'; principalId = 'user-1'; resourceId = 'api-azure'; scope = 'user_impersonation' }
                @{ id = 'g-mine'; consentType = 'Principal'; principalId = 'user-2'; resourceId = 'api-graph'; scope = 'Group.Read.All' }
                @{ id = 'g-other'; consentType = 'AllPrincipals'; principalId = $null; resourceId = 'api-other'; scope = 'Records.Manage' }
            )
        }
    }
    $script:Change = { param([scriptblock] $Edit) $state = & $script:ReadState; & $Edit $state; & $script:WriteState $state }
    # A copy of app.json changed by $Edit, as an older or a newer release would ship it.
    $script:ManifestCopy = {
        param([string] $Name, [scriptblock] $Edit)
        $m = Get-Content -LiteralPath $script:AppJson -Raw | ConvertFrom-Json -AsHashtable -Depth 10
        & $Edit $m
        $path = Join-Path $script:Root "$Name.json"
        Set-Content -LiteralPath $path -Value (ConvertTo-Json -InputObject $m -Depth 10)
        $path
    }
    # The script in a PowerShell of its own, with $Answer typed at its prompt: the only way to answer a confirmation
    # the way a person does. The stubs below go with it, and the tenant is in the same file.
    $script:RunAnswering = {
        param([string] $Answer)
        $runner = Join-Path $script:Root 'answer.ps1'
        $stubs = foreach ($name in 'Get-MgContext', 'Invoke-MgGraphRequest') { "function $name {$((Get-Item "Function:\$name").ScriptBlock)}" }
        Set-Content -LiteralPath $runner -Value (@('param([string] $Script, [string] $TenantId, [string] $AppJson)') + @($stubs) + '& $Script -TenantId $TenantId -AppJsonPath $AppJson')
        @($Answer | & (Get-Process -Id $PID).Path -NoProfile -File $runner -Script $script:Script -TenantId $script:Tid -AppJson $script:AppJson 2>&1 | ForEach-Object { [string]$_ } | ConvertTo-PlainText)
    }
    function global:Get-MgContext { [pscustomobject]@{ TenantId = '11111111-1111-1111-1111-111111111111'; Account = 'admin@contoso.example'; Scopes = @((Get-Content -LiteralPath $env:TKP_GRANT_STATE -Raw | ConvertFrom-Json -AsHashtable -Depth 10)['scopes']) } }
    function global:Invoke-MgGraphRequest {
        param([string] $Method = 'GET', [string] $Uri, $Body, [string] $ContentType, [string] $OutputType)
        Add-Content -WhatIf:$false -LiteralPath $env:TKP_GRANT_LOG -Value (ConvertTo-Json -InputObject @{ Method = $Method; Uri = $Uri; Body = $(if ($Body) { $Body | ConvertFrom-Json -AsHashtable }) } -Depth 10 -Compress)
        $state = Get-Content -LiteralPath $env:TKP_GRANT_STATE -Raw | ConvertFrom-Json -AsHashtable -Depth 10
        $apis = @{
            'api-graph' = @{ appId = '00000003-0000-0000-c000-000000000000'; displayName = 'Microsoft Graph' }
            'api-azure' = @{ appId = '797f4846-ba00-4fd7-ba43-dac1f8f63013'; displayName = 'Windows Azure Service Management API' }
            'api-teams' = @{ appId = '48ac35b8-9aa8-4d74-927d-1f4a14a0b239'; displayName = 'Skype and Teams Tenant Admin API' }
            'api-power' = @{ appId = '475226c6-020e-4fb2-8a90-7a972cbfc1d4'; displayName = 'PowerApps Service' }
            'api-pbi'   = @{ appId = '00000009-0000-0000-c000-000000000000'; displayName = 'Power BI Service' }
            'api-other' = @{ appId = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'; displayName = 'Contoso Records API' }
        }
        $save = { Set-Content -WhatIf:$false -LiteralPath $env:TKP_GRANT_STATE -Value (ConvertTo-Json -InputObject $state -Depth 10) }
        $u = [uri]::UnescapeDataString($Uri)
        if ($Method -eq 'GET' -and $u -match "/servicePrincipals\?\`$filter=appId eq '") { return @{ value = @($(if ($state['hasApp']) { @{ id = 'sp-app'; displayName = 'TenantKeep' } })) } }
        if ($Method -eq 'GET' -and $u -match '/servicePrincipals/([a-z-]+)\?') { return $apis[$Matches[1]] }
        # Two pages, so the script is seen to follow the next link.
        if ($Method -eq 'GET' -and $u -match "/oauth2PermissionGrants\?\`$filter=clientId eq 'sp-app'$") { return @{ value = @(@($state['grants']) | Select-Object -First 3); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants?page=2' } }
        if ($Method -eq 'GET' -and $u -match '/oauth2PermissionGrants\?page=2$') {
            $answer = @{ value = @(@($state['grants']) | Select-Object -Skip 3) }
            # An administrator approves more while the script waits for its answer: the tenant changes after the
            # list was read, and only a read made just before a change sees it.
            $later = Get-Content -LiteralPath $env:TKP_GRANT_STATE -Raw | ConvertFrom-Json -AsHashtable -Depth 10
            if ($later['addAfterList'] -and $later['addAfterList'].get_Count() -gt 0) {
                foreach ($g in @($later['grants'])) { if ($later['addAfterList'].Contains($g['id'])) { $g['scope'] = "$($g['scope']) $($later['addAfterList'][$g['id']])" } }
                $later['addAfterList'] = @{}
                Set-Content -WhatIf:$false -LiteralPath $env:TKP_GRANT_STATE -Value (ConvertTo-Json -InputObject $later -Depth 10)
            }
            return $answer
        }
        if ($Method -eq 'GET' -and $u -match '/oauth2PermissionGrants/(g-[a-z]+)$') {
            $id = $Matches[1]; $found = @(@($state['grants']) | Where-Object { $_['id'] -eq $id })
            if ($found.Count -eq 0) { throw 'Response status code does not indicate success: NotFound (Not Found).' }
            return $found[0]
        }
        if ($Method -eq 'GET' -and $u -match "/applications\?\`$filter=appId eq '") { return @{ value = @($state['registration']) } }
        if ($Method -eq 'DELETE' -and $u -match '/oauth2PermissionGrants/(g-[a-z]+)$') { $id = $Matches[1]; $state['grants'] = @(@($state['grants']) | Where-Object { $_['id'] -ne $id }); & $save; return $null }
        if ($Method -eq 'PATCH' -and $u -match '/oauth2PermissionGrants/(g-[a-z]+)$') { $id = $Matches[1]; @(@($state['grants']) | Where-Object { $_['id'] -eq $id })[0]['scope'] = [string]($Body | ConvertFrom-Json).scope; & $save; return $null }
        throw "Stub has no answer for $Method $u"
    }
}

AfterAll {
    Remove-Item Function:\Get-MgContext, Function:\Invoke-MgGraphRequest -ErrorAction SilentlyContinue
    Remove-Item Env:TKP_GRANT_STATE, Env:TKP_GRANT_LOG -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'Remove-PostureStaleGrant.ps1' {
    BeforeEach { & $script:NewTenant }

    It 'removes the retired permissions, for the organisation and for one account, and keeps every other one' {
        $out = (& $script:Script -TenantId $script:Tid -AppJsonPath $script:AppJson -Confirm:$false 6>&1) -join "`n"
        $writes = & $script:Writes
        @($writes | Where-Object { $_['Method'] -eq 'DELETE' } | ForEach-Object { ($_['Uri'] -split '/')[-1] }) | Should -Be @('g-azure', 'g-teams', 'g-power', 'g-user', 'g-mine') -Because 'a grant left with nothing is deleted'
        $patch = @($writes | Where-Object { $_['Method'] -eq 'PATCH' })
        $patch.Count | Should -Be 1
        $patch[0]['Uri'] | Should -Match '/oauth2PermissionGrants/g-graph$'
        $kept = @($patch[0]['Body']['scope'] -split ' ')
        $kept | Should -Not -Contain 'Group.Read.All'
        $kept | Should -Not -Contain 'Organization.Read.All'
        foreach ($scope in $script:GraphReads) { $kept | Should -Contain $scope }
        $kept | Should -Contain 'DeviceLocalCredential.Read.All' -Because 'what the product sharing the app asks for is kept'
        $kept | Should -Contain 'email'
        @($writes | Where-Object { $_['Method'] -notin 'DELETE', 'PATCH' }).Count | Should -Be 0 -Because 'the script only removes; it never grants'
        @($writes | Where-Object { $_['Uri'] -match 'g-pbi|g-other' }).Count | Should -Be 0 -Because 'Tenant.Read.All is asked for, and nothing on an API no manifest names is retired'
        $out | Should -Match 'Removed from Windows Azure Service Management API, granted for the organisation: user_impersonation'
        $out | Should -Match 'Removed from Windows Azure Service Management API, granted for one account \(object id user-1\): user_impersonation'
        $out | Should -Match 'Removed from Microsoft Graph, granted for the organisation: Group\.Read\.All, Organization\.Read\.All'
        $out | Should -Match 'Power BI Service: Tenant\.Read\.All'
        $out | Should -Match "Clean: in tenant 11111111-1111-1111-1111-111111111111, TenantKeep holds no permission app\.json lists as retired \(7 permission\(s\) removed\)\."
        @((& $script:ReadState)['grants'] | ForEach-Object { $_['id'] }) | Should -Be @('g-graph', 'g-pbi', 'g-other')
    }

    It 'removes Reports.Read.All and ReportSettings.Read.All, retired on 2026-11-30, and Sites.Read.All, retired on 2026-11-21' {
        # A tenant that approved the app on 2026-11-29, when the two were on it, holds them; one that approved it before
        # 2026-11-21 holds the first and Sites.Read.All.
        & $script:Change { param($state) @($state['grants'] | Where-Object { $_['id'] -eq 'g-graph' })[0]['scope'] += ' Reports.Read.All ReportSettings.Read.All Sites.Read.All' }
        $out = (& $script:Script -TenantId $script:Tid -AppJsonPath $script:AppJson -Confirm:$false 6>&1) -join "`n"
        $graph = & $script:ScopeOf 'g-graph'
        foreach ($name in 'Reports.Read.All', 'ReportSettings.Read.All', 'Sites.Read.All') {
            $graph | Should -Not -Contain $name
            $out | Should -Match "Removed from Microsoft Graph, granted for the organisation: (\S+, )*$([regex]::Escape($name))"
        }
        $graph | Should -Contain 'Policy.Read.All' -Because 'a permission the app asks for is not the cleanup''s to take away'
    }

    It 'keeps a permission the app.json on this machine does not know, so a copy from an older release removes nothing newer' {
        # Mail.Send and Future.Read.All are on no list in this copy. The script once removed every name its copy of
        # app.json did not name, so a copy from an older release took away what a newer one, or TenantKeep On-Call,
        # had added since.
        $null = & $script:Script -TenantId $script:Tid -AppJsonPath $script:AppJson -Confirm:$false 6>&1
        $graph = & $script:ScopeOf 'g-graph'
        $graph | Should -Contain 'Mail.Send' -Because 'a name no list names is not this script''s to take away'
        $graph | Should -Contain 'Future.Read.All'
        (& $script:ScopeOf 'g-other') | Should -Be @('Records.Manage')

        # An older copy: before the agent permissions were added, and with no product sharing the app.
        & $script:NewTenant
        $older = & $script:ManifestCopy 'older' {
            param($m)
            $m.Remove('sharedWith')
            $g = @($m['resources'] | Where-Object { $_['name'] -eq 'graph' })[0]
            $g['scopes'] = @($g['scopes'] | Where-Object { $_ -notlike 'AgentIdentity*' })
        }
        $null = & $script:Script -TenantId $script:Tid -AppJsonPath $older -Confirm:$false 6>&1
        $graph = & $script:ScopeOf 'g-graph'
        foreach ($scope in 'AgentIdentity.Read.All', 'AgentIdentityBlueprint.Read.All', 'DeviceLocalCredential.Read.All') { $graph | Should -Contain $scope -Because "the older copy does not know $scope, and keeps it" }
        $graph | Should -Not -Contain 'Group.Read.All'

        # A copy from before the retired list: it names nothing to remove, and removes nothing.
        & $script:NewTenant
        $before = & $script:ManifestCopy 'before-retired' { param($m) $m.Remove('retired') }
        $out = (& $script:Script -TenantId $script:Tid -AppJsonPath $before -Confirm:$false 6>&1) -join "`n"
        @(& $script:Writes).Count | Should -Be 0
        $out | Should -Match 'before-retired\.json lists no permission as retired: there is nothing to remove\.'
    }

    It 'lists every change before it asks, asks before the first one, and changes nothing when the answer is No' {
        $binding = @((Get-Command -Name $script:Script).ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] })[0]
        $binding.ConfirmImpact | Should -Be 'High' -Because 'PowerShell then asks by default, and a script passes -Confirm:$false'
        $lines = & $script:RunAnswering 'N'
        @(& $script:Writes).Count | Should -Be 0 -Because 'nothing is deleted or updated until the question is answered Yes'
        @((& $script:ReadState)['grants']).Count | Should -Be 8
        # Where the question was answered: the line the typed N is echoed on. On macOS and Linux the question comes
        # first in the captured output, its choices ending in (default is "Y"): with the N after them. On Windows the
        # console host writes the question to the console and not to the redirected output, and the N comes on a line
        # of its own (CI, windows-latest, 2026-12-03; why the host does so is (verify)).
        $asked = [array]::FindIndex([string[]]$lines, [Predicate[string]] { param($l) $l -cmatch '^(.*\(default is "Y"\):)?N$' })
        $asked | Should -BeGreaterThan 0 -Because "the script asks; it printed:`n$($lines -join "`n")"
        if (-not $IsWindows) { @($lines[0..$asked]) -join "`n" | Should -Match 'Are you sure you want to perform this action\?' }
        $before = @($lines[0..($asked - 1)]) -join "`n"
        $before | Should -Match 'Microsoft Graph, granted for the organisation: remove Group\.Read\.All, Organization\.Read\.All; the grant keeps its other \d+ permission\(s\)'
        $before | Should -Match 'Windows Azure Service Management API, granted for one account \(object id user-1\): remove user_impersonation; the grant is then empty and is deleted'
        $before | Should -Match 'PowerApps Service, granted for the organisation: remove User; the grant is then empty and is deleted'
        $before | Should -Match 'Every other permission stays'
        @($lines) -join "`n" | Should -Match 'Nothing was changed\.'
        @($lines) -join "`n" | Should -Match 'Not clean yet: 7 retired permission\(s\) are still granted\. Run again and answer Yes to remove them\.'
    }

    It 'changes nothing under -WhatIf, lists what it would change and says the tenant is not clean yet' {
        $out = (& $script:Script -TenantId $script:Tid -AppJsonPath $script:AppJson -WhatIf 6>&1) -join "`n"
        @(& $script:Writes).Count | Should -Be 0
        @((& $script:ReadState)['grants']).Count | Should -Be 8
        $out | Should -Match 'Skype and Teams Tenant Admin API, granted for the organisation: remove user_impersonation; the grant is then empty and is deleted'
        $out | Should -Match 'Not clean yet: 7 retired permission\(s\) are still granted\. Run again without -WhatIf to remove them\.'
        $out | Should -Not -Match 'Clean: in tenant'
    }

    It 'keeps a permission approved while the question waited' {
        # The list is read, then the administrator answers; in between, someone approves TenantKeep On-Call for one
        # more read on the Graph grant, and an account approves something for itself on a grant about to be deleted.
        & $script:Change { param($state) $state['addAfterList'] = @{ 'g-graph' = 'Later.Read.All'; 'g-mine' = 'User.Read' } }
        $null = & $script:Script -TenantId $script:Tid -AppJsonPath $script:AppJson -Confirm:$false 6>&1
        $writes = & $script:Writes
        @(& $script:ScopeOf 'g-graph') | Should -Contain 'Later.Read.All' -Because 'each grant is read again just before it is changed'
        @($writes | Where-Object { $_['Method'] -eq 'DELETE' -and $_['Uri'] -match 'g-mine$' }).Count | Should -Be 0 -Because 'the grant is no longer left with nothing'
        @(& $script:ScopeOf 'g-mine') | Should -Be @('User.Read')
    }

    It 'finds nothing to do on a second run' {
        $null = & $script:Script -TenantId $script:Tid -AppJsonPath $script:AppJson -Confirm:$false 6>&1
        Remove-Item -LiteralPath $env:TKP_GRANT_LOG
        $out = (& $script:Script -TenantId $script:Tid -AppJsonPath $script:AppJson 6>&1) -join "`n"
        @(& $script:Writes).Count | Should -Be 0 -Because 'with nothing to change it does not ask and does not write'
        $out | Should -Match 'Clean: in tenant .+ TenantKeep holds no permission app\.json lists as retired\.$'
    }

    It 'says when the registration itself still lists an API whose permissions were all retired, where the registration lives in this tenant' {
        & $script:Change { param($state) $state['registration'] = @(@{ id = 'obj-1'; requiredResourceAccess = @(@{ resourceAppId = '00000003-0000-0000-c000-000000000000' }, @{ resourceAppId = '797f4846-ba00-4fd7-ba43-dac1f8f63013' }, @{ resourceAppId = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee' }) }) }
        $out = (& $script:Script -TenantId $script:Tid -AppJsonPath $script:AppJson -Confirm:$false -WarningVariable warnings -WarningAction SilentlyContinue 6>&1) -join "`n"
        @($warnings | Where-Object { "$_" -match 'still lists 1 API\(s\) whose every permission app\.json retired \(797f4846-ba00-4fd7-ba43-dac1f8f63013\)\. Run deploy/setup/New-PostureClientApp\.ps1' }).Count | Should -Be 1 -Because 'an API no list names may be a newer release''s, so only a retired one is named'
        $out | Should -Match 'The grants in this tenant are clean \(7 permission\(s\) removed\); the registration is not yet\.'
        $out | Should -Not -Match 'Clean: in tenant'
    }

    It 'refuses a session in another tenant or without the permission to remove a grant, and does nothing where the app is not' {
        { & $script:Script -TenantId '22222222-2222-2222-2222-222222222222' -AppJsonPath $script:AppJson } | Should -Throw '*only runs in 22222222*'
        & $script:Change { param($state) $state['scopes'] = @('Application.Read.All') }
        { & $script:Script -TenantId $script:Tid -AppJsonPath $script:AppJson } | Should -Throw '*needs DelegatedPermissionGrant.ReadWrite.All*'
        & $script:Change { param($state) $state['scopes'] = @('DelegatedPermissionGrant.ReadWrite.All') }
        { & $script:Script -TenantId $script:Tid -AppJsonPath $script:AppJson } | Should -Throw '*needs Application.Read.All*'
        @(& $script:ReadRequests).Count | Should -Be 0 -Because 'the refusals come before any request'
        # The session the registration script asks for reads applications too, and is enough here.
        & $script:Change { param($state) $state['scopes'] = @('DelegatedPermissionGrant.ReadWrite.All', 'Application.ReadWrite.All'); $state['hasApp'] = $false }
        $out = (& $script:Script -TenantId $script:Tid -AppJsonPath $script:AppJson 6>&1) -join "`n"
        $out | Should -Match 'is not in this tenant: there is nothing to remove'
        @(& $script:Writes).Count | Should -Be 0
    }
}
