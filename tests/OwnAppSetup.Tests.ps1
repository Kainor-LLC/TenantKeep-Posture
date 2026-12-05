# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# deploy/setup/New-PostureOwnApp.ps1: the customer's own single-tenant registration for TenantKeep Posture, from
# app.json or app-services.json, with Graph stood in for by a stub that keeps the tenant's state in a file.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Script = Join-Path $PSScriptRoot '..' 'deploy' 'setup' 'New-PostureOwnApp.ps1'
    $script:MainManifest = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'app.json'
    $script:ServicesManifest = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'app-services.json'
    $script:Tid = '11111111-1111-1111-1111-111111111111'
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-ownapp-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
    $env:TKP_OWNAPP_LOG = Join-Path $script:Root 'requests.jsonl'
    $env:TKP_OWNAPP_STATE = Join-Path $script:Root 'state.json'
    $script:Requests = { @(Get-Content -LiteralPath $env:TKP_OWNAPP_LOG -ErrorAction SilentlyContinue | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable -Depth 20 }) }
    $script:Writes = { @(& $script:Requests | Where-Object { $_['Method'] -ne 'GET' }) }
    $script:State = { Get-Content -Raw -LiteralPath $env:TKP_OWNAPP_STATE | ConvertFrom-Json -AsHashtable -Depth 20 }
    $script:Reset = {
        param([hashtable] $State = @{})
        foreach ($k in 'apps', 'sps', 'grants') { if (-not $State.ContainsKey($k)) { $State[$k] = @() } }
        $State | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $env:TKP_OWNAPP_STATE
        Remove-Item -LiteralPath $env:TKP_OWNAPP_LOG -ErrorAction SilentlyContinue
    }
    $env:TKP_OWNAPP_TENANT = $script:Tid
    $env:TKP_OWNAPP_SCOPES = 'Application.ReadWrite.All'
    function global:Get-MgContext { [pscustomobject]@{ TenantId = $env:TKP_OWNAPP_TENANT; Account = 'admin@contoso.example'; Scopes = @($env:TKP_OWNAPP_SCOPES -split ',') } }
    function global:Invoke-MgGraphRequest {
        param([string] $Method = 'GET', [string] $Uri, $Body, [string] $ContentType, [string] $OutputType)
        $parsed = $(if ($Body) { $Body | ConvertFrom-Json -AsHashtable -Depth 20 })
        Add-Content -WhatIf:$false -LiteralPath $env:TKP_OWNAPP_LOG -Value (ConvertTo-Json -InputObject @{ Method = $Method; Uri = $Uri; Body = $parsed } -Depth 20 -Compress)
        $state = Get-Content -Raw -LiteralPath $env:TKP_OWNAPP_STATE | ConvertFrom-Json -AsHashtable -Depth 20
        $save = { $state | ConvertTo-Json -Depth 20 | Set-Content -WhatIf:$false -LiteralPath $env:TKP_OWNAPP_STATE }
        $u = [uri]::UnescapeDataString($Uri)
        if ($Method -eq 'GET' -and $u -match "servicePrincipals\?\`$filter=appId eq '([0-9a-fA-F-]+)'") {
            $appId = $Matches[1]
            $own = @($state['sps'] | Where-Object { $_['appId'] -eq $appId })
            if ($own.Count -gt 0) { return @{ value = @($own[0]) } }
            # A resource exposes what either shipped manifest names for it, and one older Graph permission a rerun
            # takes off.
            $all = @((Get-Content -Raw (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'app.json') | ConvertFrom-Json -AsHashtable)['resources']) + @((Get-Content -Raw (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'app-services.json') | ConvertFrom-Json -AsHashtable)['resources'])
            # TKP_OWNAPP_NOSP names an API with no service principal in the tenant; TKP_OWNAPP_HIDE a permission no
            # API exposes.
            $mine = @($all | Where-Object { $_['appId'] -eq $appId -and $appId -notin @("$env:TKP_OWNAPP_NOSP" -split ',') })
            if ($mine.Count -eq 0) { return @{ value = @() } }
            $values = @(@($mine | ForEach-Object { $_['scopes'] }) + @($(if ($appId -eq '00000003-0000-0000-c000-000000000000') { 'Old.Read.All', 'Mail.Send', 'Reports.Read.All' })) | Select-Object -Unique | Where-Object { $_ -notin @("$env:TKP_OWNAPP_HIDE" -split ',') })
            return @{ value = @(@{ id = "sp-$appId"; appId = $appId; displayName = $mine[0]['label']; oauth2PermissionScopes = @($values | ForEach-Object { @{ id = "id-$_"; value = $_ } }) }) }
        }
        if ($Method -eq 'GET' -and $u -match "applications\?\`$filter=displayName eq '(.+)'&") {
            $name = $Matches[1] -replace "''", "'"
            return @{ value = @($state['apps'] | Where-Object { $_['displayName'] -eq $name }) }
        }
        if ($Method -eq 'POST' -and $u -match 'applications$') {
            $new = $parsed; $new['id'] = "obj-$(@($state['apps']).Count + 1)"; $new['appId'] = "aaaaaaaa-0000-0000-0000-00000000000$(@($state['apps']).Count + 1)"
            $state['apps'] = @(@($state['apps']) + @($new)); & $save
            return $new
        }
        if ($Method -eq 'PATCH' -and $u -match 'applications/(obj-\d+)$') {
            $id = $Matches[1]
            foreach ($a in @($state['apps'])) { if ($a['id'] -eq $id) { foreach ($k in @($parsed.Keys)) { $a[$k] = $parsed[$k] } } }
            & $save
            return $null
        }
        if ($Method -eq 'POST' -and $u -match 'servicePrincipals$') {
            $sp = @{ id = "own-sp-$($parsed['appId'])"; appId = $parsed['appId'] }
            $state['sps'] = @(@($state['sps']) + @($sp)); & $save
            return $sp
        }
        if ($Method -eq 'GET' -and $u -match "oauth2PermissionGrants\?\`$filter=clientId eq '([^']+)' and resourceId eq '([^']+)'") {
            $c = $Matches[1]; $r = $Matches[2]
            return @{ value = @($state['grants'] | Where-Object { $_['clientId'] -eq $c -and $_['resourceId'] -eq $r }) }
        }
        if ($Method -eq 'POST' -and $u -match 'oauth2PermissionGrants$') {
            $g = $parsed; $g['id'] = "grant-$(@($state['grants']).Count + 1)"
            $state['grants'] = @(@($state['grants']) + @($g)); & $save
            return $g
        }
        if ($Method -eq 'PATCH' -and $u -match 'oauth2PermissionGrants/(grant-\d+)$') {
            $id = $Matches[1]
            foreach ($g in @($state['grants'])) { if ($g['id'] -eq $id) { $g['scope'] = $parsed['scope'] } }
            & $save
            return $null
        }
        throw "Stub has no answer for $Method $u"
    }
    $script:GraphScopes = @(@((Get-Content -Raw $script:MainManifest | ConvertFrom-Json -AsHashtable)['resources'] | Where-Object { $_['name'] -eq 'graph' })[0]['scopes'])
}

AfterAll {
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item Function:\Get-MgContext, Function:\Invoke-MgGraphRequest -ErrorAction SilentlyContinue
    Remove-Item Env:TKP_OWNAPP_LOG, Env:TKP_OWNAPP_STATE, Env:TKP_OWNAPP_TENANT, Env:TKP_OWNAPP_SCOPES, Env:TKP_OWNAPP_NOSP, Env:TKP_OWNAPP_HIDE -ErrorAction SilentlyContinue
    Remove-Module TenantKeep.Posture -Force -ErrorAction SilentlyContinue
}

Describe 'New-PostureOwnApp.ps1' {
    BeforeEach {
        & $script:Reset
        $env:TKP_OWNAPP_TENANT = $script:Tid
        $env:TKP_OWNAPP_SCOPES = 'Application.ReadWrite.All'
        $env:TKP_OWNAPP_NOSP = ''
        $env:TKP_OWNAPP_HIDE = ''
    }

    It 'refuses a Graph session in another tenant, before it reads or writes anything there' {
        $env:TKP_OWNAPP_TENANT = '22222222-2222-2222-2222-222222222222'
        { & $script:Script -TenantId $script:Tid 6>$null 3>$null } | Should -Throw '*tenant 22222222-2222-2222-2222-222222222222*only runs in 11111111-1111-1111-1111-111111111111*'
        @(& $script:Requests).Count | Should -Be 0
    }

    It 'refuses a session without Application.ReadWrite.All' {
        $env:TKP_OWNAPP_SCOPES = 'Application.Read.All'
        { & $script:Script -TenantId $script:Tid 6>$null 3>$null } | Should -Throw '*needs Application.ReadWrite.All*'
        @(& $script:Writes).Count | Should -Be 0
    }

    It 'creates a single-tenant public client with exactly the scopes app.json names for Posture, and no credentials' {
        $out = & $script:Script -TenantId $script:Tid 6>$null 3>$null
        $posts = @(& $script:Writes | Where-Object { $_['Method'] -eq 'POST' -and $_['Uri'] -match 'applications$' })
        $posts.Count | Should -Be 1
        $body = $posts[0]['Body']
        $body['signInAudience'] | Should -Be 'AzureADMyOrg' -Because 'the registration is for this organisation only'
        $body['isFallbackPublicClient'] | Should -BeTrue
        @($body['publicClient']['redirectUris']) | Should -Be @('http://localhost')
        @($(if ($body.Contains('web') -and $body['web'] -is [System.Collections.IDictionary] -and $body['web'].Contains('redirectUris')) { $body['web']['redirectUris'] }) | Where-Object { $_ }).Count | Should -Be 0 -Because 'the registration sends no one to a web page: no TenantKeep website, and no other'
        ($posts[0] | ConvertTo-Json -Depth 20) | Should -Not -Match 'tenantkeep\.app'
        $body.Keys | Should -Not -Contain 'passwordCredentials'
        $body.Keys | Should -Not -Contain 'keyCredentials'
        $body['displayName'] | Should -Be 'TenantKeep Posture (own registration)'
        $graphEntry = @($body['requiredResourceAccess'] | Where-Object { $_['resourceAppId'] -eq '00000003-0000-0000-c000-000000000000' })
        $graphEntry.Count | Should -Be 1
        @($graphEntry[0]['resourceAccess'] | ForEach-Object { $_['type'] } | Select-Object -Unique) | Should -Be @('Scope') -Because 'delegated only'
        @($graphEntry[0]['resourceAccess'] | ForEach-Object { ([string]$_['id']) -replace '^id-', '' } | Sort-Object) | Should -Be @($script:GraphScopes | Sort-Object)
        $powerBi = @($body['requiredResourceAccess'] | Where-Object { $_['resourceAppId'] -eq '00000009-0000-0000-c000-000000000000' })
        @($powerBi[0]['resourceAccess'] | ForEach-Object { $_['id'] }) | Should -Be @('id-Tenant.Read.All')
        @($body['requiredResourceAccess']).Count | Should -Be 2 -Because 'what TenantKeep On-Call asks for (sharedWith) is not Posture''s'
        $out.ClientId | Should -Be 'aaaaaaaa-0000-0000-0000-000000000001'
        @(& $script:Writes | Where-Object { $_['Uri'] -match 'oauth2PermissionGrants|servicePrincipals$' }).Count | Should -Be 0 -Because 'the session cannot grant consent, so the script says how instead'
    }

    It 'prints the steps in the Entra admin center and the command to run it again when the session cannot grant consent, and no link to a TenantKeep website' {
        $profilePath = Join-Path $script:Root "consent-steps-$([guid]::NewGuid().ToString('n')).json"
        $said = (@(& $script:Script -TenantId $script:Tid -ProfilePath $profilePath 6>&1 3>$null | ForEach-Object { "$_" }) -join "`n")
        $said | Should -Not -Match 'tenantkeep\.app'
        $said | Should -Not -Match 'v2\.0/adminconsent' -Because 'no consent address at all: the organisation grants it in its own admin center'
        $said | Should -Match 'Microsoft Entra admin center'
        $said | Should -Match 'App registrations > All applications > TenantKeep Posture \(own registration\) > API permissions > Grant admin consent for'
        $said | Should -Match ([regex]::Escape("Connect-MgGraph -TenantId $($script:Tid) -Scopes Application.ReadWrite.All, DelegatedPermissionGrant.ReadWrite.All -NoWelcome"))
        $said | Should -Match ('New-PostureOwnApp\.ps1 -TenantId ' + [regex]::Escape($script:Tid) + ' -ProfilePath ' + [regex]::Escape("'$profilePath'"))
        $said | Should -Not -Match 'e5b148e7-9689-40b2-9b09-9d0bef133049' -Because 'the shipped app is not the one being consented'
        $services = (@(& $script:Script -TenantId $script:Tid -Services 6>&1 3>$null | ForEach-Object { "$_" }) -join "`n")
        $services | Should -Not -Match 'tenantkeep\.app'
        $services | Should -Match ('New-PostureOwnApp\.ps1 -TenantId ' + [regex]::Escape($script:Tid) + ' -Services')
    }

    It 'takes off the TenantKeep consent page an earlier version of the script added as a web redirect, and says so' {
        & $script:Script -TenantId $script:Tid 6>$null 3>$null | Out-Null
        # The registration as the first version of the script left it.
        $state = & $script:State
        $state['apps'][0]['web'] = @{ redirectUris = @('https://tenantkeep.app/consent/'); implicitGrantSettings = @{ enableAccessTokenIssuance = $false; enableIdTokenIssuance = $false } }
        $state | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $env:TKP_OWNAPP_STATE
        Remove-Item -LiteralPath $env:TKP_OWNAPP_LOG
        $said = (@(& $script:Script -TenantId $script:Tid 6>&1 3>$null | ForEach-Object { "$_" }) -join "`n")
        $patch = @(& $script:Writes | Where-Object { $_['Method'] -eq 'PATCH' -and $_['Uri'] -match 'applications/obj-1$' })
        $patch.Count | Should -Be 1
        @($patch[0]['Body']['web']['redirectUris'] | Where-Object { $_ }).Count | Should -Be 0
        @((& $script:State)['apps'][0]['web']['redirectUris'] | Where-Object { $_ }).Count | Should -Be 0
        $said | Should -Match 'Removed the web redirect https://tenantkeep\.app/consent/'
        # Once removed, a further run finds nothing to change.
        Remove-Item -LiteralPath $env:TKP_OWNAPP_LOG
        & $script:Script -TenantId $script:Tid 6>$null 3>$null | Out-Null
        @(& $script:Writes | Where-Object { $_['Uri'] -match 'applications/' }).Count | Should -Be 0
    }

    It 'with -WhatIf, says it would take the TenantKeep consent page off, and writes nothing' {
        & $script:Script -TenantId $script:Tid 6>$null 3>$null | Out-Null
        $state = & $script:State
        $state['apps'][0]['web'] = @{ redirectUris = @('https://tenantkeep.app/consent/') }
        $state | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $env:TKP_OWNAPP_STATE
        Remove-Item -LiteralPath $env:TKP_OWNAPP_LOG
        $said = (@(& $script:Script -TenantId $script:Tid -WhatIf 6>&1 3>$null | ForEach-Object { "$_" }) -join "`n")
        @(& $script:Writes).Count | Should -Be 0
        $said | Should -Match 'Would remove the web redirect https://tenantkeep\.app/consent/'
    }

    It 'grants admin consent through Graph, organisation-wide, when the session holds DelegatedPermissionGrant.ReadWrite.All' {
        $env:TKP_OWNAPP_SCOPES = 'Application.ReadWrite.All,DelegatedPermissionGrant.ReadWrite.All'
        $out = & $script:Script -TenantId $script:Tid 6>$null 3>$null
        $out.ConsentGranted | Should -BeTrue
        $grants = @((& $script:State)['grants'])
        $graphGrant = @($grants | Where-Object { $_['resourceId'] -eq 'sp-00000003-0000-0000-c000-000000000000' })
        $graphGrant.Count | Should -Be 1
        $graphGrant[0]['consentType'] | Should -Be 'AllPrincipals'
        $graphGrant[0]['clientId'] | Should -Be 'own-sp-aaaaaaaa-0000-0000-0000-000000000001'
        @(([string]$graphGrant[0]['scope']) -split ' ' | Sort-Object) | Should -Be @($script:GraphScopes | Sort-Object)
    }

    It 'changes nothing when it runs again on a registration that already matches' {
        $env:TKP_OWNAPP_SCOPES = 'Application.ReadWrite.All,DelegatedPermissionGrant.ReadWrite.All'
        $first = & $script:Script -TenantId $script:Tid 6>$null 3>$null
        Remove-Item -LiteralPath $env:TKP_OWNAPP_LOG
        $second = & $script:Script -TenantId $script:Tid 6>$null 3>$null
        $second.ClientId | Should -Be $first.ClientId
        @(& $script:Writes).Count | Should -Be 0 -Because 'the registration, its service principal and its consent are already there'
        @((& $script:State)['apps']).Count | Should -Be 1
    }

    It 'takes off a permission the manifest no longer names, and says how its granted consent is removed: Remove-PostureStaleGrant.ps1 for a retired one, the Permissions page otherwise' {
        & $script:Script -TenantId $script:Tid 6>$null 3>$null | Out-Null
        # The registration as an earlier release left it: one Graph permission app.json retired (Reports.Read.All),
        # and one it never named, added by hand (Old.Read.All), which Remove-PostureStaleGrant.ps1 does not remove.
        $state = & $script:State
        $state['apps'][0]['requiredResourceAccess'][0]['resourceAccess'] = @(@($state['apps'][0]['requiredResourceAccess'][0]['resourceAccess']) + @(@{ id = 'id-Old.Read.All'; type = 'Scope' }, @{ id = 'id-Reports.Read.All'; type = 'Scope' }))
        $state | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $env:TKP_OWNAPP_STATE
        Remove-Item -LiteralPath $env:TKP_OWNAPP_LOG
        & $script:Script -TenantId $script:Tid -WarningVariable warned 6>$null 3>$null | Out-Null
        $patch = @(& $script:Writes | Where-Object { $_['Method'] -eq 'PATCH' -and $_['Uri'] -match 'applications/obj-1$' })
        $patch.Count | Should -Be 1
        @($patch[0]['Body']['requiredResourceAccess'] | ForEach-Object { $_['resourceAccess'] } | ForEach-Object { $_['id'] }) | Should -Not -Contain 'id-Old.Read.All'
        @(& $script:Writes | Where-Object { $_['Method'] -eq 'POST' -and $_['Uri'] -match 'applications$' }).Count | Should -Be 0 -Because 'the registration is found by its name, not made again'
        @($patch[0]['Body']['requiredResourceAccess'] | ForEach-Object { $_['resourceAccess'] } | ForEach-Object { $_['id'] }) | Should -Not -Contain 'id-Reports.Read.All'
        $lines = @($warned | ForEach-Object { "$_" })
        $retired = @($lines | Where-Object { $_ -match 'Microsoft Graph Reports\.Read\.All' })
        $retired.Count | Should -Be 1
        $retired[0] | Should -Match 'Remove-PostureStaleGrant\.ps1 -TenantId 11111111-1111-1111-1111-111111111111 -ClientId aaaaaaaa-0000-0000-0000-000000000001'
        $retired[0] | Should -Not -Match 'Old\.Read\.All'
        $byHand = @($lines | Where-Object { $_ -match 'Microsoft Graph Old\.Read\.All' })
        $byHand.Count | Should -Be 1
        $byHand[0] | Should -Match "enterprise application's Permissions page"
        $byHand[0] | Should -Not -Match 'Remove-PostureStaleGrant\.ps1 -TenantId' -Because 'that script removes only what app.json lists as retired'
    }

    It 'says what it left out, rather than that consent is complete, when an API has no service principal or exposes no such permission' {
        $env:TKP_OWNAPP_SCOPES = 'Application.ReadWrite.All,DelegatedPermissionGrant.ReadWrite.All'
        $env:TKP_OWNAPP_HIDE = 'Policy.Read.All'
        $env:TKP_OWNAPP_NOSP = '00000009-0000-0000-c000-000000000000'
        $text = (@(& $script:Script -TenantId $script:Tid 6>&1 3>$null | ForEach-Object { "$_" }) -join "`n")
        $text | Should -Not -Match 'nothing to do'
        $text | Should -Match 'Admin consent: granted through Graph for what the registration carries'
        $text | Should -Match 'Left out.*Microsoft Graph Policy\.Read\.All'
        $text | Should -Match 'Left out.*Power BI'
        # With everything there, the closing line says nothing is left to do.
        & $script:Reset
        $env:TKP_OWNAPP_HIDE = ''; $env:TKP_OWNAPP_NOSP = ''
        $whole = (@(& $script:Script -TenantId $script:Tid 6>&1 3>$null | ForEach-Object { "$_" }) -join "`n")
        $whole | Should -Match 'Admin consent: granted through Graph; nothing to do\.'
        $whole | Should -Not -Match 'Left out'
    }

    It 'with -WhatIf and -ProfilePath on a registration that exists, says it would record the id, not that the run signs in through it' {
        & $script:Script -TenantId $script:Tid 6>$null 3>$null | Out-Null
        $profilePath = Join-Path $script:Root "whatif-existing-$([guid]::NewGuid().ToString('n')).json"
        $said = (@(& $script:Script -TenantId $script:Tid -ProfilePath $profilePath -WhatIf 6>&1 3>$null | ForEach-Object { "$_" }) -join "`n")
        $profilePath | Should -Not -Exist
        $said | Should -Not -Match 'Start-PostureRun signs in through it'
        $said | Should -Match ('would record clientId aaaaaaaa-0000-0000-0000-000000000001 in ' + [regex]::Escape($profilePath))
        # Once recorded, the run signs in through it.
        $recorded = (@(& $script:Script -TenantId $script:Tid -ProfilePath $profilePath 6>&1 3>$null | ForEach-Object { "$_" }) -join "`n")
        $recorded | Should -Match ('Start-PostureRun signs in through it for the client whose profile is ' + [regex]::Escape($profilePath))
    }

    It 'leaves a date-like text in the profile exactly as it was when it records the client id' {
        $profilePath = Join-Path $script:Root "dates-$([guid]::NewGuid().ToString('n')).json"
        '{ "version": 1, "tenantId": "11111111-1111-1111-1111-111111111111", "note": "2026-11-15T02:03:22+02:00", "since": "2026-11-15T02:03:22Z" }' | Set-Content -LiteralPath $profilePath
        & $script:Script -TenantId $script:Tid -ProfilePath $profilePath 6>$null 3>$null | Out-Null
        $raw = Get-Content -Raw -LiteralPath $profilePath
        $raw | Should -Match ([regex]::Escape('"2026-11-15T02:03:22+02:00"')) -Because 'ConvertFrom-Json would read it as a date and write it back in the local offset'
        $raw | Should -Match ([regex]::Escape('"2026-11-15T02:03:22Z"'))
        $raw | Should -Match '"clientId": "aaaaaaaa-0000-0000-0000-000000000001"'
    }

    It 'refuses a manifest whose main registration would ask for a permission that can write, before it touches the tenant' {
        $bad = Join-Path $script:Root 'app-writes.json'
        $m = Get-Content -Raw $script:MainManifest | ConvertFrom-Json -AsHashtable
        @($m['resources'] | Where-Object { $_['name'] -eq 'graph' })[0]['scopes'] += 'Mail.Send'
        $m | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $bad
        { & $script:Script -TenantId $script:Tid -AppJsonPath $bad 6>$null 3>$null } | Should -Throw '*Mail.Send on Microsoft Graph*Nothing was read from or written to the tenant*'
        @(& $script:Requests).Count | Should -Be 0
    }

    It 'registers the second app from app-services.json with -Services, its permissions allowed by the module''s manifest' {
        $out = & $script:Script -TenantId $script:Tid -Services 6>$null 3>$null
        $body = @(& $script:Writes | Where-Object { $_['Method'] -eq 'POST' -and $_['Uri'] -match 'applications$' })[0]['Body']
        $body['displayName'] | Should -Be 'TenantKeep Posture for Azure, Teams and Power Platform (own registration)'
        $body['signInAudience'] | Should -Be 'AzureADMyOrg'
        $azure = @($body['requiredResourceAccess'] | Where-Object { $_['resourceAppId'] -eq '797f4846-ba00-4fd7-ba43-dac1f8f63013' })
        @($azure[0]['resourceAccess'] | ForEach-Object { $_['id'] }) | Should -Be @('id-user_impersonation')
        @($body['requiredResourceAccess']).Count | Should -Be 4
        $out.ClientId | Should -Not -BeNullOrEmpty
    }

    It 'refuses, on the second app, a permission the module''s app-services.json does not name and that can write' {
        $bad = Join-Path $script:Root 'app-services-writes.json'
        $m = Get-Content -Raw $script:ServicesManifest | ConvertFrom-Json -AsHashtable
        @($m['resources'] | Where-Object { $_['name'] -eq 'azure' })[0]['scopes'] += 'Directory.ReadWrite.All'
        $m | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $bad
        { & $script:Script -TenantId $script:Tid -Services -AppJsonPath $bad 6>$null 3>$null } | Should -Throw '*Directory.ReadWrite.All on Azure Service Management*'
        @(& $script:Requests).Count | Should -Be 0
    }

    It 'writes nothing with -WhatIf, and shows the registration it would create' {
        $profilePath = Join-Path $script:Root 'whatif-profile.json'
        $env:TKP_OWNAPP_SCOPES = 'Application.ReadWrite.All,DelegatedPermissionGrant.ReadWrite.All'
        $said = @(& $script:Script -TenantId $script:Tid -ProfilePath $profilePath -WhatIf 6>&1 3>$null | ForEach-Object { "$_" })
        @(& $script:Writes).Count | Should -Be 0
        @((& $script:State)['apps']).Count | Should -Be 0
        $profilePath | Should -Not -Exist
        ($said -join "`n") | Should -Match 'Registration: TenantKeep Posture \(own registration\)'
        ($said -join "`n") | Should -Match 'Microsoft Graph, delegated: .*Directory\.Read\.All'
    }

    It 'records clientId in the profile, and servicesClientId with -Services, keeping what the profile held' {
        $profilePath = Join-Path $script:Root "profile-$([guid]::NewGuid().ToString('n')).json"
        @{ version = 1; tenantId = $script:Tid; clientName = 'Contoso' } | ConvertTo-Json | Set-Content -LiteralPath $profilePath
        $main = & $script:Script -TenantId $script:Tid -ProfilePath $profilePath 6>$null 3>$null
        $svc = & $script:Script -TenantId $script:Tid -Services -ProfilePath $profilePath 6>$null 3>$null
        $saved = Get-Content -Raw -LiteralPath $profilePath | ConvertFrom-Json -AsHashtable
        $saved['clientId'] | Should -Be $main.ClientId
        $saved['servicesClientId'] | Should -Be $svc.ClientId
        $saved['clientName'] | Should -Be 'Contoso'
        $main.ClientId | Should -Not -Be $svc.ClientId
        # The module reads it back as the registration to sign in through.
        InModuleScope TenantKeep.Posture -Parameters @{ p = $profilePath; id = $main.ClientId } { (Import-PostureProfile -Path $p)['clientId'] | Should -Be $id }
    }

    It 'refuses to write into the profile of another tenant' {
        $profilePath = Join-Path $script:Root 'other-tenant.json'
        @{ version = 1; tenantId = '33333333-3333-3333-3333-333333333333' } | ConvertTo-Json | Set-Content -LiteralPath $profilePath
        { & $script:Script -TenantId $script:Tid -ProfilePath $profilePath 6>$null 3>$null } | Should -Throw '*profile of tenant 33333333-3333-3333-3333-333333333333*'
        (Get-Content -Raw -LiteralPath $profilePath | ConvertFrom-Json -AsHashtable).Contains('clientId') | Should -BeFalse
    }
}
