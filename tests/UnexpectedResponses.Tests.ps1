# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A list read that does not get a list, and a list that never ends. Every pager the module has (Graph, a next link
# inside a Graph batch, Azure Resource Manager, Resource Graph, Fabric and Power Platform) is held to two rules:
#   1. A page asked for as part of a list must carry 'value', and 'value' must be a list. An error body sent with
#      200, an object where a list belongs (a beta endpoint that changed shape), 'value' null or 'value' that is
#      text or an object is thrown as an error naming the address, never handed on as an empty or one-row list:
#      a streamed list would then be closed as complete and empty, and a check that passes on "none found" would
#      pass. A read of one object (-Single) is left as it was.
#   2. A next link the read already followed, or page after empty page with a next link each time, is thrown as an
#      error naming the address, so the read ends instead of running for ever.
BeforeDiscovery {
    # The shapes a list read can get in place of a list.
    $script:NotAList = @(
        @{ Name = 'an error body sent with 200'; Answer = @{ error = @{ code = 'InternalServerError'; message = 'Something went wrong.' } }; Said = '*no ''value''*Something went wrong.*' }
        @{ Name = 'an object where a list belongs'; Answer = @{ id = 'one'; displayName = 'An object' }; Said = '*no ''value''*' }
        @{ Name = 'value null'; Answer = @{ value = $null }; Said = '*''value'' is null*' }
        @{ Name = 'value as text'; Answer = @{ value = 'text' }; Said = '*''value'' that is not a list*' }
        @{ Name = 'value as an object'; Answer = @{ value = @{ id = 'one' } }; Said = '*''value'' that is not a list*' }
    )
}

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    # The fakes below answer for ever; past 500 requests one throws this instead, so that a pager without the guard
    # fails the test with these words rather than hanging it.
    $runaway = { param([int] $Calls) if ($Calls -gt 500) { throw 'The read did not stop: the fake answered 500 pages.' } }
    $script:Runaway = $runaway
    InModuleScope TenantKeep.Posture -Parameters @{ R = $runaway } { param($R) $script:Runaway = $R }
    InModuleScope TenantKeep.Posture { $script:PostureGraphRetry = @{ maxAttempts = 2; maxWaitSeconds = 0; baseSeconds = 0; maxTokenRenewals = 0 } }
}

AfterAll {
    InModuleScope TenantKeep.Posture { $script:PostureGraphRetry = @{ maxAttempts = 8; maxWaitSeconds = 300; baseSeconds = 2; maxTokenRenewals = 5 } }
}

Describe 'A Graph list read that does not get a list' {
    It 'throws, naming the address, for <Name>' -ForEach $script:NotAList {
        InModuleScope TenantKeep.Posture -Parameters @{ Answer = $Answer; Said = $Said } {
            param($Answer, $Said)
            Mock Invoke-MgGraphRequest { $Answer }
            { Invoke-PostureGraphRequest -Uri 'identityProtection/riskyUsers' -ApiVersion v1.0 } | Should -Throw "*identityProtection/riskyUsers*"
            { Invoke-PostureGraphRequest -Uri 'identityProtection/riskyUsers' -ApiVersion v1.0 } | Should -Throw $Said
            # A streamed read is handed no page: nothing for its caller to close as a complete list.
            $handed = @{ pages = 0 }
            { Invoke-PostureGraphRequest -Uri 'identityProtection/riskyUsers' -ApiVersion v1.0 -OnPage { $handed.pages++ } } | Should -Throw "*identityProtection/riskyUsers*"
            $handed.pages | Should -Be 0
        }
    }

    It 'throws for an answer that is not JSON at all' {
        InModuleScope TenantKeep.Posture {
            Mock Invoke-MgGraphRequest { '<html><body>Service unavailable</body></html>' }
            { Invoke-PostureGraphRequest -Uri 'users' -ApiVersion v1.0 } | Should -Throw '*users*no ''value''*'
        }
    }

    It 'throws when a later page loses its list, after the first pages arrived' {
        InModuleScope TenantKeep.Posture {
            Mock Invoke-MgGraphRequest { if ($Uri -match 'page=2') { @{ error = @{ message = 'Gone wrong.' } } } else { @{ value = @(@{ id = 1 }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/users?page=2' } } }
            { Invoke-PostureGraphRequest -Uri 'users' -ApiVersion v1.0 } | Should -Throw '*users?page=2*no ''value''*'
        }
    }

    It 'still reads an empty list, and one object with -Single, as before' {
        InModuleScope TenantKeep.Posture {
            Mock Invoke-MgGraphRequest { if ($Uri -match 'organization') { @{ id = 'org' } } else { @{ value = @() } } }
            @(Invoke-PostureGraphRequest -Uri 'users' -ApiVersion v1.0).Count | Should -Be 0
            Invoke-PostureGraphRequest -Uri 'users' -ApiVersion v1.0 -OnPage { } | Should -Be 0
            (Invoke-PostureGraphRequest -Uri 'organization/x' -ApiVersion v1.0 -Single).id | Should -Be 'org'
        }
    }

    It 'reads an advanced hunting answer, which is one object with its rows in results' {
        InModuleScope TenantKeep.Posture {
            Mock Invoke-MgGraphRequest { @{ schema = @(@{ name = 'DeviceName' }); results = @(@{ DeviceName = 'pc1' }) } }
            (Invoke-PostureHuntingQuery -Query 'DeviceInfo | take 1').results[0].DeviceName | Should -Be 'pc1'
        }
    }

    It 'throws for a collection inside a Graph batch whose next page has no list' {
        InModuleScope TenantKeep.Posture {
            Mock Invoke-MgGraphRequest {
                if ($Uri -match '\$batch$') { return @{ responses = @(@{ id = '0'; status = 200; body = @{ value = @(@{ id = 'a' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/groups/g/owners?page=2' } }) } }
                @{ error = @{ message = 'Not a list.' } }
            }
            { Invoke-PostureGraphBatch -Url @('groups/g/owners') -ApiVersion v1.0 } | Should -Throw '*owners?page=2*no ''value''*'
        }
    }
}

Describe 'A Graph list that never ends' {
    It 'stops at a next link it already followed, naming the address' {
        InModuleScope TenantKeep.Posture {
            $script:LoopCalls = 0
            Mock Invoke-MgGraphRequest { $script:LoopCalls++; & $script:Runaway $script:LoopCalls; @{ value = @(@{ id = $script:LoopCalls }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/users?page=same' } }
            { Invoke-PostureGraphRequest -Uri 'users' -ApiVersion v1.0 } | Should -Throw '*already followed*users*'
            $script:LoopCalls | Should -BeLessOrEqual 3
        }
    }

    It 'stops at a next link that leads back to the first page' {
        InModuleScope TenantKeep.Posture {
            $script:LoopCalls = 0
            Mock Invoke-MgGraphRequest { $script:LoopCalls++; & $script:Runaway $script:LoopCalls; @{ value = @(@{ id = 1 }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/users' } }
            { Invoke-PostureGraphRequest -Uri 'users' -ApiVersion v1.0 } | Should -Throw '*already followed*'
            $script:LoopCalls | Should -Be 1
        }
    }

    It 'stops after page upon empty page, each with a new next link' {
        InModuleScope TenantKeep.Posture {
            $script:LoopCalls = 0
            Mock Invoke-MgGraphRequest { $script:LoopCalls++; & $script:Runaway $script:LoopCalls; @{ value = @(); '@odata.nextLink' = "https://graph.microsoft.com/v1.0/auditLogs/signIns?page=$($script:LoopCalls + 1)" } }
            $limit = $script:PostureEmptyPageLimit
            { Invoke-PostureGraphRequest -Uri 'auditLogs/signIns' -ApiVersion beta -OnPage { } } | Should -Throw "*$limit empty pages*auditLogs/signIns*"
            $script:LoopCalls | Should -Be $limit
        }
    }

    It 'reads on through a run of empty pages shorter than the limit' {
        InModuleScope TenantKeep.Posture {
            $script:LoopCalls = 0
            $limit = $script:PostureEmptyPageLimit
            Mock Invoke-MgGraphRequest {
                $script:LoopCalls++; & $script:Runaway $script:LoopCalls
                if ($script:LoopCalls -lt $limit) { return @{ value = @(); '@odata.nextLink' = "https://graph.microsoft.com/v1.0/auditLogs/signIns?page=$($script:LoopCalls + 1)" } }
                @{ value = @(@{ id = 'last' }) }
            }
            @(Invoke-PostureGraphRequest -Uri 'auditLogs/signIns' -ApiVersion beta).id | Should -Be @('last')
        }
    }
}

Describe 'Azure Resource Manager and Resource Graph' {
    BeforeAll {
        function global:Invoke-AzRestMethod { param($Method, $Path, $Uri, $Payload) $script:AzCalls++; & $script:AzAnswer $script:AzCalls }
        function global:Search-AzGraph { param($Query, $First, $SkipToken, $Skip, [switch] $UseTenantScope) $script:ArgCalls++; & $script:ArgAnswer $script:ArgCalls }
        Mock -ModuleName TenantKeep.Posture Update-PostureServiceSession { }
        Mock -ModuleName TenantKeep.Posture Start-Sleep { }
    }
    AfterAll { Remove-Item Function:\Invoke-AzRestMethod, Function:\Search-AzGraph -ErrorAction SilentlyContinue }

    It 'throws, naming the path, for <Name>' -ForEach $script:NotAList {
        $script:AzCalls = 0
        $script:AzContent = ConvertTo-Json -InputObject $Answer -Depth 5 -Compress
        $script:AzAnswer = { param($n) [pscustomobject]@{ StatusCode = 200; Content = $script:AzContent } }
        { InModuleScope TenantKeep.Posture { Invoke-PostureAzureRequest -Path '/subscriptions/s/providers/Microsoft.Security/pricings?api-version=2024-01-01' } } | Should -Throw '*Microsoft.Security/pricings*'
        { InModuleScope TenantKeep.Posture { Invoke-PostureAzureRequest -Path '/subscriptions/s/providers/Microsoft.Security/pricings?api-version=2024-01-01' } } | Should -Throw $Said
    }

    It 'throws for an empty answer to a list read, and keeps reading one object with -Single' {
        $script:AzAnswer = { param($n) [pscustomobject]@{ StatusCode = 200; Content = '' } }
        { InModuleScope TenantKeep.Posture { Invoke-PostureAzureRequest -Path '/subscriptions/s/x?api-version=1' } } | Should -Throw '*/subscriptions/s/x*no ''value''*'
        $script:AzAnswer = { param($n) [pscustomobject]@{ StatusCode = 200; Content = '{"properties":{"retentionInDays":90}}' } }
        (InModuleScope TenantKeep.Posture { Invoke-PostureAzureRequest -Path '/subscriptions/s/w?api-version=1' -Single }).properties.retentionInDays | Should -Be 90
    }

    It 'stops at a next link it already followed' {
        $script:AzCalls = 0
        $script:AzAnswer = { param($n) & $script:Runaway $n; [pscustomobject]@{ StatusCode = 200; Content = '{"value":[{"name":"a"}],"nextLink":"https://management.azure.com/subscriptions/s/x?api-version=1&page=same"}' } }
        { InModuleScope TenantKeep.Posture { Invoke-PostureAzureRequest -Path '/subscriptions/s/x?api-version=1' } } | Should -Throw '*already followed*/subscriptions/s/x*'
        $script:AzCalls | Should -BeLessOrEqual 3
    }

    It 'stops after page upon empty page' {
        $script:AzCalls = 0
        $script:AzAnswer = { param($n) & $script:Runaway $n; [pscustomobject]@{ StatusCode = 200; Content = "{`"value`":[],`"nextLink`":`"https://management.azure.com/subscriptions/s/x?api-version=1&page=$($n + 1)`"}" } }
        $limit = InModuleScope TenantKeep.Posture { $script:PostureEmptyPageLimit }
        { InModuleScope TenantKeep.Posture { Invoke-PostureAzureRequest -Path '/subscriptions/s/x?api-version=1' } } | Should -Throw "*$limit empty pages*"
        $script:AzCalls | Should -Be $limit
    }

    It 'stops Resource Graph at a skip token it already followed' {
        # One row with the token beside it, as the stand-in in tests/AzureRequests.Tests.ps1 gives a page. (A page with
        # no rows ends a Resource Graph read whatever token it carries, so empty pages cannot run on there.)
        $script:ArgCalls = 0
        $script:ArgAnswer = { param($n) & $script:Runaway $n; [pscustomobject]@{ name = "r$n" } | Add-Member -NotePropertyName SkipToken -NotePropertyValue 'same-token' -PassThru }
        { InModuleScope TenantKeep.Posture { Invoke-PostureAzureQuery -Query 'resources | project name' } } | Should -Throw '*already followed*resources*'
        $script:ArgCalls | Should -BeLessOrEqual 3
    }
}

Describe 'Fabric and Power Platform' {
    It 'throws, naming the address, for <Name>' -ForEach $script:NotAList {
        InModuleScope TenantKeep.Posture -Parameters @{ Answer = $Answer; Said = $Said } {
            param($Answer, $Said)
            Mock Invoke-PosturePowerRest { $Answer }
            { Invoke-PostureFabricRequest -Path '/v1/admin/tenantsettings' } | Should -Throw '*v1/admin/tenantsettings*'
            { Invoke-PostureFabricRequest -Path '/v1/admin/tenantsettings' } | Should -Throw $Said
            { Invoke-PosturePowerPlatformRequest -Path '/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments?api-version=2023-06-01' } | Should -Throw '*scopes/admin/environments*'
            { Invoke-PosturePowerPlatformRequest -Path '/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments?api-version=2023-06-01' } | Should -Throw $Said
        }
    }

    It 'keeps reading one Power Platform object with -Single' {
        InModuleScope TenantKeep.Posture {
            Mock Invoke-PosturePowerRest { @{ properties = @{ isDisabled = $false } } }
            (Invoke-PosturePowerPlatformRequest -Path '/providers/PowerPlatform.Governance/v1/tenants/t/tenantIsolationPolicy?api-version=2020-06-01' -Single).properties.isDisabled | Should -BeFalse
        }
    }

    It 'stops Fabric at a next page it already followed, and after page upon empty page' {
        InModuleScope TenantKeep.Posture {
            $script:PowerCalls = 0
            Mock Invoke-PosturePowerRest { $script:PowerCalls++; & $script:Runaway $script:PowerCalls; @{ value = @(@{ settingName = "s$($script:PowerCalls)" }); continuationUri = 'https://api.fabric.microsoft.com/v1/admin/tenantsettings?continuationToken=same' } }
            { Invoke-PostureFabricRequest -Path '/v1/admin/tenantsettings' } | Should -Throw '*already followed*tenantsettings*'
            $script:PowerCalls | Should -BeLessOrEqual 3
            $script:PowerCalls = 0
            Mock Invoke-PosturePowerRest { $script:PowerCalls++; & $script:Runaway $script:PowerCalls; @{ value = @(); continuationUri = "https://api.fabric.microsoft.com/v1/admin/tenantsettings?continuationToken=t$($script:PowerCalls)" } }
            { Invoke-PostureFabricRequest -Path '/v1/admin/tenantsettings' } | Should -Throw "*$($script:PostureEmptyPageLimit) empty pages*"
            $script:PowerCalls | Should -Be $script:PostureEmptyPageLimit
        }
    }

    It 'stops Power Platform at a next link it already followed, and after page upon empty page' {
        InModuleScope TenantKeep.Posture {
            $path = '/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments?api-version=2023-06-01'
            $script:PowerCalls = 0
            Mock Invoke-PosturePowerRest { $script:PowerCalls++; & $script:Runaway $script:PowerCalls; @{ value = @(@{ name = "e$($script:PowerCalls)" }); nextLink = 'https://api.bap.microsoft.com/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments?api-version=2023-06-01&skip=same' } }
            { Invoke-PosturePowerPlatformRequest -Path $path } | Should -Throw '*already followed*environments*'
            $script:PowerCalls | Should -BeLessOrEqual 3
            $script:PowerCalls = 0
            Mock Invoke-PosturePowerRest { $script:PowerCalls++; & $script:Runaway $script:PowerCalls; @{ value = @(); nextLink = "https://api.bap.microsoft.com/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments?api-version=2023-06-01&skip=$($script:PowerCalls)" } }
            { Invoke-PosturePowerPlatformRequest -Path $path } | Should -Throw "*$($script:PostureEmptyPageLimit) empty pages*"
            $script:PowerCalls | Should -Be $script:PostureEmptyPageLimit
        }
    }
}
