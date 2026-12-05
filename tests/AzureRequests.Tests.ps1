# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The two entry points for Azure reads under load: Resource Manager throttles per subscription and per tenant, and
# Resource Graph can answer a full page with no page token (when is not stated plainly by Microsoft, (verify)), which
# is then paged by position. A run over hundreds of subscriptions meets both. The Az commands are stood in for, so these run where Az is not installed.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
}

Describe 'Azure requests under load' {
    BeforeAll {
        # Stand-ins for the Az commands, so the wrappers can be driven where Az is not installed.
        function global:Invoke-AzRestMethod { param($Method, $Path, $Uri, $Payload) $script:AzCalls++; & $script:AzAnswer $script:AzCalls }
        function global:Search-AzGraph { param($Query, $First, $SkipToken, $Skip, [switch] $UseTenantScope) $script:GraphAsked.Add(@{ Skip = $Skip; SkipToken = $SkipToken }); & $script:GraphAnswer $Skip }
        Mock -ModuleName TenantKeep.Posture Update-PostureServiceSession { }
        Mock -ModuleName TenantKeep.Posture Start-Sleep { }
    }
    AfterAll { Remove-Item Function:\Invoke-AzRestMethod, Function:\Search-AzGraph -ErrorAction SilentlyContinue }

    It 'waits out throttling and returns the answer that follows' {
        $script:AzCalls = 0
        $script:AzAnswer = { param($n) if ($n -lt 3) { [pscustomobject]@{ StatusCode = 429; Content = '{"error":{"code":"TooManyRequests"}}'; Headers = [pscustomobject]@{ RetryAfter = [pscustomobject]@{ Delta = [timespan]::FromSeconds(7) } } } } else { [pscustomobject]@{ StatusCode = 200; Content = '{"value":[{"name":"a"},{"name":"b"}]}' } } }
        $rows = InModuleScope TenantKeep.Posture { @(Invoke-PostureAzureRequest -Path '/subscriptions/s/providers/Microsoft.Security/pricings?api-version=2024-01-01') }
        @($rows | ForEach-Object { $_.name }) | Should -Be @('a', 'b')
        $script:AzCalls | Should -Be 3
        Should -Invoke -ModuleName TenantKeep.Posture Start-Sleep -Times 2 -Exactly -Scope It -ParameterFilter { $Seconds -ge 7 }
    }

    It 'gives up after the attempts the retry policy allows, with the status it stopped on' {
        $script:AzCalls = 0
        $script:AzAnswer = { param($n) [pscustomobject]@{ StatusCode = 429; Content = '{"error":{"code":"TooManyRequests","message":"slow down"}}' } }
        { InModuleScope TenantKeep.Posture { Invoke-PostureAzureRequest -Path '/subscriptions/s/x?api-version=1' } } | Should -Throw '*returned 429*'
        $script:AzCalls | Should -Be (InModuleScope TenantKeep.Posture { $script:PostureGraphRetry.maxAttempts })
    }

    It 'does not wait on a refusal' {
        $script:AzCalls = 0
        $script:AzAnswer = { param($n) [pscustomobject]@{ StatusCode = 403; Content = '{"error":{"code":"AuthorizationFailed"}}' } }
        { InModuleScope TenantKeep.Posture { Invoke-PostureAzureRequest -Path '/subscriptions/s/x?api-version=1' } } | Should -Throw '*returned 403*'
        $script:AzCalls | Should -Be 1
    }

    It 'carries the status and Azure''s error code on a refusal, apart from the text that names the request' {
        # A subscription id holding the digits 404 must not make a refusal read as "not found".
        $script:AzCalls = 0
        $script:AzAnswer = { param($n) [pscustomobject]@{ StatusCode = 403; Content = '{"error":{"code":"AuthorizationFailed","message":"The client 4040aaaa does not have authorization"}}' } }
        $e = $null
        try { InModuleScope TenantKeep.Posture { Invoke-PostureAzureRequest -Path '/subscriptions/1404a5e0-0000-4000-8000-000000000404/providers/Microsoft.Authorization/classicAdministrators?api-version=2015-06-01' } } catch { $e = $_.Exception }
        $e | Should -Not -BeNullOrEmpty
        $e.Message | Should -BeLike 'GET /subscriptions/1404a5e0-*/classicAdministrators?api-version=2015-06-01 returned 403: *AuthorizationFailed*'
        $e.Data['StatusCode'] | Should -Be 403
        $e.Data['ErrorCode'] | Should -Be 'AuthorizationFailed'
    }

    It 'leaves the error code unknown when the answer is not Azure''s error shape' {
        $script:AzCalls = 0
        $script:AzAnswer = { param($n) [pscustomobject]@{ StatusCode = 404; Content = 'Not Found' } }
        $e = $null
        try { InModuleScope TenantKeep.Posture { Invoke-PostureAzureRequest -Path '/subscriptions/s/x?api-version=1' } } catch { $e = $_.Exception }
        $e.Data['StatusCode'] | Should -Be 404
        $e.Data['ErrorCode'] | Should -BeNullOrEmpty
    }

    It 'records the provider namespace and api-version of each request it sends, a next link and the cost query included, and none it refuses' {
        InModuleScope TenantKeep.Posture { $script:AzureApiVersionsUsed.Clear() }
        $script:AzCalls = 0
        $script:AzAnswer = { param($n)
            switch ($n) {
                1 { [pscustomobject]@{ StatusCode = 200; Content = '{"value":[{"name":"a"}],"nextLink":"https://management.azure.com/subscriptions/s/providers/Microsoft.Security/pricings?api-version=2024-01-01&$skiptoken=x"}' } }
                2 { [pscustomobject]@{ StatusCode = 200; Content = '{"value":[{"name":"b"}]}' } }
                3 { [pscustomobject]@{ StatusCode = 200; Content = '{"value":[]}' } }
                default { [pscustomobject]@{ StatusCode = 200; Content = '{"properties":{"columns":[],"rows":[]}}' } }
            }
        }
        $used = InModuleScope TenantKeep.Posture {
            $null = Invoke-PostureAzureRequest -Path '/subscriptions/s/providers/Microsoft.Security/pricings?api-version=2024-01-01'
            $null = Invoke-PostureAzureRequest -Path "/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/w/providers/microsoft.insights/diagnosticSettings?api-version=2021-05-01-preview"
            $null = Invoke-PostureCostQuery -Path '/subscriptions/s/providers/Microsoft.CostManagement/query?api-version=2023-11-01' -Query @{ type = 'ActualCost' }
            try { $null = Invoke-PostureAzureRest -Parameter @{ Method = 'DELETE'; Path = '/subscriptions/s/providers/Microsoft.Authorization/locks/l?api-version=2016-09-01' } } catch { $null = $_ }
            @($script:AzureApiVersionsUsed | Sort-Object)
        }
        $used | Should -Be @('Microsoft.CostManagement 2023-11-01', 'microsoft.insights 2021-05-01-preview', 'Microsoft.Security 2024-01-01') -Because 'the last /providers/ of an address is the provider it is sent to, and a refused DELETE was never sent'
        $script:AzCalls | Should -Be 4
    }

    It 'records the session probe''s version, under Microsoft.Resources' {
        function global:Get-AzContext { [pscustomobject]@{ Account = 'reader@contoso.example'; Tenant = [pscustomobject]@{ Id = 't' } } }
        try {
            $script:AzCalls = 0
            $script:AzAnswer = { param($n) [pscustomobject]@{ StatusCode = 200; Content = '{"value":[]}' } }
            $used = InModuleScope TenantKeep.Posture { $script:AzureApiVersionsUsed.Clear(); $null = Test-PostureAzureSession; @($script:AzureApiVersionsUsed) }
            $used | Should -Be @('Microsoft.Resources 2022-12-01')
        }
        finally { Remove-Item Function:\Get-AzContext -ErrorAction SilentlyContinue }
    }

    It 'pages Resource Graph by position when a full page comes with no token' {
        $script:GraphAsked = [System.Collections.Generic.List[object]]::new()
        $script:GraphAnswer = { param($skip) if (-not $skip) { @{ id = 1 }, @{ id = 2 } } elseif ($skip -eq 2) { @{ id = 3 }, @{ id = 4 } } else { , @(@{ id = 5 }) } }
        $rows = InModuleScope TenantKeep.Posture { @(Invoke-PostureAzureQuery -Query 'resources | project id' -PageSize 2) }
        @($rows | ForEach-Object { $_.id }) | Should -Be @(1, 2, 3, 4, 5)
        @($script:GraphAsked | ForEach-Object { [int]$_.Skip }) | Should -Be @(0, 2, 4)
    }

    It 'orders every Azure collector query that can run to more than one page, so paging by position is stable' {
        # Paging by position (-Skip) is only as good as the order of the rows: without an order by, two requests for
        # rows 1,001 on can rank the rows differently, and a page then repeats or misses rows. A query is exempt when
        # its answer cannot fill one page: a summarize with no by (one row), or a top or take of at most 1,000.
        $file = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private' 'Invoke-PostureAzureCollection.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
        $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.InvocationOperator -eq 'Ampersand' -and $n.CommandElements[0].Extent.Text -eq '$q' }, $true))
        $calls.Count | Should -BeGreaterThan 30 -Because 'the collector sends its Resource Graph queries through $q'
        $unordered = @(foreach ($c in $calls) {
                $kql = [string]$c.CommandElements[1].Value
                $last = (($kql -split '\|') | Select-Object -Last 1).Trim()
                $oneRow = $last -match '^summarize\b' -and $last -notmatch '\bby\b'
                $bounded = $last -match '^(take|limit)\s+(\d+)$' -and [int]$Matches[2] -le 1000
                if (-not $bounded -and $last -match '^top\s+(\d+)\s+by\b') { $bounded = [int]$Matches[1] -le 1000 }
                if (-not ($oneRow -or $bounded -or $last -match '^order by \S+ asc(, \S+ asc)*$')) { "line $($c.Extent.StartLineNumber): $kql" }
            })
        $unordered | Should -BeNullOrEmpty
    }

    It 'fails a query Resource Graph marks as cut short with no way to page it' {
        $script:GraphAsked = [System.Collections.Generic.List[object]]::new()
        $script:GraphAnswer = { param($skip) $page = [System.Collections.Generic.List[object]]::new(); $page.Add(@{ id = 1 }); $page | Add-Member -NotePropertyName ResultTruncated -NotePropertyValue 'true' -PassThru -Force }
        { InModuleScope TenantKeep.Posture { Invoke-PostureAzureQuery -Query 'resources | summarize count() by type' -PageSize 5 } } | Should -Throw '*cut the answer short*'
    }
}
