# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Posture is read-only against the tenant, and that rests on the functions that send the requests, not on their
# callers: each refuses anything but one of the module's reads before it is sent. These tests call the functions as a
# caller would, with the HTTP call underneath stood in for, and check that a refused request never reached it. The
# source scan in the module tests reads a line at a time; these hold what it cannot see, a method passed in a table of
# parameters and the address a POST or a page link goes to.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    # As the gate runs it: build.ps1 sets strict mode and the suite inherits it. Run on its own, this file would
    # otherwise read an unset variable as $null where the gate fails on it.
    Set-StrictMode -Version Latest
}

Describe 'The Graph wrapper sends reads only' {
    BeforeEach {
        Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest { @{ value = @(@{ id = 'a' }) } }
    }

    It 'refuses a POST to <Uri> before it is sent' -ForEach @(
        @{ Uri = 'users/0b1c2d3e-0000-4000-8000-000000000001/revokeSignInSessions'; Body = @{} }
        @{ Uri = 'users'; Body = @{ accountEnabled = $true; displayName = 'Made Up'; mailNickname = 'madeup' } }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Uri = $Uri; Body = $Body } {
            param($Uri, $Body)
            { Invoke-PostureGraphRequest -Uri $Uri -Method POST -Body $Body -ApiVersion v1.0 } | Should -Throw 'Refused: POST to v1.0/users* is not one of the reads this module makes.'
        }
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 0 -Exactly -Scope It
    }

    It 'refuses a batch that holds <What> before it is sent' -ForEach @(
        @{ What = 'a PATCH after a GET'; Message = 'Refused: PATCH to policies/authorizationPolicy inside a Graph batch*'
            Requests = @(@{ id = '1'; method = 'GET'; url = '/users?$select=id' }, @{ id = '2'; method = 'PATCH'; url = '/policies/authorizationPolicy'; body = @{ allowInvitesFrom = 'everyone' } })
        }
        @{ What = 'a whole address on Graph'; Message = 'Refused: a request inside a Graph batch names a whole address*'
            Requests = @(@{ id = '1'; method = 'GET'; url = 'https://graph.microsoft.com/v1.0/users' })
        }
        @{ What = 'an address on another host'; Message = 'Refused: a request inside a Graph batch names a whole address*'
            Requests = @(@{ id = '1'; method = 'GET'; url = '//attacker.example/v1.0/users' })
        }
        @{ What = 'no requests'; Message = 'Refused: a Graph batch with no requests*'; Requests = @() }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Requests = $Requests; Message = $Message } {
            param($Requests, $Message)
            { Invoke-PostureGraphRequest -Uri '$batch' -Method POST -Body @{ requests = @($Requests) } -ApiVersion v1.0 -Single } | Should -Throw $Message
        }
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 0 -Exactly -Scope It
    }

    It 'sends the three POSTs that are reads: a batch of GETs, an advanced hunting query and a lookup by id' {
        InModuleScope TenantKeep.Posture {
            $null = Invoke-PostureGraphRequest -Uri '$batch' -Method POST -Body @{ requests = @(@{ id = '1'; method = 'GET'; url = '/users?$select=id' }, @{ id = '2'; method = 'GET'; url = 'groups/g1/owners' }) } -ApiVersion beta -Single
            $null = Invoke-PostureGraphRequest -Uri 'security/runHuntingQuery' -Method POST -Body @{ Query = 'DeviceInfo | take 1' } -ApiVersion v1.0
            $null = Invoke-PostureGraphRequest -Uri 'directoryObjects/getByIds' -Method POST -Body @{ ids = @('0b1c2d3e-0000-4000-8000-000000000001'); types = @('user') } -ApiVersion v1.0
        }
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 3 -Exactly -Scope It -ParameterFilter { $Method -eq 'POST' }
        foreach ($sent in 'https://graph.microsoft.com/beta/$batch', 'https://graph.microsoft.com/v1.0/security/runHuntingQuery', 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds') {
            Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 1 -Exactly -Scope It -ParameterFilter { [string]$Uri -eq $sent }
        }
    }

    It 'refuses an address on another host given as <How>, before it is sent' -ForEach @(
        @{ How = 'an absolute -Uri'; Uri = 'https://attacker.example/v1.0/users'; StartAt = '' }
        @{ How = 'a host whose name starts with Graph''s'; Uri = 'https://graph.microsoft.com.attacker.example/v1.0/users'; StartAt = '' }
        @{ How = 'an account name in front of the host'; Uri = 'https://graph.microsoft.com@attacker.example/v1.0/users'; StartAt = '' }
        @{ How = 'plain http'; Uri = 'http://graph.microsoft.com/v1.0/users'; StartAt = '' }
        @{ How = 'another port'; Uri = 'https://graph.microsoft.com:8443/v1.0/users'; StartAt = '' }
        @{ How = 'a -StartAt link'; Uri = 'users'; StartAt = 'https://attacker.example/v1.0/users?$skiptoken=2' }
        # U+0640 is a character a linguistic comparison gives no weight, so "-eq" reads the name as Graph's; .NET
        # keeps it and resolves graph.xn--microsoft-z9l.com.
        @{ How = 'a character inside Graph''s name that a linguistic comparison ignores'; Uri = "https://graph.micro$([char]0x0640)soft.com/v1.0/users"; StartAt = '' }
        @{ How = 'a -StartAt link with that character, as a saved cursor could hold'; Uri = 'auditLogs/signIns'; StartAt = "https://graph.micro$([char]0x0640)soft.com/v1.0/auditLogs/signIns?`$skiptoken=2" }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Uri = $Uri; StartAt = $StartAt } {
            param($Uri, $StartAt)
            $ask = @{ Uri = $Uri; ApiVersion = 'v1.0' }
            if ($StartAt) { $ask.StartAt = $StartAt }
            { Invoke-PostureGraphRequest @ask } | Should -Throw 'Refused: a Graph request goes only to https://graph.microsoft.com/, and this one goes to *'
        }
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 0 -Exactly -Scope It
    }

    It 'refuses a next link to another host: the first page is read, the second is not asked for' {
        Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest {
            if ([string]$Uri -like 'https://attacker.example/*') { return @{ value = @(@{ id = 'b' }) } }
            @{ value = @(@{ id = 'a' }); '@odata.nextLink' = 'https://attacker.example/v1.0/users?$skiptoken=2' }
        }
        InModuleScope TenantKeep.Posture {
            $script:PostureCallLedger.Clear()
            { Invoke-PostureGraphRequest -Uri 'users' -ApiVersion v1.0 } | Should -Throw 'Refused: a Graph request goes only to https://graph.microsoft.com/, and this one goes to https://attacker.example.'
            # Host and query are not in a ledger target, so the refused link would count under the first page's.
            $script:PostureCallLedger.get_Count() | Should -Be 1
            $script:PostureCallLedger["graph`tGET`tv1.0/users"] | Should -Be 1 -Because 'the call ledger counts what was sent, and the refused link was not'
        }
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 1 -Exactly -Scope It
    }

    It 'follows a next link on Graph''s own host' {
        Mock -ModuleName TenantKeep.Posture Invoke-MgGraphRequest {
            if ([string]$Uri -like '*skiptoken=2') { return @{ value = @(@{ id = 'b' }) } }
            @{ value = @(@{ id = 'a' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/users?$skiptoken=2' }
        }
        $ids = @(InModuleScope TenantKeep.Posture { Invoke-PostureGraphRequest -Uri 'users' -ApiVersion v1.0 | ForEach-Object { $_.id } })
        $ids | Should -Be @('a', 'b')
    }

    It 'refuses <Shown> at the page sender, which a caller inside the module could reach without the wrapper' -ForEach @(
        @{ Method = 'DELETE'; Shown = 'a DELETE' }
        @{ Method = 'PATCH'; Shown = 'a PATCH' }
        @{ Method = "GE$([char]0x200B)T"; Shown = 'a method that only looks like GET, with a zero-width space inside' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Method = $Method } {
            param($Method)
            { Invoke-PostureGraphPage -Url 'https://graph.microsoft.com/v1.0/users/0b1c2d3e-0000-4000-8000-000000000001' -Method $Method } | Should -Throw "Refused: $Method to v1.0/users/{id} is not one of the reads this module makes."
        }
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-MgGraphRequest -Times 0 -Exactly -Scope It
    }
}

Describe 'The Azure Resource Manager request sends reads only' {
    BeforeAll {
        # A stand-in for the Az command, so this runs where Az is not installed. The mocks below read what they were
        # called with from $PesterBoundParameters, never from a parameter variable: a mock sees only the parameters
        # the call bound, so a page asked for by -Path leaves $Uri unset, which strict mode refuses to read.
        function global:Invoke-AzRestMethod { [CmdletBinding()] param([string] $Method, [string] $Path, [string] $Uri, [string] $Payload) }
    }
    AfterAll { Remove-Item Function:\Invoke-AzRestMethod -ErrorAction SilentlyContinue }

    BeforeEach {
        Mock -ModuleName TenantKeep.Posture Invoke-AzRestMethod { [pscustomobject]@{ StatusCode = 200; Content = '{"value":[]}' } }
        Mock -ModuleName TenantKeep.Posture Update-PostureServiceSession { }
        InModuleScope TenantKeep.Posture { $script:PostureCallLedger.Clear() }
    }

    It 'refuses <Shown> before it is sent' -ForEach @(
        @{ Method = 'DELETE'; Shown = 'a DELETE' }
        @{ Method = 'PUT'; Shown = 'a PUT' }
        @{ Method = 'PATCH'; Shown = 'a PATCH' }
        @{ Method = "GE$([char]0x200B)T"; Shown = 'a method that only looks like GET, with a zero-width space inside' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Method = $Method } {
            param($Method)
            { Invoke-PostureAzureRest -Parameter @{ Method = $Method; Path = '/subscriptions/0b1c2d3e-0000-4000-8000-000000000001/resourceGroups/rg-app?api-version=2021-04-01'; Payload = '{"location":"eastus"}' } } |
                Should -Throw "Refused: $Method to subscriptions/{id}/resourceGroups/rg-app is not one of the reads this module makes."
            $script:PostureCallLedger.get_Count() | Should -Be 0 -Because 'nothing refused is counted as sent'
        }
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-AzRestMethod -Times 0 -Exactly -Scope It
    }

    It 'refuses a POST to <What> before it is sent' -ForEach @(
        @{ What = 'a virtual machine action'; Path = '/subscriptions/0b1c2d3e-0000-4000-8000-000000000001/resourceGroups/rg-app/providers/Microsoft.Compute/virtualMachines/vm1/powerOff?api-version=2024-07-01' }
        @{ What = 'Cost Management, other than the query'; Path = '/subscriptions/0b1c2d3e-0000-4000-8000-000000000001/providers/Microsoft.CostManagement/exports/daily/run?api-version=2023-11-01' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Path = $Path } {
            param($Path)
            { Invoke-PostureAzureRest -Parameter @{ Method = 'POST'; Path = $Path; Payload = '{}' } } | Should -Throw 'Refused: POST to subscriptions/{id}/* is not one of the reads this module makes.'
        }
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-AzRestMethod -Times 0 -Exactly -Scope It
    }

    It 'refuses a request that <What>, before it is sent' -ForEach @(
        @{ What = 'names no method'; Message = 'Refused: a request with no method to subscriptions*'; Parameter = @{ Path = '/subscriptions?api-version=2022-12-01' } }
        @{ What = 'names its address neither as a Path nor as a Uri'; Message = 'Refused: an Azure request names its address as a Path or a Uri*'; Parameter = @{ Method = 'GET'; SubscriptionId = 's'; ResourceGroupName = 'rg' } }
        @{ What = 'gives a path that starts with two slashes'; Message = 'Refused: an Azure path must start with a single /*'; Parameter = @{ Method = 'GET'; Path = '//attacker.example/subscriptions?api-version=2022-12-01' } }
        @{ What = 'gives a path that does not start with a slash'; Message = 'Refused: an Azure path must start with a single /*'; Parameter = @{ Method = 'GET'; Path = '@attacker.example/subscriptions?api-version=2022-12-01' } }
        @{ What = 'goes to another host'; Message = 'Refused: an Azure request goes only to https://management.azure.com/, and this one goes to https://attacker.example.'; Parameter = @{ Method = 'GET'; Uri = 'https://attacker.example/subscriptions?api-version=2022-12-01' } }
        @{ What = 'goes to a host whose name starts with Resource Manager''s'; Message = 'Refused: an Azure request goes only to https://management.azure.com/*'; Parameter = @{ Method = 'GET'; Uri = 'https://management.azure.com.attacker.example/subscriptions?api-version=2022-12-01' } }
        @{ What = 'goes to a host with a character inside Resource Manager''s name that a linguistic comparison ignores'; Message = 'Refused: an Azure request goes only to https://management.azure.com/*'; Parameter = @{ Method = 'GET'; Uri = "https://management.azu$([char]0x0640)re.com/subscriptions?api-version=2022-12-01" } }
        # .NET turns a backslash in a path into a slash and drops what follows a #, so this would be sent as a POST to
        # .../virtualMachines/vm1/powerOff while the text after the # reads as the Cost Management query.
        @{ What = 'hides a POST to a virtual machine action behind backslashes and a #'; Message = 'Refused: an Azure address holds a backslash or a #*'; Parameter = @{ Method = 'POST'; Path = '/subscriptions/s\resourceGroups\rg\providers\Microsoft.Compute\virtualMachines\vm1\powerOff#/providers/Microsoft.CostManagement/query?api-version=2024-07-01'; Payload = '{}' } }
        @{ What = 'gives a path whose second character is a backslash, which .NET reads as a second slash'; Message = 'Refused: an Azure address holds a backslash or a #*'; Parameter = @{ Method = 'GET'; Path = '/\attacker.example/subscriptions?api-version=2022-12-01' } }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Parameter = $Parameter; Message = $Message } {
            param($Parameter, $Message)
            { Invoke-PostureAzureRest -Parameter $Parameter } | Should -Throw $Message
        }
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-AzRestMethod -Times 0 -Exactly -Scope It
    }

    It 'sends the Cost Management query, the one POST that is a read, and a GET' {
        Mock -ModuleName TenantKeep.Posture Invoke-AzRestMethod {
            if ($PesterBoundParameters['Method'] -eq 'POST') { return [pscustomobject]@{ StatusCode = 200; Content = '{"properties":{"columns":[{"name":"Cost"},{"name":"Currency"}],"rows":[[12.5,"USD"]]}}' } }
            [pscustomobject]@{ StatusCode = 200; Content = '{"value":[{"name":"VirtualMachines"}]}' }
        }
        # Gathered with @( ) outside: one row comes out of InModuleScope unrolled, and [0] of an ordered dictionary
        # is its first value, not the row.
        $rows = @(InModuleScope TenantKeep.Posture {
                Invoke-PostureCostQuery -Path '/subscriptions/0b1c2d3e-0000-4000-8000-000000000001/providers/Microsoft.CostManagement/query?api-version=2023-11-01' -Query @{ type = 'ActualCost'; timeframe = 'MonthToDate' }
            })
        $rows[0]['Cost'] | Should -Be 12.5
        $names = @(InModuleScope TenantKeep.Posture { Invoke-PostureAzureRequest -Path '/subscriptions/0b1c2d3e-0000-4000-8000-000000000001/providers/Microsoft.Security/pricings?api-version=2024-01-01' | ForEach-Object { $_.name } })
        $names | Should -Be @('VirtualMachines')
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-AzRestMethod -Times 1 -Exactly -Scope It -ParameterFilter { $PesterBoundParameters['Method'] -eq 'POST' -and [string]$PesterBoundParameters['Path'] -like '*/providers/Microsoft.CostManagement/query?*' }
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-AzRestMethod -Times 1 -Exactly -Scope It -ParameterFilter { $PesterBoundParameters['Method'] -eq 'GET' }
        InModuleScope TenantKeep.Posture {
            $script:PostureCallLedger.get_Count() | Should -Be 2
            $script:PostureCallLedger["azure`tPOST`tsubscriptions/{id}/providers/Microsoft.CostManagement/query"] | Should -Be 1 -Because 'each request is counted once'
            $script:PostureCallLedger["azure`tGET`tsubscriptions/{id}/providers/Microsoft.Security/pricings"] | Should -Be 1
        }
    }

    It 'refuses a next link to another host: the first page is read, the second is not asked for' {
        Mock -ModuleName TenantKeep.Posture Invoke-AzRestMethod {
            if ($PesterBoundParameters.ContainsKey('Uri')) { return [pscustomobject]@{ StatusCode = 200; Content = '{"value":[{"name":"b"}]}' } }
            [pscustomobject]@{ StatusCode = 200; Content = '{"value":[{"name":"a"}],"nextLink":"https://attacker.example/subscriptions/s/providers/Microsoft.Security/pricings?api-version=2024-01-01&$skiptoken=2"}' }
        }
        InModuleScope TenantKeep.Posture {
            { Invoke-PostureAzureRequest -Path '/subscriptions/s/providers/Microsoft.Security/pricings?api-version=2024-01-01' } | Should -Throw 'Refused: an Azure request goes only to https://management.azure.com/, and this one goes to https://attacker.example.'
            # Host and query are not in a ledger target, so the refused link would count under the first page's.
            $script:PostureCallLedger.get_Count() | Should -Be 1
            $script:PostureCallLedger["azure`tGET`tsubscriptions/s/providers/Microsoft.Security/pricings"] | Should -Be 1 -Because 'the call ledger counts what was sent, and the refused link was not'
        }
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-AzRestMethod -Times 1 -Exactly -Scope It
    }

    It 'follows a next link on Resource Manager''s own host, <How>' -ForEach @(
        @{ How = 'as it is usually written'; Link = 'https://management.azure.com/subscriptions/s/providers/Microsoft.Security/pricings?api-version=2024-01-01&$skiptoken=2' }
        @{ How = 'with the usual port written out'; Link = 'https://management.azure.com:443/subscriptions/s/providers/Microsoft.Security/pricings?api-version=2024-01-01&$skiptoken=2' }
    ) {
        $script:FirstAnswer = [pscustomobject]@{ StatusCode = 200; Content = (@{ value = @(@{ name = 'a' }); nextLink = $Link } | ConvertTo-Json -Depth 4 -Compress) }
        Mock -ModuleName TenantKeep.Posture Invoke-AzRestMethod {
            if ($PesterBoundParameters.ContainsKey('Uri')) { return [pscustomobject]@{ StatusCode = 200; Content = '{"value":[{"name":"b"}]}' } }
            $script:FirstAnswer
        }
        $names = @(InModuleScope TenantKeep.Posture { Invoke-PostureAzureRequest -Path '/subscriptions/s/providers/Microsoft.Security/pricings?api-version=2024-01-01' | ForEach-Object { $_.name } })
        $names | Should -Be @('a', 'b')
    }
}

Describe 'The Power BI and Power Platform request sends reads only' {
    BeforeEach {
        Mock -ModuleName TenantKeep.Posture Get-PosturePowerToken { 'made-up-token' }
        Mock -ModuleName TenantKeep.Posture Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{}'; Headers = @{} } }
    }

    It 'refuses a POST to <What> before it is sent' -ForEach @(
        @{ What = 'a Power Platform address other than the settings listing'; Service = 'powerplatform'; Uri = 'https://api.bap.microsoft.com/providers/Microsoft.BusinessAppPlatform/scopes/admin/environments?api-version=2023-06-01' }
        @{ What = 'Power BI, which this module reads with GET only'; Service = 'powerbi'; Uri = 'https://api.fabric.microsoft.com/v1/admin/tenantsettings' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Service = $Service; Uri = $Uri } {
            param($Service, $Uri)
            { Invoke-PosturePowerRest -Service $Service -Method POST -Uri $Uri } | Should -Throw 'Refused: POST to * is not one of the reads this module makes.'
        }
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-WebRequest -Times 0 -Exactly -Scope It
    }

    It 'sends the one POST that lists the Power Platform tenant settings' {
        $null = InModuleScope TenantKeep.Posture { Get-PosturePowerPlatformTenantSetting }
        Should -Invoke -ModuleName TenantKeep.Posture Invoke-WebRequest -Times 1 -Exactly -Scope It -ParameterFilter { $Method -eq 'POST' -and [string]$Uri -like 'https://api.bap.microsoft.com/providers/Microsoft.BusinessAppPlatform/listTenantSettings?*' }
    }
}
