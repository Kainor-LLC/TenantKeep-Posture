# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# upkeep/graph-inventory.json lists every Microsoft Graph read in the module's code, worked out by the parser in
# tests/Fixtures/GraphInventory.ps1, and the weekly upkeep checks it against Microsoft's published schema. These tests
# hold the committed file to what the code says now, and the parser to reading each way the collectors build an
# address, and to never skipping one it cannot read.
BeforeAll {
    Set-StrictMode -Version Latest
    $script:Repo = Join-Path $PSScriptRoot '..'
    . (Join-Path $PSScriptRoot 'Fixtures' 'GraphInventory.ps1')
    $script:Rules = Join-Path $script:Repo 'upkeep' 'graph-inventory-rules.json'
    $script:Committed = Join-Path $script:Repo 'upkeep' 'graph-inventory.json'
    $script:Now = Get-GraphInventory -ModuleRoot (Join-Path $script:Repo 'TenantKeep.Posture') -RulesPath $script:Rules

    # A made-up module of one file, and a rules file, read by the parser.
    function Invoke-MadeUpInventory {
        param([string] $Code, [hashtable] $Rules = @{ unparsed = @() })
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path (Join-Path $dir 'Private') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'Private' 'Read-MadeUp.ps1') -Value "function Read-MadeUp {`n$Code`n}"
        $rulesPath = Join-Path $dir 'rules.json'
        $Rules | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $rulesPath
        Get-GraphInventory -ModuleRoot $dir -RulesPath $rulesPath
    }
    function Get-Read {
        param($Result, [string] $Version, [string] $Path)
        @($Result.Document.reads | Where-Object { $_.version -eq $Version -and $_.path -ceq $Path })
    }
}

Describe 'upkeep/graph-inventory.json' {
    It 'is what build.ps1 -Task GraphInventory writes now' {
        $script:Now.Problems | Should -BeNullOrEmpty -Because 'every call the parser cannot follow is listed in upkeep/graph-inventory-rules.json with its reason'
        Test-Path -LiteralPath $script:Committed | Should -BeTrue -Because 'the inventory is generated: run ./build.ps1 -Task GraphInventory and commit upkeep/graph-inventory.json'
        ([System.IO.File]::ReadAllText($script:Committed) -replace "`r`n", "`n") | Should -BeExactly (ConvertTo-GraphInventoryJson -Document $script:Now.Document) -Because 'upkeep/graph-inventory.json is out of step with the module''s Graph calls: run ./build.ps1 -Task GraphInventory and commit the file'
    }

    It 'holds the reads the collectors make, with their versions and selected properties' {
        @(Get-Read $script:Now 'v1.0' 'organization')[0].select | Should -Contain 'verifiedDomains'
        @(Get-Read $script:Now 'beta' 'networkAccess/deployments').Count | Should -Be 1
        @(Get-Read $script:Now 'beta' 'networkAccess/privateNetworks').Count | Should -Be 1
        @(Get-Read $script:Now 'beta' 'groups/{id}')[0].select | Should -Contain 'dynamicMembershipPriority'
        # A list of policy reads taken apart a row at a time, and a batch built by hand.
        @(Get-Read $script:Now 'v1.0' 'policies/authorizationPolicy').Count | Should -Be 1
        @(Get-Read $script:Now 'beta' 'users/{id}/authentication/requirements').Count | Should -Be 1
        # The iOS policies are not asked for Android's attestation settings.
        @(Get-Read $script:Now 'beta' 'deviceAppManagement/iosManagedAppProtections')[0].select | Should -Not -Contain 'requiredAndroidSafetyNetDeviceAttestationType'
        @(Get-Read $script:Now 'beta' 'deviceAppManagement/androidManagedAppProtections')[0].select | Should -Contain 'requiredAndroidSafetyNetDeviceAttestationType'
        # Two spellings of a cast are two reads.
        @(Get-Read $script:Now 'v1.0' 'users/microsoft.graph.AgentUser').Count | Should -Be 1
        @(Get-Read $script:Now 'v1.0' 'users/microsoft.graph.agentUser').Count | Should -Be 1
        @($script:Now.Document.reads).Count | Should -BeGreaterThan 120
    }

    It 'goes stale when a Graph call is added to the module and the file is not written again' {
        $copy = Join-Path $TestDrive 'module'
        Copy-Item -LiteralPath (Join-Path $script:Repo 'TenantKeep.Posture') -Destination $copy -Recurse
        Add-Content -LiteralPath (Join-Path $copy 'Private' 'Invoke-PostureEntraCollection.ps1') -Value "`nfunction Read-PostureNewThing { Invoke-PostureGraphRequest -Uri 'identity/newThings?`$select=id' -ApiVersion 'beta' }"
        $after = Get-GraphInventory -ModuleRoot $copy -RulesPath $script:Rules
        $after.Problems | Should -BeNullOrEmpty
        @(Get-Read $after 'beta' 'identity/newThings').Count | Should -Be 1
        (ConvertTo-GraphInventoryJson -Document $after.Document) | Should -Not -Be ([System.IO.File]::ReadAllText($script:Committed) -replace "`r`n", "`n")
    }
}

Describe 'The parser' {
    It 'follows a closure to each of its calls, with the version each gives or the default' {
        $r = Invoke-MadeUpInventory -Code @'
    $get = { param([string] $Uri, [string] $Api = 'v1.0') @(Invoke-PostureGraphRequest -Uri $Uri -ApiVersion $Api) }
    $users = & $get 'users?$select=id,displayName&$top=999'
    $groups = & $get 'groups' 'beta'
    $more = & $get -Api 'beta' -Uri "devices?`$select=id"
'@
        $r.Problems | Should -BeNullOrEmpty
        @(Get-Read $r 'v1.0' 'users')[0].select | Should -Be @('displayName', 'id')
        @(Get-Read $r 'beta' 'groups').Count | Should -Be 1
        @(Get-Read $r 'beta' 'devices')[0].select | Should -Be @('id')
        @($r.Document.reads).Count | Should -Be 3
    }

    It 'reads each item of a list in the code, and the branch of an if the item settles' {
        $r = Invoke-MadeUpInventory -Code @'
    foreach ($platform in 'ios', 'android') {
        $extra = $(if ($platform -eq 'android') { ',attestation' })
        Invoke-PostureGraphRequest -Uri "things/$($platform)Policies?`$select=id$extra" -ApiVersion 'beta'
    }
    $steps = @(
        ('First', 'policies/first', $true),
        ('Second', 'policies/second', $false)
    )
    foreach ($step in $steps) {
        $label, $uri, $single = $step
        Invoke-PostureGraphRequest -Uri $uri -ApiVersion 'v1.0' -Single
    }
'@
        $r.Problems | Should -BeNullOrEmpty
        @(Get-Read $r 'beta' 'things/iosPolicies')[0].select | Should -Be @('id')
        @(Get-Read $r 'beta' 'things/androidPolicies')[0].select | Should -Be @('attestation', 'id')
        @(Get-Read $r 'v1.0' 'policies/first').Count | Should -Be 1
        @(Get-Read $r 'v1.0' 'policies/second').Count | Should -Be 1
    }

    It 'writes an id known only at run time as {id}, and a function''s arguments as (...)' {
        $r = Invoke-MadeUpInventory -Code @'
    Invoke-PostureGraphRequest -Uri "groups/$($group.Id)/transitiveMembers?`$select=id" -ApiVersion 'v1.0'
    Invoke-PostureGraphRequest -Uri "reports/getSummary(start=$(Get-Date),end=$(Get-Date))" -ApiVersion 'beta' -Single
    Invoke-PostureGraphBatch -Url @($ids | ForEach-Object { "users/$_`?`$select=id,accountEnabled" }) -ApiVersion 'v1.0' -Label 'Users'
'@
        $r.Problems | Should -BeNullOrEmpty
        @(Get-Read $r 'v1.0' 'groups/{id}/transitiveMembers').Count | Should -Be 1
        @(Get-Read $r 'beta' 'reports/getSummary(...)').Count | Should -Be 1
        @(Get-Read $r 'v1.0' 'users/{id}')[0].select | Should -Be @('accountEnabled', 'id')
    }

    It 'finds the requests of a batch built by hand, and not the batch itself' {
        $r = Invoke-MadeUpInventory -Code @'
    $send = {
        $requests = @(foreach ($n in $pending) { @{ id = [string]$n; method = 'GET'; url = "/users/$($chunk[$n].Id)/authentication/requirements" } })
        Invoke-PostureGraphRequest -Uri '$batch' -Method 'POST' -Body @{ requests = $requests } -ApiVersion 'beta' -Single
    }
    & $send
'@
        $r.Problems | Should -BeNullOrEmpty
        @($r.Document.reads | ForEach-Object { "$($_.method) $($_.version)/$($_.path)" }) | Should -Be @('GET beta/users/{id}/authentication/requirements')
    }

    It 'stops on a call it cannot follow that the rules do not list, naming the file and the code' {
        $r = Invoke-MadeUpInventory -Code @'
    Invoke-PostureGraphRequest -Uri 'users' -ApiVersion 'v1.0'
    Invoke-PostureGraphRequest -Uri $thing.url -ApiVersion 'v1.0'
'@
        @($r.Problems).Count | Should -Be 1
        $r.Problems[0] | Should -BeLike 'Read-MadeUp.ps1: the parser cannot follow $thing.url on line 3 *upkeep/graph-inventory-rules.json*'
    }

    It 'stops on a version a function''s caller can change, where its parameter has a default and no ValidateSet' {
        $r = Invoke-MadeUpInventory -Code @'
    function Read-Version { param([string] $Version = 'v1.0') Invoke-PostureGraphRequest -Uri 'users' -ApiVersion $Version }
    Read-Version -Version 'beta'
'@
        @($r.Problems).Count | Should -Be 1
        $r.Problems[0] | Should -BeLike 'Read-MadeUp.ps1: the parser cannot follow $Version on line 2 (*default and no ValidateSet*'
        @($r.Document.reads).Count | Should -Be 0 -Because 'the default is not the only version the call can use'
    }

    It 'stops on a closure parameter a splat can carry, and still reads the calls that write it out' {
        $r = Invoke-MadeUpInventory -Code @'
    $get = { param([string] $Uri, [string] $Api = 'v1.0') @(Invoke-PostureGraphRequest -Uri $Uri -ApiVersion $Api) }
    $extra = @{ Api = 'beta' }
    $users = & $get 'users' @extra
    $groups = & $get 'groups' 'beta'
'@
        @($r.Problems).Count | Should -Be 1
        $r.Problems[0] | Should -BeLike 'Read-MadeUp.ps1: the parser cannot follow $Api on line 2 (*splat*'
        @(Get-Read $r 'v1.0' 'users').Count | Should -Be 0 -Because 'the splat may give the call another version'
        @(Get-Read $r 'beta' 'groups').Count | Should -Be 1
    }

    It 'stops on an entry point called through a variable, Get-Command or the function drive, naming each line' {
        $r = Invoke-MadeUpInventory -Code @'
    $cmd = 'Invoke-PostureGraphRequest'
    & $cmd -Uri 'users' -ApiVersion 'v1.0'
    & (Get-Command Invoke-PostureGraphStream) -Uri 'groups' -ApiVersion 'v1.0'
    & ${function:Invoke-PostureGraphBatch} -Url 'devices' -ApiVersion 'v1.0'
'@
        @($r.Problems).Count | Should -Be 3
        $r.Problems[0] | Should -BeLike "Read-MadeUp.ps1: the parser cannot follow 'Invoke-PostureGraphRequest' on line 2 (an entry point named outside a call*"
        $r.Problems[1] | Should -BeLike 'Read-MadeUp.ps1: the parser cannot follow Invoke-PostureGraphStream on line 4 (*'
        $r.Problems[2] | Should -BeLike 'Read-MadeUp.ps1: the parser cannot follow ${function:Invoke-PostureGraphBatch} on line 5 (*'
    }

    It 'does not count an entry point named in an attribute, which calls nothing' {
        $r = Invoke-MadeUpInventory -Code @'
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', 'Invoke-PostureGraphRequest')]
    param()
    Invoke-PostureGraphRequest -Uri 'users' -ApiVersion 'v1.0'
'@
        $r.Problems | Should -BeNullOrEmpty
        @(Get-Read $r 'v1.0' 'users').Count | Should -Be 1
    }

    It 'stops on a call that pins no version, and on one passed by splatting' {
        $r = Invoke-MadeUpInventory -Code @'
    Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/users'
    Invoke-PostureGraphRequest @arguments
'@
        @($r.Problems).Count | Should -Be 2
        ($r.Problems -join "`n") | Should -BeLike '*no pinned -ApiVersion*'
        ($r.Problems -join "`n") | Should -BeLike '*splatting*'
    }

    It 'takes a listed call''s reads from the rules, and keeps its reason in the inventory' {
        $rules = @{ unparsed = @(@{ file = 'Read-MadeUp.ps1'; expression = '$thing.url'; reason = 'The address comes with each row.'; reads = @(@{ version = 'v1.0'; path = 'things/{id}/parts' }) }) }
        $r = Invoke-MadeUpInventory -Code "    Invoke-PostureGraphRequest -Uri `$thing.url -ApiVersion 'v1.0'" -Rules $rules
        $r.Problems | Should -BeNullOrEmpty
        @(Get-Read $r 'v1.0' 'things/{id}/parts').Count | Should -Be 1
        @($r.Document.unparsed)[0].reason | Should -Be 'The address comes with each row.'
    }

    It 'stops on a listed call with no reason, and on a rule that matches nothing any more' {
        $rules = @{ unparsed = @(
                @{ file = 'Read-MadeUp.ps1'; expression = '$thing.url'; reason = ''; reads = @() }
                @{ file = 'Read-MadeUp.ps1'; expression = '$gone.url'; reason = 'Was here once.'; reads = @() }
            )
        }
        $r = Invoke-MadeUpInventory -Code "    Invoke-PostureGraphRequest -Uri `$thing.url -ApiVersion 'v1.0'" -Rules $rules
        ($r.Problems -join "`n") | Should -BeLike '*gives no reason*'
        ($r.Problems -join "`n") | Should -BeLike '*$gone.url*no longer a call the parser cannot follow*'
    }
}
