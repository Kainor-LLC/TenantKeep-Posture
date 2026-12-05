# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# upkeep/cmdlet-inventory.json lists every cmdlet of a service module the module's code names, worked out by
# tests/Fixtures/CmdletInventory.ps1, and the weekly upkeep checks it against what the newest version of each module
# exports on the PowerShell Gallery. These tests hold the committed file to the code, the generator to never passing
# over a name it cannot place, and the Gallery check to what it reports.
BeforeAll {
    Set-StrictMode -Version Latest
    $script:Repo = Join-Path $PSScriptRoot '..'
    . (Join-Path $PSScriptRoot 'Fixtures' 'CmdletInventory.ps1')
    $script:Rules = Join-Path $script:Repo 'upkeep' 'cmdlet-inventory-rules.json'
    $script:Committed = Join-Path $script:Repo 'upkeep' 'cmdlet-inventory.json'
    # The module and the two Windows collectors the build packages into it, as build.ps1 -Task CmdletInventory reads them.
    $script:Roots = @((Join-Path $script:Repo 'TenantKeep.Posture'), (Join-Path $script:Repo 'collectors' 'windows'))
    $script:Now = Get-CmdletInventory -ModuleRoot $script:Roots -RulesPath $script:Rules

    # A made-up module of one file, and a rules file, read by the generator.
    function Invoke-MadeUpInventory {
        param([string] $Code, [hashtable] $Rules)
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        New-Item -ItemType Directory -Path (Join-Path $dir 'Private') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $dir 'Private' 'Read-MadeUp.ps1') -Value "function Read-MadeUp {`n$Code`n}"
        $rulesPath = Join-Path $dir 'rules.json'
        $Rules | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $rulesPath
        Get-CmdletInventory -ModuleRoot $dir -RulesPath $rulesPath
    }
    function Get-Row {
        param($Result, [string] $Name)
        @($Result.Document.cmdlets | Where-Object { $_.name -eq $Name })
    }
    # A Gallery entry for a module, built from the vendored one with the commands given.
    function Get-MadeUpGalleryEntry {
        param([string] $Id, [string] $Version, [string[]] $Command)
        $xml = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'Fixtures' 'upkeep' 'gallery-entry.xml')
        $xml = $xml -replace '<d:Id>[^<]*</d:Id>', "<d:Id>$Id</d:Id>" -replace '<d:Version>[^<]*</d:Version>', "<d:Version>$Version</d:Version>"
        $xml = $xml -replace '<d:Tags>[^<]*</d:Tags>', "<d:Tags>PSModule $(@($Command | ForEach-Object { "PSCmdlet_$_ PSCommand_$_" }) -join ' ')</d:Tags>"
        $path = Join-Path $TestDrive "$Id-$([guid]::NewGuid().ToString('n')).xml"
        Set-Content -LiteralPath $path -Value $xml
        Read-GalleryCommand -Path $path
    }
}

Describe 'upkeep/cmdlet-inventory.json' {
    It 'is what build.ps1 -Task CmdletInventory writes now' {
        $script:Now.Problems | Should -BeNullOrEmpty -Because 'every name the generator cannot place is given a module, or ignored with a reason, in upkeep/cmdlet-inventory-rules.json'
        Test-Path -LiteralPath $script:Committed | Should -BeTrue -Because 'the inventory is generated: run ./build.ps1 -Task CmdletInventory and commit upkeep/cmdlet-inventory.json'
        ([System.IO.File]::ReadAllText($script:Committed) -replace "`r`n", "`n") | Should -BeExactly (ConvertTo-CmdletInventoryJson -Document $script:Now.Document) -Because 'upkeep/cmdlet-inventory.json is out of step with the cmdlets the module calls: run ./build.ps1 -Task CmdletInventory and commit the file'
    }

    It 'holds the cmdlets the collectors call, by module, with the Exchange session cmdlets marked live' {
        foreach ($c in @(
                @('Get-PnPTenantSite', 'PnP.PowerShell', $false), @('Get-CsTeamsMeetingPolicy', 'MicrosoftTeams', $false), @('Get-AllM365TeamsApps', 'MicrosoftTeams', $false),
                @('Search-AzGraph', 'Az.ResourceGraph', $false), @('Invoke-AzRestMethod', 'Az.Accounts', $false), @('Invoke-MgGraphRequest', 'Microsoft.Graph.Authentication', $false),
                @('Get-EXOMailbox', 'ExchangeOnlineManagement', $false), @('Connect-IPPSSession', 'ExchangeOnlineManagement', $false),
                @('Get-AntiPhishPolicy', 'ExchangeOnlineManagement', $true), @('Get-DlpComplianceRule', 'ExchangeOnlineManagement', $true))) {
            $row = @(Get-Row $script:Now $c[0])
            $row.Count | Should -Be 1 -Because "the module calls $($c[0])"
            "$($row[0].module) $($row[0].live)" | Should -Be "$($c[1]) $($c[2])" -Because $c[0]
        }
        @(Get-Row $script:Now 'Resolve-DnsName').Count | Should -Be 0 -Because 'it ships with Windows and is ignored, with the reason, in the rules'
        @(Get-Row $script:Now 'Write-PostureEvidence').Count | Should -Be 0 -Because 'the module''s own functions are not service cmdlets'
        @(Get-Row $script:Now 'Get-Content').Count | Should -Be 0 -Because 'PowerShell''s own cmdlets are not service cmdlets'
        @($script:Now.Document.cmdlets | Where-Object { -not $_.live }).Count | Should -BeGreaterThan 25
    }

    It 'holds the Windows collectors'' cmdlets: SharePoint''s checked against its Gallery module, Active Directory''s and Group Policy''s marked as shipping with Windows' {
        foreach ($c in @(
                @('Connect-SPOService', 'Microsoft.Online.SharePoint.PowerShell', $false), @('Get-SPOTenant', 'Microsoft.Online.SharePoint.PowerShell', $false),
                @('Get-SPOTenantRestrictedSearchMode', 'Microsoft.Online.SharePoint.PowerShell', $false), @('Get-SPOTenantRestrictedSearchAllowedList', 'Microsoft.Online.SharePoint.PowerShell', $false),
                @('Get-SPOSite', 'Microsoft.Online.SharePoint.PowerShell', $false),
                @('Get-ADUser', 'ActiveDirectory', $true), @('Get-ADDomain', 'ActiveDirectory', $true), @('Get-ADServiceAccount', 'ActiveDirectory', $true), @('Get-GPO', 'GroupPolicy', $true))) {
            $row = @(Get-Row $script:Now $c[0])
            $row.Count | Should -Be 1 -Because "collectors/windows calls $($c[0])"
            "$($row[0].module) live=$($row[0].live) windows=$($row[0].windows)" | Should -Be "$($c[1]) live=False windows=$($c[2])" -Because $c[0]
        }
        @(Get-Row $script:Now 'Get-SPOTenant')[0].files | Should -Be @('Get-SpoBaseline.ps1')
        @(Get-Row $script:Now 'Get-CimInstance').Count | Should -Be 0 -Because 'CimCmdlets ships with PowerShell on Windows, and the inventory is the same on every platform'
        @(Get-Row $script:Now 'Save-Evidence').Count | Should -Be 0 -Because 'a collector''s own functions are not service cmdlets'
    }

    It 'goes stale when a service cmdlet is added to the module and the file is not written again' {
        $copy = Join-Path $TestDrive 'module'
        Copy-Item -LiteralPath (Join-Path $script:Repo 'TenantKeep.Posture') -Destination $copy -Recurse
        Add-Content -LiteralPath (Join-Path $copy 'Private' 'Invoke-PostureSharePointCollection.ps1') -Value "`nfunction Read-PostureNewThing { Invoke-PosturePnpCommand -Name 'Get-PnPTenantTheme' }"
        $after = Get-CmdletInventory -ModuleRoot $copy, $script:Roots[1] -RulesPath $script:Rules
        $after.Problems | Should -BeNullOrEmpty
        @(Get-Row $after 'Get-PnPTenantTheme')[0].module | Should -Be 'PnP.PowerShell'
        (ConvertTo-CmdletInventoryJson -Document $after.Document) | Should -Not -Be ([System.IO.File]::ReadAllText($script:Committed) -replace "`r`n", "`n")
    }
}

Describe 'The generator' {
    It 'places a cmdlet named as a command and one named in a string, by pattern and by file' {
        $rules = @{ modules = @(@{ module = 'PnP.PowerShell'; patterns = @('^[A-Za-z]+-PnP[A-Z]') }, @{ module = 'ExchangeOnlineManagement'; live = $true; files = @('Read-MadeUp.ps1'); reason = 'made up' }); ignored = @() }
        $r = Invoke-MadeUpInventory -Rules $rules -Code @'
    Get-PnPTenant | Out-Null
    $steps = @(('Org config', 'Get-OrganizationConfig'))
    Get-Content -LiteralPath 'x' | Out-Null
'@
        $r.Problems | Should -BeNullOrEmpty
        "$(@(Get-Row $r 'Get-PnPTenant')[0].module) $(@(Get-Row $r 'Get-PnPTenant')[0].live)" | Should -Be 'PnP.PowerShell False'
        "$(@(Get-Row $r 'Get-OrganizationConfig')[0].module) $(@(Get-Row $r 'Get-OrganizationConfig')[0].live)" | Should -Be 'ExchangeOnlineManagement True'
        @($r.Document.cmdlets).Count | Should -Be 2 -Because 'Get-Content, Out-Null and Read-MadeUp are PowerShell''s and the module''s own'
    }

    It 'stops on a name no rule places, naming the file, and on a rule that matches nothing' {
        $rules = @{ modules = @(@{ module = 'Az.Accounts'; patterns = @('^[A-Za-z]+-Az[A-Z]') }, @{ module = 'PnP.PowerShell'; patterns = @('^[A-Za-z]+-PnP[A-Z]') }); ignored = @(@{ name = 'Get-Gone'; reason = 'was here once' }) }
        $r = Invoke-MadeUpInventory -Rules $rules -Code "    Get-AzContext`n    Get-WidgetThing"
        ($r.Problems -join "`n") | Should -BeLike '*Read-MadeUp.ps1: Get-WidgetThing is not a command of the module or of PowerShell*upkeep/cmdlet-inventory-rules.json*'
        ($r.Problems -join "`n") | Should -BeLike '*the rule for PnP.PowerShell*matches nothing*'
        ($r.Problems -join "`n") | Should -BeLike '*ignores Get-Gone, which the module no longer names*'
    }

    It 'stops on a rule for modules that ship with Windows when it gives no reason' {
        $rules = @{ modules = @(@{ module = 'ActiveDirectory'; windows = $true; patterns = @('^[A-Za-z]+-AD[A-Z]') }); ignored = @() }
        $r = Invoke-MadeUpInventory -Rules $rules -Code '    Get-ADUser -Filter *'
        ($r.Problems -join "`n") | Should -BeLike '*Windows rule for ActiveDirectory gives no reason*'
        "$(@(Get-Row $r 'Get-ADUser')[0].module) $(@(Get-Row $r 'Get-ADUser')[0].windows)" | Should -Be 'ActiveDirectory True'
    }

    It 'reads several roots, giving each cmdlet the files that name it' {
        $a = Join-Path $TestDrive 'root-a'; $b = Join-Path $TestDrive 'root-b'
        New-Item -ItemType Directory -Path $a, $b -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $a 'One.ps1') -Value 'Get-PnPTenant | Out-Null'
        Set-Content -LiteralPath (Join-Path $b 'Two.ps1') -Value "Get-SPOTenant | Out-Null`nGet-PnPTenant | Out-Null"
        $rulesPath = Join-Path $TestDrive 'roots-rules.json'
        @{ modules = @(@{ module = 'PnP.PowerShell'; patterns = @('^[A-Za-z]+-PnP[A-Z]') }, @{ module = 'Microsoft.Online.SharePoint.PowerShell'; patterns = @('^[A-Za-z]+-SPO[A-Z]') }); ignored = @() } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $rulesPath
        $r = Get-CmdletInventory -ModuleRoot $a, $b -RulesPath $rulesPath
        $r.Problems | Should -BeNullOrEmpty
        @(Get-Row $r 'Get-PnPTenant')[0].files | Should -Be @('One.ps1', 'Two.ps1')
        @(Get-Row $r 'Get-SPOTenant')[0].module | Should -Be 'Microsoft.Online.SharePoint.PowerShell'
    }

    It 'stops on a live rule or an ignored name with no reason' {
        $rules = @{ modules = @(@{ module = 'ExchangeOnlineManagement'; live = $true; files = @('Read-MadeUp.ps1') }); ignored = @(@{ name = 'Resolve-DnsName'; reason = '' }) }
        $r = Invoke-MadeUpInventory -Rules $rules -Code "    Get-OrganizationConfig`n    Resolve-DnsName -Name x"
        ($r.Problems -join "`n") | Should -BeLike '*live rule for ExchangeOnlineManagement gives no reason*'
        ($r.Problems -join "`n") | Should -BeLike '*ignored name Resolve-DnsName gives no reason*'
    }
}

Describe 'The Gallery check' {
    BeforeAll {
        $script:Inventory = @{ cmdlets = @(
                @{ name = 'Get-PnPTenant'; module = 'PnP.PowerShell'; live = $false; files = @('Invoke-PostureSharePointCollection.ps1') }
                @{ name = 'Get-PnPTenantSite'; module = 'PnP.PowerShell'; live = $false; files = @('Invoke-PostureSharePointCollection.ps1') }
                @{ name = 'Get-EXOCASMailbox'; module = 'ExchangeOnlineManagement'; live = $false; files = @('Invoke-PostureExchangeCollection.ps1') }
                @{ name = 'Get-AntiPhishPolicy'; module = 'ExchangeOnlineManagement'; live = $true; files = @('Invoke-PostureExchangeCollection.ps1') }
                @{ name = 'Get-Label'; module = 'ExchangeOnlineManagement'; live = $true; files = @('Invoke-PosturePurviewCollection.ps1') }
            )
        }
    }

    It 'reads the commands of a version from the Gallery''s feed entry' {
        $g = Read-GalleryCommand -Path (Join-Path $PSScriptRoot 'Fixtures' 'upkeep' 'gallery-entry.xml')
        "$($g.Id) $($g.Version)" | Should -Be 'ExchangeOnlineManagement 3.11.1'
        $g.Commands.Contains('Get-EXOCASMailbox') | Should -BeTrue
        $g.Commands.Contains('get-exocasmailbox') | Should -BeTrue -Because 'PowerShell finds a command whatever its case, and the module writes Get-EXOCASMailbox where the Gallery writes Get-EXOCasMailbox'
        $g.Commands.Contains('Get-AntiPhishPolicy') | Should -BeFalse -Because 'the Exchange session cmdlets are not in the Gallery''s list'
    }

    It 'finds nothing when the newest version exports every cmdlet, and names the live ones in a note' {
        $gallery = @{
            'PnP.PowerShell'           = Get-MadeUpGalleryEntry 'PnP.PowerShell' '3.5.0' @('Get-PnPTenant', 'Get-PnPTenantSite', 'Get-PnPList')
            'ExchangeOnlineManagement' = Read-GalleryCommand -Path (Join-Path $PSScriptRoot 'Fixtures' 'upkeep' 'gallery-entry.xml')
        }
        $r = Test-CmdletInventoryGallery -Inventory $script:Inventory -Gallery $gallery
        $r.Findings | Should -BeNullOrEmpty
        $r.Notes | Should -Be @('2 ExchangeOnlineManagement cmdlet(s) come from the service when a session opens and are not listed on the Gallery, so they can only be checked live: Get-AntiPhishPolicy, Get-Label.')
    }

    It 'reports a cmdlet the newest version no longer exports, with the tested version and the file' {
        $gallery = @{
            'PnP.PowerShell'           = Get-MadeUpGalleryEntry 'PnP.PowerShell' '4.0.0' @('Get-PnPTenant')
            'ExchangeOnlineManagement' = Read-GalleryCommand -Path (Join-Path $PSScriptRoot 'Fixtures' 'upkeep' 'gallery-entry.xml')
        }
        $r = Test-CmdletInventoryGallery -Inventory $script:Inventory -Gallery $gallery -Tested @{ 'PnP.PowerShell' = '3.2.0' }
        $r.Findings | Should -Be @('Get-PnPTenantSite is not exported by PnP.PowerShell 4.0.0, the newest on the PowerShell Gallery; the collectors were tested with 3.2.0. Called from Invoke-PostureSharePointCollection.ps1. Find what replaced it before moving to that version.')
    }

    It 'checks the SharePoint collector''s cmdlets against the Gallery, and names the ones that ship with Windows as not checked' {
        $inventory = @{ cmdlets = @(
                @{ name = 'Get-SPOTenant'; module = 'Microsoft.Online.SharePoint.PowerShell'; live = $false; windows = $false; files = @('Get-SpoBaseline.ps1') }
                @{ name = 'Get-SPOTenantRestrictedSearchMode'; module = 'Microsoft.Online.SharePoint.PowerShell'; live = $false; windows = $false; files = @('Get-SpoBaseline.ps1') }
                @{ name = 'Get-ADUser'; module = 'ActiveDirectory'; live = $false; windows = $true; files = @('Get-ADBaseline.ps1') }
                @{ name = 'Get-ADDomain'; module = 'ActiveDirectory'; live = $false; windows = $true; files = @('Get-ADBaseline.ps1') }
                @{ name = 'Get-GPO'; module = 'GroupPolicy'; live = $false; windows = $true; files = @('Get-ADBaseline.ps1') }
            )
        }
        $gallery = @{ 'Microsoft.Online.SharePoint.PowerShell' = Get-MadeUpGalleryEntry 'Microsoft.Online.SharePoint.PowerShell' '16.0.99999.12000' @('Get-SPOTenant', 'Get-SPOSite') }
        $r = Test-CmdletInventoryGallery -Inventory $inventory -Gallery $gallery
        $r.Findings | Should -Be @('Get-SPOTenantRestrictedSearchMode is not exported by Microsoft.Online.SharePoint.PowerShell 16.0.99999.12000, the newest on the PowerShell Gallery. Called from Get-SpoBaseline.ps1. Find what replaced it before moving to that version.')
        $r.Notes | Should -Be @(
            '2 ActiveDirectory cmdlet(s) ship with Windows (RSAT or a server role), not the PowerShell Gallery, so nothing here can check them: Get-ADDomain, Get-ADUser.'
            '1 GroupPolicy cmdlet(s) ship with Windows (RSAT or a server role), not the PowerShell Gallery, so nothing here can check them: Get-GPO.'
        )
    }

    It 'fails, rather than reporting every cmdlet gone, on a module with no entry, one listing no commands, or an answer that is not an entry' {
        { Test-CmdletInventoryGallery -Inventory $script:Inventory -Gallery @{ 'PnP.PowerShell' = Get-MadeUpGalleryEntry 'PnP.PowerShell' '3.5.0' @('Get-PnPTenant') } } | Should -Throw '*no Gallery entry was read for ExchangeOnlineManagement*'
        $empty = @{ 'PnP.PowerShell' = Get-MadeUpGalleryEntry 'PnP.PowerShell' '3.5.0' @(); 'ExchangeOnlineManagement' = Read-GalleryCommand -Path (Join-Path $PSScriptRoot 'Fixtures' 'upkeep' 'gallery-entry.xml') }
        { Test-CmdletInventoryGallery -Inventory $script:Inventory -Gallery $empty } | Should -Throw '*lists no commands for PnP.PowerShell 3.5.0*'
        $html = Join-Path $TestDrive 'busy.xml'
        Set-Content -LiteralPath $html -Value '<html><body>Service unavailable</body></html>'
        { Read-GalleryCommand -Path $html } | Should -Throw '*not a package entry*'
    }
}
