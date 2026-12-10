# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The two Windows collectors run outside the module, on a jump box or a cloud PC, under Windows PowerShell 5.1 or
# PowerShell 7. Nothing here signs in: the AD collector's file writer is lifted out of the script and run on made-up
# rows, and the SharePoint collector runs whole against stand-in SPO commands. Every value is made up.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    . (Join-Path $PSScriptRoot 'Fixtures' 'PlainText.ps1')
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-wincollect-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root -Force | Out-Null
    $script:AdPath = Join-Path $PSScriptRoot '..' 'collectors' 'windows' 'Get-ADBaseline.ps1'
    $script:SpoPath = (Resolve-Path (Join-Path $PSScriptRoot '..' 'collectors' 'windows' 'Get-SpoBaseline.ps1')).Path
    $script:Pwsh = (Get-Process -Id $PID).Path
    $script:WindowsPowerShell = Get-Command powershell.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1

    $tokens = $null; $errors = $null
    $script:AdAst = [System.Management.Automation.Language.Parser]::ParseFile($script:AdPath, [ref]$tokens, [ref]$errors)
    $script:Writer = @($script:AdAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Save-Evidence' }, $true))[0].Extent.Text

    # Rows as the collector builds them: ordered dictionaries, with a null, booleans and text.
    $script:RowsText = @'
@(
    [ordered]@{ Name = 'PC-01'; OperatingSystem = 'Windows 11 Enterprise'; IsServer = $false; IsDomainController = $false; LastLogon = '2026-11-15T02:03:22.0000000Z'; Stale = $false }
    [ordered]@{ Name = 'DC-01'; OperatingSystem = 'Windows Server 2022 Standard'; IsServer = $true; IsDomainController = $true; LastLogon = $null; Stale = $true }
)
'@
    $script:Columns = @('Name', 'OperatingSystem', 'IsServer', 'IsDomainController', 'LastLogon', 'Stale')

    # Runs the collector's own Save-Evidence on the rows above, in a PowerShell of its own ($Exe), into a new folder.
    # Export-Csv is wrapped to record the type of every object it was handed, then passes them on unchanged.
    $script:RunWriter = {
        param([string] $Exe, [string] $Label)
        $dir = Join-Path $script:Root $Label
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $script = @"
`$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
`$out = '$dir'
`$written = New-Object System.Collections.Generic.List[string]
function Export-Csv {
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline)] `$InputObject, [string] `$Path, [switch] `$NoTypeInformation, [string] `$Encoding)
    begin { `$seen = New-Object System.Collections.Generic.List[object] }
    process { `$seen.Add(`$InputObject) }
    end {
        [System.IO.File]::WriteAllLines("`$Path.types", [string[]]@(`$seen | ForEach-Object { `$_.GetType().FullName }))
        `$seen | Microsoft.PowerShell.Utility\Export-Csv -Path `$Path -NoTypeInformation -Encoding `$Encoding
    }
}
$script:Writer
`$rows = $script:RowsText
`$rows | Save-Evidence -Name 'ad-06-computers' -Csv 6>`$null
"@
        $file = Join-Path $dir 'writer.ps1'
        Set-Content -LiteralPath $file -Value $script -Encoding utf8BOM
        $arguments = @('-NoProfile', '-NonInteractive')
        if ($Exe -match 'powershell\.exe$') { $arguments += @('-ExecutionPolicy', 'Bypass') }
        $output = & $Exe @arguments -File $file 2>&1 | ConvertTo-PlainText
        if ($LASTEXITCODE -ne 0) { throw "The writer failed under ${Exe}: $($output -join ' ')" }
        $dir
    }
    $script:Header = { param([string] $Dir) ((Get-Content -LiteralPath (Join-Path $Dir 'ad-06-computers.csv') -TotalCount 1) -replace '"', '') -split ',' }
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'The AD collector writes CSV columns from the row keys' {
    It 'has one Export-Csv, in Save-Evidence, so every CSV goes through the same conversion' {
        $calls = @($script:AdAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Export-Csv' }, $true))
        $calls.Count | Should -Be 1
        $parent = $calls[0].Parent
        while ($parent -and $parent -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $parent = $parent.Parent }
        $parent.Name | Should -Be 'Save-Evidence'
    }

    It 'hands Export-Csv objects, not dictionaries, and keeps the columns in order under PowerShell 7' {
        $dir = & $script:RunWriter $script:Pwsh 'pwsh'
        # Windows PowerShell 5.1 writes a dictionary's own properties (Count, Keys, Values, ...) as the columns.
        Get-Content -LiteralPath (Join-Path $dir 'ad-06-computers.csv.types') | Should -Be @('System.Management.Automation.PSCustomObject', 'System.Management.Automation.PSCustomObject') -Because 'Windows PowerShell 5.1 writes the properties of a dictionary, not its keys'
        & $script:Header $dir | Should -Be $script:Columns
        $csv = @(Import-Csv -LiteralPath (Join-Path $dir 'ad-06-computers.csv'))
        $csv[0].Name | Should -Be 'PC-01'
        $csv[1].IsDomainController | Should -Be 'True'
        $csv[1].LastLogon | Should -Be '' -Because 'a null is an empty cell'
    }

    It 'writes the same CSV and JSON under PowerShell 7 as the dictionaries did' {
        $dir = Join-Path $script:Root 'pwsh'
        if (-not (Test-Path (Join-Path $dir 'ad-06-computers.csv'))) { $dir = & $script:RunWriter $script:Pwsh 'pwsh' }
        $rows = & ([scriptblock]::Create($script:RowsText))
        # The expected CSV from object copies of the rows: ConvertTo-Csv on an ordered dictionary holding a null
        # throws a NullReferenceException on PowerShell 7.4 (it works on 7.7), and the columns are the same either way.
        $expected = @($rows | ForEach-Object { [pscustomobject]$_ } | ConvertTo-Csv -NoTypeInformation)
        Get-Content -LiteralPath (Join-Path $dir 'ad-06-computers.csv') | Should -Be $expected
        (Get-Content -Raw -LiteralPath (Join-Path $dir 'ad-06-computers.json')) | Should -Be (ConvertTo-Json -InputObject @($rows) -Depth 10)
    }

    It 'writes the row keys as the CSV header under Windows PowerShell 5.1' {
        if (-not $script:WindowsPowerShell) {
            Set-ItResult -Skipped -Because 'Windows PowerShell 5.1 (powershell.exe) exists only on Windows; the Windows CI runner runs this'
            return
        }
        $dir = & $script:RunWriter $script:WindowsPowerShell.Source 'powershell'
        & $script:Header $dir | Should -Be $script:Columns -Because 'Windows PowerShell 5.1 writes the properties of a dictionary, not its keys'
        $csv = @(Import-Csv -LiteralPath (Join-Path $dir 'ad-06-computers.csv'))
        $csv.Count | Should -Be 2
        $csv[0].Name | Should -Be 'PC-01'
        $csv[1].Stale | Should -Be 'True'
        # The JSON twin carries the same rows and keys as under PowerShell 7.
        $json = @(Get-Content -Raw -LiteralPath (Join-Path $dir 'ad-06-computers.json') | ConvertFrom-Json)
        $json.Count | Should -Be 2
        @($json[0].PSObject.Properties.Name) | Should -Be $script:Columns
        $json[1].IsDomainController | Should -BeTrue
        $json[1].LastLogon | Should -BeNullOrEmpty
    }

    It 'writes errors.txt as UTF-8 in both collectors, which Windows PowerShell 5.1 does not do by default' {
        foreach ($path in $script:AdPath, $script:SpoPath) {
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
            $adds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Add-Content' }, $true))
            $adds.Count | Should -BeGreaterThan 0
            foreach ($a in $adds) { $a.Extent.Text | Should -Match '-Encoding UTF8\b' -Because "$(Split-Path -Leaf $path) line $($a.Extent.StartLineNumber): 5.1 writes the system code page, and an error message in another language reads wrong in the run" }
        }
    }
}

Describe 'The AD collector''s steps, run with stand-in directory commands' {
    BeforeAll {
        # A step as the script has it, with Save-Evidence, Invoke-Step and the three date helpers, in a PowerShell of its
        # own. The directory commands are functions of the test's. Every value is made up.
        $script:RunStep = {
            param([string] $Step, [string] $StandIns, [string] $Label)
            $dir = Join-Path $script:Root "step-$Label"
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $functions = @($script:AdAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Save-Evidence', 'Invoke-Step' }, $true) | ForEach-Object { $_.Extent.Text }) -join "`n"
            $helpers = @($script:AdAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -in '$fileTime', '$iso', '$ageDays' }, $true) | ForEach-Object { $_.Extent.Text }) -join "`n"
            $call = @($script:AdAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-Step' -and $n.CommandElements[1].Extent.Text.Trim("'") -eq $Step }, $true))
            $call.Count | Should -Be 1 -Because "the collector has a step named $Step"
            $script = @"
`$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
`$out = '$dir'
`$errorsPath = Join-Path `$out 'errors.txt'
`$now = [datetime]::new(2026, 11, 20, 8, 0, 0, [System.DateTimeKind]::Utc)
`$written = New-Object System.Collections.Generic.List[string]
`$srv = @{}
`$domain = [pscustomobject]@{ DomainSID = 'S-1-5-21-1' }
$functions
$helpers
$StandIns
$($call[0].Extent.Text)
"@
            $file = Join-Path $dir 'step.ps1'
            Set-Content -LiteralPath $file -Value $script -Encoding utf8BOM
            $exe = $(if ($script:WindowsPowerShell) { $script:WindowsPowerShell.Source } else { $script:Pwsh })
            $arguments = @('-NoProfile', '-NonInteractive') + $(if ($script:WindowsPowerShell) { '-ExecutionPolicy', 'Bypass' })
            $output = & $exe @arguments -File $file 2>&1 3>&1 | ConvertTo-PlainText
            if ($LASTEXITCODE -ne 0) { throw "The step failed: $($output -join ' ')" }
            $dir
        }
        $script:Json = { param([string] $Dir, [string] $Name) Get-Content -Raw -LiteralPath (Join-Path $Dir "$Name.json") | ConvertFrom-Json -AsHashtable }
        $script:Errors = { param([string] $Dir) @($(if (Test-Path -LiteralPath (Join-Path $Dir 'errors.txt')) { Get-Content -LiteralPath (Join-Path $Dir 'errors.txt') })) }
    }

    It 'says neither account is there when the directory answers with none, and that it looked by filter' {
        $dir = & $script:RunStep 'Entra hybrid accounts' 'function Get-ADComputer { param($LDAPFilter, $Identity, $Properties) if ($Identity) { throw "asked by name" } }' 'none'
        $a = & $script:Json $dir 'ad-10-entra-accounts'
        $a['LookedUpBy'] | Should -Be 'filter'
        $a['SeamlessSsoPresent'] | Should -BeFalse
        $a['SeamlessSsoKeyAgeDays'] | Should -BeNullOrEmpty
        $a['CloudKerberosTrustPresent'] | Should -BeFalse
        @(& $script:Errors $dir).Count | Should -Be 0
    }

    It 'finds each account by its own sAMAccountName' {
        $dir = & $script:RunStep 'Entra hybrid accounts' 'function Get-ADComputer { param($LDAPFilter, $Identity, $Properties) if ($LDAPFilter -eq "(sAMAccountName=AZUREADSSOACC`$)" -or $LDAPFilter -eq "(sAMAccountName=AzureADKerberos`$)") { [pscustomobject]@{ Name = $LDAPFilter; PasswordLastSet = [datetime]::new(2026, 11, 10, 8, 0, 0, [System.DateTimeKind]::Utc) } } }' 'both'
        $a = & $script:Json $dir 'ad-10-entra-accounts'
        $a['SeamlessSsoPresent'] | Should -BeTrue
        $a['SeamlessSsoKeyAgeDays'] | Should -Be 10
        $a['CloudKerberosTrustPresent'] | Should -BeTrue
    }

    It 'writes no file and logs the step when the read of <_> fails' -ForEach 'AZUREADSSOACC', 'AzureADKerberos' {
        $dir = & $script:RunStep 'Entra hybrid accounts' "function Get-ADComputer { param(`$LDAPFilter, `$Identity, `$Properties) if (`"`$LDAPFilter `$Identity`" -match '$_') { throw 'Unable to contact the server.' } }" "fail-$_"
        Join-Path $dir 'ad-10-entra-accounts.json' | Should -Not -Exist
        @(& $script:Errors $dir) | Should -Be @('Entra hybrid accounts :: Unable to contact the server.')
    }

    It 'reads each domain controller''s SMB settings, and records one that refuses or sends nothing as not read' {
        $dir = & $script:RunStep 'Domain controller SMB settings' @'
function Get-ADDomainController { param($Filter) foreach ($n in 'DC01', 'DC02', 'DC03') { [pscustomobject]@{ Name = $n; HostName = "$n.contoso.example" } } }
function Get-CimInstance {
    [CmdletBinding()] param($ComputerName, $Namespace, $ClassName, $OperationTimeoutSec)
    if ($Namespace -ne 'root/Microsoft/Windows/SMB' -or $ClassName -ne 'MSFT_SmbServerConfiguration') { throw 'another class' }
    if ($ComputerName -eq 'DC02.contoso.example') { throw 'Access is denied.' }
    if ($ComputerName -eq 'DC01.contoso.example') { [pscustomobject]@{ EnableSMB1Protocol = $false; EnableSecuritySignature = $true; RequireSecuritySignature = $true } }
}
'@ 'smb'
        $rows = @(& $script:Json $dir 'ad-02-dc-smb')
        @($rows | ForEach-Object { "$($_['Name'])=$($_['Read'])" }) | Should -Be @('DC01=True', 'DC02=False', 'DC03=False')
        $rows[0]['EnableSMB1Protocol'] | Should -BeFalse
        $rows[0]['RequireSecuritySignature'] | Should -BeTrue
        foreach ($r in $rows[1], $rows[2]) { foreach ($p in 'EnableSMB1Protocol', 'EnableSecuritySignature', 'RequireSecuritySignature') { $r.ContainsKey($p) | Should -BeTrue; $r[$p] | Should -Be $null -Because "$($r['Name']) $p was not read" } }
        $csv = @(Import-Csv -LiteralPath (Join-Path $dir 'ad-02-dc-smb.csv'))
        @($csv[0].PSObject.Properties.Name) | Should -Be @('Name', 'Read', 'EnableSMB1Protocol', 'EnableSecuritySignature', 'RequireSecuritySignature')
        foreach ($p in 'EnableSMB1Protocol', 'EnableSecuritySignature', 'RequireSecuritySignature') { $csv[1].$p | Should -Be '' }
        $log = @(& $script:Errors $dir)
        $log.Count | Should -Be 2
        $log[0] | Should -Be 'Domain controller SMB settings, DC02 :: Access is denied.'
        $log[1] | Should -Match '^Domain controller SMB settings, DC03 :: '
    }

    It 'writes the krbtgt flags, and null when the directory gives none' {
        $stand = 'function Get-ADUser { param($Identity, $Properties) $d = [datetime]::new(2026, 11, 10, 8, 0, 0, [System.DateTimeKind]::Utc); if ($Identity -eq "krbtgt") { if ($Properties -notcontains "userAccountControl") { throw "not asked for" }; [pscustomobject]@{ PasswordLastSet = $d; userAccountControl = FLAGS } } else { [pscustomobject]@{ Enabled = $false; SamAccountName = "x"; PasswordLastSet = $d; LastLogonTimestamp = $null } } }'
        (& $script:Json (& $script:RunStep 'krbtgt and built-in accounts' $stand.Replace('FLAGS', '514') 'krbtgt') 'ad-04-builtin-accounts')['KrbtgtUserAccountControl'] | Should -Be 514
        $none = & $script:Json (& $script:RunStep 'krbtgt and built-in accounts' $stand.Replace('FLAGS', '$null') 'krbtgt-none') 'ad-04-builtin-accounts'
        $none.ContainsKey('KrbtgtUserAccountControl') | Should -BeTrue
        $none['KrbtgtUserAccountControl'] | Should -Be $null
    }

    It 'writes the krbtgt password age rounded up, so a password just past 180 days is past it in the file' {
        # The step's clock is 2026-11-20 08:00 UTC. HY-014 fails an age above 180 days, as Maester's AD-KRBTGT-01 does
        # on the exact age: 180 days and 6 or 12 hours must not read as 180.
        $stand = 'function Get-ADUser { param($Identity, $Properties) $d = [datetime]::new(2026, 11, 20, 8, 0, 0, [System.DateTimeKind]::Utc).AddDays(-AGE); if ($Identity -eq "krbtgt") { [pscustomobject]@{ PasswordLastSet = $d; userAccountControl = 514 } } else { [pscustomobject]@{ Enabled = $false; SamAccountName = "x"; PasswordLastSet = $d; LastLogonTimestamp = $null } } }'
        foreach ($case in @(@('180.25', 181), @('180.5', 181), @('180', 180), @('179.9', 180))) {
            $dir = & $script:RunStep 'krbtgt and built-in accounts' $stand.Replace('AGE', $case[0]) "krbtgt-age-$($case[0])"
            (& $script:Json $dir 'ad-04-builtin-accounts')['KrbtgtPasswordAgeDays'] | Should -Be $case[1] -Because "a password set $($case[0]) days ago is $($case[1]) days old rounded up"
        }
    }

    It 'writes <Field> in <File> rounded up to whole days, and null with no error when the date is missing' -ForEach @(
        @{ Field = 'PasswordAgeDays'; File = 'ad-03-admin-accounts'; Step = 'Admin accounts'; StandIn = 'function Get-ADGroupMember { param($Identity, [switch] $Recursive) }; function Get-ADUser { param($LDAPFilter, $Properties) [pscustomobject]@{ SamAccountName = "adm"; Name = "adm"; Enabled = $true; PasswordLastSet = DATE; ServicePrincipalName = $null; AccountNotDelegated = $false; DistinguishedName = "CN=adm"; mail = $null; LastLogonTimestamp = $null; PasswordNeverExpires = $false; SmartcardLogonRequired = $false } }' }
        @{ Field = 'KrbtgtPasswordAgeDays'; File = 'ad-04-builtin-accounts'; Step = 'krbtgt and built-in accounts'; StandIn = 'function Get-ADUser { param($Identity, $Properties) if ($Identity -eq "krbtgt") { [pscustomobject]@{ PasswordLastSet = DATE; userAccountControl = 514 } } else { [pscustomobject]@{ Enabled = $false; SamAccountName = "x"; PasswordLastSet = [datetime]::new(2026, 11, 10, 8, 0, 0, [System.DateTimeKind]::Utc); LastLogonTimestamp = $null } } }' }
        @{ Field = 'BuiltinAdministratorPasswordAgeDays'; File = 'ad-04-builtin-accounts'; Step = 'krbtgt and built-in accounts'; StandIn = 'function Get-ADUser { param($Identity, $Properties) if ($Identity -eq "krbtgt") { [pscustomobject]@{ PasswordLastSet = [datetime]::new(2026, 11, 10, 8, 0, 0, [System.DateTimeKind]::Utc); userAccountControl = 514 } } else { [pscustomobject]@{ Enabled = $false; SamAccountName = "x"; PasswordLastSet = DATE; LastLogonTimestamp = $null } } }' }
        @{ Field = 'PasswordAgeDays'; File = 'ad-05-kerberoastable'; Step = 'Kerberoastable and AS-REP roastable accounts'; StandIn = 'function Get-ADServiceAccount { param($Filter) }; function Get-ADUser { param($LDAPFilter, $Properties) if ($LDAPFilter -like "*servicePrincipalName*") { [pscustomobject]@{ SamAccountName = "svc"; Enabled = $true; ServicePrincipalName = @("http/app"); PasswordLastSet = DATE; "msDS-SupportedEncryptionTypes" = 24; adminCount = $null } } }' }
        @{ Field = 'SeamlessSsoKeyAgeDays'; File = 'ad-10-entra-accounts'; Step = 'Entra hybrid accounts'; StandIn = 'function Get-ADComputer { param($LDAPFilter, $Properties) if ($LDAPFilter -match "AZUREADSSOACC") { [pscustomobject]@{ Name = "AZUREADSSOACC"; PasswordLastSet = DATE } } }' }
    ) {
        # The step's clock is 2026-11-20 08:00 UTC. Every reader holds an age to a limit (an admin password over 365
        # days, krbtgt over 180, the Seamless SSO key over 30), so a part day counts as a day: [int] alone rounds 180.25
        # down to 180 and puts an age past the limit under it.
        foreach ($case in @(@('180.25', 181), @('180.5', 181), @('180', 180), @('179.9', 180), @('0.1', 1))) {
            $date = "[datetime]::new(2026, 11, 20, 8, 0, 0, [System.DateTimeKind]::Utc).AddDays(-$($case[0]))"
            $dir = & $script:RunStep $Step $StandIn.Replace('DATE', $date) "age-$File-$Field-$($case[0])"
            $row = @(& $script:Json $dir $File)[0]
            $row[$Field] | Should -Be $case[1] -Because "a date $($case[0]) days ago is $($case[1]) days old rounded up"
            @(& $script:Errors $dir).Count | Should -Be 0
        }
        $dir = & $script:RunStep $Step $StandIn.Replace('DATE', '$null') "age-$File-$Field-none"
        Join-Path $dir "$File.json" | Should -Exist -Because 'a missing date is no reason to lose the step'
        $row = @(& $script:Json $dir $File)[0]
        $row.ContainsKey($Field) | Should -BeTrue
        $row[$Field] | Should -Be $null -Because 'an age with no date is unknown, not zero'
        @(& $script:Errors $dir).Count | Should -Be 0
    }
}

Describe 'The SharePoint collector reads each site on its own for what the site list leaves out' {
    BeforeAll {
        $script:Tid = '33333333-3333-3333-3333-333333333333'
        # Runs Get-SpoBaseline.ps1 in a PowerShell of its own against stand-ins for the SPO commands. The site list
        # carries what Microsoft says a list with -Limit leaves at its default value (SharingCapability Disabled, no
        # label); each site's own read carries the real values.
        $script:RunSpo = {
            param([string] $Label, [string[]] $Extra = @(), [string[]] $FailSites = @())
            $dir = Join-Path $script:Root $Label
            $log = Join-Path $script:Root "$Label-calls.txt"
            $fail = ($FailSites | ForEach-Object { "'$_'" }) -join ', '
            $extraText = ($Extra | ForEach-Object { "-$_" }) -join ' '
            $script = @"
`$ErrorActionPreference = 'Stop'
function Get-Module { [pscustomobject]@{ Name = 'Microsoft.Online.SharePoint.PowerShell'; Version = [version]'16.0.25000.12000' } }
function Import-Module { }
function Invoke-RestMethod { [pscustomobject]@{ issuer = 'https://login.microsoftonline.com/$($script:Tid)/v2.0' } }
function Connect-SPOService { }
function Disconnect-SPOService { }
function Get-SPOTenant { [pscustomobject]@{ SharingCapability = 'ExternalUserSharingOnly' } }
function Get-SPOTenantRestrictedSearchMode { [pscustomobject]@{ Mode = 'Disabled' } }
function Get-SPOTenantRestrictedSearchAllowedList { }
function Get-SPOSite {
    param([string] `$Identity, [string] `$Limit, [object] `$IncludePersonalSite, [switch] `$Detailed)
    Add-Content -LiteralPath '$log' -Value "Get-SPOSite `$(if (`$Identity) { '-Identity ' + `$Identity } else { '-Limit ' + `$Limit })"
    `$list = @(
        [pscustomobject]@{ Url = 'https://contoso.sharepoint.example/sites/Board'; Title = 'Board'; Template = 'STS#3'; SharingCapability = 'Disabled'; SensitivityLabel = ''; DenyAddAndCustomizePages = 'Unknown'; Owner = 'board.owner@contoso.example'; GroupId = [guid]::Empty; LockState = 'Unlock'; RestrictedAccessControl = `$false; StorageUsageCurrent = 10 }
        [pscustomobject]@{ Url = 'https://contoso.sharepoint.example/sites/Team'; Title = 'Team'; Template = 'GROUP#0'; SharingCapability = 'Disabled'; SensitivityLabel = ''; DenyAddAndCustomizePages = 'Unknown'; Owner = ''; GroupId = [guid]'11111111-2222-3333-4444-555555555555'; LockState = 'Unlock'; RestrictedAccessControl = `$false; StorageUsageCurrent = 20 }
    )
    if (-not `$Identity) { return `$list }
    if (`$Identity -in @($fail)) { throw "Access denied to `$Identity" }
    `$site = @(`$list | Where-Object { `$_.Url -eq `$Identity })[0]
    `$own = `$site.PSObject.Copy()
    if (`$Identity -like '*/Board') { `$own.SharingCapability = 'ExternalUserAndGuestSharing'; `$own.SensitivityLabel = 'hc'; `$own.DenyAddAndCustomizePages = 'Enabled'; `$own.RestrictedAccessControl = `$true }
    else { `$own.SharingCapability = 'ExternalUserSharingOnly'; `$own.DenyAddAndCustomizePages = 'Enabled' }
    `$own
}
& '$($script:SpoPath)' -Tenant contoso -TenantId $($script:Tid) -OutputPath '$dir' $extraText 6>`$null 3>`$null
"@
            $file = Join-Path $script:Root "$Label.ps1"
            Set-Content -LiteralPath $file -Value $script
            $output = & $script:Pwsh -NoProfile -NonInteractive -File $file 2>&1 | ConvertTo-PlainText
            if ($LASTEXITCODE -ne 0) { throw "Get-SpoBaseline.ps1 failed: $($output -join ' ')" }
            [pscustomobject]@{
                Dir = $dir
                Calls = @(Get-Content -LiteralPath $log -ErrorAction SilentlyContinue)
                Sites = @(Import-Csv -LiteralPath (Join-Path $dir 'spo-sites.csv'))
                Summary = Get-Content -Raw -LiteralPath (Join-Path $dir 'spo-sites-summary.json') | ConvertFrom-Json
                Errors = @(Get-Content -LiteralPath (Join-Path $dir 'errors.txt') -ErrorAction SilentlyContinue)
                Bundle = Get-Content -Raw -LiteralPath (Join-Path $dir 'bundle.json') | ConvertFrom-Json
            }
        }
    }

    It 'takes sharing, label and custom scripts from the site''s own read, one read per site' {
        $r = & $script:RunSpo 'spo-default'
        @($r.Calls | Where-Object { $_ -like '*-Identity*' }).Count | Should -Be 2 -Because 'one read for each site in the list'
        $board = @($r.Sites | Where-Object { $_.Title -eq 'Board' })[0]
        $board.SharingCapability | Should -Be 'ExternalUserAndGuestSharing' -Because 'the list leaves SharingCapability at its default, Disabled'
        $board.SensitivityLabel | Should -Be 'hc'
        $board.DenyAddAndCustomizePages | Should -Be 'Enabled'
        $board.RestrictedAccessControl | Should -Be 'True'
        $board.Owner | Should -Be 'board.owner@contoso.example'
        $r.Summary.AnonymousSharingAllowed | Should -Be 1
        $r.Summary.Labeled | Should -Be 1
        $r.Summary.SiteDetailsRead | Should -BeTrue
        $r.Errors | Should -BeNullOrEmpty
        @($r.Bundle.files.name) | Should -Contain 'spo-sites.csv'
        Join-Path $r.Dir 'spo-sites.csv.part' | Should -Not -Exist
    }

    It 'leaves the values the list does not carry empty with -SkipSiteDetails, and the counts unknown' {
        $r = & $script:RunSpo 'spo-skip' -Extra 'SkipSiteDetails'
        @($r.Calls | Where-Object { $_ -like '*-Identity*' }) | Should -BeNullOrEmpty
        foreach ($s in $r.Sites) {
            $s.SharingCapability | Should -Be '' -Because 'the list''s Disabled is a default value, not the site''s setting'
            $s.SensitivityLabel | Should -Be ''
            $s.DenyAddAndCustomizePages | Should -Be ''
        }
        @($r.Sites | Where-Object { $_.Title -eq 'Board' })[0].Owner | Should -Be 'board.owner@contoso.example'
        $r.Summary.AnonymousSharingAllowed | Should -BeNullOrEmpty
        $r.Summary.Labeled | Should -BeNullOrEmpty
        $r.Summary.SiteDetailsRead | Should -BeFalse
        $r.Summary.Sites | Should -Be 2
    }

    It 'leaves the counts unknown and says so in errors.txt when a site cannot be read on its own' {
        $r = & $script:RunSpo 'spo-fail' -FailSites 'https://contoso.sharepoint.example/sites/Team'
        @($r.Sites | Where-Object { $_.Title -eq 'Board' })[0].SharingCapability | Should -Be 'ExternalUserAndGuestSharing'
        @($r.Sites | Where-Object { $_.Title -eq 'Team' })[0].SharingCapability | Should -Be ''
        $r.Summary.AnonymousSharingAllowed | Should -BeNullOrEmpty -Because 'a count over the sites that could be read could be short'
        $r.Summary.Labeled | Should -BeNullOrEmpty
        $r.Summary.SiteDetailsRead | Should -BeFalse
        ($r.Errors -join ' ') | Should -Match '1 of 2 sites'
        ($r.Errors -join ' ') | Should -Match 'sites/Team'
    }
}

Describe 'A computer list an older collector wrote under Windows PowerShell 5.1' {
    It 'gives the AD side of DEV-020 no answer, never a pass' {
        # The module reads ad-06-computers a row at a time from its CSV. Before 0.4.1, 5.1 wrote the dictionary's own
        # properties there; the JSON twin was right, and is not what is read.
        $ev = Join-Path $script:Root 'old-csv'
        New-Item -ItemType Directory -Path $ev -Force | Out-Null
        $w = { param([string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $ev "$Name.json") }
        & $w '08-entra-devices' @(@{ DeviceId = 'e3'; DisplayName = 'INTUNE-1'; OperatingSystem = 'Windows'; JoinType = 'HybridJoined'; AccountEnabled = $true; ApproximateLastSignInDateTime = '2026-11-01T00:00:00Z'; IsManaged = $true; Stale = $false })
        & $w '09-intune-managed-devices' @(@{ DeviceName = 'INTUNE-1'; OperatingSystem = 'Windows'; OSVersion = '10.0.26100.1'; UserPrincipalName = 'user@contoso.example'; AutopilotEnrolled = $false; IsEncrypted = $true; ManagementAgent = 'mdm'; AzureAdDeviceId = 'e3'; ComplianceState = 'compliant'; IntuneWorkloads = '' })
        & $w 'ad-06-computers' @(@{ Name = 'DESK-NOENTRA'; OperatingSystem = 'Windows 11 Enterprise'; IsServer = $false; IsDomainController = $false; Stale = $false })
        Set-Content -LiteralPath (Join-Path $ev 'ad-06-computers.csv') -Value @('"IsReadOnly","IsFixedSize","IsSynchronized","Keys","Values","SyncRoot","Count"', '"False","False","False","System.Collections.Specialized.OrderedDictionary+OrderedDictionaryKeyValueCollection","System.Collections.Specialized.OrderedDictionary+OrderedDictionaryKeyValueCollection","System.Object","8"')
        $pf = Join-Path $ev 'profile.json'
        '{ "version": 1, "identityModel": "hybrid-connect", "platforms": ["windows"], "licenses": ["Intune", "P1"] }' | Set-Content -LiteralPath $pf
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $r = @((Invoke-PostureChecks -Evidence $ev -Domain devices -ProfilePath $pf -PassThru).results | Where-Object { $_.id -eq 'DEV-020' })[0]
        $r.status | Should -Be 'notEvaluated' -Because 'the rows do not say what the computers are, so a workstation Entra never heard of could be among them'
        $r.reason | Should -Match 'Get-ADBaseline\.ps1 again'
    }
}

Describe 'A site list whose labels were not read' {
    It 'leaves the top-tier sites check and the labeled sites check without an answer' {
        $ev = Join-Path $script:Root 'labels-unread'
        New-Item -ItemType Directory -Path $ev -Force | Out-Null
        $w = { param([string] $Name, $Data) ConvertTo-Json -InputObject $Data -Depth 10 | Set-Content -LiteralPath (Join-Path $ev "$Name.json") }
        & $w 'pv-01-sensitivity-labels' @(@{ DisplayName = 'Highly Confidential'; Guid = 'hc'; Priority = 3; EncryptionEnabled = $true; SiteAndGroupProtectionEnabled = $true; Disabled = $false })
        & $w 'pv-01-label-policies' @(@{ Name = 'Global'; Enabled = $true })
        & $w 'exo-01-audit-config' @{ UnifiedAuditLogIngestionEnabled = $true }
        @([pscustomobject]@{ Url = 'https://contoso.sharepoint.example/sites/Board'; SensitivityLabel = ''; RestrictedAccessControl = 'False'; IsOneDrive = 'False'; Ownerless = 'False' }) | Export-Csv -LiteralPath (Join-Path $ev 'spo-sites.csv')
        & $w 'spo-sites-summary' ([ordered]@{ Total = 1; Sites = 1; AnonymousSharingAllowed = $null; Ownerless = 0; Labeled = $null; RestrictedAccessControl = 0; SiteDetailsRead = $false })
        $profilePath = Join-Path $ev 'profile.json'
        '{ "version": 1, "licenses": ["E5", "Copilot", "SAM", "P2"], "copilot": "deployed" }' | Set-Content -LiteralPath $profilePath
        InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache -Confirm:$false }
        $by = @{}
        foreach ($r in (Invoke-PostureChecks -Evidence $ev -ProfilePath $profilePath -Domain copilot, purview -PassThru).results) { $by[$r.id] = $r }
        $by['CP-007'].status | Should -Be 'notEvaluated' -Because 'a site with no label read could carry the top-tier label'
        $by['CP-007'].reason | Should -Match 'SkipSiteDetails'
        $by['PV-004'].status | Should -Be 'notEvaluated'
    }
}

Describe 'The AD collector finds the privileged groups by SID' {
    BeforeAll {
        # The step lifted out of the script and run against a made-up German domain, as it would be on the jump box.
        $step = @($script:AdAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-Step' -and $n.CommandElements[1].Extent.Text -eq "'Privileged groups'" }, $true))[0]
        $script:GroupStep = $step.CommandElements[2].ScriptBlock.EndBlock.Extent.Text
        $script:RunGroups = {
            $saved = @{}
            $srv = @{}; $domain = [pscustomobject]@{ DomainSID = 'S-1-5-21-1-2-3' }; $errorsPath = Join-Path $script:Root "errors-$([guid]::NewGuid().ToString('n')).txt"
            $null = $srv, $domain, $errorsPath
            function Save-Evidence { param([string] $Name, [Parameter(ValueFromPipeline)] $InputObject, [switch] $Csv, [switch] $Single) begin { $l = [System.Collections.Generic.List[object]]::new() } process { if ($null -ne $InputObject) { $l.Add($InputObject) } } end { $null = $Csv, $Single; $saved[$Name] = $l.ToArray() } }
            function Get-ADGroup {
                param([string] $Identity, [string] $LDAPFilter)
                if ($Identity) { throw "Cannot find an object with identity: '$Identity'" }
                $names = @{ 'S-1-5-21-1-2-3-512' = 'Domaenen-Admins'; 'S-1-5-21-1-2-3-518' = 'Schema-Admins'; 'S-1-5-21-1-2-3-520' = 'Richtlinien-Ersteller-Besitzer'; 'S-1-5-32-544' = 'Administratoren'; 'S-1-5-32-548' = 'Konten-Operatoren'; 'S-1-5-32-549' = 'Server-Operatoren'; 'S-1-5-32-550' = 'Druck-Operatoren'; 'S-1-5-32-551' = 'Sicherungs-Operatoren' }
                foreach ($s in $names.Keys) { if ($LDAPFilter -like "*objectSid=$s))") { [pscustomobject]@{ Name = $names[$s]; DistinguishedName = "CN=$($names[$s])" } } }
            }
            function Get-ADGroupMember {
                param([string] $Identity, [switch] $Recursive)
                $null = $Recursive
                if ($Identity -eq 'CN=Server-Operatoren') { throw 'The server was unable to process the request' }
                if ($Identity -eq 'CN=Domaenen-Admins') { [pscustomobject]@{ Name = 'A'; SamAccountName = 'adm-a'; objectClass = 'user'; DistinguishedName = 'CN=A' } }
                elseif ($Identity -notlike 'CN=*') { throw "Cannot find an object with identity: '$Identity'" }
            }
            . ([scriptblock]::Create($script:GroupStep))
            $saved
        }
    }

    It 'lists the members of a translated group under its English name, and says how each group was read' {
        $saved = & $script:RunGroups
        @($saved['ad-03-privileged-groups'] | ForEach-Object { "$($_.Group): $($_.SamAccountName)" }) | Should -Be @('Domain Admins: adm-a')
        $state = @{}; foreach ($x in $saved['ad-03-privileged-groups-summary']) { $state[$x.Group] = $x.State }
        $state.Count | Should -Be 10
        $state['Domain Admins'] | Should -Be 'read'
        $state['Schema Admins'] | Should -Be 'read'
        $state['Enterprise Admins'] | Should -Be 'absent' -Because 'a child domain does not have it'
        $state['DnsAdmins'] | Should -Be 'absent'
        $state['Server Operators'] | Should -Be 'failed'
    }
}
