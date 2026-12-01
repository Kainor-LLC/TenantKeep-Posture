# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The evidence contract one level below the file: a property a check needs that is not in a file that was collected
# gives that check no answer. Never a pass, never a fail, and never "Fact provider failed" for the rest of the domain.
#
# The tenant is the demo (samples/demo), with the Active Directory files of the Windows collector, the Azure
# collector's files from its made-up tenant, Defender incidents and an Entra Domain Services instance added, and a
# profile that is hybrid, runs workloads in Azure and names no SIEM, so that those checks have something to judge too.
#
# 1. What is read. The tenant is evaluated once with a recorder in the module: Read-PostureEvidenceFile tells it every
#    object of every file it parsed (each with its place in the file), and Get-PostureValue every read made through
#    it, so each read is known as a domain, a file and a property path.
# 2. Who depends on what. For each property read, its value in every row of the file is changed, one way after
#    another until a check moves: a flag flipped, 1,000 added to a number and then 0, a date moved back 1,000 days and
#    then to today, a string replaced by one Microsoft does not use, a list emptied or given one such item, every row
#    given a value another row has, and each value the provider's own source names near the read. The domains that
#    read the property are evaluated again. A check whose status moves depends on that property. A value of the
#    property's own kind must never take a domain to "Fact provider failed".
# 3. The property gone. The property is then taken out of every row, as a collector leaves out what Microsoft did not
#    return. Every check that depends on it is not evaluated, or fails with the provider saying it judged on part of
#    the data. Every other check of those domains keeps its answer or loses it, never gains one or changes it. The one
#    exception is a read marked -AbsentIsAnswer, whose comment says what the property not being there means; the
#    test names every such read.
# 4. Reads the recorder cannot see. A provider that reads a row property by member access ($row.Name) or by index
#    ($row['Name']) is not recorded. So for each file, every property no provider read through Get-PostureValue is
#    taken out of every row at once (a property whose children were read stays). Nothing may move: under strict mode
#    member access on a property that is not there throws, which takes the whole domain to "Fact provider failed",
#    and an index read of one that is gone changes an answer. That holds for every read the demo's data reaches; it
#    does not rest on the recorder at all.
# 5. Reads no data reaches. A static rule ('Row properties read only through the helper', below) fails on an index by
#    a constant that names any property of the evidence, and on member access that names a property the collectors
#    write with a capital, with a short list of reads that are not of a row. Member access by Graph's camel-case
#    names is held only by steps 1 to 4, where the demo's data reaches it. The rule runs everywhere; steps 1 to 4 run
#    where TKP_PROPERTY_CONTRACT is 1.
# 6. Rows read from a CSV. A real run reads the long lists (users, guests, groups, devices, mailboxes, sites, risky
#    users) a row at a time from the CSV the collector writes beside the JSON (Read-PostureEvidenceRow,
#    Find-PostureEvidenceRow), and a CSV cannot leave a property out: the collectors write one Microsoft did not return
#    as an empty cell. The demo writes JSON only, so every list a reader reads that way gets its CSV here, made from the
#    demo's rows with the stream writer's rules for a cell, and the recorder sees each CSV row as a row of that file.
#    A change to such a list is made to its JSON rows and the CSV is written again from them; the property gone is
#    tried twice, as an empty cell in every row and as a column the file does not have. An empty cell must leave a
#    dependent check with no answer too, except for a read that asks whether the property is there
#    (Test-PostureValuePresent, Test-PostureRowPresent) and takes null for Microsoft's answer, with a comment at the
#    read saying so; the test names each of those.
# Each change to a JSON file is made to the parsed file in the evidence cache, in place, and put back afterwards, and
# every provider reads the cache (no provider parses a file of its own; LargeLists.Tests.ps1 holds them to the
# readers). A CSV is written again on disk, so each of the up to twelve PowerShell processes that run steps 2 to 4
# works on a copy of the evidence folder of its own.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    # As the gate runs it: build.ps1 sets strict mode and stops on errors, and the suite inherits both.
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-property-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null

    # The demo tenant.
    $made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $script:Root 'fernquill')
    $script:Ev = $made.Evidence
    $write = { param([string] $Name, $Data) if (-not (Test-Path -LiteralPath (Join-Path $script:Ev "$Name.json"))) { [System.IO.File]::WriteAllText((Join-Path $script:Ev "$Name.json"), (ConvertTo-Json -InputObject $Data -Depth 10)) } }

    # Active Directory, as the Windows collector writes it, and the sync settings Entra keeps for it. Every value is
    # made up; the shapes are those of collectors/windows/Get-ADBaseline.ps1.
    & $write '01-onprem-sync-features' @(@{ id = 't'; features = @{ passwordSyncEnabled = $true; blockSoftMatchEnabled = $false; blockCloudObjectTakeoverThroughHardMatchEnabled = $true; passwordWritebackEnabled = $false } })
    & $write 'ad-01-forest-domain' @{ ForestFunctionalLevel = 'Windows2016Forest'; DomainFunctionalLevel = 'Windows2012R2Domain'; RecycleBinEnabled = $true; MachineAccountQuota = 10; PasswordPolicy = @{ MaxPasswordAgeDays = 42; MinPasswordLength = 8; LockoutThreshold = 10; ReversibleEncryptionEnabled = $false } }
    & $write 'ad-01-trusts' @(@{ Name = 'partner.example'; Direction = 'Outbound'; TrustType = 'Uplevel'; SidFilteringQuarantined = $false; SidFilteringForestAware = $false; IntraForest = $false }, @{ Name = 'child.fernquill.example'; Direction = 'BiDirectional'; TrustType = 'Uplevel'; SidFilteringQuarantined = $false; SidFilteringForestAware = $false; IntraForest = $true })
    & $write 'ad-02-domain-controllers' @(@{ Name = 'DC01'; OperatingSystem = 'Windows Server 2022 Standard'; Supported = $true }, @{ Name = 'DC02'; OperatingSystem = 'Windows Server 2012 R2 Standard'; Supported = $false })
    & $write 'ad-03-privileged-groups' @(@{ Group = 'Domain Admins'; SamAccountName = 'adm-alice'; ObjectClass = 'user' }, @{ Group = 'Domain Admins'; SamAccountName = 'adm-bob'; ObjectClass = 'user' }, @{ Group = 'Schema Admins'; SamAccountName = 'adm-alice'; ObjectClass = 'user' }, @{ Group = 'DnsAdmins'; SamAccountName = 'svc-dns'; ObjectClass = 'user' })
    & $write 'ad-03-admin-accounts' @(@{ SamAccountName = 'adm-alice'; Enabled = $true; PasswordAgeDays = 900; HasSpn = $false; AccountNotDelegated = $true; InProtectedUsers = $true; HasMailbox = $false }, @{ SamAccountName = 'adm-bob'; Enabled = $true; PasswordAgeDays = 30; HasSpn = $false; AccountNotDelegated = $false; InProtectedUsers = $false; HasMailbox = $true })
    & $write 'ad-04-builtin-accounts' @{ KrbtgtPasswordAgeDays = 400; BuiltinAdministratorEnabled = $true; GuestEnabled = $false }
    & $write 'ad-05-delegation' @(@{ Name = 'DC01'; ObjectClass = 'computer'; IsDomainController = $true; Unconstrained = $true }, @{ Name = 'APP01'; ObjectClass = 'computer'; IsDomainController = $false; Unconstrained = $true })
    & $write 'ad-05-kerberoastable' @(@{ SamAccountName = 'svc-sql'; Enabled = $true; Spns = 2; PasswordAgeDays = 1200; AesOnly = $false; Privileged = $false })
    & $write 'ad-05-asrep-roastable' @()
    & $write 'ad-06-computers-summary' @{ EnabledComputers = 120; ActiveWindowsNonDc = 100; WindowsLaps = 80; LegacyLaps = 10 }
    & $write 'ad-07-users-summary' @{ Users = 700; Enabled = 600; StaleEnabled = 40; PasswordNeverExpiresEnabledHumans = 3 }
    & $write 'ad-08-gpos' @(@{ Name = 'Default Domain Policy'; Links = 1; HasCpassword = $false }, @{ Name = 'Old drive maps'; Links = 0; HasCpassword = $true })
    & $write 'ad-09-adcs' @{ Present = $true; EnrollmentServices = @(@{ Name = 'fernquill-CA' }) }
    & $write 'ad-09-adcs-templates' @(@{ Name = 'User'; Published = $true; Esc1Candidate = $false }, @{ Name = 'VPN-Legacy'; Published = $true; Esc1Candidate = $true })
    & $write 'ad-10-entra-accounts' @{ SeamlessSsoPresent = $true; SeamlessSsoKeyAgeDays = 400; CloudKerberosTrustPresent = $false }

    # Azure, as the Azure collector writes it from the made-up tenant of the Azure collection tests. Only files the
    # demo does not have are added.
    $env:TKP_AZ_FIXTURE = (Join-Path $PSScriptRoot 'Fixtures' 'AzureFixture.ps1')
    Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All') } }
    Mock -ModuleName TenantKeep.Posture Start-Transcript { }
    Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
    Mock -ModuleName TenantKeep.Posture Write-Host { }
    Mock -ModuleName TenantKeep.Posture Test-PostureAzureSession { $true }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery { . $env:TKP_AZ_FIXTURE; @(Get-AzureFixtureQuery -Query $Query) }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureRequest { . $env:TKP_AZ_FIXTURE; @(Get-AzureFixtureRequest -Path $Path) }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureCostQuery { if ($Path -match '/subscriptions/sub-1/') { @([ordered]@{ Cost = 12.5; ServiceName = 'Microsoft 365 Backup'; Currency = 'USD' }) } else { @() } }
    Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest -ParameterFilter { $Uri -like 'solutions/backupRestore*' } { if ($Uri -match 'ProtectionPolicies') { @(@{ status = 'active' }) } else { @{ serviceStatus = @{ status = 'enabled' } } } }
    $azure = Join-Path $script:Root 'azure'
    $null = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $azure -WarningAction SilentlyContinue
    $azureFiles = @(Get-ChildItem -LiteralPath $azure -Recurse -File -Filter 'az-*.json')
    foreach ($f in $azureFiles) { if (-not (Test-Path -LiteralPath (Join-Path $script:Ev $f.Name))) { Copy-Item -LiteralPath $f.FullName -Destination $script:Ev } }
    Remove-Item Env:TKP_AZ_FIXTURE -ErrorAction SilentlyContinue

    # Two files the checks need that neither the demo nor the Azure tenant has with something in them: Defender's
    # incidents, and an Entra Domain Services instance. Made up as the collectors write them.
    [System.IO.File]::WriteAllText((Join-Path $script:Ev 'def-05-incidents.json'), (ConvertTo-Json -InputObject @(@{ IncidentId = 101; Title = 'Suspicious sign-in'; Severity = 'Medium'; Status = 'Active'; AssignedTo = ''; CreatedTime = '2026-11-01T09:00:00Z'; LastUpdateTime = '2026-11-02T09:00:00Z' }) -Depth 5))
    [System.IO.File]::WriteAllText((Join-Path $script:Ev 'az-16-entra-domain-services.json'), (ConvertTo-Json -InputObject @(@{ Name = 'aadds.fernquill.example'; SubscriptionId = 'sub-1'; NtlmV1 = 'Disabled'; TlsV1 = 'Disabled'; SyncNtlmPasswords = 'Enabled'; KerberosRc4Encryption = 'Disabled' }) -Depth 5))

    # The computers in Active Directory, as the Windows collector writes them: a list read a row at a time from its CSV.
    & $write 'ad-06-computers' @(
        @{ Name = 'WS-AD-0101'; OperatingSystem = 'Windows 11 Enterprise'; IsServer = $false; IsDomainController = $false; LastLogon = '2026-11-10T08:00:00Z'; Stale = $false; WindowsLaps = $true; LegacyLaps = $false }
        @{ Name = 'WS-AD-0102'; OperatingSystem = 'Windows 10 Enterprise'; IsServer = $false; IsDomainController = $false; LastLogon = '2026-11-12T08:00:00Z'; Stale = $false; WindowsLaps = $false; LegacyLaps = $true }
        @{ Name = 'SRV-AD-01'; OperatingSystem = 'Windows Server 2022 Standard'; IsServer = $true; IsDomainController = $false; LastLogon = '2026-11-14T08:00:00Z'; Stale = $false; WindowsLaps = $true; LegacyLaps = $false }
        @{ Name = 'DC01'; OperatingSystem = 'Windows Server 2022 Standard'; IsServer = $true; IsDomainController = $true; LastLogon = '2026-11-15T08:00:00Z'; Stale = $false; WindowsLaps = $false; LegacyLaps = $false }
        # An account no machine ever used: Active Directory has no operating system for it.
        @{ Name = 'PRESTAGED-01'; OperatingSystem = $null; IsServer = $false; IsDomainController = $false; LastLogon = $null; Stale = $true; WindowsLaps = $false; LegacyLaps = $false }
    )

    # 6. The lists read a row at a time from a CSV: every name a reader passes Read-PostureEvidenceRow or
    # Find-PostureEvidenceRow as a constant, found in the readers' source, and the registration list, which the
    # admin rows and the registration tally read by a name they hold in a variable. Each the demo has gets its CSV.
    $csvNames = [System.Collections.Generic.HashSet[string]]::new([string[]]@('05-auth-registration'), [System.StringComparer]::Ordinal)
    foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private') -Filter 'Get-Posture*.ps1')) {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
        foreach ($c in @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in 'Read-PostureEvidenceRow', 'Find-PostureEvidenceRow' }, $true))) {
            $at = [array]::IndexOf(@($c.CommandElements | ForEach-Object { $(if ($_ -is [System.Management.Automation.Language.CommandParameterAst]) { $_.ParameterName } else { '' }) }), 'Name')
            if ($at -ge 0 -and $c.CommandElements[$at + 1] -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $null = $csvNames.Add($c.CommandElements[$at + 1].Value) }
        }
    }
    $script:CsvNames = @($csvNames | Sort-Object)
    $script:CsvScanned = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private') -Filter 'Get-Posture*.ps1' | ForEach-Object Name)
    # The CSV of a list, from its rows: the columns every row has between them, in the order they first appear, and
    # each cell as Add-PostureEvidenceRow writes it (null empty, a flag True or False, a date ISO 8601 in UTC, the rest
    # as text). Text, so a worker process makes it again with the same rules.
    $script:CsvWriter = @'
param([string] $Path, $Rows, [string[]] $Columns)
$cell = { param($x) $s = $(if ($null -eq $x) { '' } elseif ($x -is [bool]) { $(if ($x) { 'True' } else { 'False' }) } elseif ($x -is [datetime] -or $x -is [System.DateTimeOffset]) { ConvertTo-PostureCsvDate -Value $x } else { [string]$x }); '"' + $s.Replace('"', '""') + '"' }
$list = @(@($Rows) | Where-Object { $_ -is [System.Collections.IDictionary] })
$text = $(if ($list.Count -eq 0) { '' } else { ((@((@($Columns | ForEach-Object { & $cell $_ }) -join ',')) + @(foreach ($r in $list) { @(foreach ($c in $Columns) { & $cell $(if ($r.Contains($c)) { $r[$c] } else { $null }) }) -join ',' })) -join "`n") + "`n" })
[System.IO.File]::WriteAllText($Path, $text, [System.Text.UTF8Encoding]::new($false))
'@
    $script:CsvColumns = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Ev; Names = $script:CsvNames; Writer = $script:CsvWriter } {
        param($Ev, $Names, $Writer)
        $columnsOf = @{}
        foreach ($name in $Names) {
            $json = Join-Path $Ev "$name.json"
            if (-not (Test-Path -LiteralPath $json)) { continue }
            $rows = @(Get-Content -Raw -LiteralPath $json | ConvertFrom-Json -AsHashtable -Depth 20)
            $columns = [System.Collections.Generic.List[string]]::new()
            foreach ($r in $rows) { if ($r -is [System.Collections.IDictionary]) { foreach ($k in @($r.get_Keys())) { if (-not $columns.Contains([string]$k)) { $columns.Add([string]$k) } } } }
            & ([scriptblock]::Create($Writer)) (Join-Path $Ev "$name.csv") $rows $columns.ToArray()
            $columnsOf[$name] = $columns.ToArray()
        }
        $columnsOf
    }

    # The demo's profile, hybrid, with workloads in Azure, and with no SIEM named, so that EP-025 is judged here.
    $profileDoc = Get-Content -Raw -LiteralPath (Join-Path $made.Client 'profile.json') | ConvertFrom-Json -AsHashtable
    $profileDoc['identityModel'] = 'hybrid-connect'; $profileDoc['azure'] = 'workloads'; $profileDoc['thirdParty']['siem'] = 'none'
    $script:ProfilePath = Join-Path $script:Root 'profile.json'
    [System.IO.File]::WriteAllText($script:ProfilePath, (ConvertTo-Json -InputObject $profileDoc -Depth 10))

}

AfterAll {
    if (Test-Path -LiteralPath $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force }
}

# The dynamic part runs where TKP_PROPERTY_CONTRACT is 1: build.ps1 -Task Test sets it (the pre-push hook and every
# release run that), and CI runs it in a job of its own (ci.yml, property-contract). It takes about two minutes on a
# sixteen-core machine and longer on fewer cores, so a run of one test file at a time leaves it out unless asked.
Describe 'A property that is not there' -Skip:($env:TKP_PROPERTY_CONTRACT -ne '1') {
    BeforeAll {
        # 1. What is read: the tenant evaluated once with the recorder in the module.
        $script:Recorded = InModuleScope TenantKeep.Posture -Parameters @{ Ev = $script:Ev; ProfilePath = $script:ProfilePath } {
            param($Ev, $ProfilePath)
            $catalog = Import-PostureCheckCatalog
            $baseline = Import-PostureBaseline -Baseline 'standard'
            $orgProfile = Import-PostureProfile -Path $ProfilePath
            $entitlement = Get-PostureEntitlement -Evidence $Ev
            Clear-PostureEvidenceCache

            # Each object of a parsed file is known by reference, with its file and its place: a row is "", a policy's
            # conditions "conditions", each member of a list the list's own place. The blocks are closures: they run
            # inside the providers, where a name such as $state or $where can mean something else.
            $recorder = @{
                where = [System.Collections.Generic.Dictionary[object, string[]]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)
                domain = ''
                reads = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                # Reads whose caller says a property that is not there is an answer of its own (-AbsentIsAnswer).
                marked = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                # Reads that ask whether the property is there (Test-PostureValuePresent, Test-PostureRowPresent).
                presence = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                fileReads = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                # Which domain read which list a row at a time from its CSV, and the columns each CSV had.
                csvReads = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                columns = @{}
                roots = @{}
            }
            $script:PostureReadRecorder = @{
                file = {
                    param([string] $Name, $Parsed)
                    $null = $recorder.fileReads.Add("$($recorder.domain)|$Name")
                    if ($recorder.roots.ContainsKey($Name)) { return }
                    $recorder.roots[$Name] = $Parsed
                    $todo = [System.Collections.Generic.Stack[object]]::new(); $todo.Push(@($Parsed, ''))
                    while ($todo.Count -gt 0) {
                        $node, $prefix = $todo.Pop()
                        if ($node -is [System.Collections.IDictionary]) {
                            if ($recorder.where.ContainsKey($node)) { continue }
                            $recorder.where[$node] = @($Name, $prefix)
                            foreach ($k in @($node.get_Keys())) { $todo.Push(@($node[$k], $(if ($prefix) { "$prefix.$k" } else { [string]$k }))) }
                        }
                        elseif ($node -is [System.Collections.IList]) { foreach ($i in $node) { $todo.Push(@($i, $prefix)) } }
                    }
                }.GetNewClosure()
                # A CSV row, as Read-PostureEvidenceRow and Find-PostureEvidenceRow hand it on: a row of its file.
                row = {
                    param([string] $Name, $Row)
                    $null = $recorder.fileReads.Add("$($recorder.domain)|$Name")
                    $null = $recorder.csvReads.Add("$($recorder.domain)|$Name")
                    if (-not $recorder.where.ContainsKey($Row)) { $recorder.where[$Row] = @($Name, '') }
                    if (-not $recorder.columns.ContainsKey($Name)) { $recorder.columns[$Name] = @($Row.PSObject.Properties.Name) }
                }.GetNewClosure()
                value = {
                    param($Object, [string] $Path, [bool] $AbsentIsAnswer, [bool] $Presence)
                    if ($null -eq $Object -or $Object -is [string] -or $Object -is [ValueType]) { return }
                    $at = $null
                    if ($recorder.where.TryGetValue($Object, [ref]$at)) {
                        $read = "$($at[0])|$(if ($at[1]) { "$($at[1]).$Path" } else { $Path })"
                        $null = $recorder.reads.Add("$($recorder.domain)|$read")
                        if ($AbsentIsAnswer) { $null = $recorder.marked.Add("$($recorder.domain)|$read") }
                        if ($Presence) { $null = $recorder.presence.Add("$($recorder.domain)|$read") }
                    }
                }.GetNewClosure()
            }
            $providers = @{}
            $domains = @($catalog.checks | ForEach-Object { [string]$_['domain'] } | Sort-Object -Unique)
            foreach ($d in $domains) {
                $cmd = Get-Command -Name "Get-Posture$($d.Substring(0, 1).ToUpperInvariant() + $d.Substring(1))Fact" -ErrorAction SilentlyContinue
                if ($cmd) { $providers[$d] = { param($Evidence, $OrgProfile, $Thresholds) $recorder.domain = $d; & $cmd -Evidence $Evidence -OrgProfile $OrgProfile -Thresholds $Thresholds }.GetNewClosure() }
            }
            try {
                $base = @{}
                foreach ($r in @((Invoke-PostureCheckEvaluation -Catalog $catalog -Baseline $baseline -OrgProfile $orgProfile -Exception @() -Evidence $Ev -Entitlement $entitlement -FactProvider $providers).results)) { $base[[string]$r.id] = @{ status = [string]$r.status; reason = [string]$r.reason; domain = [string]$r.domain } }
            }
            finally { $script:PostureReadRecorder = $null }

            # Every property path of every file read, as the rows hold it, and every column of a CSV that was read.
            $paths = @{}
            foreach ($name in @($recorder.columns.Keys)) { $paths[$name] = @($recorder.columns[$name]) }
            foreach ($name in @($recorder.roots.Keys)) {
                $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                $todo = [System.Collections.Generic.Stack[object]]::new(); $todo.Push(@($recorder.roots[$name], ''))
                while ($todo.Count -gt 0) {
                    $node, $prefix = $todo.Pop()
                    if ($node -is [System.Collections.IDictionary]) { foreach ($k in @($node.get_Keys())) { $p = $(if ($prefix) { "$prefix.$k" } else { [string]$k }); $null = $set.Add($p); $todo.Push(@($node[$k], $p)) } }
                    elseif ($node -is [System.Collections.IList]) { foreach ($i in $node) { $todo.Push(@($i, $prefix)) } }
                }
                if ($paths.ContainsKey($name)) { foreach ($c in $paths[$name]) { $null = $set.Add([string]$c) } }
                $paths[$name] = @($set)
            }
            @{ Base = $base; Reads = @($recorder.reads); FileReads = @($recorder.fileReads); Paths = $paths; Marked = @($recorder.marked); Presence = @($recorder.presence); CsvReads = @($recorder.csvReads) }
        }

        # The values a provider compares a property with, from its own source: the enum-like string constants on a line
        # that names the property, or on the three lines after it, that are not themselves property names. A value
        # Microsoft does not use moves a check that looks for one value ('everyone' for who may invite guests) no more
        # than the value it had; one of these does.
        $propertyNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($r in $script:Recorded.Reads) { foreach ($segment in @($r.Split('|', 3)[2].Split('.'))) { $null = $propertyNames.Add($segment) } }
        $compared = @{}
        foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private') -Filter 'Get-Posture*.ps1')) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            $byLine = @{}
            $constants = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $n.StringConstantType -eq 'SingleQuoted' }, $true))
            foreach ($c in $constants) {
                if ($c.Value -notmatch '^[A-Za-z][\w-]{0,40}$' -or $propertyNames.Contains($c.Value)) { continue }
                $l = $c.Extent.StartLineNumber; if (-not $byLine.ContainsKey($l)) { $byLine[$l] = [System.Collections.Generic.List[string]]::new() }; $byLine[$l].Add($c.Value)
            }
            foreach ($c in $constants) {
                $key = @($c.Value.Split('.'))[-1]
                if (-not $propertyNames.Contains($key)) { continue }
                $l = $c.Extent.StartLineNumber
                if (-not $compared.ContainsKey($key)) { $compared[$key] = [System.Collections.Generic.List[string]]::new() }
                foreach ($x in $l..($l + 3)) { if ($byLine.ContainsKey($x)) { foreach ($n in $byLine[$x]) { if (-not $compared[$key].Contains($n)) { $compared[$key].Add($n) } } } }
            }
        }
        $compared.get_Count() | Should -BeGreaterThan 50 -Because 'the providers'' source was read for the values they compare properties with'

        # The work, in jobs: a property read (change it, then take it out), or a file's unread properties (take them out).
        $byFile = @{}
        foreach ($r in $script:Recorded.Reads) {
            $d, $f, $p = $r.Split('|', 3)
            if (-not $byFile.ContainsKey($f)) { $byFile[$f] = @{} }
            if (-not $byFile[$f].ContainsKey($p)) { $byFile[$f][$p] = [System.Collections.Generic.HashSet[string]]::new() }
            $null = $byFile[$f][$p].Add($d)
        }
        $readers = @{}
        foreach ($r in $script:Recorded.FileReads) { $d, $f = $r.Split('|', 2); if ($d) { if (-not $readers.ContainsKey($f)) { $readers[$f] = [System.Collections.Generic.HashSet[string]]::new() }; $null = $readers[$f].Add($d) } }
        $jobs = [System.Collections.Generic.List[hashtable]]::new()
        foreach ($f in @($readers.Keys | Sort-Object)) {
            $read = @(if ($byFile.ContainsKey($f)) { $byFile[$f].Keys })
            foreach ($p in @($read | Sort-Object)) {
                $key = @($p.Split('.'))[-1]
                $jobs.Add(@{ kind = 'path'; file = $f; path = $p; domains = @($byFile[$f][$p]); readers = @($readers[$f]); values = @(if ($compared.ContainsKey($key)) { $compared[$key] | Select-Object -First 8 }); marked = @($script:Recorded.Marked | Where-Object { $_.EndsWith("|$f|$p") } | ForEach-Object { $_.Split('|')[0] }); presence = @($script:Recorded.Presence | Where-Object { $_.EndsWith("|$f|$p") } | ForEach-Object { $_.Split('|')[0] }) })
            }
            # A property stays when it was read, or something under it was, or it is under one that was read whole.
            $gone = @($script:Recorded.Paths[$f] | Where-Object { $x = $_; -not @($read | Where-Object { $_ -eq $x -or $_.StartsWith("$x.") -or $x.StartsWith("$_.") }).Count })
            if ($gone.Count) { $jobs.Add(@{ kind = 'unread'; file = $f; path = ''; paths = $gone; domains = @($readers[$f]); readers = @($readers[$f]); values = @() }) }
        }
        $script:Jobs = $jobs.ToArray()

        # 2 to 4, in several PowerShell processes at once, each with the module and the tenant's files of its own.
        $worker = {
            param($Ev, $ProfilePath, $Base, $Jobs, $Csv, $Copy, $WriterText)
            $ErrorActionPreference = 'Stop'
            # A copy of the evidence folder of its own: a CSV is written again on disk, and other workers read theirs.
            Copy-Item -LiteralPath $Ev -Destination $Copy -Recurse
            $Ev = $Copy
            $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' }
            $catalog = Import-PostureCheckCatalog
            $baseline = Import-PostureBaseline -Baseline 'standard'
            $orgProfile = Import-PostureProfile -Path $ProfilePath
            $entitlement = Get-PostureEntitlement -Evidence $Ev
            Clear-PostureEvidenceCache
            # The providers through a wrapper that keeps the thresholds the engine hands each domain, so a provider can be
            # asked again on its own: a change that moves none of a domain's facts moves none of its checks, and needs no
            # evaluation of its own.
            $thresholdsOf = @{}; $providers = @{}; $commands = @{}
            foreach ($d in @($catalog.checks | ForEach-Object { [string]$_['domain'] } | Sort-Object -Unique)) {
                $cmd = Get-Command -Name "Get-Posture$($d.Substring(0, 1).ToUpperInvariant() + $d.Substring(1))Fact" -ErrorAction SilentlyContinue
                if (-not $cmd) { continue }
                $commands[$d] = $cmd
                $providers[$d] = { param($Evidence, $OrgProfile, $Thresholds) $thresholdsOf[$d] = $Thresholds; & $cmd -Evidence $Evidence -OrgProfile $OrgProfile -Thresholds $Thresholds }.GetNewClosure()
            }
            $evaluate = {
                param([string[]] $Domain)
                $out = @{}
                foreach ($r in @((Invoke-PostureCheckEvaluation -Catalog $catalog -Baseline $baseline -OrgProfile $orgProfile -Exception @() -Evidence $Ev -Entitlement $entitlement -Domain $Domain -FactProvider $providers).results)) {
                    $out[[string]$r.id] = @{ status = [string]$r.status; reason = [string]$r.reason; domain = [string]$r.domain; part = [string]$r.judgedOnPart }
                }
                $out
            }
            $factsOf = {
                param([string[]] $Domain)
                @(foreach ($d in @($Domain | Sort-Object)) {
                        if (-not $commands.ContainsKey($d) -or -not $thresholdsOf.ContainsKey($d)) { "$d|unknown"; continue }
                        try { $r = & $commands[$d] -Evidence $Ev -OrgProfile $orgProfile -Thresholds $thresholdsOf[$d]; ConvertTo-Json -InputObject @{ a = $r['available']; r = $r['reason']; f = $r['facts']; n = $r['notEvaluated']; o = $r['notes']; p = $r['partial'] } -Compress -Depth 8 }
                        catch { "$d|failed|$([guid]::NewGuid())" }
                    }) -join "`n"
            }
            $null = & $evaluate @($Jobs | ForEach-Object { $_.domains } | Sort-Object -Unique)
            $factsBase = @{}
            # Each change is made to the parsed file in the evidence cache, which every provider reads, and put back.
            $roots = @{}
            foreach ($f in @($Jobs | ForEach-Object { $_.file } | Sort-Object -Unique)) { $roots[$f] = Read-PostureEvidenceFile -Folder $Ev -Name $f }
            # A list read from its CSV: written again from its JSON rows after each change, with every column or without
            # the ones given, and put back as it was after.
            $writeCsv = [scriptblock]::Create($WriterText)
            $csvText = @{}
            foreach ($f in @($roots.Keys)) { if ($Csv.Contains($f)) { $csvText[$f] = [System.IO.File]::ReadAllText((Join-Path $Ev "$f.csv")) } }
            $csvSync = { param([string] $Name, [string[]] $Without = @()) if ($csvText.ContainsKey($Name)) { & $writeCsv (Join-Path $Ev "$Name.csv") $roots[$Name] @($Csv[$Name] | Where-Object { $_ -notin $Without }) } }
            $csvBack = { param([string] $Name) if ($csvText.ContainsKey($Name)) { [System.IO.File]::WriteAllText((Join-Path $Ev "$Name.csv"), $csvText[$Name], [System.Text.UTF8Encoding]::new($false)) } }
            # Where a property sits in every row of a file: each dictionary that holds it, and its key there. A key written
            # with a dot ('@odata.type') is found as it is written, as Get-PostureValue finds it.
            $slots = $null
            $slots = {
                param($Node, [string] $Path)
                if ($Node -is [System.Collections.IDictionary]) {
                    if ($Node.Contains($Path)) { , @($Node, $Path); return }
                    $i = $Path.IndexOf('.')
                    while ($i -gt 0) {
                        $head = $Path.Substring(0, $i)
                        if ($Node.Contains($head)) { & $slots $Node[$head] $Path.Substring($i + 1) }
                        $i = $Path.IndexOf('.', $i + 1)
                    }
                }
                elseif ($Node -is [System.Collections.IList]) { foreach ($n in $Node) { & $slots $n $Path } }
            }
            $changed = {
                param($Value)
                if ($Value -is [bool]) { return -not $Value }
                if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal]) { return $Value + 1000 }
                # The evidence reader hands an ISO date back as a date.
                if ($Value -is [datetime]) { return $Value.AddDays(-1000) }
                if ($Value -is [string]) { return 'tkp-not-a-microsoft-value' }
                if ($Value -is [System.Collections.IList]) { if ($Value.Count -gt 0) { return , @() } else { return , @('tkp-not-a-microsoft-value') } }
                if ($null -eq $Value) { return $true }
                return [System.Management.Automation.Internal.AutomationNull]::Value
            }
            $providerFailed = 'Fact provider for *failed*'
            $say = { param([string] $Kind, $Job, [string] $Id, $Now, [string] $Via = '') [pscustomobject]@{ Kind = $Kind; File = $Job.file; Path = $(if ($Job.kind -eq 'unread') { "[$(@($Job.paths | Sort-Object) -join ', ')]" } else { $Job.path }); Via = $Via; Check = $Id; Base = $Base[$Id].status; Status = $Now[$Id].status; Reason = $Now[$Id].reason; Part = $Now[$Id].part } }
            $inDomains = { param([string[]] $Domain) @($Base.get_Keys() | Where-Object { $Base[$_].domain -in $Domain }) }
            $out = [System.Collections.Generic.List[object]]::new()
            foreach ($job in $Jobs) {
                $ids = @(& $inDomains $(if ($job.kind -eq 'unread') { $job.readers } else { $job.domains }))
                if ($job.kind -eq 'unread') {
                    # The deepest first, so that taking out a property never takes a slot that is still to be taken.
                    $kept = @(foreach ($p in @($job.paths | Sort-Object { $_.Split('.').Count } -Descending)) { foreach ($s in @(& $slots $roots[$job.file] $p)) { , @($s[0], $s[1], $s[0][$s[1]]) } })
                    if ($kept.Count -eq 0 -and -not $csvText.ContainsKey($job.file)) { continue }
                    # From a CSV the properties are columns the file does not have.
                    try { foreach ($k in $kept) { $null = $k[0].Remove($k[1]) }; & $csvSync $job.file @($job.paths); $now = & $evaluate $job.readers }
                    finally { if ($kept.Count) { foreach ($k in @($kept[($kept.Count - 1)..0])) { $k[0][$k[1]] = $k[2] } }; & $csvBack $job.file }
                    foreach ($id in @($ids | Where-Object { $now[$_].status -ne $Base[$_].status })) { $out.Add((& $say 'unread' $job $id $now)) }
                    continue
                }
                $kept = @(foreach ($s in @(& $slots $roots[$job.file] $job.path)) { , @($s[0], $s[1], $s[0][$s[1]]) })
                if ($kept.Count -eq 0) { continue }
                $pathIds = @(& $inDomains $job.domains)
                # What the domains that read it state before any change, once for each set of domains.
                $key = @($job.domains | Sort-Object) -join ','
                if (-not $factsBase.ContainsKey($key)) { $factsBase[$key] = & $factsOf $job.domains }
                # The value changed, judged by the domains that read it: first the generic change, then each value the
                # provider compares it with, until a check moves.
                # A list emptied moves nothing where an empty list and the demo's list read alike; a list of one value
                # Microsoft does not use, or of one the provider compares with, does.
                $isList = @($kept | Where-Object { $_[2] -is [System.Collections.IList] }).Count -gt 0
                # A number moved by 1,000 that stays on the same side of a limit, or a date moved further back, moves
                # nothing either: then a number set to 0 and a date set to today.
                $isNumberOrDate = @($kept | Where-Object { $_[2] -is [int] -or $_[2] -is [long] -or $_[2] -is [double] -or $_[2] -is [decimal] -or $_[2] -is [datetime] }).Count -gt 0
                # And every row given a value another row has: where rows differ, one of them decides the answer. Both only
                # for values that look like a setting (a word, a flag, a number), never a name, an address or an id.
                $settingLike = { param($x) $x -is [bool] -or $x -is [ValueType] -or ($x -is [string] -and $x -match '^[A-Za-z][\w-]{0,40}$') }
                $distinct = [System.Collections.Generic.HashSet[string]]::new()
                $seenValues = @($kept | ForEach-Object { $_[2] } | Where-Object { $null -ne $_ -and (& $settingLike $_) -and $distinct.Add("$($_.GetType().Name)|$_") } | Select-Object -First 3)
                $named = @($kept | Where-Object { $_[2] -is [string] -and (& $settingLike $_[2]) }).Count -gt 0
                $tries = @(@{ generic = $true }) + @(if ($isNumberOrDate) { @{ other = $true } }) + @(if ($seenValues.Count -gt 1) { foreach ($x in $seenValues) { @{ same = $x } } }) + @(if ($isList) { @{ value = 'tkp-not-a-microsoft-value' } }) + @(if ($isList -or $named) { foreach ($x in @($job.values | Select-Object -First 6)) { @{ value = $x } } })
                # A row where the property is null gets the value another row has, or true when no row has one.
                $sample = @($kept | Where-Object { $null -ne $_[2] } | ForEach-Object { $_[2] } | Select-Object -First 1)
                $depends = @()
                foreach ($try in $tries) {
                    $typed = $true
                    try {
                        $any = $false
                        foreach ($k in $kept) {
                            if ($try.Contains('generic')) {
                                if ($null -eq $k[2]) { if ($sample.Count) { $new = $sample[0] } else { $new = $true; $typed = $false } }
                                else { $new = & $changed $k[2]; if ($null -eq $new) { continue } }
                            }
                            elseif ($try.Contains('same')) { if ($k[2] -eq $try.same) { continue }; $new = $try.same }
                            elseif ($try.Contains('other')) {
                                if ($k[2] -is [datetime]) { $new = [datetime]::UtcNow }
                                elseif (($k[2] -is [int] -or $k[2] -is [long] -or $k[2] -is [double] -or $k[2] -is [decimal]) -and $k[2] -ne 0) { $new = 0 }
                                else { continue }
                            }
                            elseif ($k[2] -is [System.Collections.IList]) { $new = @($try.value) }
                            elseif ($k[2] -is [string] -and $k[2] -ne $try.value) { $new = $try.value } else { continue }
                            $k[0][$k[1]] = $new; $any = $true
                        }
                        if (-not $any) { continue }
                        & $csvSync $job.file
                        if ((& $factsOf $job.domains) -eq $factsBase[$key]) { continue }
                        $now = & $evaluate $job.domains
                    }
                    finally { foreach ($k in $kept) { $k[0][$k[1]] = $k[2] }; if ($any) { & $csvBack $job.file } }
                    # A value of the property's own kind that Microsoft does not use is no reason for a provider to fail: one
                    # odd row would blank the domain.
                    if ($typed) { foreach ($id in @($pathIds | Where-Object { $now[$_].reason -like $providerFailed } | Select-Object -First 1)) { $out.Add((& $say 'crashed' $job $id $now)) } }
                    $depends = @($pathIds | Where-Object { $now[$_].status -ne $Base[$_].status -and $now[$_].reason -notlike $providerFailed })
                    if ($depends.Count) { break }
                }
                if ($depends.Count -eq 0) { continue }
                # The property gone, judged by the domains that read it. (A domain that reads it some other way, and
                # throws without it, is the unread properties' part below.) A list read from its CSV loses it twice: as
                # an empty cell in every row, which is how a collector writes a property Microsoft did not return, and
                # as a column the file does not have, as in a file from a collector that did not write it.
                $ways = @($(if ($csvText.ContainsKey($job.file)) { 'empty cell'; 'no column' } else { '' }))
                foreach ($via in $ways) {
                    try { foreach ($k in $kept) { $k[0].Remove($k[1]) }; & $csvSync $job.file @($(if ($via -eq 'no column') { $job.path })); $now = & $evaluate $job.domains }
                    finally { foreach ($k in $kept) { $k[0][$k[1]] = $k[2] }; & $csvBack $job.file }
                    # A domain whose read is marked -AbsentIsAnswer may answer without the property; the comment at the
                    # read says what the absence means. An empty cell reads as there and null, which a read that asks
                    # whether the property is there may take for Microsoft's null, as its comment says. Every other
                    # domain that reads it may not answer.
                    $allowed = @(@($job.marked) + @($(if ($via -eq 'empty cell') { $job.presence })))
                    foreach ($id in $depends) { $out.Add((& $say $(if ($Base[$id].domain -in @($job.marked)) { 'marked' } elseif ($Base[$id].domain -in $allowed -and $now[$id].status -in 'pass', 'fail') { 'emptyIsNull' } else { 'dependent' }) $job $id $now $via)) }
                    # Another check may lose its answer with the property (it reads whether the property is there),
                    # never gain one or change it.
                    foreach ($id in @($ids | Where-Object { $_ -notin $depends -and $Base[$_].domain -notin $allowed -and $now[$_].status -ne $Base[$_].status -and ($now[$_].status -in 'pass', 'fail' -or $now[$_].reason -like $providerFailed) })) { $out.Add((& $say 'broken' $job $id $now $via)) }
                }
            }
            # Every change was put back.
            $again = & $evaluate @($Jobs | ForEach-Object { $_.readers } | Sort-Object -Unique)
            foreach ($id in @($again.get_Keys() | Where-Object { $again[$_].status -ne $Base[$_].status })) { $out.Add([pscustomobject]@{ Kind = 'drift'; File = ''; Path = ''; Check = $id; Base = $Base[$id].status; Status = $again[$id].status; Reason = $again[$id].reason }) }
            $out.ToArray()
        }
        $workers = [Math]::Max(2, [Math]::Min(12, [Environment]::ProcessorCount))
        # Jobs of the same file together, so a worker parses only its own files; the files dealt out by size of work.
        $shares = @(foreach ($i in 1..$workers) { , [System.Collections.Generic.List[hashtable]]::new() })
        foreach ($g in @($script:Jobs | Group-Object { $_.file } | Sort-Object Count -Descending)) {
            $least = @($shares | Sort-Object Count)[0]
            foreach ($j in $g.Group) { $least.Add($j) }
        }
        # Processes, not runspaces: runspaces in one process wait on each other and run little faster than one.
        $manifest = (Resolve-Path (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1')).Path
        $runner = Join-Path $script:Root 'worker.ps1'
        Set-Content -LiteralPath $runner -Value @'
param([string] $Manifest, [string] $Work, [string] $Out)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$w = Get-Content -Raw -LiteralPath $Work | ConvertFrom-Json -AsHashtable
$module = Import-Module $Manifest -Force -PassThru
$found = & $module.NewBoundScriptBlock([scriptblock]::Create($w.text)) $w.ev $w.profilePath $w.base @($w.jobs) $w.csv $w.copy $w.writer
Set-Content -LiteralPath $Out -Value (ConvertTo-Json -InputObject @($found) -Depth 5)
'@
        $running = @(for ($i = 0; $i -lt $shares.Count; $i++) {
                if ($shares[$i].Count -eq 0) { continue }
                $work = Join-Path $script:Root "work-$i.json"; $out = Join-Path $script:Root "found-$i.json"
                Set-Content -LiteralPath $work -Value (ConvertTo-Json -InputObject @{ text = $worker.ToString(); ev = $script:Ev; profilePath = $script:ProfilePath; base = $script:Recorded.Base; jobs = $shares[$i].ToArray(); csv = $script:CsvColumns; copy = (Join-Path $script:Root "ev-$i"); writer = $script:CsvWriter } -Depth 8)
                $start = [System.Diagnostics.ProcessStartInfo]::new([Environment]::ProcessPath)
                foreach ($a in '-NoProfile', '-NonInteractive', '-File', $runner, '-Manifest', $manifest, '-Work', $work, '-Out', $out) { $start.ArgumentList.Add([string]$a) }
                $start.UseShellExecute = $false; $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
                $process = [System.Diagnostics.Process]::Start($start)
                @{ process = $process; out = $out; said = $process.StandardOutput.ReadToEndAsync(); failed = $process.StandardError.ReadToEndAsync() }
            })
        $found = [System.Collections.Generic.List[object]]::new()
        foreach ($r in $running) {
            $r.process.WaitForExit()
            if ($r.process.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $r.out)) { throw "A worker failed: $($r.failed.Result) $($r.said.Result)" }
            foreach ($x in @(Get-Content -Raw -LiteralPath $r.out | ConvertFrom-Json)) { $found.Add($x) }
        }
        $script:Found = $found.ToArray()
        $script:Of = { param([string] $Kind) @($script:Found | Where-Object { $_.Kind -eq $Kind }) }
        $script:Say = { param($Rows) @($Rows | Where-Object { $_ } | ForEach-Object { "$($_.Check) on $($_.File) $($_.Path)$(if ($_.Via) { " ($($_.Via))" }): $($_.Base) became $($_.Status) ($($_.Reason))" }) }
    }

    It 'judged the tenant, recorded the reads and put every change back' {
        @($script:Recorded.Base.get_Values() | Where-Object { $_.status -in 'pass', 'fail' }).Count | Should -BeGreaterThan 300
        @($script:Recorded.Reads).Count | Should -BeGreaterThan 800
        @($script:Jobs | Where-Object { $_.kind -eq 'path' }).Count | Should -BeGreaterThan 800
        & $script:Say (& $script:Of 'drift') | Should -BeNullOrEmpty
        @(& $script:Of 'dependent').Count | Should -BeGreaterThan 300 -Because 'most checks depend on some property of a file'
    }

    It 'leaves every check that depends on the property with no answer' {
        # Or a fail the provider says it judged on part of the data: a gap seen in the rows that carry the property.
        & $script:Say @(& $script:Of 'dependent' | Where-Object { $_.Base -ne 'notEvaluated' -and -not ($_.Status -eq 'notEvaluated' -and $_.Reason -notlike 'Fact provider for*failed*') -and -not ($_.Status -eq 'fail' -and $_.Part) }) | Should -BeNullOrEmpty
    }

    It 'leaves every other check of the domains that read the file with its answer, or with none' {
        & $script:Say (& $script:Of 'broken') | Should -BeNullOrEmpty
    }

    It 'keeps every domain answering when a value is one Microsoft does not use' {
        & $script:Say (& $script:Of 'crashed') | Should -BeNullOrEmpty
    }

    It 'changes nothing when every property no provider read through Get-PostureValue is gone' {
        & $script:Say (& $script:Of 'unread') | Should -BeNullOrEmpty
    }

    It 'allows an answer without the property only where the read says so' {
        # Each is marked -AbsentIsAnswer at the read, with a comment saying what the absence means: the Azure
        # subscriptions' DetailRead (evidence from before the collector wrote it), and the Conditional Access
        # policies as Graph sends them (a part that is not there is not set up), read by the Conditional Access domain,
        # and whether a role holder is synced from AD on the role rows (Get-PostureRoleHolder): not there, the
        # person's row in 06-users-admins answers, and only when that does not say either is it unknown
        # (tests/IdentityAuthFacts.Tests.ps1 holds the case where neither says). Every domain that counts role holders
        # makes that read.
        $roleRows = { param([string] $Read) $Read -like '*|04-role-holders|Synced' -or $Read -like '*|04-role-assignments-active|PrincipalSynced' -or $Read -like '*|04-role-assignments-pim-eligible|PrincipalSynced' }
        @($script:Recorded.Marked | Where-Object { $_ -ne 'azure|az-01-subscriptions|DetailRead' -and $_ -notlike 'ca|policies|*' -and -not (& $roleRows $_) }) | Should -BeNullOrEmpty
        @($script:Recorded.Marked) | Should -Contain 'azure|az-01-subscriptions|DetailRead'
        @($script:Recorded.Marked) | Should -Contain 'identity|04-role-holders|Synced'
    }

    It 'reads the long lists from their CSV, as a real run does' {
        $script:CsvScanned.Count | Should -BeGreaterThan 40 -Because 'the readers'' source was read for the names they pass'
        $script:CsvScanned | Should -Contain 'Get-PostureIdentityFact.ps1'
        $script:CsvNames.Count | Should -BeGreaterThan 10
        # Every list a reader reads a row at a time has its CSV here, and the providers read their rows from it.
        @($script:CsvNames | Where-Object { -not $script:CsvColumns.Contains($_) }) | Should -BeNullOrEmpty -Because 'the demo, with the made-up Active Directory files, has every such list'
        foreach ($read in 'auth|05-per-user-mfa', 'collaboration|spo-sites', 'devices|08-entra-devices', 'devices|09-intune-managed-devices', 'devices|ad-06-computers', 'email|exo-09-mailboxes', 'endpoint|def-01-devices', 'endpoint|def-02-av-state', 'experience|06-users', 'hybrid|07-groups', 'identity|06-users-guests', 'identity|10-service-principals', 'identity|11-risky-users') {
            @($script:Recorded.CsvReads) | Should -Contain $read
        }
        # And a property gone from them was tried both ways, with checks that depend on it.
        @(& $script:Of 'dependent' | Where-Object { $_.Via -eq 'empty cell' }).Count | Should -BeGreaterThan 20
        @(& $script:Of 'dependent' | Where-Object { $_.Via -eq 'no column' }).Count | Should -BeGreaterThan 20
    }

    It 'lets an empty CSV cell answer only where the read takes null for Microsoft''s answer' {
        # Each asks whether the property is there and says at the read what null means: an account with no email
        # address (UX-009), a group that never synced (HY-032, HY-033), a device Entra does not know (EP-019), a
        # computer in Active Directory that never reported an operating system (DEV-020), a mailbox that forwards to no
        # address (EM-016: Exchange holds no value there until forwarding is set).
        $allowed = @('06-users|Mail', '07-groups|OnPremisesSyncEnabled', '09-intune-managed-devices|AzureAdDeviceId', 'ad-06-computers|OperatingSystem', 'def-01-devices|AadDeviceId', 'exo-09-mailboxes|ForwardingSmtpAddress')
        & $script:Say @(& $script:Of 'emptyIsNull' | Where-Object { "$($_.File)|$($_.Path)" -notin $allowed }) | Should -BeNullOrEmpty
        @(& $script:Of 'emptyIsNull' | ForEach-Object { "$($_.File)|$($_.Path)" } | Sort-Object -Unique) | Should -Be $allowed
    }

    It 'finds <_> depending on a property of a file' -ForEach @(
        'ID-008', 'ID-016', 'ID-020', 'ID-021', 'EM-019', 'CL-002', 'CL-016', 'CL-021', 'CL-022', 'CP-005',
        'ID-054', 'ID-055', 'ID-056', 'HY-014', 'HY-015', 'HY-016', 'HY-024', 'HY-026', 'HY-031', 'CL-005', 'CL-010', 'CL-011', 'CL-012',
        'EP-024', 'EP-025', 'GV-001', 'CA-001', 'CA-007', 'AZ-028', 'BI-001', 'BI-002', 'BI-003', 'BI-004', 'BI-005', 'BI-006', 'BI-007', 'BI-008',
        'CL-013', 'EM-017', 'CP-012', 'GV-003', 'GV-004', 'PV-004', 'AU-008', 'ID-057', 'ID-058', 'PV-014', 'ID-059', 'CA-033', 'CA-034'
    ) {
        $id = $_
        @(& $script:Of 'dependent' | Where-Object { $_.Check -eq $id }) | Should -Not -BeNullOrEmpty
    }
}

Describe 'Row properties read only through the helper' {
    # The part that runs everywhere, and catches what the dynamic part can miss: a read the demo's data never reaches,
    # or one whose missing value happens to equal the demo's. In the fact providers and the helpers they call:
    # - no index by a constant ($row['allowInvitesFrom']) may name any property an evidence file of this tenant
    #   carries, whatever its case, except the profile ($OrgProfile['platforms']) and Graph's list envelope
    #   ($raw['value']);
    # - no member access ($row.Name) may name a property the collectors write with a capital (Exchange, Purview, the
    #   projections of Graph and Azure), except the short list below.
    # Member access by Graph's own camel-case names (id, state, displayName) is not held here: those are also the
    # names of the providers' own objects (the Conditional Access policy model, the role holders, the affected lists).
    # Under strict mode such a read of a missing key throws, which the dynamic part sees only where the demo's data
    # reaches it.
    BeforeAll {
        $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        # Every name, whatever its case, for index reads: an index of a table ignores case as the reader's tables do.
        $anyName = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $todo = [System.Collections.Generic.Stack[object]]::new()
        foreach ($f in @(Get-ChildItem -LiteralPath $script:Ev -Filter '*.json') + @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'samples' 'ca-snapshot') -Filter '*.json')) {
            $todo.Push((Get-Content -Raw -LiteralPath $f.FullName | ConvertFrom-Json -AsHashtable -Depth 30))
        }
        while ($todo.Count -gt 0) {
            $node = $todo.Pop()
            if ($node -is [System.Collections.IDictionary]) { foreach ($k in @($node.get_Keys())) { if ([string]$k -cmatch '^[A-Z]') { $null = $names.Add([string]$k) }; $null = $anyName.Add([string]$k); $todo.Push($node[$k]) } }
            elseif ($node -is [System.Collections.IList]) { foreach ($i in $node) { $todo.Push($i) } }
        }
        $private = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'Private'
        $files = @(Get-ChildItem -LiteralPath $private -Filter 'Get-Posture*Fact.ps1') + @('Get-PostureRoleHolder', 'Get-PostureAdminRow', 'Get-PostureAdminToolRestriction', 'Get-PostureServicePrincipalSummary', 'Get-PostureAgentFinding', 'Get-PostureRegistrationTally', 'Resolve-PostureCaRef', 'ConvertTo-PostureCaPolicyModel', 'Import-PostureCaSnapshot' | ForEach-Object { Get-Item -LiteralPath (Join-Path $private "$_.ps1") })
        # The reads that are not of a row, each with why: a file on disk, a regular expression's match, and two of the
        # providers' own tables that happen to use a collector's name.
        $allowed = @(
            'Get-PostureCopilotFact.ps1|$f.Name', 'Get-PostureCopilotFact.ps1|$f.LastWriteTimeUtc', 'Get-PostureCopilotFact.ps1|$m.Groups', 'Get-PostureCopilotFact.ps1|$m.Groups[1].Value', 'Get-PostureCopilotFact.ps1|$m.Groups[2].Value', 'Get-PostureCopilotFact.ps1|$m.Groups[3].Value'   # the report files in the client folder, and the date in a file name
            'Get-PostureEndpointFact.ps1|$m.Value'   # an Office app's name matched in a setting id
            'Get-PostureEmailFact.ps1|$dnsUnknown.DMARC', 'Get-PostureEmailFact.ps1|$dnsUnknown.SPF', 'Get-PostureEmailFact.ps1|$dnsUnknown.STS'   # domains whose lookup failed
            'Get-PostureRegistrationTally.ps1|$Tally.Users', 'Get-PostureRegistrationTally.ps1|$Tally.SsprEnabled', 'Get-PostureRegistrationTally.ps1|$Tally.Phishable', 'Get-PostureRegistrationTally.ps1|$Tally.PhishableAdmins'   # the running tally
        )
        $script:RawReads = [System.Collections.Generic.List[string]]::new()
        $script:NamesSeen = $names.Count
        $script:RawScanned = @($files | ForEach-Object { $_.Name })
        foreach ($f in $files) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            $hits = $ast.FindAll({ param($n)
                    ($n -is [System.Management.Automation.Language.MemberExpressionAst] -and $n -isnot [System.Management.Automation.Language.InvokeMemberExpressionAst] -and -not $n.Static -and $n.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or
                    ($n -is [System.Management.Automation.Language.IndexExpressionAst] -and $n.Index -is [System.Management.Automation.Language.StringConstantExpressionAst])
                }, $true)
            foreach ($h in $hits) {
                $isIndex = $h -is [System.Management.Automation.Language.IndexExpressionAst]
                $name = $(if ($isIndex) { $h.Index.Value } else { $h.Member.Value })
                $target = $(if ($isIndex) { $h.Target.Extent.Text } else { $h.Expression.Extent.Text })
                # Count and Length are what PowerShell answers for every list, Keys and Values for every table.
                if (-not $(if ($isIndex) { $anyName.Contains($name) } else { $names.Contains($name) }) -or $name -cin 'Count', 'Length', 'Keys', 'Values' -or $target -match 'PSObject') { continue }
                # Writing a property of one's own object is not reading a row.
                if ($h.Parent -is [System.Management.Automation.Language.AssignmentStatementAst] -and $h.Parent.Left -eq $h) { continue }
                if ("$($f.Name)|$($h.Extent.Text)" -in $allowed) { continue }
                # Two index reads that are not of a row: the profile, and the envelope Graph wraps a list in
                # ({ value = [...] }), opened before its rows are read.
                if ($isIndex -and ($target -eq '$OrgProfile' -or ($name -ceq 'value' -and $target -in '$raw', '$pol', '$_'))) { continue }
                $script:RawReads.Add("$($f.Name) line $($h.Extent.StartLineNumber): $($h.Extent.Text)")
            }
        }
    }

    It 'finds the collectors'' property names to hold the providers to' {
        $script:NamesSeen | Should -BeGreaterThan 500
    }

    It 'reads no such property by member access or by index' {
        $script:RawScanned.Count | Should -BeGreaterThan 20 -Because 'every fact provider and the readers they share'
        foreach ($expected in 'Get-PostureIdentityFact.ps1', 'Get-PostureEmailFact.ps1', 'Get-PostureAdminRow.ps1') { $script:RawScanned | Should -Contain $expected }
        @($script:RawReads) | Should -BeNullOrEmpty
    }
}

Describe 'A property Microsoft did not return, written and read again' {
    # The collectors build rows with Get-PostureReturnedValue: a property the object does not have is held as not
    # returned. The writers leave it out of the JSON and write an empty cell in the CSV, where every row keeps the same
    # columns; the CSV readers read an empty cell as null and a column the file does not have as not there.
    BeforeAll {
        $script:Written = InModuleScope TenantKeep.Posture -Parameters @{ Folder = (Join-Path $script:Root 'written') } {
            param($Folder)
            New-Item -ItemType Directory -Path $Folder -Force | Out-Null
            $sent = @(@{ id = 'a'; mail = $null; city = 'Lyon' }, @{ id = 'b'; city = 'Oslo' })
            $rows = @($sent | ForEach-Object { [ordered]@{ Id = (Get-PostureReturnedValue $_ 'id'); Mail = (Get-PostureReturnedValue $_ 'mail'); City = (Get-PostureReturnedValue $_ 'city'); Upper = (Get-PostureReturnedValue $_ 'city' -Then { param($x) ([string]$x).ToUpperInvariant() }); Nested = @([ordered]@{ Zip = (Get-PostureReturnedValue $_ 'zip') }) } })
            $null = Write-PostureEvidence -Folder $Folder -Name 'whole' -InputObject $rows -AsArray -Csv -Quiet
            $stream = Open-PostureEvidenceStream -Folder $Folder -Name 'streamed' -Csv -Confirm:$false
            foreach ($r in $rows) { Add-PostureEvidenceRow -Stream $stream -Row $r }
            $null = Close-PostureEvidenceStream -Stream $stream -Quiet
            # A CSV from an older run, without the Mail column, and one written by hand with a row cut short.
            [System.IO.File]::WriteAllText((Join-Path $Folder 'older.csv'), "`"Id`",`"City`"`n`"a`",`"Lyon`"`n")
            [System.IO.File]::WriteAllText((Join-Path $Folder 'short.csv'), "`"Id`",`"Mail`",`"City`"`n`"a`",`"`"`n")
            $read = @{}
            foreach ($name in 'whole', 'streamed', 'older', 'short') {
                $got = [System.Collections.Generic.List[object]]::new()
                $null = Read-PostureEvidenceRow -Folder $Folder -Name $name -OnRow { param($r) $got.Add($r) }
                $read[$name] = @{ rows = $got.ToArray(); found = (Find-PostureEvidenceRow -Folder $Folder -Name $name -Key 'Id' -Value 'a', 'b') }
            }
            @{
                Folder = $Folder; Read = $read; HeldValue = (Get-PostureValue $rows[1] 'Mail'); HeldPresent = (Test-PostureValuePresent $rows[1] 'Mail')
                Csv = @{
                    rowValue = (Test-PostureRowValue @($read['whole'].rows[0]) 'Mail'); present = (Test-PostureValuePresent $read['whole'].rows[1] 'Mail'); text = (Get-PostureText $read['whole'].rows[1] 'Mail')
                    olderPresent = (Test-PostureValuePresent $read['older'].rows[0] 'Mail'); shortCity = (Test-PostureValuePresent $read['short'].found['a'] 'City'); foundMail = (Test-PostureRowValue @($read['streamed'].found['a']) 'Mail')
                }
                Cursor = (ConvertTo-Json -InputObject (Select-PostureReturned -InputObject @{ admins = [System.Collections.Generic.List[object]]@($rows[1]) }) -Depth 5 -Compress)
            }
        }
        $script:JsonOf = { param([string] $Name) @(Get-Content -Raw -LiteralPath (Join-Path $script:Written.Folder "$Name.json") | ConvertFrom-Json -AsHashtable) }
    }

    It 'leaves the property out of the JSON row, keeps null for one sent empty, and leaves alone what was sent' {
        foreach ($name in 'whole', 'streamed') {
            $rows = & $script:JsonOf $name
            $rows[0].Contains('Mail') | Should -BeTrue -Because "$($name): Graph sent mail, empty"
            $rows[0]['Mail'] | Should -BeNullOrEmpty
            $rows[1].Contains('Mail') | Should -BeFalse -Because "$($name): Graph did not send mail"
            $rows[1]['City'] | Should -Be 'Oslo'
            $rows[1]['Upper'] | Should -Be 'OSLO'
            $rows[1]['Nested'][0].Contains('Zip') | Should -BeFalse -Because 'a row inside a row is held to the same'
        }
    }

    It 'keeps the column on every row of the CSV, with an empty cell' {
        foreach ($name in 'whole', 'streamed') {
            $lines = @(Get-Content -LiteralPath (Join-Path $script:Written.Folder "$name.csv"))
            $lines[0] | Should -Match '"Mail"'
            @(($lines[2] -replace '"', '') -split ',')[1] | Should -Be '' -Because "$($name): the second row's Mail was not returned"
        }
    }

    It 'reads the row a collector still holds as not having the property' {
        $script:Written.HeldValue | Should -BeNullOrEmpty
        $script:Written.HeldPresent | Should -BeFalse
        $script:Written.Cursor | Should -Not -Match 'Mail' -Because 'a list read that stops part way saves what it holds without it'
    }

    It 'reads an empty CSV cell as null, which is no value, and a column the file does not have as not there' {
        $script:Written.Csv.rowValue | Should -BeFalse -Because 'an empty cell is no value'
        $script:Written.Csv.present | Should -BeTrue -Because 'the column is there: a read that takes null for Microsoft''s answer may take an empty cell for it'
        $script:Written.Csv.text | Should -BeNullOrEmpty
        $script:Written.Csv.olderPresent | Should -BeFalse
        $script:Written.Csv.shortCity | Should -BeFalse -Because 'a row cut short has no cell past its end'
        $script:Written.Csv.foundMail | Should -BeFalse -Because 'Find-PostureEvidenceRow reads an empty cell the same way'
        @($script:Written.Read['whole'].rows)[0].City | Should -Be 'Lyon' -Because 'a cell with something in it is read as it was'
    }
}

Describe 'One row without a name' {
    # The second review's B14: one outbound spam policy without a Name made the email provider throw under strict
    # mode, and every email check became "Fact provider for 'email' failed". A row that lacks the property a provider
    # names it by is shown by what it has; every other check keeps its answer.
    BeforeAll {
        $made = & (Join-Path $PSScriptRoot '..' 'samples' 'demo' 'New-PostureDemoRun.ps1') -Path (Join-Path $script:Root 'nameless')
        $script:Nameless = $made
        $judge = {
            param([string] $Evidence)
            InModuleScope TenantKeep.Posture { Clear-PostureEvidenceCache }
            $by = @{}
            foreach ($r in @((Invoke-PostureChecks -Evidence $Evidence -ProfilePath (Join-Path $made.Client 'profile.json') -Domain email -PassThru).results)) { $by[[string]$r.id] = $r }
            $by
        }
        # The policy forwards (Automatic, as in the review's probe), so the provider names it among EM-008's affected
        # policies. EM-008's judgement of Automatic is not what this tests: both runs have it. The demo's row has no
        # Name of its own, so the first run is given one: the two runs then differ in the name alone.
        $file = Join-Path $made.Evidence 'exo-04-outbound-spam.json'
        $rows = @(Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable)
        $rows[0]['AutoForwardingMode'] = 'Automatic'
        $rows[0]['Name'] = 'Default'
        [System.IO.File]::WriteAllText($file, (ConvertTo-Json -InputObject $rows -Depth 10))
        $script:Before = & $judge $made.Evidence
        $rows[0].Remove('Name')
        [System.IO.File]::WriteAllText($file, (ConvertTo-Json -InputObject $rows -Depth 10))
        $script:After = & $judge $made.Evidence
    }

    It 'leaves every email check with the answer it had' {
        $script:Before.get_Count() | Should -BeGreaterThan 30
        @($script:Before['EM-008'].affected | ForEach-Object { [string]$_.name }) | Should -Contain 'Default' -Because 'the named run did read the name'
        @($script:Before.get_Keys() | Where-Object { $script:After[$_].status -ne $script:Before[$_].status } | ForEach-Object { "$_ $($script:Before[$_].status) became $($script:After[$_].status) ($($script:After[$_].reason))" }) | Should -BeNullOrEmpty
        @($script:After.get_Values() | Where-Object { [string]$_.reason -like 'Fact provider for*failed*' } | ForEach-Object { "$($_.id): $($_.reason)" }) | Should -BeNullOrEmpty
    }
}

