# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# What every test file of the copy made to share starts from (ShareCopy, ShareCopyForms, ShareCopyFormsSecond and
# ShareCopyLicences .Tests.ps1): the fixture's functions, a folder of the file's own, Microsoft's services stood in for,
# the Azure collector's files from the made-up tenant of the Azure collection tests, and $script:Make, which makes one
# run of a form, renders it with -Redact and with its diagnostics, and finds what is left of its markers. The tests are
# split over several files so that the gate can run them at once; each file makes its own runs.
#
# Dot-sourced in a BeforeAll after the module is imported. The file's AfterAll removes $script:Root and
# $env:TKP_AZ_FIXTURE.
. (Join-Path $PSScriptRoot 'ShareCopyFixture.ps1')
$script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-share-$([guid]::NewGuid().ToString('n'))"
New-Item -ItemType Directory -Path $script:Root | Out-Null

# Azure, as the collector writes it from the made-up tenant of the Azure collection tests.
$env:TKP_AZ_FIXTURE = (Join-Path $PSScriptRoot 'AzureFixture.ps1')
Mock -ModuleName TenantKeep.Posture Get-MgContext { [pscustomobject]@{ TenantId = 'tenant-guid'; Account = 'reader@contoso.example'; AuthType = 'Delegated'; Scopes = @('Policy.Read.All', 'Directory.Read.All') } }
Mock -ModuleName TenantKeep.Posture Start-Transcript { }
Mock -ModuleName TenantKeep.Posture Stop-Transcript { }
Mock -ModuleName TenantKeep.Posture Write-Host { }
Mock -ModuleName TenantKeep.Posture Test-PostureAzureSession { $true }
Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureQuery { . $env:TKP_AZ_FIXTURE; @(Get-AzureFixtureQuery -Query $Query) }
Mock -ModuleName TenantKeep.Posture Invoke-PostureAzureRequest { . $env:TKP_AZ_FIXTURE; @(Get-AzureFixtureRequest -Path $Path) }
Mock -ModuleName TenantKeep.Posture Invoke-PostureCostQuery { @() }
Mock -ModuleName TenantKeep.Posture Invoke-PostureGraphRequest -ParameterFilter { $Uri -like 'solutions/backupRestore*' } { @{ serviceStatus = @{ status = 'enabled' } } }
$script:Azure = Join-Path $script:Root 'azure'
$null = Invoke-PostureCollection -Collector Azure -SkipCaSnapshot -OutputFolder $script:Azure -WarningAction SilentlyContinue

# One run of a form, rendered with -Redact and with its diagnostics, and what is left of its markers. Azure and Global
# Secure Access are judged: the profile is of a tenant that uses them.
$script:Make = {
    param([string] $Form, [switch] $Custom, [switch] $Twice)
    $at = Join-Path $script:Root $Form
    $run = New-ShareCopyRun -Path $at -AzureFolder $script:Azure -Naming $Form
    $profileFile = Join-Path $run.Client 'profile.json'
    $doc = Get-Content -Raw -LiteralPath $profileFile | ConvertFrom-Json -AsHashtable
    $doc['azure'] = 'workloads'; $doc['licenses'] = @(@($doc['licenses']) + 'EntraSuite')
    [System.IO.File]::WriteAllText($profileFile, (ConvertTo-Json -InputObject $doc -Depth 10))
    $more = @{}
    if ($Custom) {
        $ours = @($run.Markers | Where-Object { $_.Kind -eq 'group' -and $_.Form -eq 'plain' })[0].Value
        $c = @(Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' '..' 'checks' 'identity.json') | ConvertFrom-Json -AsHashtable)[0]['checks'][0]
        $c['id'] = 'ZZ-901'; $c['title'] = "Ours: $ours is watched"; $c['narrative'] = "Because $ours says so."; $c['remediation'] = "Ask $ours."; $c['pass'] = 'facts.globalAdmins == 999'
        foreach ($k in 'references', 'attack') { $c.Remove($k) }
        $folder = Join-Path $script:Root "custom-$Form"
        New-Item -ItemType Directory -Path $folder | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $folder 'ours.json'), (ConvertTo-Json -InputObject @{ domain = 'identity'; checks = @($c) } -Depth 20))
        $more.CustomChecks = @($folder)
    }
    if ($Twice) {
        # An earlier run, of a folder that names the customer, in which half of the checks stood otherwise.
        $null = New-PostureReport -Evidence $run.Evidence -Client $run.Client -Format Markdown -OutputPath (Join-Path $script:Root "before-$Form") 6>$null 3>$null
        $before = Join-Path $script:Root "before-$Form" 'checks.json'
        $old = Get-Content -Raw -LiteralPath $before | ConvertFrom-Json -AsHashtable -Depth 30
        $n = 0; foreach ($x in $old['results']) { $n++; if ($n % 2) { $x['status'] = $(if ($x['status'] -eq 'fail') { 'pass' } else { 'fail' }) } }
        $old['evidence'] = '/work/zqkdom/before'
        [System.IO.File]::WriteAllText($before, (ConvertTo-Json -InputObject $old -Depth 30))
        $more.Previous = $before
    }
    $report = New-PostureReport -Evidence $run.Evidence -Client $run.Client -Redact -PassThru @more 6>$null 3>$null
    $zip = Export-PostureDiagnostics -Run $run.Path
    $out = Join-Path $script:Root "unzipped-$Form"
    Expand-Archive -LiteralPath $zip.Path -DestinationPath $out
    $files = @(Get-ChildItem -LiteralPath (Join-Path $run.Path 'share') -File | Where-Object Extension -NE '.zip') + @(Get-ChildItem -LiteralPath $out -File)
    $html = [System.IO.File]::ReadAllText((Join-Path $run.Path 'report.html'))
    $blocks = @([regex]::Matches($html, '(?s)<pre class="support-text"[^>]*>(.*?)</pre>') | ForEach-Object { $_.Groups[1].Value }) -join "`n"
    $left = @(
        foreach ($f in $files) { foreach ($hit in Find-ShareCopyMarker -Text ([System.IO.File]::ReadAllText($f.FullName)) -Marker $run.Markers) { [pscustomobject]@{ File = $f.Name; Kind = $hit.Kind; Value = $hit.Value; Count = $hit.Count } } }
        foreach ($hit in Find-ShareCopyMarker -Text $blocks -Marker $run.Markers) { [pscustomobject]@{ File = 'support blocks'; Kind = $hit.Kind; Value = $hit.Value; Count = $hit.Count } })
    [pscustomobject]@{ Run = $run; R = $report; Left = $left; Files = @($files.Name); Out = $out; Private = $html; Blocks = $blocks }
}
