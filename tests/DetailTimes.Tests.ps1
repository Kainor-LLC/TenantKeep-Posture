# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# A time in an affected object's detail is written as the evidence carries it, ISO 8601 in UTC. Before 2026-12-09 a
# provider wrote the DateTime ConvertFrom-Json had made of it straight into the string, which comes out in the
# invariant culture's US order with no zone ("10/01/2026 00:00:00"). Every value below is made up.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-times-$([guid]::NewGuid().ToString('n'))"
    # A folder with only the files given.
    $script:Folder = {
        param([string] $Name, [hashtable] $Files)
        $folder = Join-Path $script:Root $Name
        New-Item -ItemType Directory -Path $folder -Force | Out-Null
        foreach ($k in $Files.get_Keys()) { ConvertTo-Json -Depth 5 -InputObject $Files[$k] | Set-Content -LiteralPath (Join-Path $folder "$k.json") }
        $folder
    }
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Format-PostureUtcTime' {
    It 'writes a time in UTC as the evidence has it, text that is not a time as it came, and nothing for no value' {
        InModuleScope TenantKeep.Posture {
            Format-PostureUtcTime ([datetime]::new(2026, 10, 1, 8, 30, 0, [System.DateTimeKind]::Utc)) | Should -Be '2026-10-01T08:30:00Z'
            Format-PostureUtcTime ([System.DateTimeOffset]::new(2026, 10, 1, 10, 30, 0, [timespan]::FromHours(2))) | Should -Be '2026-10-01T08:30:00Z'
            Format-PostureUtcTime '2026-10-01T08:30:00.5Z' | Should -Be '2026-10-01T08:30:00.5Z'
            Format-PostureUtcTime 'not a time' | Should -Be 'not a time' -Because 'a garbled cell is shown, not a reason to stop'
            Format-PostureUtcTime $null | Should -BeNullOrEmpty
            Format-PostureUtcTime '' | Should -BeNullOrEmpty
        }
    }
}

Describe 'Times in the details a customer reads' {
    It 'HY-024 and HY-026 write the last logon and the password date in UTC' {
        $f = & $script:Folder 'hybrid' @{
            'ad-01-forest-domain'          = @{ ForestFunctionalLevel = 'Windows2016Forest'; DomainFunctionalLevel = 'Windows2016Domain' }
            'ad-07-users-summary'          = @{ Users = 3; Enabled = 3; StaleEnabled = 2; PasswordNeverExpiresEnabledHumans = 2 }
            'ad-07-stale-users'            = @(@{ SamAccountName = 'old'; LastLogon = '2025-03-04T05:06:07Z' }, @{ SamAccountName = 'never' })
            'ad-07-password-never-expires' = @(@{ SamAccountName = 'set'; PasswordLastSet = '2024-01-02T03:04:05Z' }, @{ SamAccountName = 'unsaid' })
        }
        $facts = InModuleScope TenantKeep.Posture -Parameters @{ E = $f } { param($E) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureHybridFact -Evidence $E }
        @($facts.affected.staleEnabledUsers | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('old: last logon 2025-03-04T05:06:07Z', 'never: never signed in')
        @($facts.affected.passwordNeverExpiresHumans | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('set: password set 2024-01-02T03:04:05Z', 'unsaid: the evidence does not say when the password was set')
    }

    It 'CL-007 writes when an ownerless group was created in UTC, and leaves it out when the row does not say' {
        $f = & $script:Folder 'collaboration' @{
            'teams-federation'            = @{ AllowFederatedUsers = $false }
            'spo-sites-summary'           = @{ Sites = 0; Ownerless = 0 }
            'spo-sites'                   = @()
            '07-groups-ownerless'         = @(@{ DisplayName = 'Dated'; CreatedDateTime = '2025-06-07T08:09:10Z' }, @{ DisplayName = 'Undated' })
            '07-groups-ownerless-summary' = @{ UnifiedGroups = 2 }
        }
        $facts = InModuleScope TenantKeep.Posture -Parameters @{ E = $f } { param($E) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureCollaborationFact -Evidence $E }
        @($facts.affected.ownerless | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('Dated: Microsoft 365 group with no owner, created 2025-06-07T08:09:10Z', 'Undated: Microsoft 365 group with no owner')
    }

    It 'EP-020 writes when an unhealthy sensor was last seen in UTC, and leaves it out when the row does not say' {
        $device = { param([string] $Name, $Seen) $d = [ordered]@{ DeviceName = $Name; OSPlatform = 'Windows11'; OnboardingStatus = 'Onboarded'; AadDeviceId = "aad-$Name"; SensorHealthState = 'Inactive' }; if ($Seen) { $d.LastSeen = $Seen }; $d }
        $f = & $script:Folder 'endpoint' @{ '09-intune-config-profiles-settings-catalog' = @(); 'def-01-devices' = @((& $device 'pc1' '2026-09-30T23:00:00Z'), (& $device 'pc2' $null)) }
        $facts = InModuleScope TenantKeep.Posture -Parameters @{ E = $f } { param($E) Clear-PostureEvidenceCache -Confirm:$false; Get-PostureEndpointFact -Evidence $E }
        @($facts.affected.mdeSensorUnhealthy | ForEach-Object { "$($_.name): $($_.detail)" }) | Should -Be @('pc1: Windows11, sensor Inactive, last seen 2026-09-30T23:00:00Z', 'pc2: Windows11, sensor Inactive')
    }
}

Describe 'Dates in what a customer reads, under a culture with another calendar' {
    It 'writes a guest''s last sign-in in the Gregorian year under th-TH, whose calendar is the Thai Buddhist one' {
        # Before 2026-12-09 the date was written with the machine's culture: under th-TH, 2025 came out as 2568.
        $was = [System.Threading.Thread]::CurrentThread.CurrentCulture
        try {
            [System.Threading.Thread]::CurrentThread.CurrentCulture = [cultureinfo]::new('th-TH')
            $why = InModuleScope TenantKeep.Posture {
                (Get-PostureGuestActivity -Row @{ LastInteractiveSignIn = '2025-03-04T05:06:07Z'; LastSuccessfulSignIn = '2025-03-04T05:06:07Z'; CreatedDateTime = '2024-01-01T00:00:00Z' } -Cutoff ([datetime]::new(2026, 1, 1, 0, 0, 0, [System.DateTimeKind]::Utc))).why
            }
        }
        finally { [System.Threading.Thread]::CurrentThread.CurrentCulture = $was }
        $why | Should -Be 'last sign-in 2025-03-04'
    }
}

Describe 'Times in the text a run writes about itself' {
    # Each of these took a time that ConvertFrom-Json had made a DateTime and wrote it with [string] or straight into
    # a string, which gave "10/01/2026 08:30:00" (the invariant culture's US order, no zone) before 2026-12-10.
    It 'says when a step failed in UTC in the block made for support' {
        $text = InModuleScope TenantKeep.Posture {
            $failure = '{"timeUtc":"2026-10-01T08:30:00.1234567Z","collector":"Entra","step":"Users","message":"m"}' | ConvertFrom-Json -AsHashtable
            Get-PostureSupportDetail -Failure $failure -RunName 'run'
        }
        @($text -split "`n") | Should -Contain 'Run: run  Failed at: 2026-10-01T08:30:00.1234567Z'
        $none = InModuleScope TenantKeep.Posture { Get-PostureSupportDetail -Failure @{ step = 's' } -RunName 'run' }
        @($none -split "`n") | Should -Contain 'Run: run  Failed at: ' -Because 'a failure that does not say when is written as before, with nothing after the words'
    }

    It 'writes when the report was made and the evidence collected in UTC in findings.json, and nothing for a time it does not have' {
        $doc = InModuleScope TenantKeep.Posture {
            $collected = ('{"t":"2026-10-01T08:30:00Z"}' | ConvertFrom-Json -AsHashtable)['t']
            $report = @{ results = @(); catalogText = @{}; domains = @(); domainsNotCollected = @(); score = @{ value = 50; grade = 'C'; method = 'm'; coverage = (Get-PostureScoreCoverage -Result @()) }; appendix = @{ moduleVersion = '0'; baseline = 'standard' }; counts = @{}; runHealth = $null; tenantId = 't'; tenantName = 'T'; generatedUtc = [datetime]::new(2026, 10, 2, 9, 0, 0, [System.DateTimeKind]::Utc); collectedUtc = $collected }
            ConvertTo-PostureFindingsDocument -Report $report
        }
        $doc.generatedUtc | Should -Be '2026-10-02T09:00:00Z'
        $doc.collectedUtc | Should -Be '2026-10-01T08:30:00Z'
        $blank = InModuleScope TenantKeep.Posture {
            ConvertTo-PostureFindingsDocument -Report @{ results = @(); catalogText = @{}; domains = @(); domainsNotCollected = @(); score = @{ value = 50; grade = 'C'; method = 'm'; coverage = (Get-PostureScoreCoverage -Result @()) }; appendix = @{ moduleVersion = '0'; baseline = 'standard' }; counts = @{}; runHealth = $null; tenantId = 't'; tenantName = 'T'; generatedUtc = ''; collectedUtc = $null }
        }
        $blank.collectedUtc | Should -BeExactly '' -Because 'as before: an empty text, never a made-up time'
    }

    It 'writes the two times az gives back in UTC on the console of the deploy scripts' {
        foreach ($script in @(@('deploy', 'automation', 'deploy.ps1'), @('deploy', 'setup', 'New-PosturePurviewApp.ps1'))) {
            $path = Join-Path $PSScriptRoot '..' @script
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
            $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Format-UtcTime' }, $true)
            $fn | Should -Not -BeNullOrEmpty -Because "$($script[-1]) defines Format-UtcTime"
            $format = [scriptblock]::Create("$($fn.Extent.Text); Format-UtcTime `$args[0]")
            # az's ISO text with an offset, as ConvertFrom-Json gives it back: a DateTime in this machine's zone.
            $fromAz = ('{"expires":"2027-12-10T01:02:03+00:00"}' | ConvertFrom-Json).expires
            & $format $fromAz | Should -Be '2027-12-10T01:02:03Z' -Because $script[-1]
            & $format ('{"v":"2026-12-11T02:00:00Z"}' | ConvertFrom-Json).v | Should -Be '2026-12-11T02:00:00Z'
            & $format 'not a time' | Should -Be 'not a time'
        }
        (Get-Content -Raw (Join-Path $PSScriptRoot '..' 'deploy' 'automation' 'deploy.ps1')) | Should -Match ([regex]::Escape('first run $(Format-UtcTime $o.firstRunUtc.value)'))
        @(Select-String -LiteralPath (Join-Path $PSScriptRoot '..' 'deploy' 'setup' 'New-PosturePurviewApp.ps1') -SimpleMatch 'expires $(Format-UtcTime $existingCert.attributes.expires)').Count | Should -Be 2
    }
}

Describe 'No time read from evidence or a record goes into text as it came' {
    # A guard on the shape most faults above had: a value read by a time-like name (a property, a key, or the last
    # argument to Get-PostureValue or a reader scriptblock, also through an escape helper such as & $h) written
    # straight into an expandable string or given to -f. It cannot see a local variable that holds a DateTime, or a
    # [string] cast; those sites have their own tests above. The entries in Known were read and are not raw times.
    BeforeAll {
        $script:Known = @{
            'TenantKeep.Posture/Private/ConvertTo-PostureCoverageChart.ps1|$($m.date)'           = 'Get-PostureCoverageChart writes it as yyyy-MM-dd text'
            'TenantKeep.Posture/Private/ConvertTo-PostureCoverageChart.ps1|$($_.date)'           = 'the same item date, yyyy-MM-dd text'
            'TenantKeep.Posture/Private/ConvertTo-PostureReportHtml.ps1|$(& $h $i.collectedUtc)' = 'ConvertTo-PostureReportModel writes the import times as ISO 8601 text'
        }
        # The places in one file's syntax tree where a value read by a time-like name goes into text as it came.
        $script:FindRawTimes = {
            param([System.Management.Automation.Language.Ast] $Ast)
            $timeName = '(?i)(DateTime|Date|Utc|Time|LastLogon|LastSeen|LastSignIn|Expires|ExpiresOn|NotAfter|NotBefore)$'
            $leaf = $null
            $leaf = {
                param($e)
                if ($e -is [System.Management.Automation.Language.ParenExpressionAst]) { $e = $e.Pipeline }
                if ($e -is [System.Management.Automation.Language.PipelineAst] -and $e.PipelineElements.Count -eq 1) { $e = $e.PipelineElements[0] }
                if ($e -is [System.Management.Automation.Language.CommandExpressionAst]) { $e = $e.Expression }
                if ($e -is [System.Management.Automation.Language.MemberExpressionAst] -and $e.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return $e.Member.Value }
                if ($e -is [System.Management.Automation.Language.IndexExpressionAst] -and $e.Index -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return $e.Index.Value }
                if ($e -is [System.Management.Automation.Language.CommandAst]) {
                    $els = $e.CommandElements; $last = $els[$els.Count - 1]
                    if ($els.Count -ge 2 -and ($els[0].Extent.Text -eq 'Get-PostureValue' -or $e.InvocationOperator -eq 'Ampersand') -and $last -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return $last.Value }
                    if ($e.InvocationOperator -eq 'Ampersand' -and $els.Count -eq 2 -and $els[0].Extent.Text -match '^\$(h|esc|code)$') { return (& $leaf $last) }
                }
                return $null
            }
            $values = [System.Collections.Generic.List[object]]::new()
            foreach ($s in $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)) {
                foreach ($ne in $s.NestedExpressions) {
                    if ($ne -is [System.Management.Automation.Language.SubExpressionAst]) { if ($ne.SubExpression.Statements.Count -eq 1) { $values.Add(@($ne, $ne.SubExpression.Statements[0])) } }
                    else { $values.Add(@($ne, $ne)) }
                }
            }
            foreach ($b in $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.BinaryExpressionAst] -and $n.Operator -eq 'Format' }, $true)) {
                foreach ($a in $(if ($b.Right -is [System.Management.Automation.Language.ArrayLiteralAst]) { $b.Right.Elements } else { @($b.Right) })) { $values.Add(@($a, $a)) }
            }
            foreach ($pair in $values) {
                $n = & $leaf $pair[1]
                if ($n -and $n -match $timeName) { $pair[0] }
            }
        }
    }

    It 'finds none in the module, the deploy scripts or the collectors' {
        $root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
        $found = foreach ($f in (Get-ChildItem -Recurse -File -Include '*.ps1', '*.psm1' -Path (Join-Path $root 'TenantKeep.Posture'), (Join-Path $root 'deploy'), (Join-Path $root 'collectors'))) {
            $rel = $f.FullName.Substring($root.Length + 1) -replace '\\', '/'
            foreach ($hit in @(& $script:FindRawTimes ([System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)))) {
                if (-not $script:Known.ContainsKey("$rel|$($hit.Extent.Text)")) { "${rel}:$($hit.Extent.StartLineNumber): $($hit.Extent.Text)" }
            }
        }
        @($found) | Should -BeNullOrEmpty -Because 'a time goes through Format-PostureUtcTime (or ConvertTo-PostureCsvDate), or is formatted with an explicit pattern'
    }

    It 'sees each form of the shape it guards against, and not a time that was formatted' {
        $probe = [System.Management.Automation.Language.Parser]::ParseInput(@'
"last $(Get-PostureValue $r 'LastSignIn')"
"failed at $(& $v 'timeUtc')"
"<td>$(& $h $x.expiresUtc)</td>"
"seen $($row['LastSeen'])"
'{0}' -f $row.CreatedDateTime
"last $(Format-PostureUtcTime (Get-PostureValue $r 'LastSignIn'))"
"expires $(& $fmtDate $x.expiresUtc)"
"$($c.modified) modified"
'@, [ref]$null, [ref]$null)
        @(& $script:FindRawTimes $probe | ForEach-Object { $_.Extent.Text }) | Should -Be @("`$(Get-PostureValue `$r 'LastSignIn')", "`$(& `$v 'timeUtc')", '$(& $h $x.expiresUtc)', "`$(`$row['LastSeen'])", '$row.CreatedDateTime')
    }
}
