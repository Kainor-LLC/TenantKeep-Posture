# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The CSV beside an evidence list is for people to open. A cell that holds a list was written as the .NET type
# name (System.Object[]) as soon as the list had two values; it is now the values, joined by "; ". The JSON keeps
# the list as it is.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-csv-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
}

AfterAll { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'Lists in CSV evidence' {
    It 'writes a list cell as its values joined by "; " and keeps the list in the JSON' {
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = $script:Root } {
            $rows = @(
                [ordered]@{ Name = 'two'; NotifyUser = @('SiteAdmin', 'LastModifier'); One = @('x'); None = @(); Gone = $script:PostureNotReturned },
                [ordered]@{ Name = 'three'; NotifyUser = [System.Collections.Generic.List[string]]@('a', 'b', 'c'); One = @('y'); None = @(); Gone = 'here' }
            )
            $null = Write-PostureEvidence -Folder $Folder -Name 'l-whole' -InputObject $rows -AsArray -Csv -Quiet
            $csv = @(Import-Csv -LiteralPath (Join-Path $Folder 'l-whole.csv'))
            $csv[0].NotifyUser | Should -Be 'SiteAdmin; LastModifier' -Because 'a type name tells the reader nothing'
            $csv[1].NotifyUser | Should -Be 'a; b; c'
            $csv.One | Should -Be @('x', 'y')
            $csv[0].None | Should -Be ''
            $csv[0].Gone | Should -Be '' -Because 'a property that was not returned is an empty cell'
            $json = Get-Content -Raw -LiteralPath (Join-Path $Folder 'l-whole.json') | ConvertFrom-Json -AsHashtable
            $json[0].NotifyUser | Should -Be @('SiteAdmin', 'LastModifier')
            $json[1].NotifyUser | Should -Be @('a', 'b', 'c')
            $json[0].Contains('Gone') | Should -BeFalse
            Join-Path $Folder 'l-whole.csv.part' | Should -Not -Exist
        }
    }

    It 'does the same for a row that is an object, and writes a list of dates as ISO 8601 UTC' {
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = $script:Root } {
            $utc = [datetime]::new(2026, 11, 15, 2, 3, 22, [System.DateTimeKind]::Utc)
            $row = [pscustomobject]@{ Name = 'obj'; Locations = @('All', 'Teams'); When = @($utc, $utc.AddHours(1)) }
            $null = Write-PostureEvidence -Folder $Folder -Name 'l-object' -InputObject @($row) -AsArray -Csv -Quiet
            $csv = @(Import-Csv -LiteralPath (Join-Path $Folder 'l-object.csv'))
            $csv[0].Locations | Should -Be 'All; Teams'
            $csv[0].When | Should -Be '2026-11-15T02:03:22Z; 2026-11-15T03:03:22Z'
        }
    }

    It 'writes a list of dictionaries in a readable form when no converter is named' {
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = $script:Root } {
            $row = [ordered]@{ Name = 'r'; Types = @([ordered]@{ Name = 'Credit Card Number'; Id = '1' }, [ordered]@{ Name = 'IBAN'; Id = '2' }) }
            $null = Write-PostureEvidence -Folder $Folder -Name 'l-dicts' -InputObject @($row) -AsArray -Csv -Quiet
            (@(Import-Csv -LiteralPath (Join-Path $Folder 'l-dicts.csv'))[0].Types) | Should -Be 'Name=Credit Card Number, Id=1; Name=IBAN, Id=2'
        }
    }

    It 'writes a column through the converter it is given, as the DLP rules table does' {
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = $script:Root } {
            $rows = @(
                [ordered]@{ Name = 'r1'; SensitiveInformationTypes = @([ordered]@{ Name = 'Credit Card Number'; Id = '50842eb7-edc8-4019-85dd-5a5c1f2bb085' }, [ordered]@{ Name = $null; Id = 'abc' }); NotifyUser = @('SiteAdmin', 'LastModifier') },
                [ordered]@{ Name = 'r2'; SensitiveInformationTypes = $script:PostureNotReturned; NotifyUser = @() }
            )
            $cells = @{ SensitiveInformationTypes = { param($Value) ConvertTo-PostureDlpTypeText -Type $Value } }
            $null = Write-PostureEvidence -Folder $Folder -Name 'l-convert' -InputObject $rows -AsArray -Csv -CsvCell $cells -Quiet
            $csv = @(Import-Csv -LiteralPath (Join-Path $Folder 'l-convert.csv'))
            $csv[0].SensitiveInformationTypes | Should -Be 'Credit Card Number (50842eb7-edc8-4019-85dd-5a5c1f2bb085); abc'
            $csv[0].NotifyUser | Should -Be 'SiteAdmin; LastModifier' -Because 'the columns not named go in as every list does'
            $csv[1].SensitiveInformationTypes | Should -Be ''
            $json = Get-Content -Raw -LiteralPath (Join-Path $Folder 'l-convert.json') | ConvertFrom-Json -AsHashtable
            $json[0].SensitiveInformationTypes[0].Id | Should -Be '50842eb7-edc8-4019-85dd-5a5c1f2bb085' -Because 'the JSON keeps the list the check reads'
            $json[1].Contains('SensitiveInformationTypes') | Should -BeFalse
        }
    }

    It 'leaves no file behind when a converter fails' {
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = $script:Root } {
            $cells = @{ Bad = { param($Value) throw 'cannot convert' } }
            { Write-PostureEvidence -Folder $Folder -Name 'l-fail' -InputObject @([ordered]@{ Bad = 1 }) -AsArray -Csv -CsvCell $cells -Quiet } | Should -Throw '*cannot convert*'
            foreach ($f in 'l-fail.json', 'l-fail.csv', 'l-fail.json.part', 'l-fail.csv.part') { Join-Path $Folder $f | Should -Not -Exist }
        }
    }

    It 'writes a list cell the same way in a streamed list' {
        InModuleScope TenantKeep.Posture -Parameters @{ Folder = $script:Root } {
            $s = Open-PostureEvidenceStream -Folder $Folder -Name 'l-stream' -Csv -Confirm:$false
            Add-PostureEvidenceRow -Stream $s -Row ([ordered]@{ Id = '1'; Roles = @('Reader', 'Contributor'); Flag = $true })
            Add-PostureEvidenceRow -Stream $s -Row ([ordered]@{ Id = '2'; Roles = @(); Flag = $false })
            $null = Close-PostureEvidenceStream -Stream $s -Quiet
            $csv = @(Import-Csv -LiteralPath (Join-Path $Folder 'l-stream.csv'))
            $csv[0].Roles | Should -Be 'Reader; Contributor'
            $csv[1].Roles | Should -Be ''
            $csv.Flag | Should -Be @('True', 'False')
            (Get-Content -Raw -LiteralPath (Join-Path $Folder 'l-stream.json') | ConvertFrom-Json -AsHashtable)[0].Roles | Should -Be @('Reader', 'Contributor')
        }
    }
}
