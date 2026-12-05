# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Nothing is installed for real here: Install-PSResource and Get-Module -ListAvailable are mocked in every test that
# reaches them, and the mocked Install-PSResource records its call and makes the module "installed" for the read back.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
}

AfterAll { Remove-Module TenantKeep.Posture -Force -ErrorAction SilentlyContinue }

Describe 'Install-PostureRequirement' {
    BeforeEach {
        InModuleScope TenantKeep.Posture {
            # PnP missing, Teams older than tested, every other row at its tested version or later.
            $script:Installed = @{
                'Microsoft.Graph.Authentication' = '2.39.0'
                'ExchangeOnlineManagement'       = '3.10.1'
                'MicrosoftTeams'                 = '6.1.0'
                'Az.Accounts'                    = '5.9.0'
                'Az.ResourceGraph'               = '1.3.0'
            }
            $script:Calls = [System.Collections.Generic.List[object]]::new()
            Mock Get-Module { $n = $Name -join ','; if ($script:Installed.ContainsKey($n)) { [pscustomobject]@{ Name = $n; Version = [version]$script:Installed[$n] } } } -ParameterFilter { $ListAvailable }
            Mock Install-PSResource {
                $script:Calls.Add([pscustomobject]@{ Name = $Name -join ','; Version = $Version; Scope = [string]$Scope; Repository = $Repository -join ','; Trust = [bool]$TrustRepository })
                $script:Installed[$Name -join ','] = ($Version -replace '^\[([^,]+),.*$', '$1')
            }
        }
    }

    It 'installs only the missing and older modules, for the current user, at least the tested version and below the next major' {
        InModuleScope TenantKeep.Posture {
            $rows = @(Install-PostureRequirement -Confirm:$false)
            $script:Calls.Count | Should -Be 2
            $pnp = $script:Calls | Where-Object Name -EQ 'PnP.PowerShell'
            $pnp.Version | Should -Be '[3.2.0, 4.0.0)'
            $pnp.Scope | Should -Be 'CurrentUser'
            $pnp.Repository | Should -Be 'PSGallery'
            $pnp.Trust | Should -BeTrue
            $teams = $script:Calls | Where-Object Name -EQ 'MicrosoftTeams'
            $teams.Version | Should -Be '[7.9.0, 8.0.0)'
            $teams.Scope | Should -Be 'CurrentUser'
            @($script:Calls | Where-Object Name -NotIn 'PnP.PowerShell', 'MicrosoftTeams') | Should -BeNullOrEmpty -Because 'an ok row is never touched'

            $rows.Count | Should -Be 6 -Because 'there is one row for every module it looked at'
            $p = $rows | Where-Object Name -EQ 'PnP.PowerShell'
            $p.Status | Should -Be 'missing'
            $p.Before | Should -Be ''
            $p.After | Should -Be '3.2.0' -Because 'After is read back from the machine once the install is done'
            $p.Action | Should -Be 'installed'
            $t = $rows | Where-Object Name -EQ 'MicrosoftTeams'
            $t.Status | Should -Be 'older'
            $t.Before | Should -Be '6.1.0'
            $t.After | Should -Be '7.9.0'
            $t.Action | Should -Be 'installed'
            $a = $rows | Where-Object Name -EQ 'Az.Accounts'
            $a.Status | Should -Be 'ok'
            $a.Before | Should -Be '5.9.0'
            $a.After | Should -Be '5.9.0'
            $a.Action | Should -Be 'skipped (ok)'
        }
    }

    It 'leaves a module whose version cannot be read as it is' {
        InModuleScope TenantKeep.Posture {
            Mock Get-Module { if ($Name -eq 'PnP.PowerShell') { $true } else { [pscustomobject]@{ Name = $Name; Version = [version]'99.0.0' } } } -ParameterFilter { $ListAvailable }
            $rows = @(Install-PostureRequirement -Confirm:$false)
            $script:Calls.Count | Should -Be 0
            ($rows | Where-Object Name -EQ 'PnP.PowerShell').Action | Should -Be 'skipped (present)'
        }
    }

    It 'with -WhatIf installs nothing and says what it would install, with the version range' {
        InModuleScope TenantKeep.Posture {
            $rows = @(Install-PostureRequirement -WhatIf)
            Should -Invoke Install-PSResource -Times 0 -Exactly
            $would = @($rows | Where-Object Action -EQ 'would install')
            @($would.Name | Sort-Object) | Should -Be @('MicrosoftTeams', 'PnP.PowerShell')
            ($would | Where-Object Name -EQ 'PnP.PowerShell').Range | Should -Be '[3.2.0, 4.0.0)'
            ($would | Where-Object Name -EQ 'PnP.PowerShell').After | Should -Be '' -Because 'nothing changed on the machine'
            ($rows | Where-Object Name -EQ 'Az.Accounts').Action | Should -Be 'skipped (ok)'
        }
    }

    It 'with -Name looks only at the modules named' {
        InModuleScope TenantKeep.Posture {
            $rows = @(Install-PostureRequirement -Name PnP.PowerShell, Az.Accounts -Confirm:$false)
            @($rows.Name) | Should -Be @('PnP.PowerShell', 'Az.Accounts')
            $script:Calls.Count | Should -Be 1
            $script:Calls[0].Name | Should -Be 'PnP.PowerShell'
        }
    }

    It 'refuses a name that is not a module the collectors use, before installing anything' {
        InModuleScope TenantKeep.Posture {
            { Install-PostureRequirement -Name PnP.PowerShell, 'Not.A.Module' -Confirm:$false } | Should -Throw '*Not.A.Module is not a module the collectors use*'
            $script:Calls.Count | Should -Be 0
        }
    }

    It 'goes on to the next module when one install fails, and ends with an error naming the one that failed' {
        InModuleScope TenantKeep.Posture {
            Mock Install-PSResource {
                $script:Calls.Add([pscustomobject]@{ Name = $Name -join ',' })
                if (($Name -join ',') -eq 'PnP.PowerShell') { throw 'Package PnP.PowerShell was not found in the repository.' }
                $script:Installed[$Name -join ','] = ($Version -replace '^\[([^,]+),.*$', '$1')
            }
            $errors = $null
            $rows = @(Install-PostureRequirement -Confirm:$false -ErrorVariable errors -ErrorAction SilentlyContinue)
            @($script:Calls.Name) | Should -Be @('PnP.PowerShell', 'MicrosoftTeams') -Because 'the failure of the first does not stop the second'
            $p = $rows | Where-Object Name -EQ 'PnP.PowerShell'
            $p.Action | Should -Be 'failed'
            $p.Message | Should -Match 'was not found in the repository'
            $p.After | Should -Be ''
            ($rows | Where-Object Name -EQ 'MicrosoftTeams').Action | Should -Be 'installed'
            # -ErrorVariable also keeps the install error the cmdlet caught, once per layer it passed through; the
            # closing error is the one the cmdlet writes itself.
            $closing = @($errors | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] -and $_.FullyQualifiedErrorId -like 'PostureRequirementInstallFailed*' })
            $closing.Count | Should -Be 1
            "$($closing[0])" | Should -Match '^Could not install: PnP\.PowerShell\.'
            "$($closing[0])" | Should -Not -Match 'MicrosoftTeams'
            # As a script with PowerShell's default preference (Continue) would call it; the test's own scope may stop on errors.
            { $ErrorActionPreference = 'Continue'; $script:Rows = @(Install-PostureRequirement -Confirm:$false 2>$null) } | Should -Not -Throw -Because 'by default the closing error does not end the caller''s script'
            $script:Rows.Count | Should -Be 6
        }
    }

    It 'writes the error as one the caller can stop on' {
        InModuleScope TenantKeep.Posture {
            Mock Install-PSResource { throw 'no network' }
            { Install-PostureRequirement -Name PnP.PowerShell -Confirm:$false -ErrorAction Stop } | Should -Throw 'Could not install: PnP.PowerShell.*'
        }
    }

    It 'stops with a plain message when PSResourceGet is not there' {
        InModuleScope TenantKeep.Posture {
            Mock Get-Command { $null } -ParameterFilter { $Name -eq 'Install-PSResource' }
            { Install-PostureRequirement -Confirm:$false } | Should -Throw '*Install-PSResource is not available*PowerShell 7.4*Microsoft.PowerShell.PSResourceGet*'
            Should -Invoke Install-PSResource -Times 0 -Exactly
        }
    }

    It 'does not need PSResourceGet when nothing is to be installed' {
        InModuleScope TenantKeep.Posture {
            Mock Get-Command { $null } -ParameterFilter { $Name -eq 'Install-PSResource' }
            $rows = @(Install-PostureRequirement -Name Az.Accounts -Confirm:$false)
            $rows[0].Action | Should -Be 'skipped (ok)'
        }
    }
}

Describe 'Installing stays in Install-PostureRequirement' {
    It 'is exported by the module' {
        (Get-Command -Module TenantKeep.Posture -Name Install-PostureRequirement).CommandType | Should -Be 'Function'
        (Get-Command Install-PostureRequirement).Parameters.ContainsKey('WhatIf') | Should -BeTrue
    }

    It 'has no other module file call a command that installs or updates a module' {
        # A run never installs anything: Start-PostureRun and Invoke-PostureCollection skip a missing module with the
        # install line, which is text. The scan reads each file's syntax tree, so a command named in a string does
        # not count and a command called does.
        $installers = 'Install-PSResource', 'Install-Module', 'Update-PSResource', 'Update-Module', 'Save-PSResource', 'Save-Module'
        $root = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture'
        $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Include '*.ps1', '*.psm1')
        $files.Count | Should -BeGreaterThan 100
        $calls = foreach ($f in $files) {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
                $name = $c.GetCommandName()
                if ($name -and ($installers -contains $name -or $name -match '^Invoke-Expression$|^iex$')) { [pscustomobject]@{ File = $f.Name; Command = $name; Line = $c.Extent.StartLineNumber } }
            }
        }
        $outside = @($calls | Where-Object File -NE 'Install-PostureRequirement.ps1' | ForEach-Object { "$($_.File):$($_.Line) $($_.Command)" })
        $outside | Should -BeNullOrEmpty
        $inside = @($calls | Where-Object File -EQ 'Install-PostureRequirement.ps1')
        @($inside.Command) | Should -Be @('Install-PSResource') -Because 'the cmdlet installs through one call, and the scan has to see it to prove it can see one'
    }
}
