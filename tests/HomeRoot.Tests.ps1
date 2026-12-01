# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# The operator's home folder holds the client folders (~/tenantkeep/clients) and the run folders
# (~/tenantkeep/evidence): a customer's profile, licence, exceptions and evidence. The module reads where that folder
# is from one function, Get-PostureHomeRoot, so that a test can mock it and point the module at a temporary folder.
# A test that swaps $HOME instead changes it for every module in the session, and a failure between the swap and the
# restore leaves it changed; on a machine that makes real runs, a default that slips past the swap reads or writes a
# real client folder. So no test file sets $HOME, and nothing in the module reads it but Get-PostureHomeRoot.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    # The names of the home folder a script can set: the variable, and the environment variables PowerShell makes it
    # from (HOME on macOS and Linux, USERPROFILE on Windows).
    $script:HomeNames = @('HOME', 'env:HOME', 'env:USERPROFILE')
    $script:IsHomeName = { param([string] $Name) $script:HomeNames -contains ($Name -replace '^(global|script|local|private):', '') }
    # What setting the home folder looks like in a syntax tree: an assignment to one of the names, a variable or
    # environment command naming one, or .NET's SetEnvironmentVariable.
    $script:SetsHome = {
        param($n)
        if ($n -is [System.Management.Automation.Language.AssignmentStatementAst]) {
            $left = $n.Left
            if ($left -is [System.Management.Automation.Language.ConvertExpressionAst]) { $left = $left.Child }
            return ($left -is [System.Management.Automation.Language.VariableExpressionAst] -and (& $script:IsHomeName $left.VariablePath.UserPath))
        }
        if ($n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in 'Set-Variable', 'New-Variable', 'Remove-Variable', 'Clear-Variable', 'Set-Item', 'New-Item', 'Remove-Item', 'Clear-Item') {
            $words = @($n.CommandElements | Select-Object -Skip 1 | Where-Object { $_ -is [System.Management.Automation.Language.StringConstantExpressionAst] } | ForEach-Object { $_.Value })
            $pattern = $(if ($n.GetCommandName() -like '*-Variable') { '^((global|script|local):)?HOME$' } else { '^env:[\\/]?(HOME|USERPROFILE)$' })
            return [bool](@($words | Where-Object { $_ -match $pattern }).Count)
        }
        if ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Extent.Text -eq 'SetEnvironmentVariable') {
            $first = @($n.Arguments)[0]
            return ($first -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $first.Value -in 'HOME', 'USERPROFILE')
        }
        return $false
    }
    $script:Parse = {
        param([string] $Path)
        $tokens = $null; $errors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    }
}

Describe 'No test sets the home folder' {
    It 'finds no assignment to $HOME, $env:HOME or $env:USERPROFILE, and no Set-Variable or SetEnvironmentVariable of them, in any test file' {
        $files = @(Get-ChildItem -LiteralPath $PSScriptRoot -Recurse -File -Filter '*.ps1')
        $files.Count | Should -BeGreaterThan 100 -Because 'the scan reads every test file and fixture, and there are more than a hundred'
        @($files.Name) | Should -Contain 'Start-PostureRun.Tests.ps1' -Because 'a file that used to set $HOME is among those read'
        @($files.Name) | Should -Contain 'HomeRoot.Tests.ps1'
        $found = [System.Collections.Generic.List[string]]::new()
        foreach ($f in $files) {
            $ast = & $script:Parse $f.FullName
            $hits = $ast.FindAll($script:SetsHome, $true)
            foreach ($h in $hits) { $found.Add("$($f.Name):$($h.Extent.StartLineNumber): $($h.Extent.Text)") }
        }
        $found | Should -BeNullOrEmpty -Because 'a test mocks Get-PostureHomeRoot with a temporary folder instead (InModuleScope or Mock -ModuleName TenantKeep.Posture)'
    }

    It 'the scan sees each form it refuses' -ForEach @(
        @{ Form = 'an assignment'; Text = '$HOME = "/tmp/x"' }
        @{ Form = 'an assignment in a scope'; Text = '$global:HOME = "/tmp/x"' }
        @{ Form = 'the environment variable on macOS'; Text = '$env:HOME = "/tmp/x"' }
        @{ Form = 'the environment variable on Windows'; Text = '$env:USERPROFILE = "C:\x"' }
        @{ Form = 'Set-Variable'; Text = 'Set-Variable -Name HOME -Value /tmp/x -Scope Global -Force' }
        @{ Form = 'Set-Variable by position'; Text = 'Set-Variable HOME /tmp/x' }
        @{ Form = 'Set-Item on the environment drive'; Text = 'Set-Item env:HOME /tmp/x' }
        @{ Form = 'Set-Item on the environment drive with a separator'; Text = 'Set-Item -Path Env:\USERPROFILE -Value C:\x' }
        @{ Form = '.NET'; Text = '[Environment]::SetEnvironmentVariable(''HOME'', ''/tmp/x'')' }
    ) {
        $path = Join-Path $TestDrive 'sample.ps1'
        Set-Content -LiteralPath $path -Value $Text
        $ast = & $script:Parse $path
        $hit = $ast.FindAll($script:SetsHome, $true)
        @($hit).Count | Should -Be 1 -Because "$Form is one of the forms the scan above refuses"
    }

    It 'leaves alone <Form>' -ForEach @(
        @{ Form = 'a read of the home folder'; Text = '$saved = $HOME; Join-Path $env:HOME x' }
        @{ Form = 'a variable of the test''s own'; Text = '$script:FakeHome = "/tmp/x"' }
        @{ Form = 'another environment variable'; Text = 'Remove-Item -LiteralPath Env:\TENANTKEEP_LICENSE' }
    ) {
        $path = Join-Path $TestDrive 'sample.ps1'
        Set-Content -LiteralPath $path -Value $Text
        @((& $script:Parse $path).FindAll($script:SetsHome, $true)).Count | Should -Be 0
    }
}

Describe 'The module reads the home folder in one place' {
    It 'reads $HOME, $env:HOME, $env:USERPROFILE and the user profile folder only in Get-PostureHomeRoot' {
        $files = @(Get-ChildItem -LiteralPath (Join-Path $script:Repo 'TenantKeep.Posture') -Recurse -File -Filter '*.ps1')
        $files.Count | Should -BeGreaterThan 100 -Because 'the scan reads every script in the module'
        @($files.Name) | Should -Contain 'Get-PostureHomeRoot.ps1'
        @($files.Name) | Should -Contain 'Start-PostureRun.ps1'
        $readers = [System.Collections.Generic.List[string]]::new()
        $found = [System.Collections.Generic.List[string]]::new()
        foreach ($f in $files) {
            $ast = & $script:Parse $f.FullName
            $hits = $ast.FindAll({
                    param($n)
                    ($n -is [System.Management.Automation.Language.VariableExpressionAst] -and (& $script:IsHomeName $n.VariablePath.UserPath)) -or
                    ($n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Extent.Text -eq 'GetFolderPath')
                }, $true)
            foreach ($h in $hits) {
                if ($f.Name -eq 'Get-PostureHomeRoot.ps1') { $readers.Add($f.Name) } else { $found.Add("$($f.Name):$($h.Extent.StartLineNumber): $($h.Extent.Text)") }
            }
        }
        $readers | Should -Not -BeNullOrEmpty -Because 'Get-PostureHomeRoot is where the home folder is read'
        $found | Should -BeNullOrEmpty -Because 'everything else asks Get-PostureHomeRoot, which a test can mock'
    }

    It 'gives the home folder PowerShell knows' {
        InModuleScope TenantKeep.Posture { Get-PostureHomeRoot } | Should -Be $HOME
    }
}

Describe 'The defaults follow the home root' {
    BeforeAll {
        $script:FakeHome = Join-Path $TestDrive 'operator'
        New-Item -ItemType Directory -Path $script:FakeHome -Force | Out-Null
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $script:FakeHome }
    }

    It 'puts the client folders and the run folders under it' {
        $h = $script:FakeHome
        InModuleScope TenantKeep.Posture -Parameters @{ H = $h } {
            param($H)
            Get-PostureOutputRoot | Should -Be (Join-Path $H 'tenantkeep' 'evidence')
            Get-PostureOutputRoot -OutRoot '~/runs' | Should -Be (Join-Path $H 'runs') -Because 'a leading ~ in an output root is the home root too'
            Resolve-PostureClientPath -Client 'contoso' | Should -Be (Join-Path $H 'tenantkeep' 'clients' 'contoso')
            { Resolve-PostureClientFolder -TenantId '11111111-2222-3333-4444-555555555555' } | Should -Throw "*No client folder under $(Join-Path $H 'tenantkeep' 'clients')*"
            ConvertTo-PostureTildePath -Text (Join-Path $H 'tenantkeep' 'x') | Should -Be (Join-Path '~' 'tenantkeep' 'x')
        }
    }

    It 'looks for the licence under it' {
        $saved = $env:TENANTKEEP_LICENSE
        try {
            Remove-Item -LiteralPath Env:\TENANTKEEP_LICENSE -ErrorAction SilentlyContinue
            $r = Get-PostureLicense
            $r.Valid | Should -BeFalse
            $r.Reason | Should -BeLike "*$([System.Management.Automation.WildcardPattern]::Escape((Join-Path $script:FakeHome 'tenantkeep' 'tenantkeep.lic')))*"
        }
        finally { if ($null -ne $saved) { $env:TENANTKEEP_LICENSE = $saved } }
    }
}
