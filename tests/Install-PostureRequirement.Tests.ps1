# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Nothing is installed for real here: Install-PSResource and Get-Module -ListAvailable are mocked in every test that
# reaches them, and the mocked Install-PSResource records its call and makes the module "installed" for the read back.
#
# The command asks before each install (ConfirmImpact High). No test may wait on that question: every call in the
# Pester scope passes -Confirm:$false or -WhatIf (a test below holds the file to it), and the tests of the question
# itself run the command in a runspace of their own whose host answers Yes or No and records what it was asked.

BeforeAll {
    $script:Manifest = Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1'
    Import-Module $script:Manifest -Force

    if (-not ('PostureTest.AnswerHost' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Management.Automation;
using System.Management.Automation.Host;
using System.Security;

namespace PostureTest
{
    // A host that answers every Yes/No question with the label in Answer and records the question. Anything else
    // that would read from the user throws, so a test fails rather than waits.
    public class AnswerUI : PSHostUserInterface
    {
        public string Answer = "No";
        public List<string> Prompts = new List<string>();
        public override PSHostRawUserInterface RawUI { get { return null; } }
        public override int PromptForChoice(string caption, string message, Collection<ChoiceDescription> choices, int defaultChoice)
        {
            Prompts.Add(message);
            for (int i = 0; i < choices.Count; i++) { if (choices[i].Label.Replace("&", "") == Answer) { return i; } }
            throw new InvalidOperationException("No choice labelled " + Answer);
        }
        public override Dictionary<string, PSObject> Prompt(string caption, string message, Collection<FieldDescription> descriptions) { throw new NotSupportedException(); }
        public override PSCredential PromptForCredential(string caption, string message, string userName, string targetName) { throw new NotSupportedException(); }
        public override PSCredential PromptForCredential(string caption, string message, string userName, string targetName, PSCredentialTypes allowedCredentialTypes, PSCredentialUIOptions options) { throw new NotSupportedException(); }
        public override string ReadLine() { throw new NotSupportedException(); }
        public override SecureString ReadLineAsSecureString() { throw new NotSupportedException(); }
        public override void Write(string value) { }
        public override void Write(ConsoleColor foregroundColor, ConsoleColor backgroundColor, string value) { }
        public override void WriteLine(string value) { }
        public override void WriteErrorLine(string value) { }
        public override void WriteDebugLine(string message) { }
        public override void WriteProgress(long sourceId, ProgressRecord record) { }
        public override void WriteVerboseLine(string message) { }
        public override void WriteWarningLine(string message) { }
    }

    public class AnswerHost : PSHost
    {
        private readonly AnswerUI ui = new AnswerUI();
        private readonly Guid id = Guid.NewGuid();
        public AnswerUI Answers { get { return ui; } }
        public override string Name { get { return "PostureTestAnswerHost"; } }
        public override Version Version { get { return new Version(1, 0); } }
        public override Guid InstanceId { get { return id; } }
        public override PSHostUserInterface UI { get { return ui; } }
        // English, so the choice labels are Yes and No whatever the machine's language.
        public override CultureInfo CurrentCulture { get { return CultureInfo.GetCultureInfo("en-US"); } }
        public override CultureInfo CurrentUICulture { get { return CultureInfo.GetCultureInfo("en-US"); } }
        public override void SetShouldExit(int exitCode) { }
        public override void EnterNestedPrompt() { throw new NotSupportedException(); }
        public override void ExitNestedPrompt() { throw new NotSupportedException(); }
        public override void NotifyBeginApplication() { }
        public override void NotifyEndApplication() { }
    }
}
'@
    }

    # Runs $Command in a fresh runspace on the answering host, with the module imported and, inside the module,
    # Get-Module -ListAvailable and Install-PSResource replaced by fakes over a table of installed versions (PnP missing, Teams older,
    # the rest ok, as in the Pester tests). The command is passed as text: a script block belongs to the runspace
    # that made it.
    function Invoke-WithAnswer {
        param([Parameter(Mandatory)] [ValidateSet('Yes', 'No')] [string] $Answer, [Parameter(Mandatory)] [string] $Command)
        $state = @{
            Installed = @{
                'Microsoft.Graph.Authentication' = '2.39.0'
                'ExchangeOnlineManagement'       = '3.10.1'
                'MicrosoftTeams'                 = '6.1.0'
                'Az.Accounts'                    = '5.9.0'
                'Az.ResourceGraph'               = '1.3.0'
            }
            Calls     = [System.Collections.Generic.List[string]]::new()
        }
        $prelude = {
            param($Manifest, $State)
            Import-Module $Manifest
            & (Get-Module TenantKeep.Posture) {
                param($s)
                $script:FakeState = $s
                function script:Get-Module {
                    param([string[]] $Name, [switch] $ListAvailable)
                    if (-not $ListAvailable) { return Microsoft.PowerShell.Core\Get-Module @PSBoundParameters }
                    $n = $Name -join ','
                    if ($script:FakeState.Installed.ContainsKey($n)) { [pscustomobject]@{ Name = $n; Version = [version]$script:FakeState.Installed[$n] } }
                }
                function script:Install-PSResource {
                    param([string[]] $Name, [string] $Version, [string] $Scope, [string[]] $Repository, [switch] $TrustRepository)
                    $script:FakeState.Calls.Add($Name -join ',')
                    $script:FakeState.Installed[$Name -join ','] = ($Version -replace '^\[([^,]+),.*$', '$1')
                }
            } $State
        }
        $answerHost = [PostureTest.AnswerHost]::new()
        $answerHost.Answers.Answer = $Answer
        $runspace = [runspacefactory]::CreateRunspace($answerHost)
        $ps = [powershell]::Create()
        try {
            $runspace.Open()
            $ps.Runspace = $runspace
            $null = $ps.AddScript($prelude.ToString()).AddParameter('Manifest', $script:Manifest).AddParameter('State', $state)
            $null = $ps.AddStatement().AddScript($Command)
            $output = @($ps.Invoke())
            [pscustomobject]@{ Rows = $output; Errors = @($ps.Streams.Error); Prompts = @($answerHost.Answers.Prompts); Calls = @($state.Calls) }
        }
        finally {
            $ps.Dispose()
            $runspace.Dispose()
        }
    }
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

    It 'refuses an empty name, which would otherwise select every module, before installing anything' {
        InModuleScope TenantKeep.Posture {
            { Install-PostureRequirement -Name '' -Confirm:$false } | Should -Throw '*Name*'
            { Install-PostureRequirement -Name PnP.PowerShell, '' -Confirm:$false } | Should -Throw '*Name*'
            $script:Calls.Count | Should -Be 0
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

Describe 'Install-PostureRequirement asks before it installs' {
    It 'has ConfirmImpact High, so PowerShell''s default $ConfirmPreference (High) asks' {
        $binding = @((Get-Command Install-PostureRequirement).ScriptBlock.Attributes | Where-Object { $_ -is [System.Management.Automation.CmdletBindingAttribute] })
        $binding.Count | Should -Be 1
        $binding[0].SupportsShouldProcess | Should -BeTrue
        $binding[0].ConfirmImpact | Should -Be ([System.Management.Automation.ConfirmImpact]::High)
    }

    It 'asks once for each module it would install, naming the module, the range and PSGallery, and installs on Yes' {
        $r = Invoke-WithAnswer -Answer Yes -Command 'Install-PostureRequirement'
        $r.Errors | Should -BeNullOrEmpty
        $r.Prompts.Count | Should -Be 2 -Because 'only the missing and the older module are asked about'
        @($r.Prompts | Where-Object { $_ -like '*PnP.PowerShell `[3.2.0, 4.0.0)*PSGallery*' }).Count | Should -Be 1
        @($r.Prompts | Where-Object { $_ -like '*MicrosoftTeams `[7.9.0, 8.0.0)*PSGallery*' }).Count | Should -Be 1
        @($r.Calls | Sort-Object) | Should -Be @('MicrosoftTeams', 'PnP.PowerShell')
        @($r.Rows | Where-Object Action -EQ 'installed' | ForEach-Object Name | Sort-Object) | Should -Be @('MicrosoftTeams', 'PnP.PowerShell')
    }

    It 'reports declined, not would install, and installs nothing, when the answer is No' {
        $r = Invoke-WithAnswer -Answer No -Command 'Install-PostureRequirement'
        $r.Errors | Should -BeNullOrEmpty
        $r.Prompts.Count | Should -Be 2
        $r.Calls | Should -BeNullOrEmpty
        $declined = @($r.Rows | Where-Object Action -EQ 'declined')
        $declined.Count | Should -Be 2 -Because 'a No to the question is declined; would install is only for -WhatIf'
        @($declined.Name | Sort-Object) | Should -Be @('MicrosoftTeams', 'PnP.PowerShell')
        @($r.Rows | Where-Object Action -EQ 'would install') | Should -BeNullOrEmpty
        ($declined | Where-Object Name -EQ 'PnP.PowerShell').After | Should -Be ''
        ($r.Rows | Where-Object Name -EQ 'Az.Accounts').Action | Should -Be 'skipped (ok)'
    }

    It 'asks nothing and reports would install with -WhatIf' {
        $r = Invoke-WithAnswer -Answer Yes -Command 'Install-PostureRequirement -WhatIf'
        $r.Prompts | Should -BeNullOrEmpty
        $r.Calls | Should -BeNullOrEmpty
        @($r.Rows | Where-Object Action -EQ 'would install' | ForEach-Object Name | Sort-Object) | Should -Be @('MicrosoftTeams', 'PnP.PowerShell')
    }

    It 'asks nothing and installs with -Confirm:$false' {
        $r = Invoke-WithAnswer -Answer No -Command 'Install-PostureRequirement -Confirm:$false'
        $r.Prompts | Should -BeNullOrEmpty
        @($r.Calls | Sort-Object) | Should -Be @('MicrosoftTeams', 'PnP.PowerShell')
    }

    It 'has every call in this file''s Pester scope pass -Confirm:$false or -WhatIf, so no test waits on the question' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$null, [ref]$null)
        $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Install-PostureRequirement' }, $true))
        $calls.Count | Should -BeGreaterThan 5
        $open = @($calls | Where-Object { -not ($_.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -in 'Confirm', 'WhatIf' }) } | ForEach-Object { "line $($_.Extent.StartLineNumber)" })
        $open | Should -BeNullOrEmpty -Because 'the calls on the answering host are text, not commands, and every other call must not ask'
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
