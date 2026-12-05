# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Install-PostureRequirement {
    <#
    .SYNOPSIS
        Installs the service modules the collectors need that are missing or older than tested, for the current user
        on this machine.
    .DESCRIPTION
        Looks at each service module Get-PostureRequirement lists and installs the ones whose status is missing or
        older, from the PowerShell Gallery with Install-PSResource, for the current user only. The version installed
        is at least the one the collectors were tested with and below the next major version, so a release that may
        change the module's commands is not taken. A module that is ok, or present with a version that cannot be
        read, is left as it is.

        Install-PSResource also installs the modules each of those depends on, at whatever version that module asks
        for, which the range above does not limit. ExchangeOnlineManagement, for one, declares PackageManagement and
        PowerShellGet, and Az.ResourceGraph asks for Az.Accounts with no upper version, so it can bring an
        Az.Accounts of a later major version than the range this command gives Az.Accounts itself.

        It asks before each install, naming the module, the version range and PSGallery, and installs only the ones
        you answer yes to. A script that should not stop at a question passes -Confirm:$false. In a session that
        cannot ask (pwsh -NonInteractive, or a runspace with no user interface), a call without it stops at the
        first module it would install with PowerShell's own error that it cannot prompt, so scripts pass
        -Confirm:$false.

        This is the only command in the module that installs anything. It changes this machine and nothing else: no
        sign-in, no tenant read or write, and no network call besides the gallery download. Start-PostureRun and
        Invoke-PostureCollection never install a module; they skip the collectors whose module is missing and give
        the install line.

        Use -WhatIf to see what would be installed, with the version range, before anything is. One module that
        fails to install does not stop the others; the command ends with an error naming the ones that failed.
        Installing needs PSResourceGet (Install-PSResource), which ships with PowerShell 7.4 and later.

        A module already loaded in this PowerShell session keeps its old version until the session ends, and
        Microsoft.Graph.Authentication is always loaded, because this module needs it. Start a new PowerShell
        session after an update.
    .PARAMETER Name
        One or more module names from Get-PostureRequirement; default every module the collectors use. A name that
        is not one of them, or an empty name, is refused before anything is installed.
    .EXAMPLE
        Install-PostureRequirement -WhatIf

        Lists the modules that would be installed and the version range of each, and installs nothing.
    .EXAMPLE
        Install-PostureRequirement | Format-Table Name, Status, Before, After, Action

        Asks before each module, installs the ones you answer yes to, and shows what each module was before and is
        now.
    .EXAMPLE
        Install-PostureRequirement -Name PnP.PowerShell
    .EXAMPLE
        Install-PostureRequirement -Confirm:$false

        Installs what is missing or older without asking, for a script that runs with nobody to answer.
    .OUTPUTS
        One object per module looked at: Name, Status (before), Before and After (the newest version installed, or
        empty), Range (the version range asked for), Action (installed, skipped (ok), skipped (present),
        would install (with -WhatIf), declined (answered no to the question), failed) and Message (the error, for a
        failed install).
    .LINK
        Get-PostureRequirement
    .LINK
        docs/guide.md
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    [OutputType([pscustomobject])]
    param([ValidateNotNullOrEmpty()] [string[]] $Name)

    # Taken before the line below: the closing error is written with the caller's choice, not this function's.
    $callerErrorAction = $ErrorActionPreference
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest

    $known = @(Get-PostureModuleRequirement | ForEach-Object { $_.name })
    foreach ($n in @($Name)) {
        if ($n -and $n -notin $known) { throw "$n is not a module the collectors use. They use: $($known -join ', ')." }
    }

    $checks = @(foreach ($row in Get-PostureModuleRequirement -Name $Name) { Test-PostureModuleRequirement -Name $row.name })
    if (@($checks | Where-Object { $_.status -in 'missing', 'older' }).Count -gt 0 -and -not (Get-Command -Name 'Install-PSResource' -ErrorAction SilentlyContinue)) {
        throw 'Install-PSResource is not available, so nothing can be installed. PowerShell 7.4 and later ship it in the Microsoft.PowerShell.PSResourceGet module; on an older PowerShell, install PowerShell 7.4 or later, which the module needs anyway. If it was removed, put it back with: Install-Module Microsoft.PowerShell.PSResourceGet -Scope CurrentUser'
    }

    $failed = [System.Collections.Generic.List[string]]::new()
    foreach ($check in $checks) {
        $tested = [version]$check.tested
        $range = "[$tested, $($tested.Major + 1).0.0)"
        $before = $(if ($check.installed) { [string]$check.installed } else { '' })
        $after = $before
        $message = ''
        if ($check.status -notin 'missing', 'older') {
            $action = "skipped ($($check.status))"
        }
        elseif (-not $PSCmdlet.ShouldProcess("$($check.name) $range, for the current user, from PSGallery", 'Install-PSResource')) {
            # ShouldProcess says no for -WhatIf and for a No to the question; only -WhatIf sets this preference.
            $action = $(if ($WhatIfPreference) { 'would install' } else { 'declined' })
        }
        else {
            try {
                # PSGallery is untrusted by default, and Install-PSResource would ask again for each module. The
                # question is this command's own: ConfirmImpact High asks once per module, naming it, the range and
                # PSGallery, unless the caller passed -Confirm:$false or lowered $ConfirmPreference. Trusting the
                # repository for this call only keeps a second question from hanging a script that said not to ask.
                Install-PSResource -Name $check.name -Version $range -Scope CurrentUser -Repository PSGallery -TrustRepository
                $action = 'installed'
            }
            catch {
                $action = 'failed'
                $message = $_.Exception.Message
                $failed.Add($check.name)
            }
            $now = Test-PostureModuleRequirement -Name $check.name
            $after = $(if ($now.installed) { [string]$now.installed } else { '' })
        }
        [pscustomobject]@{
            Name    = $check.name
            Status  = $check.status
            Before  = $before
            After   = $after
            Range   = $range
            Action  = $action
            Message = $message
        }
    }

    if ($failed.Count -gt 0) {
        Write-Error -Message "Could not install: $($failed -join ', '). Each row says what happened to that module, and a failed row gives the reason." -Category InvalidResult -ErrorId 'PostureRequirementInstallFailed' -ErrorAction $callerErrorAction
    }
}
