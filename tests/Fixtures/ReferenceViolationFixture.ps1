# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The violation fixtures of tests/Fixtures/reference-violations/: what a public reference item (a CISA SCuBA policy, a
# Maester test) asks, broken on purpose in the demo tenant's evidence, so that the ReferenceViolations test files can
# show that every check naming the item fails when the item fails.
#
# One folder per reference. In it, base.json brings the demo tenant up to every item the fixtures there break, and
# <item id>.json is the smallest change to that base that breaks the one item. Where one break cannot show every
# reading of the item, <item id>__<case>.json is another, judged the same way. Each holds a sentence and a list of
# edits:
#
#   { "item": "MS.AAD.1.1v1", "breaks": "Why this fails the item.", "edits": [ { ... }, ... ] }
#   { "meets": "What the base brings the demo up to.", "edits": [ ... ] }
#
# A base may also say "demo": "hybrid" to start from the demo's hybrid half (New-PostureDemoRun.ps1 -Hybrid: the same
# tenant synced from an Active Directory domain, with the files the Windows AD collector writes), for references with
# items that read Active Directory. Without it the base starts from the cloud-only tenant.
#
# An edit names a file in the run folder ("evidence/policies.json", or "client/profile.json") and one of:
#   "set": <value>     at "path": the value there becomes <value>. A last key the object does not have is refused
#                      unless the edit also says "add": true, so a misspelt key cannot add a property nothing reads
#   "remove": true     at "path": the key, or the array elements the last step matches, are taken out; a key the
#                      object does not have is refused
#   "append": <value>  at "path": <value> is added to the end of the array there
#   "write": <value>   the whole file becomes <value> (a file the demo does not have is written new)
# An edit of base.json also says which items it is "for", so a reader can tell why the base changes what it does.
# A path is a list of steps: a key (a string), an index (a number), "*" (every element of an array), or an object
# (the elements of an array whose properties have those values). Every step must match something, so an edit that
# no longer finds what it changes fails the test instead of changing nothing.

function Read-ReferenceViolationFixture {
    <#
    .SYNOPSIS
        Reads one fixture file: its sentence and its edits.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary])]
    param([Parameter(Mandatory)] [string] $Path)

    $fixture = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json -AsHashtable -Depth 50
    if (-not ($fixture -is [System.Collections.IDictionary]) -or -not $fixture.Contains('edits') -or @($fixture['edits']).Count -eq 0) { throw "$Path has no edits." }
    $what = $(if ($fixture.Contains('breaks')) { [string]$fixture['breaks'] } elseif ($fixture.Contains('meets')) { [string]$fixture['meets'] } else { '' })
    if ([string]::IsNullOrWhiteSpace($what)) { throw "$Path says neither what it breaks nor what it meets." }
    $fixture
}

function Select-ReferenceViolationNode {
    # The places a path names: for each, the container and the key in it (a string for an object, an index for an
    # array), and the container and key that hold that container, so an array can be replaced where it sits.
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)] [hashtable] $Holder, [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]] $Path, [Parameter(Mandatory)] [string] $Where)

    $current = @(, [pscustomobject]@{ Parent = $Holder; Key = 'root'; Up = $null; UpKey = $null })
    foreach ($step in $Path) {
        $next = [System.Collections.Generic.List[object]]::new()
        foreach ($at in $current) {
            $node = $at.Parent[$at.Key]
            if ($step -is [string] -and $step -ne '*') {
                if (-not ($node -is [System.Collections.IDictionary])) { throw "$Where`: '$step' is a key, and the value before it is not an object." }
                $next.Add([pscustomobject]@{ Parent = $node; Key = $step; Up = $at.Parent; UpKey = $at.Key })
            }
            elseif ($step -is [int] -or $step -is [long]) {
                if (-not ($node -is [array]) -or [int]$step -ge $node.Count) { throw "$Where`: there is no element $step." }
                $next.Add([pscustomobject]@{ Parent = $node; Key = [int]$step; Up = $at.Parent; UpKey = $at.Key })
            }
            else {
                if (-not ($node -is [array])) { throw "$Where`: '$(ConvertTo-Json -InputObject $step -Compress)' selects from an array, and the value before it is not one." }
                for ($i = 0; $i -lt $node.Count; $i++) {
                    $element = $node[$i]
                    $match = ($step -eq '*') -or ($step -is [System.Collections.IDictionary] -and $element -is [System.Collections.IDictionary] -and -not @($step.get_Keys() | Where-Object { -not $element.Contains($_) -or [string]$element[$_] -ne [string]$step[$_] }).Count)
                    if ($match) { $next.Add([pscustomobject]@{ Parent = $node; Key = $i; Up = $at.Parent; UpKey = $at.Key }) }
                }
            }
        }
        if ($next.Count -eq 0) { throw "$Where`: nothing matches $(ConvertTo-Json -InputObject $step -Compress)." }
        $current = $next.ToArray()
    }
    , @($current)
}

function Set-ReferenceViolationEdit {
    <#
    .SYNOPSIS
        Applies a fixture's edits to a run folder (evidence/ and client/ beside it), in place.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)] [string] $RunFolder, [Parameter(Mandatory)] [System.Collections.IDictionary] $Fixture, [string] $Name = 'fixture')

    $utf8 = [System.Text.UTF8Encoding]::new($false)
    $n = 0
    foreach ($edit in @($Fixture['edits'])) {
        $n++
        $where = "$Name, edit $n ($($edit['file']))"
        $file = Join-Path $RunFolder ([string]$edit['file'])
        if (-not $PSCmdlet.ShouldProcess($file, 'Edit')) { continue }
        if ($edit.Contains('write')) {
            [System.IO.File]::WriteAllText($file, (ConvertTo-Json -InputObject $edit['write'] -Depth 50), $utf8)
            continue
        }
        if (-not (Test-Path -LiteralPath $file)) { throw "$where`: the file is not in the run folder." }
        $holder = @{ root = (Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable -Depth 50 -NoEnumerate) }
        $places = Select-ReferenceViolationNode -Holder $holder -Path @($(if ($edit.Contains('path')) { $edit['path'] })) -Where $where
        $absent = @($places | Where-Object { $_.Parent -is [System.Collections.IDictionary] -and -not $_.Parent.Contains($_.Key) })
        if ($absent.Count -gt 0 -and -not ($edit.Contains('set') -and $edit.Contains('add') -and $edit['add'] -eq $true)) { throw "$where`: '$($absent[0].Key)' is not there to $(if ($edit.Contains('set')) { 'set (say "add": true to add it)' } else { 'change' })." }
        if ($edit.Contains('set')) {
            foreach ($at in $places) { $at.Parent[$at.Key] = $edit['set'] }
        }
        elseif ($edit.Contains('append')) {
            foreach ($at in $places) {
                $list = $at.Parent[$at.Key]
                if ($null -ne $list -and -not ($list -is [array])) { throw "$where`: the value is not an array to append to." }
                $at.Parent[$at.Key] = @(@($list) + @(, $edit['append']))
            }
        }
        elseif ($edit.Contains('remove')) {
            $fromArrays = @($places | Where-Object { $_.Parent -is [array] })
            foreach ($at in @($places | Where-Object { $_.Parent -is [System.Collections.IDictionary] })) { $at.Parent.Remove($at.Key) }
            # Elements of one array are taken out together, and the array is replaced where it sits.
            foreach ($group in @($fromArrays | Group-Object { [System.Runtime.CompilerServices.RuntimeHelpers]::GetHashCode($_.Parent) })) {
                $first = $group.Group[0]
                $drop = @($group.Group | ForEach-Object { $_.Key })
                $first.Up[$first.UpKey] = @(for ($i = 0; $i -lt $first.Parent.Count; $i++) { if ($i -notin $drop) { , $first.Parent[$i] } })
            }
        }
        else { throw "$where`: the edit has no set, remove, append or write." }
        [System.IO.File]::WriteAllText($file, (ConvertTo-Json -InputObject $holder['root'] -Depth 50), $utf8)
    }
}
