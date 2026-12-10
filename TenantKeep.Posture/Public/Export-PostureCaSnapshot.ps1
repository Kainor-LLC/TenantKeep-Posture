# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Export-PostureCaSnapshot {
    <#
    .SYNOPSIS
        Writes a read-only snapshot of the tenant's Conditional Access configuration to one folder per run.
    .DESCRIPTION
        Exports the seven files from spec section 5.1 into <OutRoot>/<yyyyMMdd-HHmm>-ca/:

          policies.json          full policy objects, untouched wire JSON
          named-locations.json   all named locations
          auth-strengths.json    built-in and custom authentication strengths
          auth-context.json      authentication context class references
          resolved-names.json    every ID any policy references, mapped to display name and type; deleted objects flagged
          group-scope.json       per included or excluded group: transitive member count and a SHA-256 of the sorted member ids
          metadata.json          tenant, timestamp, account, scopes, API versions used, module version, policy count

        Beside them it writes 01-subscribed-skus.json (with 01-subscribed-skus.csv), the tenant's subscription list
        as the Entra collector writes it (Graph v1.0 subscribedSkus). It is not part of the Conditional Access
        configuration and Compare-PostureCaSnapshot does not read it: it says which licences the tenant holds, so
        New-PostureCaDocument and New-PostureReport can judge the checks that need a licence on a snapshot with no
        profile. A snapshot taken without it (before this file was added, or when the read failed) leaves those
        checks not evaluated, with the reason and the fix.

        Requires an existing Microsoft Graph session (Connect-MgGraph) with Policy.Read.All and Directory.Read.All;
        Directory.Read.All reads the groups the policies name, their members and the subscription list. The cmdlet never connects on its own
        and never writes to the tenant. A failure on one endpoint is written to errors.txt in the run folder and the
        run continues.

        A file is written only when its read succeeded. A refused or failed read leaves its file out, so the folder
        says the read failed instead of saying the tenant has none. New-PostureCaDocument and
        Compare-PostureCaSnapshot refuse a folder with a file missing, and the Conditional Access checks are not
        evaluated on it. resolved-names.json and group-scope.json are built from the policies, so they are left out
        too when the policies were not read. They are also left out when the named locations, the authentication
        strengths or the authentication contexts were not read: the names would mark each one the policies use as
        deleted, and the group scope reads the names to tell a deleted group. In metadata.json the count for a read
        that failed is null. A subscription list that was not read is in errors.txt, leaves no
        01-subscribed-skus.json, and sets subscriptionsRead to false in metadata.json; the snapshot is complete
        without it.

        Group member UPNs are stored only with -IncludeMembers. Without it, group-scope.json holds counts and hashes.

        The policy export is pinned to Graph v1.0. Use -ApiVersion beta to capture properties that only the beta
        schema exposes, such as insider risk conditions (verify). Snapshots compared later should use the same version.
    .PARAMETER OutRoot
        Root folder for evidence. Default: ~/tenantkeep/evidence, the audit plan's convention. The run folder is created under it.
    .PARAMETER OutputFolder
        Write into this exact folder instead of creating <OutRoot>/<stamp>-ca. Used by Invoke-PostureCollection so one
        run folder holds every domain's evidence.
    .PARAMETER IncludeMembers
        Also store the transitive member list (id, type, display name, UPN) of every referenced group in group-scope.json.
    .PARAMETER HashLargeGroups
        Hash the member list of groups over 50,000 members as well. Without it such a group is counted in one
        request and not hashed (a page per 999 members otherwise, on every run), and the diff compares it by count.
    .PARAMETER ApiVersion
        Graph API version for the four Conditional Access endpoints. v1.0 (default) or beta. Recorded in metadata.json.
    .PARAMETER Force
        Write into the folder even when another process holds its run lock and looks alive. Without it the snapshot
        refuses before it reads anything while another collection is writing into the folder, naming the process,
        its machine and when it started. A lock whose process has ended is taken over with a warning.
    .PARAMETER PassThru
        Return a summary object instead of the folder path: Folder, PolicyCount, GroupCount, Files, Errors, Metadata,
        and what this export could not read. NotRead names the files it did not write, ReadInPart the ones it wrote
        with part of the answer missing (group-scope.json when a group's members could not be read), and Complete is
        true only when both are empty; both name only the Conditional Access files. SubscriptionsRead says whether
        01-subscribed-skus.json was written. Errors counts every line in the folder's errors.txt, which an earlier
        collection into the same folder may have written; NotRead and ReadInPart are this export's alone.
    .EXAMPLE
        Connect-MgGraph -Scopes Policy.Read.All, Directory.Read.All -NoWelcome
        Export-PostureCaSnapshot

        Writes ~/tenantkeep/evidence/20261013-0905-ca/ and returns that path.
    .EXAMPLE
        Export-PostureCaSnapshot -OutRoot ./snapshots -IncludeMembers -PassThru

        Stores member lists for scope diffing and returns a summary object.
    .OUTPUTS
        System.String. The run folder path. With -PassThru, a summary object.
    .LINK
        docs/posture-spec.md section 5.1
    #>
    [CmdletBinding()]
    [OutputType([string], [pscustomobject])]
    param(
        [Parameter()] [ValidateNotNullOrEmpty()] [string] $OutRoot = (Join-Path (Get-PostureHomeRoot) 'tenantkeep' 'evidence'),
        [string] $OutputFolder,
        [switch] $IncludeMembers,
        [switch] $HashLargeGroups,
        [ValidateSet('v1.0', 'beta')] [string] $ApiVersion = 'v1.0',
        [switch] $Force,
        [switch] $PassThru
    )

    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest

    $requiredScopes = @('Policy.Read.All', 'Directory.Read.All')
    $context = Assert-PostureGraphScope -RequiredScope $requiredScopes

    $startedUtc = [datetime]::UtcNow
    $folder = if ($OutputFolder) {
        $null = New-PosturePrivateFolder -Path $OutputFolder -Confirm:$false
        (Resolve-Path -LiteralPath $OutputFolder).Path
    }
    else { New-PostureEvidenceFolder -OutRoot $OutRoot -Suffix 'ca' }
    $script:GraphApiVersionsUsed.Clear()
    Write-Verbose "Writing CA snapshot to $folder"

    $runLock = $null
    # Every step, file and failure of the snapshot is recorded under its own name, never under the collector that
    # ran before it in the same session.
    $collectorBefore = $script:PostureCurrentCollector
    $script:PostureCurrentCollector = 'ConditionalAccess'
    try {
        # One collection per folder (Enter-PostureRunLock): shared with Invoke-PostureCollection when it is the caller.
        $runLock = Enter-PostureRunLock -Folder $folder -Command 'Export-PostureCaSnapshot' -Force:$Force
        $files = [System.Collections.Generic.List[string]]::new()
        # What this export could not read: the files it did not write, and the ones it wrote with part missing.
        $notRead = [System.Collections.Generic.List[string]]::new()
        $readInPart = [System.Collections.Generic.List[string]]::new()
        # A file an earlier export left under the same name (a run taken again into its folder, two runs in one minute
        # under OutRoot) would be taken for this run's read: a file this run does not write goes.
        $drop = { param([string] $Name) $stale = Join-Path $folder "$Name.json"; if (Test-Path -LiteralPath $stale) { Remove-Item -LiteralPath $stale -Force } }

        # 1. Raw exports, untouched. A file is written only when its read succeeded. A refused or failed read is in
        #    errors.txt and leaves no file, so no reader takes it for a tenant that has none: written as an empty list,
        #    a refused policies read would compare as every policy removed. The step answers @{ items } so that a read
        #    that found nothing (written, as []) is told apart from one that failed (no answer).
        $readRaw = {
            param([string] $Label, [string] $Uri, [string] $Name)
            $answer = Invoke-PostureStep -Label $Label -Folder $folder -Script { @{ items = @(Invoke-PostureGraphRequest -Uri $Uri -ApiVersion $ApiVersion) } }
            if ($null -eq $answer) { & $drop $Name; $notRead.Add("$Name.json"); return $null }
            $files.Add((Write-PostureEvidence -Folder $folder -Name $Name -InputObject $answer.items -AsArray))
            return $answer
        }
        $policiesRead = & $readRaw 'CA policies' 'identity/conditionalAccess/policies' 'policies'
        $locationsRead = & $readRaw 'Named locations' 'identity/conditionalAccess/namedLocations' 'named-locations'
        $strengthsRead = & $readRaw 'Authentication strengths' 'policies/authenticationStrengthPolicies' 'auth-strengths'
        $contextsRead = & $readRaw 'Authentication context' 'identity/conditionalAccess/authenticationContextClassReferences' 'auth-context'
        $policies = @(if ($policiesRead) { $policiesRead.items })
        $locations = @(if ($locationsRead) { $locationsRead.items })
        $strengths = @(if ($strengthsRead) { $strengthsRead.items })
        $contexts = @(if ($contextsRead) { $contextsRead.items })

        # 2 and 3 are built from the policies. With no policies read there is nothing to build them from, and written
        # empty they would say the policies name no one.
        $groupScope = @(); $resolved = $null
        if ($policiesRead) {
            # 2. Resolve every referenced ID to a name and type. Written only when it finished: an empty map would show
            #    every user, group and app the policies name as deleted. Not attempted when the locations, strengths
            #    or contexts were not read, for the same reason: every one the policies name would be marked deleted.
            $refs = Get-PostureCaReference -Policy $policies
            $resolveNeeds = [ordered]@{ 'Named locations' = 'the named locations were not read'; 'Authentication strengths' = 'the authentication strengths were not read'; 'Authentication context' = 'the authentication contexts were not read' }
            $resolved = Invoke-PostureStep -Label 'Resolve names' -Folder $folder -DependsOn $resolveNeeds -Script {
                Resolve-PostureCaName -Reference $refs -Location $locations -Strength $strengths -Context $contexts
            }
            if ($null -ne $resolved) { $files.Add((Write-PostureEvidence -Folder $folder -Name 'resolved-names' -InputObject $resolved)) }
        }
        # 3. Group scope: count and hash per referenced group, members only on request. A group whose members
        #    could not be read is kept, marked error, with no count. Built from the names, which say which groups
        #    are deleted: without them a deleted group's read would fail as if it were refused, so none is read.
        if ($null -ne $resolved) {
            $groupScope = foreach ($groupId in ($refs['groups'] | Sort-Object)) {
                $entry = Get-PostureValue $resolved $groupId
                if ($entry -and $entry['deleted']) {
                    [ordered]@{ groupId = $groupId; deleted = $true; memberCount = $null; memberHash = $null }
                    continue
                }
                $scope = Invoke-PostureStep -Label "Group members $groupId" -Folder $folder -Script {
                    Get-PostureGroupScope -GroupId $groupId -IncludeMembers:$IncludeMembers -HashLargeGroups:$HashLargeGroups
                }
                if ($scope) { $scope } else { [ordered]@{ groupId = $groupId; error = $true; memberCount = $null; memberHash = $null } }
            }
            if (@($groupScope | Where-Object { $_ -is [System.Collections.IDictionary] -and $_['error'] }).Count -gt 0) { $readInPart.Add('group-scope.json') }
            $files.Add((Write-PostureEvidence -Folder $folder -Name 'group-scope' -InputObject @($groupScope) -AsArray))
        }
        else {
            & $drop 'resolved-names'; & $drop 'group-scope'
            $notRead.Add('resolved-names.json'); $notRead.Add('group-scope.json')
        }

        # 4. The subscription list (01-subscribed-skus, as the Entra collector writes it), so that a snapshot on its
        #    own says which licences the tenant holds and the checks that need one can be judged. Not part of the
        #    Conditional Access configuration: a failed read is in errors.txt and SubscriptionsRead, and leaves the
        #    snapshot complete. Without a collection's journal, a file an earlier export left goes, so it is not
        #    taken for this read; under Invoke-PostureCollection the journal tells an earlier attempt's file
        #    (Get-PostureStaleEvidence), and one the Entra collector wrote in the same run stays.
        $skusPath = Invoke-PostureStep -Label 'Subscribed SKUs' -Folder $folder -Script { Save-PostureSubscribedSku -Folder $folder }
        if ($skusPath) { $files.Add($skusPath) }
        elseif (-not ($script:PostureJournalFolder -and (Get-PostureRunLayout -Folder $script:PostureJournalFolder).evidence -eq (Get-PostureRunLayout -Folder $folder).evidence)) {
            & $drop '01-subscribed-skus'
            $staleCsv = Join-Path $folder '01-subscribed-skus.csv'
            if (Test-Path -LiteralPath $staleCsv) { Remove-Item -LiteralPath $staleCsv -Force }
        }

        # 5. Metadata.
        $errorsPath = Join-Path (Get-PostureRunLayout -Folder $folder).errors 'errors.txt'
        $errorCount = if (Test-Path $errorsPath) { @(Get-Content -Path $errorsPath).Count } else { 0 }
        $metadata = [ordered]@{
            product         = 'TenantKeep.Posture'
            moduleVersion   = $script:ModuleVersion
            snapshotType    = 'conditional-access'
            snapshotSchema  = 1
            tenantId        = $context.TenantId
            account         = $context.Account
            authType        = $context.AuthType
            scopes          = @($context.Scopes | Sort-Object)
            timestampUtc    = $startedUtc.ToString('o')
            completedUtc    = [datetime]::UtcNow.ToString('o')
            graphApiVersions = @($script:GraphApiVersionsUsed | Sort-Object)
            modules         = (Get-PostureModuleVersionUsed)
            # A count is null when its read failed: 0 would say the tenant has none.
            policyCount     = $(if ($policiesRead) { $policies.Count } else { $null })
            namedLocationCount = $(if ($locationsRead) { $locations.Count } else { $null })
            authStrengthCount  = $(if ($strengthsRead) { $strengths.Count } else { $null })
            authContextCount   = $(if ($contextsRead) { $contexts.Count } else { $null })
            groupCount      = $(if ($null -ne $resolved) { @($groupScope).Count } else { $null })
            subscriptionsRead = [bool]$skusPath
            includeMembers  = [bool]$IncludeMembers
            hashLargeGroups = [bool]$HashLargeGroups
            errorCount      = $errorCount
            powerShell      = $PSVersionTable.PSVersion.ToString()
            platform        = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
        }
        $files.Add((Write-PostureEvidence -Folder $folder -Name 'metadata' -InputObject $metadata))

        if ($errorCount -gt 0) { Write-Warning "$(Format-PostureCount $errorCount 'step' 'steps') failed; see $errorsPath" }

        if ($PassThru) {
            return [pscustomobject]@{
                Folder      = $folder
                PolicyCount = $metadata.policyCount
                GroupCount  = $metadata.groupCount
                Errors      = $errorCount
                Files       = $files.ToArray()
                Metadata    = $metadata
                NotRead     = $notRead.ToArray()
                ReadInPart  = $readInPart.ToArray()
                Complete    = ($notRead.Count -eq 0 -and $readInPart.Count -eq 0)
                SubscriptionsRead = [bool]$skusPath
            }
        }
        return $folder
    }
    finally {
        Exit-PostureRunLock -Path $runLock
        $script:PostureCurrentCollector = $collectorBefore
        if (-not $OutputFolder) { try { Stop-Transcript | Out-Null } catch { Write-Verbose 'No transcript to stop.' } }
    }
}
