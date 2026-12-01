# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Resolve-PostureCaRef {
    <#
    .SYNOPSIS
        Turns one referenced id into { id, name, type, deleted, memberCount } using the snapshot's resolved-names and group-scope.
        A group whose members could not be read (group-scope marks it error, or its row carries no count) also
        carries membersUnread, and its count is null: not known, never zero.
    .DESCRIPTION
        Never throws on an unknown id: it is reported as type 'unknown' with the id as its name, so a document can
        always be rendered from a partial snapshot.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Snapshot,
        [Parameter(Mandatory)] [string] $Id,
        [string] $ExpectedType = 'unknown'
    )

    $ErrorActionPreference = 'Stop'

    $entry = $Snapshot.ResolvedNames[$Id]
    $ref = [ordered]@{ id = $Id; name = $Id; type = $ExpectedType; deleted = $false; memberCount = $null }
    if ($entry) {
        $ref.type = if ((Get-PostureValue $entry 'type')) { [string](Get-PostureValue $entry 'type') } else { $ExpectedType }
        $ref.deleted = [bool](Get-PostureValue $entry 'deleted')
        $ref.name = if ($ref.deleted) { "<deleted $($ref.type) $Id>" } elseif ((Get-PostureValue $entry 'displayName')) { [string](Get-PostureValue $entry 'displayName') } else { $Id }
        $upn = Get-PostureValue $entry 'userPrincipalName'
        if ($upn) { $ref.userPrincipalName = $upn }
    }
    else {
        $ref.name = "<unknown $Id>"
    }

    if ($Snapshot.GroupScope.ContainsKey($Id)) {
        $scope = $Snapshot.GroupScope[$Id]
        $ref.memberCount = Get-PostureValue $scope 'memberCount'
        # A group whose row does not carry its size is as unread as one whose read failed: its size is not known. A
        # deleted group has no size and no members.
        if ((Get-PostureValue $scope 'error') -eq $true -or ($null -eq $ref.memberCount -and (Get-PostureValue $scope 'deleted') -ne $true)) { $ref.membersUnread = $true }
    }
    return $ref
}
