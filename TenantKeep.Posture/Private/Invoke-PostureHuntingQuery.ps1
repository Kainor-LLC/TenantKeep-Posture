# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Invoke-PostureHuntingQuery {
    <#
    .SYNOPSIS
        One advanced hunting query (Graph security/runHuntingQuery, v1.0): a query in the body, rows in the answer,
        nothing written. Returns Graph's answer. A query the service refuses (400) is thrown as a sentence that says
        what the refusal means, with Microsoft's own words after it.
    .DESCRIPTION
        A live run of 0.4.1 had 400 Bad Request to the query for devices exposed to the internet, and the step then
        read only as one that could not be read. Advanced hunting says in the body of a 400 what it could not run
        (verify the wording on a tenant that lacks a table): a name it cannot resolve is a table or a column this
        tenant's advanced hunting does not have, which collecting again does not change; anything else is the query
        as the module wrote it. Any other failure is thrown as Graph gave it, for the step to classify.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] [string] $Query)

    $ErrorActionPreference = 'Stop'
    try {
        # -Single: the answer is one object, its rows in 'results' beside the 'schema', not a list in 'value'.
        return (Invoke-PostureGraphRequest -Uri 'security/runHuntingQuery' -Method 'POST' -Body @{ Query = $Query } -ApiVersion 'v1.0' -Single)   # posture:read-only-post
    }
    catch {
        if ((Get-PostureHttpStatus -ErrorRecord $_) -ne 400) { throw }
        throw (ConvertTo-PostureHuntingRefusal -Message ([string]$_.Exception.Message))
    }
}

function ConvertTo-PostureHuntingRefusal {
    <#
    .SYNOPSIS
        The sentence for a hunting query advanced hunting refused (400), from the error the Graph wrapper threw:
        "<status> [<request>] <Microsoft's message>".
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Message)

    # What Microsoft said is what follows the request in brackets (and the attempts, when there were several).
    $said = ''
    $m = [regex]::Match($Message, '\]\s*(?:after \d+ attempts\s*)?(?<said>.*)$', 'Singleline')
    if ($m.Success) { $said = $m.Groups['said'].Value.Trim() }
    $unresolved = [regex]::Match($said, "(?i)Failed to resolve (?:table or column|scalar|table|column)(?: or [a-z ]+)? expression named '(?<name>[^']+)'")
    if ($unresolved.Success) {
        return "Advanced hunting in this tenant has no table or column named '$($unresolved.Groups['name'].Value)', so this read does not exist here and collecting again gives the same answer. The table comes with a Defender plan or feature the tenant may not have (verify which). Microsoft's answer (400 Bad Request): $said"
    }
    if ($said) { return "Advanced hunting refused the query as written (400 Bad Request): $said. Collecting again sends the same query; send this message with Copy for Support so the query can be corrected." }
    return 'Advanced hunting refused the query as written (400 Bad Request). Microsoft gave no reason. Collecting again sends the same query; send this message with Copy for Support so the query can be corrected.'
}
