# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function ConvertFrom-PostureJson {
    <#
    .SYNOPSIS
        JSON as ConvertFrom-Json -AsHashtable -NoEnumerate reads it, with every text left as text: a date stays the
        string it was, on every PowerShell the module supports.
    .DESCRIPTION
        ConvertFrom-Json turns a string that looks like a date into a DateTime, and only PowerShell 7.5 and later can
        be told not to (-DateKind String); the module supports 7.4. This reads with Newtonsoft.Json, the library
        ConvertFrom-Json itself uses, which ships with PowerShell 7.4 and later (Newtonsoft.Json.dll beside pwsh),
        with date parsing off. One way on every version, so 7.4 and 7.7 give the same answer.

        What comes back is what ConvertFrom-Json -AsHashtable -NoEnumerate gives: an object is an ordered hashtable
        whose keys keep their case (a and A are two keys), a list is an object[] (a list of one or of none stays a
        list), a whole number is an Int64 or a BigInteger, any other number a Double, null is $null. Empty text gives
        $null. Text that is no JSON, or JSON nested deeper than -Depth, throws.
    .EXAMPLE
        $doc = ConvertFrom-PostureJson -Json (Get-Content -Raw -LiteralPath $file) -Depth 30
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary], [object[]], [string], [long], [double], [bool])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Json,
        # As ConvertFrom-Json -Depth: how deep objects and lists may be nested.
        [ValidateRange(1, 1024)] [int] $Depth = 1024
    )

    $ErrorActionPreference = 'Stop'
    $settings = [Newtonsoft.Json.JsonSerializerSettings]::new()
    $settings.DateParseHandling = [Newtonsoft.Json.DateParseHandling]::None
    $settings.MaxDepth = $Depth
    $token = [Newtonsoft.Json.JsonConvert]::DeserializeObject($Json, [Newtonsoft.Json.Linq.JToken], $settings)
    if ($null -eq $token) { return $null }

    # By type, not by .Type: PowerShell reads a member of a JObject, which is a dictionary, as the key of that name.
    $convert = {
        param([Newtonsoft.Json.Linq.JToken] $Node)
        if ($Node -is [Newtonsoft.Json.Linq.JObject]) {
            $out = [System.Management.Automation.OrderedHashtable]::new()
            foreach ($p in $Node.Properties()) { $out[$p.Name] = & $convert $p.Value }
            return , $out
        }
        if ($Node -is [Newtonsoft.Json.Linq.JArray]) {
            $list = [System.Collections.Generic.List[object]]::new()
            foreach ($x in $Node) { $list.Add((& $convert $x)) }
            return , $list.ToArray()
        }
        return $Node.Value
    }
    $doc = & $convert $token
    return , $doc
}
