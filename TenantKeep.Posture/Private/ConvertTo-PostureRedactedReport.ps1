# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.

# What is found by its shape, each group a kind: a directory path in Azure, an address, a sign-in name, a security id,
# an id, an IP address (four parts of 0 to 255, or IPv6), a SharePoint host and an onmicrosoft.com name. An Azure path
# runs to a space, a quote, a comma, a semicolon or a bracket. A resource's name can hold a space where a resource
# group's cannot (verify), so it goes past a space only at the end of a name, the third part after /providers/ or
# every second part after that (/providers/Microsoft.Web/sites/Contoso Payroll/slots/x), and only where up to four
# words lead on to a slash and a further part of the path. Not past a space after a full stop, comma, semicolon or
# exclamation mark; none of those words holds an @, a colon (a web address), a full stop (a type such as
# Microsoft.Compute/disks) or a ~; and not across digits on both sides of the slash (3/5), nor across a line. A last
# name with a space and nothing after it keeps the words after its space (/metricAlerts/High CPU on Payroll VM keeps
# CPU on Payroll VM): nothing tells them from a sentence. A sign-in name
# in a Graph address can have its @ written %40. A SharePoint host of every cloud (-df, -mil.us, .us, .cn, .de), with its
# path to the end as the support text takes it (ConvertTo-PostureSupportText, $script:PostureSiteRest: up to ten words of
# a last file name, not from a quote on, before .json not across a sentence's end or an HTTP status, and no web
# address after it), and one straight after a quote to the closing quote, spaces and all, as the support text takes
# it too (an apostrophe followed by a letter, a further part of the path or a document's name is inside it; one
# followed by plain words, Directors' Secret Plans', ends it, since that cannot be told from 'a' and 'b'); an
# onmicrosoft name of every cloud, 21Vianet's partner.onmschina.cn too. Hide-PostureName replaces these and the
# tenant's names in one pass, the one that starts first and then the longest, so a name inside one (contoso in
# jsmith@contoso.com) is never taken out before it.
$script:PostureShapePattern = [regex]::new(@(
        '(?<keep>\{(?:name|user|site|id|ip|resource|folder|client)\})'
        '(?<site>(?<=(?<sq>[''"`]))(?:https?://)?(?<![A-Za-z0-9-])[A-Za-z0-9-]{1,63}\.sharepoint(?:-df|-mil)?\.(?:com|us|cn|de)(?:(?:[\\/][^\r\n]*?)?(?=(?:(?<!\\)\\)?\k<sq>(?![\p{L}\p{N}]| [^"\s<>\\/]+/| (?:(?![''"`])[^"\s<>\\/]+ ){0,9}(?![''"`])[^"\s<>\\/]+\.(?:docx?|docm|xlsx?|xlsm|pptx?|pptm|pdf|txt|csv|one|vsdx|msg|md|zip|aspx|png|jpe?g|mp4)(?![\p{L}\p{N}])| (?:(?![''"`])(?!(?i:returned|status|code|error|HTTP|gave|answered):? [45]\d\d(?![\p{L}\p{N}]))[^"\s<>\\/]+(?<![.,;!]) ){0,9}(?![''"`])[^"\s<>\\/]+\.json(?![\p{L}\p{N}])))|(?:[\\/][^\r\n]*?)?(?=(?:(?<!\\)\\)?\k<sq>))|(?:https?://)?(?<![A-Za-z0-9-])[A-Za-z0-9-]{1,63}\.sharepoint(?:-df|-mil)?\.(?:com|us|cn|de)(?:/[^"\s<>\\]*(?:(?<=/Shared) Documents(?![\p{L}\p{N}])[^"\s<>\\]*| [^"\s<>\\/]+(?<!:)/[^"\s<>\\]*| (?:(?![''"`])[^"\s<>\\/]+ ){0,9}(?![''"`])[^"\s<>\\/]+\.(?:docx?|docm|xlsx?|xlsm|pptx?|pptm|pdf|txt|csv|one|vsdx|msg|md|zip|aspx|png|jpe?g|mp4)(?![\p{L}\p{N}])| (?:(?![''"`])(?!(?i:returned|status|code|error|HTTP|gave|answered):? [45]\d\d(?![\p{L}\p{N}]))[^"\s<>\\/]+(?<![.,;!]) ){0,9}(?![''"`])[^"\s<>\\/]+\.json(?![\p{L}\p{N}]))*)?)'
        '(?<resource>/(?:subscriptions|providers/Microsoft\.Management/managementGroups)/[^\s,;"''<>()]+(?:(?<=/providers/[^/\s,;"''<>()]+(?: [^/\s,;"''<>()]+)*/[^/\s,;"''<>()]+(?: [^/\s,;"''<>()]+)*/[^/\s,;"''<>()]+(?: [^/\s,;"''<>()]+)*(?:/[^/\s,;"''<>()]+(?: [^/\s,;"''<>()]+)*/[^/\s,;"''<>()]+(?: [^/\s,;"''<>()]+)*)*)(?:(?<![.,;!]) [^\s,;"''<>()/:@.~]+){1,4}(?!(?<=\d)/\d)/[^\s,;"''<>()]+)*)'
        '(?<user>[\p{L}\p{N}._%+''#-]{1,128}(?:@|%40)[\p{L}\p{N}-]{1,63}(?:\.[\p{L}\p{N}-]{1,63}){0,8}\.\p{L}{2,24})'
        '(?<domain>(?<![A-Za-z0-9-])[A-Za-z0-9-]{1,63}(?:(?:\.mail)?\.onmicrosoft\.(?:com|us|de|cn)|\.partner\.onmschina\.cn))'
        '(?<sid>S-1-5-21-\d+(?:-\d+)+)'
        '(?<id>(?<![0-9a-fA-F])[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}(?![0-9a-fA-F]))'
        '(?<ip>(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.]))'
        '(?<ip>(?<![\w:])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,6}(?::[0-9a-f]{1,4}){1,6}|(?:[0-9a-f]{1,4}:){2,7}:)(?![\w:]))'
    ) -join '|', 'IgnoreCase, CultureInvariant, Compiled')
# The module's own text, read on first use (Get-PostureModuleText).
$script:PostureModuleText = $null

function Get-PostureModuleText {
    <#
    .SYNOPSIS
        The text the module's own code holds as constants (single-quoted, or double-quoted with nothing put in it), read
        once from its files: the names a row marked moduleLabel may keep in a copy made to share.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.HashSet[string]])]
    param()

    if ($null -eq $script:PostureModuleText) {
        $held = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $script:ModuleRoot 'Private'), (Join-Path $script:ModuleRoot 'Public') -File -Filter '*.ps1') {
            $tokens = $null
            $null = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$null)
            foreach ($t in $tokens) {
                if ($t -is [System.Management.Automation.Language.StringExpandableToken] -and @($t.NestedTokens).Count -gt 0) { continue }
                if ($t -is [System.Management.Automation.Language.StringToken]) { $null = $held.Add($t.Value) }
            }
        }
        $script:PostureModuleText = $held
    }
    return , $script:PostureModuleText
}

function ConvertTo-PostureRedactedReport {
    <#
    .SYNOPSIS
        A copy of the report model with the tenant's people and places replaced by stable placeholders, for a report
        that goes to an AI service or a third party: the tenant's name and id, and every person, group, device,
        application, policy, site, domain, subscription, label and other object the report names, and the part number
        of a licence it does not know (Get-PostureKnownSku).
        Returns the redacted model and the key (value, placeholder, kind) to keep private. The affected CSVs beside
        the report are not made from it.
    .DESCRIPTION
        Three ways. A name in a field of its own (an affected object, an administrator, a policy of the Conditional
        Access matrix, an accepted risk's owner) is replaced whole. What a check, a chart, the inventory or an error
        says is searched for every name in the run's evidence (Get-PostureRunName) and in those fields: whole words,
        the longest first, however short. Sign-in names, SharePoint addresses, IP addresses, ids and Azure paths are
        found by their shape. The text of the shipped catalog is left as it is: those parts of the model are not
        searched, and neither are the parts the module fills with its own words (a status, a label, a step's name),
        nor the name of an affected row the provider marks as written in its own words (moduleLabel).

        The folders of this machine the report names (the run's, the client's, the profile's and the earlier run's, and
        the folders above the run's and the client's) are written by what they are, <run folder>, <the client folder>
        and <a folder of this machine>, and a command that collects again names <run folder> for its folder: the folders
        above them can name the account. The home folder is written ~, and a script or a file anywhere else by its file
        name, as the support text writes it (Hide-PostureOtherFolder): /opt/<account>-data/x.json is x.json. A web
        address, a Graph or Azure path and a folder with no file at its end stay as they are.

        A name with no letter in it is a number too: Test-PostureNumberPlace says where it stays. Who accepted a risk and why is
        left out wherever it is said. Where a sentence holds a word that is also a name, the word is hidden: a group called Keys takes Keys out of
        what a check says, as it is spelled. What Microsoft names alike in every tenant (a built-in role, a default
        policy, Microsoft's own applications) stays, even when the tenant has an object of the same name.

        It cannot know a name that is in no evidence file under a name's property and in no field of its own: one typed
        into a file the customer imports or a custom baseline, or one a service wrote into an error message or a
        description; nor a person by a first name alone. The same value gets the same
        placeholder throughout, whatever its case.
    .PARAMETER Evidence
        The run's evidence folder, for the names it holds. Without it only the report's own fields are known.
    .PARAMETER CustomCheck
        The ids of checks that are the customer's own (-CustomChecks): their text is searched too.
    .PARAMETER ClientFolder
        The client folder: its name is the customer's.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Report,
        [string] $Evidence,
        [AllowEmptyCollection()] [string[]] $CustomCheck = @(),
        [string] $ClientFolder
    )

    $ErrorActionPreference = 'Stop'

    # The parts whose text is the module's own, left as they are.
    $own = [System.Collections.Generic.HashSet[string]]::new([string[]]@('catalogText', 'labels', 'score', 'headline', 'counts', 'topRisks', 'build', 'collectors', 'template', 'layers', 'journeys', 'plan', 'attack', 'chains', 'alreadyGood', 'doToday', 'crosswalk', 'licensing', 'licenseAdvice', 'story', 'briefFacts', 'generatedUtc', 'collectedUtc'))
    # Inside the other parts, the properties that are: names of checks, steps and files, states, links, the catalog's text.
    $ownKey = [System.Collections.Generic.HashSet[string]]::new([string[]]@('id', 'code', 'title', 'status', 'severity', 'severityDefault', 'domain', 'effort', 'category', 'cause', 'causeLabel', 'kind', 'state', 'stateLabel', 'key', 'collector', 'steps', 'evidence', 'evidenceFiles', 'license', 'frameworks', 'attack', 'learn', 'deepLink', 'narrative', 'remediation', 'why', 'userImpact', 'source', 'columns', 'check', 'checked', 'checkedUtc', 'collectedUtc', 'importedUtc', 'timeUtc', 'expires', 'type', 'strongestMethod', 'lastSignIn', 'catalogVersion', 'moduleVersion', 'graphApiVersions', 'scopes', 'licenses', 'platforms', 'tone', 'byCause', 'serviceHealth', 'secureScoreActions', 'secureScoreCategories', 'colors', 'font', 'domains', 'label', 'who', 'catalogBefore', 'catalogAfter', 'catalogNotes', 'tierNote', 'logicChanged'))
    # In a chart, an affected object or what a check observed, only these are.
    $ownChartKey = 'tone', 'secureScoreActions', 'secureScoreCategories'
    # In a chart, these too: what a row or a cell is drawn by, the dates, and the sentences and groups of the module's own.
    $ownChartWord = 'state', 'kind', 'check', 'asOf', 'date', 'month', 'notDrawn', 'references'
    # A field that holds one name and nothing else, with its kind.
    $nameKey = @{ upn = 'user'; account = 'user'; owner = 'person'; approver = 'person'; object = 'object'; breakGlass = 'user'; partnerDomains = 'domain' }

    $map = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $count = @{}
    $index = @{ byWord = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[object]]]::new(); symbol = [System.Collections.Generic.List[object]]::new() }
    $names = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $keep = [System.Collections.Generic.HashSet[string]]::new($script:PostureMicrosoftName, [System.StringComparer]::OrdinalIgnoreCase)
    $keep.UnionWith($script:PostureMicrosoftValue)
    $keep.UnionWith((Get-PostureKnownValue))
    $spare = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $word = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $memo = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    # The affected objects' names, and those of them that are written as text in the copy.
    $field = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $fieldText = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $collecting = $true

    # The tenant: its id, its names, and the customer the licence and the client folder name.
    if ($Report['tenantId']) { $map[[string]$Report['tenantId']] = @{ placeholder = '00000000-0000-0000-0000-000000000000'; kind = 'tenant' } }
    $clientLeaf = $(if ($ClientFolder) { Split-Path -Leaf $ClientFolder } elseif ([string](Get-PostureValue $Report 'appendix.profile') -match '[\\/]clients[\\/]([^\\/]+)[\\/]') { $Matches[1] })
    $tenantNames = @($Report['tenantName'], $Report['clientName'], (Get-PostureValue $Report 'brand.client.name'), (Get-PostureValue $Report 'licence.customer') | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -and $_ -ne [string]$Report['tenantId'] } | Sort-Object -Unique)
    foreach ($n in $tenantNames) { $map[$n] = @{ placeholder = 'Tenant'; kind = 'tenant' }; $names[$n] = 'tenant' }

    $clientPart = $(if ($clientLeaf) { [regex]::new("(?<=[\\/])$([regex]::Escape($clientLeaf))(?=[\\/'`"]|$)", 'IgnoreCase') })

    # The folders of this machine the report names: the run's, the client's, the profile's and the earlier run's, and
    # the folders above the run's and the client's. A path names those too, which can name the account (a run outside
    # the home folder keeps its whole path), so in the copy each is written by what it is (Hide-PostureLocalFolder). A
    # command that collects again names <run folder> for any folder, as the support text does; the reader fills in
    # their own.
    $sessionPath = $ExecutionContext.SessionState.Path
    $rooted = { param([string] $Path) if ($Path -and [System.IO.Path]::IsPathRooted($Path)) { $sessionPath.GetUnresolvedProviderPathFromPSPath($Path).TrimEnd('\', '/') } }
    $evidenceAt = $(if ($Evidence) { $Evidence } else { & $rooted ([string](Get-PostureValue $Report 'appendix.evidence')) })
    $profileAt = & $rooted ([string](Get-PostureValue $Report 'appendix.profile'))
    $runAt = $(if ($evidenceAt) { (Get-PostureRunLayout -Folder $evidenceAt).root })
    $clientAt = $(if ($ClientFolder) { $sessionPath.GetUnresolvedProviderPathFromPSPath($ClientFolder).TrimEnd('\', '/') })
    $local = [ordered]@{}
    foreach ($pair in @(
            @{ at = $runAt; as = '<run folder>' }
            @{ at = $clientAt; as = '<the client folder>' }
            @{ at = $(if ($profileAt) { Split-Path -Parent $profileAt }); as = '<the profile''s folder>' }
            @{ at = (& $rooted ([string](Get-PostureValue $Report 'trend.previousEvidence'))); as = '<the earlier run''s folder>' })) {
        $at = [string]$pair.at
        if ($at -and $at -notmatch '^[A-Za-z]:$' -and -not $local.Contains($at)) { $local[$at] = $pair.as }
    }
    $localAbove = @($runAt, $clientAt | Where-Object { $_ })
    $hidePath = {
        param([string] $Value)
        if (-not $Value -or ($Value.IndexOfAny([char[]]'/\') -lt 0 -and -not $Value.Contains('Resume-PostureRun'))) { return $Value }
        Hide-PostureLocalFolder -Text (ConvertTo-PostureUnresolvedCommand -Text $Value -As '<run folder>') -Folder $local -Above $localAbove
    }
    # Then the home folder as ~ (which leaves a text already written so as it is), and a script or a file anywhere else
    # by its file name, as the support text writes them (Hide-PostureOtherFolder): a folder outside those can name the
    # account too (/opt/<account>-data/x.json).
    $hideOther = {
        param([string] $Value)
        if (-not $Value -or $Value.IndexOfAny([char[]]'/\') -lt 0) { return $Value }
        Hide-PostureOtherFolder -Text (ConvertTo-PostureTildePath -Text $Value)
    }
    # A key for a dictionary that holds one already: two keys that differ only in what is hidden (/opt/a/x.json and
    # /opt/b/x.json are both x.json) are both kept, the second written with (2) after it, and so on.
    $freeKey = {
        param($Table, $Key)
        if (-not $Table.Contains($Key)) { return $Key }
        $n = 2
        while ($Table.Contains("$Key ($n)")) { $n++ }
        "$Key ($n)"
    }

    $placeholder = {
        param([string] $Value, [string] $Kind)
        if ($Kind -eq 'keep') { return $Value }
        $known = $null
        if ($map.TryGetValue($Value, [ref]$known)) { return $known.placeholder }
        # Never one that is the name of something in the tenant itself.
        do {
            $count[$Kind] = 1 + $(if ($count.ContainsKey($Kind)) { $count[$Kind] } else { 0 })
            $made = '{0}-{1:000}' -f $Kind, $count[$Kind]
        } while ($names.ContainsKey($made) -or $field.Contains($made))
        $map[$Value] = @{ placeholder = $made; kind = $Kind }
        return $map[$Value].placeholder
    }
    # The keys in the order they were put in, or sorted where the table keeps none: a placeholder's number follows the walk.
    $keysOf = { param($Table) if ($Table.GetType() -eq [hashtable]) { @($Table.get_Keys() | Sort-Object { [string]$_ } -Culture '') } else { @($Table.get_Keys()) } }
    # Free text. The first walk gathers its words, the second replaces.
    $text = {
        param([string] $Value)
        if ($Value.Length -eq 0) { return $Value }
        $done = $null
        if ($memo.TryGetValue($Value, [ref]$done)) { return $done }
        if ($collecting) { Add-PostureWord -Text $Value -Word $word; $memo[$Value] = $Value; return $Value }
        # The run's and the client's folders first, then the home folder as the page would write it and any other
        # folder of a path: a name or an id inside a path must not break it up.
        $said = & $hidePath $Value
        $said = ConvertTo-PostureComposed $(if ($said.IndexOfAny([char[]]'/\') -ge 0) { ConvertTo-PostureTildePath -Text $said } else { $said })
        $said = & $hideOther $said
        # Why a risk was accepted is the customer's own sentence, wherever it is said.
        foreach ($reason in $justified) { if ($said.Contains($reason, [System.StringComparison]::OrdinalIgnoreCase)) { $said = $said.Replace($reason, 'the reason is left out of this copy', [System.StringComparison]::OrdinalIgnoreCase) } }
        # The client folder, as a part of a path: its name is the customer's, whatever word it is.
        if ($clientPart -and $said.IndexOfAny([char[]]'/\') -ge 0) { $said = $clientPart.Replace($said, 'Tenant') }
        # A text that is one name.
        $kind = $null
        if ($names.TryGetValue($said, [ref]$kind) -and -not $script:PostureDateTime.IsMatch($said)) { $done = & $placeholder $said $kind }
        else { $done = Hide-PostureName -Text $said -Index $index -Replace $placeholder -Pattern $script:PostureShapePattern -Spare $spare }
        $memo[$Value] = $done
        return $done
    }
    # A field that is one name.
    $asName = {
        param([string] $Value, [string] $Kind)
        $n = (ConvertTo-PostureComposed $Value).Trim()
        if ($n.Length -eq 0 -or $keep.Contains($n)) { return $Value }
        if ($collecting -and $Kind -eq 'object') { $null = $field.Add($n); Add-PostureWord -Text $n -Word $word; return $Value }
        if ($collecting) { if ($Kind -ne 'domain' -or $n.TrimStart('@')) { $k = $n.TrimStart('@'); if (-not $names.ContainsKey($k)) { $names[$k] = $Kind } }; Add-PostureWord -Text $n -Word $word; return $Value }
        $known = $null
        if ($Kind -eq 'object' -and $fieldText.TryGetValue($n, [ref]$known)) { return $known }
        if (-not $names.TryGetValue($n, [ref]$known)) { $known = $Kind }
        $shape = $script:PostureShapePattern.Match($n)
        if ($shape.Success -and $shape.Length -eq $n.Length) { foreach ($g in $shape.Groups) { if ($g.Success -and $g.Name -notmatch '^\d') { $known = $g.Name; break } } }
        return (& $placeholder $n $known)
    }
    $walk = {
        param($Node, [string] $Key, [string] $Section, [bool] $Leave)
        if ($null -eq $Node -or $Node -is [ValueType]) { return $Node }
        if ($Node -is [string]) {
            if ($Leave) { return $(if ($custom.Contains($Node)) { & $text $Node } else { $Node }) }
            # A text of digits only is a number, unless it stands where a name does.
            if ($Node -match '^\d+$' -and $Section -notin 'charts', 'affected', 'ca' -and $Node -notin $tenantNames) { return $Node }
            return (& $text $Node)
        }
        if ($Node -is [System.Collections.IDictionary]) {
            $out = [ordered]@{}
            $accepted = [string]$Node['status'] -eq 'acceptedRisk'
            foreach ($k in (& $keysOf $Node)) {
                $x = $Node[$k]; $name = [string]$k
                if ($Leave) { $out[$k] = & $walk $x $name $Section $true; continue }
                # A grid's counts are keyed by the labels of its rows, and what a check observed by the objects themselves;
                # the cells of one row are keyed by the module's own columns.
                $to = $(if ($Key -eq 'cells' -and $Section -eq 'charts' -and $x -isnot [System.Collections.IDictionary] -or ($Section -eq 'observed' -and $Key -ne 'observed')) { & $text $name } else { $k })
                $to = & $freeKey $out $to
                $inside = $(if ($name -in 'observed', 'thresholds', 'affected', 'charts', 'inventory') { $name } else { $Section })
                # An affected row the provider named in the module's own words (moduleLabel: "Windows baseline", "antivirus"):
                # the same text in every tenant, so it stays, even where the tenant has an object of that name.
                # tests/ShareCopyPolicyName.Tests.ps1 holds every row that says so to a name the module wrote itself. A
                # mark on a row that came from elsewhere (an evidence row passed on whole, from a file someone edited)
                # keeps nothing: the name must be text the module's code holds.
                if ($name -eq 'name' -and $Section -eq 'affected' -and $x -is [string] -and $Node['moduleLabel'] -is [bool] -and $Node['moduleLabel'] -and (Get-PostureModuleText).Contains($x)) { $out[$to] = $x; continue }
                if ($x -is [string] -or $x -is [System.Collections.IList]) {
                    $kind = $(
                        if ($name -eq 'name' -and $Section -in 'affected', 'admins') { if ($Section -eq 'admins') { $(switch ([string]$Node['type']) { 'group' { 'group' } 'servicePrincipal' { 'app' } default { 'user' } }) } else { 'object' } }
                        elseif ($name -eq 'name' -and $Section -eq 'ca') { 'policy' }
                        elseif ($name -eq 'policies' -and $Section -eq 'affected') { 'policy' }
                        elseif ($name -eq 'name' -and $Section -eq 'charts' -and $Key -eq 'sites') { 'site' }
                        elseif ($Section -eq 'inventory' -and $Key -eq 'rows' -and $name -in 'Name', 'Domain', 'GPO', 'Partner') { if ($name -eq 'Domain') { 'domain' } elseif ($name -eq 'Partner') { 'partner' } else { 'policy' } }
                        elseif ($nameKey.ContainsKey($name) -and $Section -in 'exceptions', 'results', 'domains', 'recommendations', 'runAs', 'runHealth', 'appendix', 'admins', 'trend') { $nameKey[$name] })
                    if ($kind -and ($x -is [string] -or @($x | Where-Object { $_ -isnot [string] }).Count -eq 0)) {
                        if ($x -is [string]) { $out[$to] = & $asName $x $kind }
                        else { $out[$to] = @(foreach ($one in $x) { & $asName $one $kind }) }
                        continue
                    }
                }
                # Why a risk was accepted is the customer's own sentence, which can name anyone.
                if ($name -eq 'reason' -and $accepted -and $x -is [string] -and $x -like 'Accepted risk*') { $out[$to] = 'Accepted risk. Who accepted it, and why, is left out of the copy made to share.'; continue }
                if ($name -eq 'justification' -and $x -is [string] -and $x) { $out[$to] = 'Left out of the copy made to share.'; continue }
                # A baseline of the module's own; one of the customer's is a name.
                if ($name -eq 'baseline' -and $x -is [string] -and $x -in 'standard', 'copilot-readiness', 'nist-csf-2', 'nist-800-171', 'cmmc-2', 'cisa-scuba', 'iso-27001-2022', 'hipaa') { $out[$to] = $x; continue }
                $stays = $(if ($Section -in 'charts', 'observed', 'thresholds', 'affected') { $name -in $ownChartKey -or ($Section -eq 'charts' -and $name -in $ownChartWord) } else { $ownKey.Contains($name) -and -not ($name -eq 'id' -and $Section -eq 'ca') -and -not ($name -eq 'evidence' -and $x -is [string]) })
                $out[$to] = & $walk $x $name $inside $stays
            }
            return $out
        }
        if ($Node -is [System.Collections.IList]) {
            $list = [System.Collections.Generic.List[object]]::new()
            foreach ($x in $Node) { $list.Add((& $walk $x $Key $Section $Leave)) }
            return , $list.ToArray()
        }
        if ($Node -is [System.Management.Automation.PSCustomObject]) {
            $asTable = [ordered]@{}; foreach ($p in $Node.PSObject.Properties) { $asTable[$p.Name] = $p.Value }
            return (& $walk $asTable $Key $Section $Leave)
        }
        return (& $text ([string]$Node))
    }

    # Why each risk was accepted, the longest first.
    $justified = @(@(@($Report['exceptions']) + @(Get-PostureValue $Report 'appendix.exceptions') + @(@($Report['results']) | Where-Object { $_ } | ForEach-Object { Get-PostureValue $_ 'exception' })) | Where-Object { $_ } | ForEach-Object { (ConvertTo-PostureComposed ([string](Get-PostureValue $_ 'justification'))).Trim() } | Where-Object { $_ } | Select-Object -Unique | Sort-Object { - $_.Length })

    # The customer's own checks: their titles and texts are not the catalog's.
    $custom = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $strings = { param($Node) if ($Node -is [string]) { if ($Node) { $null = $custom.Add($Node) } } elseif ($Node -is [System.Collections.IDictionary]) { foreach ($x in $Node.get_Values()) { & $strings $x } } elseif ($Node -is [System.Collections.IList]) { foreach ($x in $Node) { & $strings $x } } }
    foreach ($id in $CustomCheck) {
        if ($Report['catalogText'] -and $Report['catalogText'].Contains($id)) { & $strings $Report['catalogText'][$id]['narrative']; & $strings $Report['catalogText'][$id]['remediation']; & $strings $Report['catalogText'][$id]['steps']; & $strings (Get-PostureValue $Report['catalogText'][$id] 'userImpact.text') }
        foreach ($r in @($Report['results'])) { if ([string]$r['id'] -eq $id) { & $strings ([string]$r['title']) } }
    }
    # The catalog's words: a name that is one of them is taken from a sentence only as it is spelled. Its ids stay.
    $ordinary = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $corpus = ((@($(if ($Report['catalogText']) { $Report['catalogText'].get_Values() } )) | ForEach-Object { "$(Get-PostureValue $_ 'narrative') $(Get-PostureValue $_ 'remediation') $(@(Get-PostureValue $_ 'steps') -join ' ')" }) + @(@($Report['results']) | ForEach-Object { [string](Get-PostureValue $_ 'title') })) -join "`n"
    Add-PostureWord -Text $corpus -Word $ordinary
    foreach ($m in $script:PostureShapePattern.Matches($corpus)) { $null = $spare.Add($m.Value) }
    foreach ($id in '00000000-0000-0000-0000-000000000000', '00000003-0000-0000-c000-000000000000', '00000003-0000-0ff1-ce00-000000000000', '00000002-0000-0ff1-ce00-000000000000', '00000002-0000-0000-c000-000000000000', '797f4846-ba00-4fd7-ba43-dac1f8f63013') { $null = $spare.Add($id) }

    if ($clientLeaf -and -not $ordinary.Contains($clientLeaf) -and -not $map.ContainsKey($clientLeaf)) { $map[$clientLeaf] = @{ placeholder = 'Tenant'; kind = 'tenant' }; $names[$clientLeaf] = 'tenant'; $tenantNames += $clientLeaf }

    # What is walked: everything but the document the findings were made into, which is made again from the copy.
    $sections = @($Report.get_Keys() | Where-Object { [string]$_ -notin 'findings', 'tenantLogo', 'title' })
    $pass = {
        $made = [ordered]@{}
        foreach ($k in (& $keysOf $Report)) {
            $name = [string]$k
            # The organisation's logo names it as surely as its name does: a copy made to share goes without.
            if ($name -eq 'tenantLogo') { $made[$k] = $null; continue }
            if ($k -notin $sections) { $made[$k] = $Report[$k]; continue }
            $stays = $own.Contains($name)
            if ($stays -and $custom.Count -eq 0) { $made[$k] = $Report[$k]; continue }
            $made[$k] = & $walk $Report[$k] $name $name $stays
        }
        $made
    }
    # The names the charts hold in fields of their own, whether or not the evidence is here to say so: the subscriptions,
    # the sensitivity labels, the report-only policies, the roles the tenant made, and the federated domains and Apple
    # tokens that lapse. A role Microsoft built in, a licence and a Message Center title are Microsoft's words.
    $charts = $(if ($Report.Contains('charts') -and $Report['charts'] -is [System.Collections.IDictionary]) { $Report['charts'] } else { @{} })
    $chartField = @(
        @{ chart = 'reportOnly'; list = 'rows'; field = 'name'; kind = { 'policy' } }
        @{ chart = 'privilegedAccess'; list = 'rows'; field = 'role'; kind = { param($row) if (-not $row['builtIn']) { 'role' } } }
        @{ chart = 'defenderPlans'; list = 'worst'; field = 'name'; kind = { 'subscription' } }
        foreach ($list in 'items', 'undated') { @{ chart = 'lapses'; list = $list; field = 'label'; kind = { param($row) if ($row['own']) { if ($row['kind'] -eq 'Federation certificate') { 'domain' } else { 'token' } } } } }
    )
    # Each of those fields that holds a name: where it is, the name and its kind.
    $chartHeld = @(foreach ($f in $chartField) {
            if (-not ($charts[$f.chart] -is [System.Collections.IDictionary] -and $charts[$f.chart].Contains($f.list))) { continue }
            $at = -1
            foreach ($row in @($charts[$f.chart][$f.list])) {
                $at++
                if ($row -isnot [System.Collections.IDictionary]) { continue }
                $n = [string]$row[$f.field]; $kind = [string](& $f.kind $row)
                if ($n -and $kind) { @{ chart = $f.chart; list = $f.list; at = $at; field = $f.field; name = $n; kind = $kind } }
            }
        })
    $chartNames = @{
        subscription = @(if ($charts['azureSecureScore'] -is [System.Collections.IDictionary]) { @($charts['azureSecureScore']['item']) | Where-Object { $_ } | ForEach-Object { [string]$_['label'] } })
        label        = @(if ($charts['sensitivityExposure'] -is [System.Collections.IDictionary]) { @($charts['sensitivityExposure']['rows']) | ForEach-Object { [string]$_ } | Where-Object { $_ -ne 'No label' } })
    }
    foreach ($x in $chartHeld) { $k = $x.name.Trim(); if ($k -and -not $names.ContainsKey($k)) { $names[$k] = $x.kind } }
    foreach ($kind in 'subscription', 'label') { foreach ($n in $chartNames[$kind]) { if ($n -and -not $names.ContainsKey($n)) { $names[$n] = $kind } } }
    # The part numbers the report holds: those it does not know are names, whether or not the evidence is here to say so.
    $partNumbers = @(@(
            if ($Report.Contains('licensing')) { foreach ($x in @($Report['licensing']) | Where-Object { $_ }) { [string](Get-PostureValue $x 'sku') } }
            if ($Report.Contains('licenseAdvice')) { foreach ($x in @(Get-PostureValue $Report 'licenseAdvice.page.ownedSkus')) { [string]$x } }
            if ($charts['lapses'] -is [System.Collections.IDictionary]) { foreach ($list in 'items', 'undated') { foreach ($x in @($charts['lapses'][$list]) | Where-Object { $_ -is [System.Collections.IDictionary] -and [string]$_['kind'] -eq 'Subscription' }) { [string]$x['label'] } } }
        ) | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
    $skuNames = @($partNumbers | Where-Object { (Get-PosturePartNumberKind -PartNumber $_) -eq 'licence' })
    foreach ($n in $skuNames) { if (-not $names.ContainsKey($n)) { $names[$n] = 'licence' } }
    $null = & $pass
    if ($Evidence) {
        # The tenant's own domains name it by their first part too, in a folder or a sentence.
        $org = Read-PostureEvidenceFile -Folder $Evidence -Name '01-organization'
        foreach ($d in @(@($org) | Where-Object { $_ } | ForEach-Object { @(Get-PostureValue $_ 'verifiedDomains') } | Where-Object { $_ } | ForEach-Object { ([string](Get-PostureValue $_ 'name')).Split('.')[0] })) {
            if ($d.Length -ge 3 -and -not $ordinary.Contains($d) -and -not $map.ContainsKey($d)) { $map[$d] = @{ placeholder = 'Tenant'; kind = 'tenant' }; $names[$d] = 'tenant' }
        }
        $run = Get-PostureRunName -Evidence $Evidence -Word $word -Ordinary $ordinary
        foreach ($n in $run.keep) { $null = $keep.Add($n) }
        foreach ($e in $run.names.GetEnumerator()) { if (-not $names.ContainsKey($e.Key) -or ($names[$e.Key] -ne 'tenant' -and $e.Value -notin 'keep', 'licence')) { $names[$e.Key] = $e.Value } }
    }
    foreach ($n in $partNumbers) { if (-not $names.ContainsKey($n)) { $names[$n] = Get-PosturePartNumberKind -PartNumber $n } }
    foreach ($n in @($names.get_Keys())) { if ($keep.Contains($n) -and $names[$n] -ne 'tenant') { $null = $names.Remove($n) } }
    $inText = { New-PostureNameIndex -Name $names -Ordinary $ordinary }
    # An affected object's name is replaced whole, with two exceptions, which keep what the catalog itself says: a row
    # the provider writes as a name and words of the module's ("Avery Holloway: Global Administrator"), where every
    # word beside the names is the catalog's or Microsoft's; and one that no evidence file has for a name and the
    # catalog says word for word, in more than one word ("Block Win32 API calls from Office macros").
    $index = & $inText
    $common = [System.Collections.Generic.HashSet[string]]::new($ordinary, [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($n in $keep) { Add-PostureWord -Text $n -Word $common }
    $mark = { [string][char]0x1 }
    foreach ($n in $field) {
        if ($names.ContainsKey($n)) { continue }
        $rest = Hide-PostureName -Text $n -Index $index -Replace $mark -Pattern $script:PostureShapePattern -Spare $spare
        $others = @($script:PostureWord.Matches($rest) | ForEach-Object { $_.Value } | Where-Object { -not $common.Contains($_) })
        if ($rest -cne $n -and $others.Count -eq 0) { $fieldText[$n] = $null }
        elseif ($rest -ceq $n -and $n -match '\s' -and [regex]::IsMatch($corpus, "(?<![\p{L}\p{N}])$([regex]::Escape($n))(?![\p{L}\p{N}])", 'IgnoreCase')) { $fieldText[$n] = $n }
        else { $names[$n] = 'object' }
    }
    $index = & $inText
    $memo.Clear(); $collecting = $false
    foreach ($n in @($fieldText.get_Keys())) { if ($null -eq $fieldText[$n] -or $fieldText[$n] -eq '') { $fieldText[$n] = Hide-PostureName -Text $n -Index $index -Replace $placeholder -Pattern $script:PostureShapePattern -Spare $spare } }
    $copy = & $pass
    # The Licensing view's rows, which are otherwise the module's own words.
    if ($copy.Contains('licensing') -and $copy['licensing']) {
        $copy['licensing'] = @(foreach ($row in @($Report['licensing']) | Where-Object { $_ }) {
                $hidden = [ordered]@{}; foreach ($k in $row.get_Keys()) { $hidden[$k] = $(if ($k -eq 'sku' -and ([string]$row[$k]).Trim() -in $skuNames) { & $placeholder ([string]$row[$k]).Trim() 'licence' } else { $row[$k] }) }
                $hidden
            })
    }
    # And the list of part numbers the page's licence advisor is given, which compares them with the bundles.
    if ($skuNames.Count -and $copy['licenseAdvice'] -is [System.Collections.IDictionary] -and $copy['licenseAdvice']['page'] -is [System.Collections.IDictionary]) {
        $hidden = { param($Table, [string] $Key, $Value) $made = [ordered]@{}; foreach ($k in (& $keysOf $Table)) { $made[$k] = $(if ($k -eq $Key) { , $Value } else { , $Table[$k] }) }; $made }
        $held = @(foreach ($n in @($Report['licenseAdvice']['page']['ownedSkus'])) { if (([string]$n).Trim() -in $skuNames) { & $placeholder ([string]$n).Trim() 'licence' } else { $n } })
        $copy['licenseAdvice'] = & $hidden $copy['licenseAdvice'] 'page' (& $hidden $copy['licenseAdvice']['page'] 'ownedSkus' $held)
    }
    # There each is replaced whole, by its own kind: a label and a subscription can both be called Keys, and a chart's
    # cell is found by the label of its row, whatever characters that holds. A name the text pass gave another kind gets a
    # placeholder of this one too.
    $chartKey = [System.Collections.Generic.List[object]]::new(); $chartPlace = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    $place = {
        param([string] $Value, [string] $Kind)
        if (-not $Value) { return $Value }
        if ($map.ContainsKey($Value) -and $map[$Value].kind -in $Kind, 'tenant') { return $map[$Value].placeholder }
        $at = "$Kind`0$Value"
        if (-not $chartPlace.ContainsKey($at)) {
            do { $count[$Kind] = 1 + $(if ($count.ContainsKey($Kind)) { $count[$Kind] } else { 0 }); $made = '{0}-{1:000}' -f $Kind, $count[$Kind] } while ($names.ContainsKey($made) -or $field.Contains($made))
            $chartPlace[$at] = $made
            $chartKey.Add([pscustomobject]@{ Placeholder = $made; Kind = $Kind; Value = $Value })
        }
        $chartPlace[$at]
    }
    if ($charts['azureSecureScore'] -is [System.Collections.IDictionary]) {
        $copy['charts']['azureSecureScore']['item'] = @(foreach ($i in @($charts['azureSecureScore']['item']) | Where-Object { $_ }) {
                $hidden = [ordered]@{}; foreach ($k in $i.get_Keys()) { $hidden[$k] = $(if ($k -eq 'label') { & $place ([string]$i[$k]) 'subscription' } else { $i[$k] }) }
                $hidden
            })
    }
    if ($charts['sensitivityExposure'] -is [System.Collections.IDictionary]) {
        $grid = $charts['sensitivityExposure']; $cells = [ordered]@{}
        $copy['charts']['sensitivityExposure']['rows'] = @(foreach ($r in @($grid['rows'])) {
                $hidden = $(if ([string]$r -eq 'No label') { [string]$r } else { & $place ([string]$r) 'label' })
                foreach ($column in @($grid['columns'])) { if ($grid['cells'].Contains("$r|$column")) { $cells["$hidden|$column"] = $grid['cells']["$r|$column"] } }
                $hidden
            })
        $copy['charts']['sensitivityExposure']['columns'] = $grid['columns']
        $copy['charts']['sensitivityExposure']['cells'] = $cells
    }
    foreach ($x in $chartHeld) { $copy['charts'][$x.chart][$x.list][$x.at][$x.field] = & $place $x.name $x.kind }
    # The title and the brand: the names the customer is known by.
    $copy['title'] = [string]$Report['title']
    foreach ($n in @($tenantNames | Sort-Object { - $_.Length })) { $copy['title'] = [regex]::Replace($copy['title'], [regex]::Escape($n), 'Tenant', 'IgnoreCase') }
    if ($Report['tenantId']) { $copy['title'] = $copy['title'].Replace([string]$Report['tenantId'], $map[[string]$Report['tenantId']].placeholder) }
    # Every id the key hides, the tenant's first, wherever it stands: inside a link Microsoft wrote (the Secure Score
    # actions point to the Defender portal with &tid=<tenant id>), an attribute, a map's key, or a part the walk leaves
    # as it is. A live run of 0.4.1 kept the tenant id in those links. And the folders of this machine, in the parts
    # the walk leaves as they are too. Each part that holds one is copied, never changed in place: the parts left as
    # they are belong to the private report too.
    $hiddenIds = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($k in $map.get_Keys()) { if ($k -match '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -and $map[$k].placeholder -ne $k) { $hiddenIds[$k] = [string]$map[$k].placeholder } }
    $idShape = [regex]::new('(?<![0-9a-fA-F])[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}(?![0-9a-fA-F])', 'CultureInvariant')
    $swap = {
        param($Node)
        if ($Node -is [string]) {
            $said = & $hidePath $Node
            if ($swapOther) { $said = & $hideOther $said }
            if ($said.Length -lt 36 -or $hiddenIds.get_Count() -eq 0) { return $said }
            return $idShape.Replace($said, [System.Text.RegularExpressions.MatchEvaluator] { param($m) $to = $null; if ($hiddenIds.TryGetValue($m.Value, [ref]$to)) { $to } else { $m.Value } })
        }
        if ($Node -is [System.Collections.IDictionary]) {
            $changed = $false; $made = [ordered]@{}
            # A key can be an id too (a map by tenant or by object).
            foreach ($k in @($Node.get_Keys())) {
                $was = $Node[$k]; $now = & $swap $was
                $to = $(if ($k -is [string]) { & $swap $k } else { $k })
                $to = & $freeKey $made $to
                $made[$to] = $now
                if ($to -cne $k -or (-not [object]::ReferenceEquals($was, $now) -and -not ($was -is [string] -and $was -ceq $now))) { $changed = $true }
            }
            if ($changed) { return $made } else { return $Node }
        }
        if ($Node -is [System.Collections.IList]) {
            $changed = $false; $made = [System.Collections.Generic.List[object]]::new()
            foreach ($x in $Node) { $now = & $swap $x; $made.Add($now); if (-not [object]::ReferenceEquals($x, $now) -and -not ($x -is [string] -and $x -ceq $now)) { $changed = $true } }
            if ($changed) { return , $made.ToArray() } else { return , $Node }
        }
        if ($Node -is [System.Management.Automation.PSCustomObject]) {
            $asTable = [ordered]@{}; foreach ($p in $Node.PSObject.Properties) { $asTable[$p.Name] = $p.Value }
            $now = & $swap $asTable
            if ([object]::ReferenceEquals($now, $asTable)) { return $Node } else { return [pscustomobject]$now }
        }
        return $Node
    }
    # The catalog's own text is not searched for other paths (Hide-PostureOtherFolder): it is the same in every tenant,
    # and a path it names is an example, not a folder of this machine.
    foreach ($k in @($copy.get_Keys())) { if ($k -notin 'findings', 'tenantLogo') { $swapOther = $k -ne 'catalogText'; $copy[$k] = & $swap $copy[$k] } }
    # The brand after that: the client's logo goes, and the logo and icon of whoever prepared it are files on this
    # machine the page reads, never shown as paths, so they stay as they are.
    if ($copy.Contains('brand') -and $copy['brand'] -is [System.Collections.IDictionary]) {
        if ($copy['brand']['client'] -is [System.Collections.IDictionary]) { $copy['brand']['client']['logo'] = $null }
        if ($Report['brand']['preparedBy'] -is [System.Collections.IDictionary]) { foreach ($k in 'logo', 'icon') { if ($Report['brand']['preparedBy'].Contains($k)) { $copy['brand']['preparedBy'][$k] = $Report['brand']['preparedBy'][$k] } } }
    }
    if ($Report.Contains('findings') -and $Report['findings']) { $copy['findings'] = ConvertTo-PostureFindingsDocument -Report $copy }
    $copy['briefShared'] = $true
    # The page writes Tenant before the name and the id: the name would be the word again.
    if ($copy.Contains('tenantName') -and $copy['tenantName']) { $copy['tenantName'] = $null }
    if (-not $Report.Contains('title')) { $copy.Remove('title') }
    $key = @($map.get_Keys() | ForEach-Object { [pscustomobject]@{ Placeholder = $map[$_].placeholder; Kind = $map[$_].kind; Value = $_ } }) + @($chartKey)
    return @{ report = $copy; key = $key }
}
