# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# The names a run holds, for text that leaves the customer's hands: the redacted copies (ConvertTo-PostureRedactedReport),
# the Copy for Support blocks and the diagnostics zip (ConvertTo-PostureSupportText).

# Files whose titles and names are Microsoft's, or counts under a label: licences, service health, the Message
# Center, Secure Score, what the run did.
$script:PostureNameNotFile = [regex]::new('^(?:01-subscribed-skus|01-subscriptions|12-.*|def-0[0-9]-secure-score.*|09-intune-summary-.*|metadata|collection|run|calls|imports|checks|findings|az-02-defender-pricings|az-06-ai-accounts-by-kind|az-06-resources.*|.*\.part)$', 'IgnoreCase, CultureInvariant, Compiled')

# Names Microsoft gives, in every tenant alike: they say nothing about the customer, so they stay. The Entra roles and
# the applications of Microsoft's are added from the run's own evidence, which marks them.
$script:PostureMicrosoftName = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
        'Default', 'Global', 'All users', 'All guests', 'AllUsers', 'AllGuests', 'GuestsOrExternalUsers', 'All guest and external users', 'All trusted locations', 'All trusted locations (built-in)', 'AllTrusted', 'Office365', 'Office 365', 'MicrosoftAdminPortals', 'Microsoft Admin Portals', 'ServicePrincipalsInMyTenant', 'Register security information', 'Microsoft', 'Microsoft Azure', 'Microsoft Graph', 'Windows Azure Active Directory', 'Microsoft Intune', 'Microsoft Intune Enrollment'
        'Windows', 'Windows10', 'Windows11', 'macOS', 'iOS', 'iPadOS', 'Android', 'Linux', 'Conditional Access', 'Microsoft Sentinel', 'Microsoft 365'
        'Office365 AntiPhish Default', 'Standard Preset Security Policy', 'Strict Preset Security Policy', 'Built-In Protection Policy', 'ATP Built-In Protection Rule', 'AdminOnlyAccessPolicy', 'DefaultFullAccessPolicy', 'DefaultFullAccessWithNotificationPolicy', 'NotificationEnabledPolicy', 'Default Role Assignment Policy', 'Default Domain Policy', 'Default Domain Controllers Policy', 'Security Defaults', 'Authorization Policy', 'Authentication flows policy', 'Authentication Methods Policy', 'Device Registration Policy', 'Default app management tenant policy', 'Password Rule Settings', 'Consent Policy Settings', 'Group.Unified'
        'Administrator', 'krbtgt', 'Administrators', 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Account Operators', 'Backup Operators', 'Print Operators', 'Server Operators', 'DnsAdmins', 'Domain Controllers', 'Domain Users', 'Domain Computers', 'Domain Guests', 'Group Policy Creator Owners', 'Protected Users', 'Key Admins', 'Enterprise Key Admins', 'Cert Publishers', 'Remote Desktop Users', 'Remote Management Users', 'Authenticated Users', 'Replicator', 'Cryptographic Operators', 'Distributed COM Users', 'Hyper-V Administrators', 'Pre-Windows 2000 Compatible Access'
        'Owner', 'Contributor', 'Reader', 'User Access Administrator', 'Role Based Access Control Administrator', 'Account Administrator', 'Service Administrator', 'CoAdministrator', 'Security Admin', 'Network Contributor', 'Virtual Machine Contributor', 'Storage Blob Data Owner', 'Storage Blob Data Contributor', 'Storage Blob Data Reader', 'Key Vault Administrator', 'Log Analytics Contributor', 'Microsoft Sentinel Contributor', 'Help Desk Operator', 'Policy and Profile manager', 'Read Only Operator', 'Application Manager', 'Endpoint Security Manager', 'Intune Role Administrator', 'School Administrator', 'Organization Management', 'View-Only Organization Management', 'Recipient Management', 'Compliance Management', 'Hygiene Management', 'Records Management', 'Discovery Management', 'eDiscovery Manager'
        'Global Administrator', 'Global Reader', 'Privileged Role Administrator', 'Privileged Authentication Administrator', 'Authentication Administrator', 'Authentication Policy Administrator', 'Security Administrator', 'Security Operator', 'Security Reader', 'Conditional Access Administrator', 'Application Administrator', 'Application Developer', 'Cloud Application Administrator', 'Cloud Device Administrator', 'Compliance Administrator', 'Compliance Data Administrator', 'Intune Administrator', 'Hybrid Identity Administrator', 'Exchange Administrator', 'Exchange Recipient Administrator', 'SharePoint Administrator', 'Teams Administrator', 'Teams Communications Administrator', 'User Administrator', 'Guest Inviter', 'Groups Administrator', 'Helpdesk Administrator', 'Password Administrator', 'License Administrator', 'Billing Administrator', 'Reports Reader', 'Message Center Reader', 'Directory Readers', 'Directory Writers', 'Directory Synchronization Accounts', 'On Premises Directory Sync Account', 'Domain Name Administrator', 'External Identity Provider Administrator', 'Identity Governance Administrator', 'Lifecycle Workflows Administrator', 'Attribute Definition Administrator', 'Attribute Assignment Administrator', 'Azure DevOps Administrator', 'Azure Information Protection Administrator', 'Azure AD Joined Device Local Administrator', 'Microsoft Entra Joined Device Local Administrator', 'Fabric Administrator', 'Power BI Administrator', 'Power Platform Administrator', 'Dynamics 365 Administrator', 'Partner Tier1 Support', 'Partner Tier2 Support', 'Service Support Administrator', 'Windows 365 Administrator', 'Windows Update Deployment Administrator', 'Global Secure Access Administrator', 'Agent ID Administrator', 'Agent Registry Administrator', 'AI Administrator', 'Office Apps Administrator', 'Printer Administrator', 'Search Administrator', 'Knowledge Administrator', 'Usage Summary Reports Reader', 'User Experience Success Manager'
    ), [System.StringComparer]::OrdinalIgnoreCase)
$script:PostureMicrosoftOrganization = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47'
# What stands in a name's place and is a value of Microsoft's or of the module's: not a name there. A name or title is
# never taken for one of these, so a group called Other is a name.
$script:PostureNameValue = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
        'All', 'None', 'Any', 'Everyone', 'Anyone', 'Anonymous', 'Unknown', 'Other', 'N/A', 'Yes', 'No', 'True', 'False', 'Enabled', 'Disabled', 'On', 'Off', 'User', 'Users', 'Guest', 'Guests', 'Member', 'Members', 'Owner', 'Group', 'Tenant', 'InOrganization', 'NotInOrganization', 'TenantAdmins', 'LastModifier', 'SiteOwner', 'SiteAdmin', 'UsersandGroups', 'Noone', 'AllowAllKnownDomains', 'OnlyEnvironments', 'ExceptEnvironments', 'AllEnvironments', 'Browser', 'Mobile Apps and Desktop clients', 'network interface', 'Azure Firewall', 'load balancer', 'Bastion host', 'Application Gateway', 'virtual network gateway'
    ), [System.StringComparer]::OrdinalIgnoreCase)
# Microsoft's values that a check lists as what it found: log categories (ID-073, NET-024), attack surface reduction
# rules (EP-008, EP-022), alert policies (PV-012), web categories (NET-008).
$script:PostureMicrosoftValue = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
        'AuditLogs', 'SignInLogs', 'NonInteractiveUserSignInLogs', 'ServicePrincipalSignInLogs', 'ManagedIdentitySignInLogs', 'ProvisioningLogs', 'ADFSSignInLogs', 'RiskyUsers', 'UserRiskEvents', 'NetworkAccessTrafficLogs', 'NetworkAccessAlerts', 'RiskyServicePrincipals', 'ServicePrincipalRiskEvents', 'EnrichedOffice365AuditLogs', 'MicrosoftGraphActivityLogs', 'RemoteNetworkHealthLogs'
        'blockabuseofexploitedvulnerablesigneddrivers', 'blockadobereaderfromcreatingchildprocesses', 'blockallofficeapplicationsfromcreatingchildprocesses', 'blockcredentialstealingfromwindowslocalsecurityauthoritysubsystem', 'blockexecutablecontentfromemailclientandwebmail', 'blockexecutablefilesrunningunlesstheymeetprevalenceagetrustedlistcriterion', 'blockexecutionofpotentiallyobfuscatedscripts', 'blockjavascriptorvbscriptfromlaunchingdownloadedexecutablecontent', 'blockofficeapplicationsfromcreatingexecutablecontent', 'blockofficeapplicationsfrominjectingcodeintootherprocesses', 'blockofficecommunicationappfromcreatingchildprocesses', 'blockpersistencethroughwmieventsubscription', 'blockprocesscreationsfrompsexecandwmicommands', 'blockrebootingmachineinsafemode', 'blockuntrustedunsignedprocessesthatrunfromusb', 'blockuseofcopiedorimpersonatedsystemtools', 'blockwebshellcreationforservers', 'blockwin32apicallsfromofficemacros', 'useadvancedprotectionagainstransomware'
        'Suspicious email sending patterns detected', 'Suspicious connector activity', 'Suspicious email forwarding activity', 'Messages have been delayed', 'Tenant restricted from sending unprovisioned email', 'Tenant restricted from sending email', 'A potentially malicious URL click was detected'
        'Criminal activity', 'Hacking', 'Illegal software'
    ), [System.StringComparer]::OrdinalIgnoreCase)
# The values a check prints from a known set, which checks/facts.json names in a fact's label: "(required or
# notRequired)", "(all, selected or none)". Read once (Get-PostureKnownValue).
$script:PostureKnownValue = $null
# Words of a text: a run of letters, marks and digits of any script.
$script:PostureWord = [regex]::new('[\p{L}\p{M}\p{N}]+', 'CultureInvariant, Compiled')

function Get-PostureKnownValue {
    <#
    .SYNOPSIS
        The values of Microsoft's that a check prints as what it observed, from a known set: each word of two or more
        alternatives a fact's label in checks/facts.json gives in brackets ("Device setting for MFA to register or
        join (required or notRequired)"). They are kept as they are in a copy made to share, wherever else the
        evidence holds them: a live run of 0.4.1 hid notRequired as policy-167, because a property in no list of
        Get-PostureNameProperty.ps1 held it too.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.HashSet[string]])]
    param()

    if ($null -eq $script:PostureKnownValue) {
        $known = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $file = Join-Path (Get-PostureDataFolder -Name 'checks') 'facts.json'
        if (Test-Path -LiteralPath $file -PathType Leaf) {
            $doc = Get-Content -Raw -LiteralPath $file | ConvertFrom-Json -AsHashtable
            foreach ($label in @($(if ($doc['facts']) { $doc['facts'].get_Values() }))) {
                foreach ($m in [regex]::Matches([string]$label, '\(([^()]*)\)')) {
                    $choices = @(($m.Groups[1].Value -split ',|\bor\b') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                    # A word in brackets alone is a unit or an aside ("(days)"), not a set of values.
                    if ($choices.Count -lt 2) { continue }
                    foreach ($c in $choices) { if ($c -cmatch '^[a-z][A-Za-z0-9]+$') { $null = $known.Add($c) } }
                }
            }
        }
        $script:PostureKnownValue = $known
    }
    return , $script:PostureKnownValue
}

function Add-PostureWord {
    <#
    .SYNOPSIS
        Adds the words of a text to a set (case aside), and each with the word after it, so the names of a run can be
        asked for by the words they start with. An address's %20 and HTML's &amp; are read as what they stand for too.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string] $Text, [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.Generic.HashSet[string]] $Word)
    if (-not $Text) { return }
    $forms = [System.Collections.Generic.List[string]]::new()
    $forms.Add((ConvertTo-PostureComposed $Text))
    if ($Text.Contains('%')) { $forms.Add([uri]::UnescapeDataString($Text)) }
    if ($Text.Contains('&')) { $forms.Add([System.Net.WebUtility]::HtmlDecode($Text)) }
    foreach ($form in $forms) {
        $last = $null
        foreach ($m in $script:PostureWord.Matches($form)) {
            $null = $Word.Add($m.Value)
            if ($null -ne $last) { $null = $Word.Add("$last`0$($m.Value)") }
            $last = $m.Value
        }
    }
}

function ConvertTo-PostureComposed {
    <#
    .SYNOPSIS
        A text with each accented letter as one character (Unicode NFC), so a name and the sentence that says it compare
        however a service composed them. Text that has no such form comes back as it is.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Position = 0)] [AllowNull()] [AllowEmptyString()] [string] $Text)
    if (-not $Text) { return $Text }
    try { if ($Text.IsNormalized()) { return $Text } else { return $Text.Normalize() } } catch { return $Text }
}

function Get-PostureRunName {
    <#
    .SYNOPSIS
        The names in a run's evidence: people, groups, devices, applications, policies, sites, domains, subscriptions,
        labels and the rest, each with its kind, as a dictionary (case aside). Only those whose first word is in -Word,
        the words of the text they are wanted for, so a tenant of any size gives a short list.
    .DESCRIPTION
        Read from every evidence file by the properties that hold a name (Get-PostureNameProperty.ps1), a file of any
        size without holding its rows: a small one through the evidence cache, a large one a line at a time as text.
        What Microsoft names alike in every tenant is left out: built-in roles, its own applications, the default
        policies. A licence's part number, in any file, is a name of the kind Get-PosturePartNumberKind gives it: licence, or
        keep for one the report knows, which stays whole though a word of it is a name. An object of the tenant's that is
        called the same is that object.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [string] $Evidence,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.Generic.HashSet[string]] $Word,
        # Words of the module's own text: a piece of a name (the part before an @, a container of a directory path) that
        # is one of them says nothing about the customer and is left out. A whole name never is.
        [AllowEmptyCollection()] [System.Collections.Generic.HashSet[string]] $Ordinary
    )

    $ErrorActionPreference = 'Stop'
    $names = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $keep = [System.Collections.Generic.HashSet[string]]::new($script:PostureMicrosoftName, [System.StringComparer]::OrdinalIgnoreCase)
    $keep.UnionWith($script:PostureMicrosoftValue)
    $keep.UnionWith((Get-PostureKnownValue))
    $rank = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::OrdinalIgnoreCase)
    if (-not (Test-Path -LiteralPath $Evidence -PathType Container)) { return @{ names = $names; keep = $keep } }
    $row = @{ kind = '' }
    $parts = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $isName = [System.Collections.Generic.Dictionary[string, bool]]::new([System.StringComparer]::Ordinal)
    # The kind of object a name is, and how sure that is: the list of the objects themselves over a property that says
    # what it points at, and that over the file it stands in.
    $kindOf = {
        param([string] $File, [string] $Key, [string] $Value, [string] $RowKind)
        if ($Value -match '^\S+@\S+$') { return 'user', 4 }
        if ($Value -match '^(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}$' -and $Key -match '(?i)domain|suffix|mx$|cname$|forest|name$') { return 'domain', 4 }
        $own = $Key -match '(?i)^(display)?name$|^title$'
        if ($RowKind -and $own) { return $RowKind, 3 }
        if ($own) {
            $of = $(switch -Regex ($File) {
                    '^(07-groups|09-intune-role-groups)' { 'group' } '^(06-users|exo-09-mailboxes|exo-1)' { 'user' } '^(08-entra-devices|09-intune-managed|09-autopilot-devices|def-01|ad-02-domain|ad-06)' { 'device' }
                    '^(10-app|10-service|09-intune-apps|13-agent|gsa-07)' { 'app' } '^(policies|02-authentication-strengths|auth-strengths|09-intune-(comp|config)|exo-0[348]|pv-0[234]|gsa-0[4569]|pp-03)' { 'policy' }
                    '^09-apple-vpp' { 'token' } '^spo-' { 'site' } '^az-01-sub' { 'subscription' } '^pv-01-sens' { 'label' } '^named-loc' { 'location' } '^pp-02' { 'environment' }
                })
            if ($of) { return $of, 3 }
        }
        $at = $(switch -Regex ($Key) {
                '(?i)(machine|device|host|computer)(name)?s?$' { 'device'; break } '(?i)polic(y|ies)(name)?$|policyname$|quarantinetag$' { 'policy'; break } '(?i)^tokenname$' { 'token'; break }
                '(?i)(userdisplayname|assignee.*name|ownername|upn|upns|mail|email|emails|samaccountname|members|sponsors|owners?|approvers?|users?)$' { 'user'; break }
                '(?i)group(s|name)?$' { 'group'; break } '(?i)domains?$|suffix|mx$|cname$|forest' { 'domain'; break } '(?i)subscription' { 'subscription'; break } '(?i)resourcegroup|nsg|workspace|vnet|virtualnetwork' { 'resource'; break } '(?i)role(s|name)?$' { 'role'; break } '(?i)sites?$' { 'site'; break }
            })
        if ($at) { return $at, 2 }
        $in = $(switch -Regex ($File) {
                '^(05-|06-|11-|exo-09|exo-1)' { 'user'; break } '^07-' { 'group'; break } '^(08-|def-|ad-02|ad-06)' { 'device'; break } '^(10-|13-)' { 'app'; break } '^spo-' { 'site'; break } '^pv-01-sens' { 'label'; break } '^az-' { 'resource'; break }
                '^(09-|exo-0|pv-|gsa-|gov-|pp-)' { 'policy'; break } default { 'name' }
            })
        return $in, 1
    }
    $add = {
        param([string] $Value, [string] $File, [string] $Key)
        $n = (ConvertTo-PostureComposed $Value).Trim()
        # A long text is no name, and an id or a date is found by its own pattern.
        if ($n.Length -eq 0 -or $n.Length -gt 256) { return }
        $first = $script:PostureWord.Match($n)
        # A name of symbols only (an emoji) has no word to be asked for by.
        if ($first.Success) {
            if (-not $Word.Contains($first.Value)) { return }
            # And its second word after it: tens of thousands of names can share the first (DESKTOP-...).
            $second = $first.NextMatch()
            if ($second.Success -and -not $Word.Contains("$($first.Value)`0$($second.Value)")) {
                $read = $(if ($n.Contains('&')) { [System.Net.WebUtility]::HtmlDecode($n) } else { $n })
                $a = $script:PostureWord.Match($read); $b = $a.NextMatch()
                if ($read -ceq $n -or ($b.Success -and -not $Word.Contains("$($a.Value)`0$($b.Value)"))) { return }
            }
        }
        elseif ($n -match '^[\x00-\x7F]*$') { return }
        if ($keep.Contains($n)) { return }
        # An IP address, a timestamp and an id have patterns of their own; a number, a decimal or a date is a name like any
        # other, and Hide-PostureName says where it is one.
        if ($n -match '^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$') { return }
        if ($n -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$|^https?://[^/]*\.?(microsoft|office|azure|windows|microsoftonline|live)\.(com|net)(/|$)') { return }
        if ($script:PostureNameValue.Contains($n) -and $Key -notmatch '(?i)(name|title)$') { return }
        $kind, $sure = & $kindOf $File $Key $n $row.kind
        if (-not $names.ContainsKey($n) -or $rank[$n] -lt $sure) { $names[$n] = $kind; $rank[$n] = $sure }
    }
    $addPiece = { param([string] $Value, [string] $File, [string] $Key) if ($null -eq $Ordinary -or -not $Ordinary.Contains($Value.Trim())) { . $add $Value $File $Key } }
    $take = {
        param([string] $Value, [string] $File, [string] $Key)
        . $add $Value $File $Key
        # Several in one text: a joined list, an account with its domain, the parts of a directory path.
        if ($Value.Contains(';')) { foreach ($p in $Value.Split(';')) { . $add $p $File $Key } }
        if ($Value.Contains(', ') -and $Key -match '(?i)(s|read|chain)$') { foreach ($p in $Value -split ',\s+') { . $add $p $File $Key } }
        if ($Value -match '(?i)(^|,)(CN|OU|DC)=') { foreach ($p in $Value -split '(?<!\\),') { . $addPiece ($p -replace '^[A-Za-z]+=', '') $File $Key } }
        elseif ($Value -match '^[A-Za-z0-9.-]+\\[^\\]+$') { foreach ($p in $Value.Split('\')) { . $addPiece $p $File $Key } }
        # Teams writes a policy's own name after Tag:.
        if ($Value.StartsWith('Tag:')) { . $add $Value.Substring(4) $File $Key }
        if ($Key -ceq 'LinkedTo') { foreach ($p in $Value.Split('/')) { . $addPiece $p $File $Key } }
        if ($Value -match '^([A-Za-z0-9-]+)\.onmicrosoft\.(com|us|de|cn)$') { . $addPiece $Matches[1] $File 'domain' }
        if ($Value -match '^([^@\s]+)@[^@\s]+$') { . $addPiece $Matches[1] $File 'upn' }
    }
    $holdsName = {
        param([string] $Key)
        $known = $false
        if ($isName.TryGetValue($Key, [ref]$known)) { return $known }
        # Not listed as either: taken for a name.
        $known = -not $script:PostureNotNameProperty.Contains($Key) -and -not $Key.StartsWith('@') -and -not $Key.Contains('odata')
        $isName[$Key] = $known
        return $known
    }
    $walk = {
        param($Node, [string] $Key, [string] $File)
        if ($Node -is [string]) {
            if ($Key -eq 'skuPartNumber') { $null = $parts.Add($Node.Trim()) }
            if ($Node.Length -and (& $holdsName $Key)) { & $take $Node $File $Key }
            # A path in Azure names its resource group, its management group and the resource at its end.
            if ($Node.Length -gt 14 -and $Node[0] -eq '/' -and $Node -match '(?i)^/(subscriptions|providers)/') {
                foreach ($m in [regex]::Matches($Node, '(?i)/(?:resourcegroups|managementgroups)/([^/]+)')) { & $take $m.Groups[1].Value $File 'ResourceGroup' }
                if ($Node -match '(?i)/providers/[^/]+/[^/]+/(?:.*/)?([^/]+)$') { & $take $Matches[1] $File 'ResourceGroup' }
            }
        }
        elseif ($Node -is [System.Collections.IDictionary]) {
            # What Microsoft made: a built-in role, strength or policy, and its own applications.
            if ($Node['isBuiltIn'] -eq $true -or $Node['policyType'] -eq 'builtIn' -or [string]$Node['AppOwnerOrganizationId'] -in $script:PostureMicrosoftOrganization) {
                foreach ($k in 'displayName', 'DisplayName', 'Name') { $x = $Node[$k]; if ($x -is [string] -and $x) { $null = $keep.Add($x) } }
                return
            }
            # A tally: a count under a label of Microsoft's.
            if ($Node.get_Count() -eq 2 -and $Node.Contains('Name') -and $Node.Contains('Count')) { return }
            # A recommendation of Defender for Cloud whose row does not say that it is Microsoft's (BuiltIn): the customer's own
            # policy or assessment, or a partner's. A run before 0.4.1 does not say, so every one of its is hidden.
            if ($File -eq 'az-02-assessments-top' -and $Node['Recommendation'] -is [string] -and [string]$Node['AssessmentType'] -notmatch '(?i)builtin') { & $take $Node['Recommendation'] $File 'PolicyName' }
            $was = $row.kind
            foreach ($k in 'type', 'PrincipalType', 'ObjectClass', 'targetType') {
                $x = $Node[$k]
                if ($x -is [string] -and $x -in 'user', 'group', 'servicePrincipal', 'application', 'computer', 'device') { $row.kind = $(switch ($x) { 'servicePrincipal' { 'app' } 'application' { 'app' } 'computer' { 'device' } default { $x.ToLowerInvariant() } }); break }
                elseif ($x -is [string] -and $x -eq 'namedLocation') { $row.kind = 'location'; break }
            }
            foreach ($e in $Node.GetEnumerator()) { if ($null -ne $e.Value -and $e.Value -isnot [ValueType]) { & $walk $e.Value ([string]$e.Key) $File } }
            $row.kind = $was
        }
        elseif ($Node -is [System.Collections.IList]) { foreach ($x in $Node) { if ($null -ne $x -and $x -isnot [ValueType]) { & $walk $x $Key $File } } }
    }
    # A text property and a list of texts, in the JSON of a large list.
    $pair = [regex]::new('"([A-Za-z0-9]+)"\s*:\s*(?:"((?:[^"\\]|\\.)*)"|\[\s*((?:"(?:[^"\\]|\\.)*"\s*,?\s*)+)\])', 'CultureInvariant, Compiled')
    $item = [regex]::new('"((?:[^"\\]|\\.)*)"', 'CultureInvariant, Compiled')
    $plain = { param([string] $Text) if ($Text.Contains('\')) { [string](ConvertFrom-Json -InputObject "`"$Text`"") } else { $Text } }

    $files = @(Get-ChildItem -LiteralPath $Evidence -File -Filter '*.json' -ErrorAction SilentlyContinue | Where-Object { -not $script:PostureNameNotFile.IsMatch($_.BaseName) })
    # The roles first: they say which names are Microsoft's.
    foreach ($f in @($files | Sort-Object { $(if ($_.BaseName -in '04-role-privilege', 'resolved-names', '10-service-principals') { 0 } else { 1 }) }, { $_.Name })) {
        $base = $f.BaseName
        if ($f.Length -le $script:PostureEvidenceCacheLimit) {
            $doc = $(try { Read-PostureEvidenceFile -Folder $Evidence -Name $base } catch { Write-Verbose "$($f.Name) could not be read for its names: $($_.Exception.Message)"; $null })
            if ($null -ne $doc) { & $walk $doc '' $base }
            continue
        }
        # The stream writer puts a row on a line; any other file has a property or a list item on a line. Nothing of
        # the file is kept but the names wanted.
        $listKey = $null
        $reader = [System.IO.StreamReader]::new($f.FullName, [System.Text.Encoding]::UTF8)
        try {
            while ($null -ne ($line = $reader.ReadLine())) {
                if ($line.Contains($script:PostureMicrosoftOrganization[0]) -or $line.Contains('"IsBuiltIn":true')) { continue }
                if ($line -match '"([A-Za-z0-9]+)"\s*:\s*\[\s*$') { $listKey = $Matches[1]; if (-not (& $holdsName $listKey)) { $listKey = $null } }
                elseif ($listKey) {
                    if ($line -match '^\s*"((?:[^"\\]|\\.)*)",?\s*$') { & $take (& $plain $Matches[1]) $base $listKey; continue }
                    $listKey = $null
                }
                foreach ($m in $pair.Matches($line)) {
                    $key = $m.Groups[1].Value
                    if ($key -eq 'skuPartNumber' -and $m.Groups[2].Success) { $null = $parts.Add((& $plain $m.Groups[2].Value).Trim()) }
                    if (-not (& $holdsName $key)) { continue }
                    if ($m.Groups[2].Success) { & $take (& $plain $m.Groups[2].Value) $base $key }
                    else { foreach ($x in $item.Matches($m.Groups[3].Value)) { & $take (& $plain $x.Groups[1].Value) $base $key } }
                }
            }
        }
        finally { $reader.Dispose() }
    }
    # The files that hold part numbers and no other name of the tenant's.
    foreach ($base in '01-subscribed-skus', '01-subscriptions') {
        $doc = $(try { Read-PostureEvidenceFile -Folder $Evidence -Name $base } catch { Write-Verbose "$base.json could not be read for its part numbers: $($_.Exception.Message)"; $null })
        foreach ($r in @($doc | Where-Object { $_ })) { foreach ($k in 'skuPartNumber', 'SkuPartNumber') { $null = $parts.Add(([string](Get-PostureValue $r $k)).Trim()) } }
    }
    foreach ($n in $parts) { if ($n -and -not $names.ContainsKey($n) -and -not $keep.Contains($n)) { $names[$n] = Get-PosturePartNumberKind -PartNumber $n } }
    return @{ names = $names; keep = $keep }
}

function New-PostureNameIndex {
    <#
    .SYNOPSIS
        Names ready to be found in text (Hide-PostureName): by their first word or two, the longest first. Each stands for
        itself as it is written, as JSON writes it and as an address does.
    .PARAMETER Name
        The names, each with its kind.
    .PARAMETER Ordinary
        Words and phrases of the module's own text: a name that is one of them is found only as the name is spelled, so
        that a group called Count does not take every count with it. Any other is found whatever its case.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Returns a table; changes nothing.')]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.Generic.Dictionary[string, string]] $Name,
        [AllowEmptyCollection()] [System.Collections.Generic.HashSet[string]] $Ordinary
    )

    $byWord = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[object]]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $symbol = [System.Collections.Generic.List[object]]::new()
    foreach ($e in $Name.GetEnumerator()) {
        $n = ConvertTo-PostureComposed $e.Key
        $forms = [System.Collections.Generic.List[string]]::new(); $forms.Add($n)
        $json = ConvertTo-Json -InputObject $n -Compress; $json = $json.Substring(1, $json.Length - 2)
        if ($json -cne $n) { $forms.Add($json) }
        if ($n -match '[^A-Za-z0-9._~-]') { $forms.Add([uri]::EscapeDataString($n)) }
        $html = [System.Net.WebUtility]::HtmlEncode($n)
        if ($html -cne $n) { $forms.Add($html); $forms.Add($n.Replace('&', '&amp;').Replace('<', '&lt;').Replace('>', '&gt;')) }
        if ($n.Contains('&')) { $x = [System.Net.WebUtility]::HtmlDecode($n); if ($x -cne $n) { $forms.Add($x) } }
        foreach ($form in @($forms | Select-Object -Unique)) {
            $first = $script:PostureWord.Match($form)
            # As it is spelled, when the name is an ordinary word or a phrase of the module's own text.
            $exact = [bool]($null -ne $Ordinary -and $Ordinary.Contains($n))
            # A name with a space, an apostrophe, a quote or a hyphen in it is compared by a pattern, made when it is first needed.
            $plain = $form -notmatch '[\s\u00A0\u202F''"\u2018\u2019\u02BC\u201C\u201D\u2010-\u2014-]'
            $entry = @{
                name = $n; kind = $e.Value; form = $form; lead = $first.Index; domain = ($e.Value -eq 'domain'); digits = ($n -notmatch '\p{L}' -and $n -match '\p{N}')
                compare = $(if ($exact) { [System.StringComparison]::Ordinal } else { [System.StringComparison]::OrdinalIgnoreCase })
                plain = $plain; regex = $null; exact = $exact
                endsInWord = [char]::IsLetterOrDigit($form[$form.Length - 1])
            }
            if (-not $first.Success) { $entry.lead = 0; $symbol.Add($entry); continue }
            $list = $null
            $second = $first.NextMatch()
            $at = $(if ($second.Success) { "$($first.Value)`0$($second.Value)" } else { $first.Value })
            if (-not $byWord.TryGetValue($at, [ref]$list)) { $list = [System.Collections.Generic.List[object]]::new(); $byWord[$at] = $list }
            $list.Add($entry)
        }
    }
    foreach ($k in @($byWord.get_Keys())) { if ($byWord[$k].Count -gt 1) { $byWord[$k] = [System.Collections.Generic.List[object]]@($byWord[$k] | Sort-Object { - $_.form.Length }) } }
    return @{ byWord = $byWord; symbol = $symbol }
}

# Where a number of digits only stands as a number and never as a name: a date, a time, a decimal or a version, a share
# of a hundred, a part of an id (a check's, a CVE, a standard's), a product's number. It is the place of a number only where
# it reaches beyond the number: one that is the whole of a name is the name (0042-01), a real date or time apart.
$script:PostureNumberShape = [regex]::new('\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?Z?)?|\b\d{1,2}/\d{1,2}/\d{2,4}\b|\b\d{1,2}:\d{2}(?::\d{2})?\b|\d+(?:\.\d+)+|\d+(?:\.\d+)?\s?%|\d{1,3}(?:,\d{3})+\b|\b(?:Microsoft|Office|Agent|Windows|Server(?= 20\d\d\b)|Dynamics|Visio|TLS|SMB|NTLM|AES|SHA|RC|Plan|HTTP|errors?|codes?|ports?) \d+(?:\.\d+)*\b|\b(?:ISO|IEC|NIST|SP|CIS|CSF) \d+(?:\.\d+)*(?:-\d+)?\b|[\p{L}\p{N}]+(?:[-_][\p{L}\p{N}]+)+', 'IgnoreCase, CultureInvariant, Compiled')
# A thing with a name, said right before one: a number after it is the name.
$script:PostureNameCue = [regex]::new('\b(?:group|user|account|device|computer|site|label|team|app|application|policy|profile|rule|role|location|subscription|workspace|vault|environment|domain|owner|approver|named|called)\s*:?\s*["''\u2018\u201C(]?$', 'IgnoreCase, CultureInvariant, Compiled')
# What a count, a limit or a score is said after.
$script:PostureCountCue = [regex]::new('\b(?:limit|threshold|at most|at least|more than|fewer than|less than|over|under|up to|below|above|maximum|minimum|score|version|total|only|exactly|about)\s+$', 'IgnoreCase, CultureInvariant, Compiled')
# What follows a count: a unit, "of", or a noun of the module's sentences with up to three words before it. A closed
# list, so a verb after a name ("101 targets 204") is never taken for a noun: a number that could be either is hidden.
$script:PostureCountNoun = [regex]::new(@'
^(?:\(s\))?\s+(?:of\s+(?:the|these|them|all|\d+)|(?:(?:more|other|others|new|old|enabled|disabled|active|inactive|eligible|permanent|standing|privileged|high-risk|high-severity|low-severity|critical|high|medium|low|open|managed|unmanaged|compliant|noncompliant|synced|federated|custom|built-in|external|internal|guest|stale|expired|unassigned|assigned|missing|failed|failing|successful|legacy|mail|transport|named|trusted|blocked|allowed|delegated|effective|administrator|admin|global|security|conditional|access|service|client|enterprise|app|application|role|group|user|device|log|attack|surface|reduction|retention|sensitivity|data|web|private|public|network|management|resource|compliance|configuration|Azure|Entra|Intune|Exchange|SharePoint|Teams|OneDrive|Graph|Windows|Microsoft|Defender|Purview|AD|AI|MDM|MFA|WAF|CSPM|DLP|SAML|DKIM|OAuth|OpenAI)\s+){0,3}(?:percent|seconds?|minutes?|hours?|days?|weeks?|months?|years?|times?|bytes?|KB|MB|GB|TB|bits?|characters?|points?|accounts?|accounts\(s\)|activit(?:y|ies)|addresses|address|admins?|administrators?|agents?|alerts?|APIs?|apps?|applications?|approvers?|assets?|assignments?|attempts?|audiences?|baselines?|blueprints?|campaigns?|categor(?:y|ies)|certificates?|changes?|checks?|clients?|collectors?|computers?|connections?|connectors?|countr(?:y|ies)|credentials?|CVEs?|delegations?|detections?|devices?|director(?:y|ies)|domains?|entries|entry|environments?|errors?|events?|exceptions?|exclusions?|failures?|features?|files?|findings?|firewalls?|flags?|GPOs?|grants?|groups?|guests?|hosts?|identit(?:y|ies)|incidents?|items?|keys?|labels?|layers?|licences?|licenses?|limits?|links?|lists?|locations?|locks?|logs?|Macs?|mailbox(?:es)?|members?|messages?|methods?|modules?|networks?|notifications?|objects?|others?|owners?|packages?|pages?|parts?|people|permissions?|pieces?|playbooks?|polic(?:y|ies)|posts?|presets?|principals?|products?|profiles?|projects?|queries|query|reads?|recipients?|recommendations?|records?|redirects?|requests?|resources?|responses?|results?|reviews?|risks?|roles?|rows?|rules?|runs?|scopes?|seats?|secrets?|sensors?|servers?|services?|sessions?|settings?|severit(?:y|ies)|shares?|sign-ins?|signs?|sites?|sources?|SPNs?|stages?|steps?|subscriptions?|systems?|teams?|techniques?|templates?|tenants?|tests?|tokens?|trusts?|types?|updates?|users?|values?|vaults?|versions?|views?|vulnerabilit(?:y|ies)|warnings?|workloads?|workspaces?|zones?|excluded|affected|failed|expired|remain|more|entra|allowed))(?![\p{L}\p{N}])
'@.Trim(), 'IgnoreCase, CultureInvariant, Compiled')

# A real date, a real time or both.
$script:PostureDateTime = [regex]::new('^(?:\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])(?:[T ](?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d(?:\.\d+)?)?Z?)?|(?:[01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?)$', 'CultureInvariant, Compiled')
# What a count can be written as. Anything else with no letter in it (0042-01, +15550100) is never one.
$script:PostureCountForm = [regex]::new('^\d+(?:[.,]\d+)*$', 'CultureInvariant, Compiled')

function Test-PostureNumberPlace {
    <#
    .SYNOPSIS
        Whether a run of digits (with the points, hyphens and signs in it) at a place in a text reads as a number and not
        as a name: the one rule Hide-PostureName keeps numbers by.
    .DESCRIPTION
        It does when it is part of something longer (PostureNumberShape: a date, a version, an id, a product's number),
        when it is a real date or time, or when it is a count: before a unit or a noun (PostureCountNoun) or after a word
        such as limit (PostureCountCue). After a word for a thing with a name ("group 42") only the first of these holds.
    .PARAMETER Shape
        The shapes of the text, for a caller that asks more than once: the first and the past-the-end index of each.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string] $Text,
        [Parameter(Mandatory)] [int] $Start,
        [Parameter(Mandatory)] [int] $End,
        [AllowEmptyCollection()] [object[]] $Shape = @($script:PostureNumberShape.Matches($Text) | ForEach-Object { , @($_.Index, ($_.Index + $_.Length)) })
    )

    foreach ($s in $Shape) { if ($s[0] -le $Start -and $s[1] -ge $End -and ($s[0] -lt $Start -or $s[1] -gt $End)) { return $true } }
    $value = $Text.Substring($Start, $End - $Start)
    $from = [Math]::Max(0, $Start - 40)
    $before = $Text.Substring($from, $Start - $from)
    if ($script:PostureNameCue.IsMatch($before)) { return $false }
    if ($script:PostureDateTime.IsMatch($value)) { return $true }
    if (-not $script:PostureCountForm.IsMatch($value)) { return $false }
    return ($script:PostureCountCue.IsMatch($before) -or $script:PostureCountNoun.IsMatch($Text.Substring($End, [Math]::Min(90, $Text.Length - $End))))
}

function New-PostureNamePattern {
    <#
    .SYNOPSIS
        A name as a pattern at a place in a text: its spaces however many, and an apostrophe, a quote or a hyphen in
        whichever of its forms.
    #>
    [CmdletBinding()]
    [OutputType([regex])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Returns a pattern; changes nothing.')]
    param([Parameter(Mandatory)] [string] $Form, [switch] $Exact)

    # Split at its spaces, tabs and line ends first: what Escape makes of them cannot be told from a backslash of the name's.
    $pattern = @([regex]::Split($Form, '\s+') | ForEach-Object { [regex]::Escape($_) }) -join '\s+'
    $pattern = [regex]::Replace($pattern, "['\u2018\u2019\u02BC]", "['\u2018\u2019\u02BC]")
    $pattern = [regex]::Replace($pattern, '["\u201C\u201D]', '["\u201C\u201D]')
    $pattern = [regex]::Replace($pattern, '-|[\u2010-\u2014]', '[-\u2010-\u2014]')
    return [regex]::new('\G' + $pattern, $(if ($Exact) { 'CultureInvariant' } else { 'CultureInvariant, IgnoreCase' }))
}

function Hide-PostureName {
    <#
    .SYNOPSIS
        A text with every name of an index and every match of a pattern replaced by what -Replace gives for it (the
        value and its kind), in one pass: whole words, the longest first, and never inside something already replaced.
    .DESCRIPTION
        A name with no letter in it is a number to a sentence too. It is hidden unless it reads as a number
        (Test-PostureNumberPlace): part of something longer (a date, a version, an id), a real date or time, followed by
        a unit or a noun ("12 members", "40 of 386 devices"), or after a word such as limit. After a word for a thing
        with a name ("group 42") it is the name whatever follows.
    .PARAMETER Pattern
        A regex whose named groups are kinds (user, site, ip, ...): what is found by its shape.
    .PARAMETER Spare
        Values a pattern finds that stay.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Text,
        [Parameter(Mandatory)] [hashtable] $Index,
        [Parameter(Mandatory)] [scriptblock] $Replace,
        [regex] $Pattern,
        [AllowEmptyCollection()] [System.Collections.Generic.HashSet[string]] $Spare
    )

    if (-not $Text) { return $Text }
    $Text = ConvertTo-PostureComposed $Text
    $span = [System.Collections.Generic.List[object]]::new()
    $digit = [System.Collections.Generic.List[object]]::new()
    $entry = $null
    $words = $script:PostureWord.Matches($Text)
    for ($i = 0; $i -lt $words.Count; $i++) {
        $m = $words[$i]
        # The longest name that starts here: those of two words or more by the first two, those of one by the one.
        $best = $null
        foreach ($at in $(if ($i + 1 -lt $words.Count) { "$($m.Value)`0$($words[$i + 1].Value)" }), $m.Value) {
            if (-not $at -or -not $Index.byWord.TryGetValue($at, [ref]$entry)) { continue }
            foreach ($c in $entry) {
                $start = $m.Index - $c.lead
                if ($start -lt 0) { continue }
                if ($c.plain) {
                    $end = $start + $c.form.Length
                    if ($end -gt $Text.Length -or [string]::Compare($Text, $start, $c.form, 0, $c.form.Length, $c.compare) -ne 0) { continue }
                }
                else {
                    if ($null -eq $c.regex) { $c.regex = New-PostureNamePattern -Form $c.form -Exact:$c.exact }
                    $x = $c.regex.Match($Text, $start); if (-not $x.Success) { continue }; $end = $start + $x.Length
                }
                if ($c.endsInWord -and $end -lt $Text.Length -and [char]::IsLetterOrDigit($Text[$end])) { continue }
                # A domain goes on through a hyphen: partner.example is not in not-partner.example.
                if ($c.domain -and (($end -lt $Text.Length -and $Text[$end] -eq '-') -or ($start -gt 0 -and $Text[$start - 1] -eq '-'))) { continue }
                if ($null -eq $best -or $end -gt $best[1]) { $best = @($start, $end, $c.name, $c.kind, $c.digits) }
                break
            }
        }
        if ($null -ne $best) { if ($best[4]) { $digit.Add($best) } else { $span.Add($best) } }
    }
    foreach ($c in $Index.symbol) {
        for ($at = $Text.IndexOf($c.form, [System.StringComparison]::Ordinal); $at -ge 0; $at = $Text.IndexOf($c.form, $at + $c.form.Length, [System.StringComparison]::Ordinal)) { $span.Add(@($at, ($at + $c.form.Length), $c.name, $c.kind)) }
    }
    if ($Pattern) {
        foreach ($m in $Pattern.Matches($Text)) {
            if ($null -ne $Spare -and $Spare.Contains($m.Value)) { continue }
            $kind = 'id'
            foreach ($g in $m.Groups) { if ($g.Success -and $g.Name -notmatch '^\d') { $kind = $g.Name; break } }
            $span.Add(@($m.Index, ($m.Index + $m.Length), $m.Value, $kind))
        }
    }
    if ($digit.Count) {
        $at = [System.Collections.Generic.HashSet[string]]::new([string[]]@($digit | ForEach-Object { "$($_[0])-$($_[1])" }))
        # Two names of digits joined by a hyphen (113-365) are two names and no id, unless it is a real date.
        $shaped = @(foreach ($m in $script:PostureNumberShape.Matches($Text)) {
                if ($m.Value -match '^\d+(?:[-_]\d+)+$' -and -not $script:PostureDateTime.IsMatch($m.Value) -and @([regex]::Matches($m.Value, '\d+') | Where-Object { -not $at.Contains("$($m.Index + $_.Index)-$($m.Index + $_.Index + $_.Length)") }).Count -eq 0) { continue }
                , @($m.Index, ($m.Index + $m.Length))
            })
        foreach ($d in $digit) { if (-not (Test-PostureNumberPlace -Text $Text -Start $d[0] -End $d[1] -Shape $shaped)) { $span.Add($d) } }
    }
    if ($span.Count -eq 0) { return $Text }
    if ($span.Count -eq 1) { $sorted = $span } else { $sorted = @($span | Sort-Object { $_[0] }, { - $_[1] }) }
    $sb = [System.Text.StringBuilder]::new()
    $from = 0
    foreach ($s in $sorted) {
        if ($s[0] -lt $from) {
            # Two that overlap: what the second holds beyond the first is part of a name too.
            if ($s[1] -gt $from) { $from = $s[1] }
            continue
        }
        $null = $sb.Append($Text, $from, $s[0] - $from).Append([string](& $Replace $s[2] $s[3]))
        $from = $s[1]
    }
    return $sb.Append($Text, $from, $Text.Length - $from).ToString()
}
