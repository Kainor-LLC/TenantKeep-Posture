#Requires -Version 7.4
# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
<#
.SYNOPSIS
    Commit guards. Refuses a commit, a commit message or a push whose content looks like a credential, a key,
    tenant evidence, or company information.
.DESCRIPTION
    Pure PowerShell, no external dependency. Three ways in, one rule set:
      pre-commit   no arguments: the staged version of every added, copied, modified, renamed or retyped file
                   (a symlink that became a file, or the reverse), by its name and its content. A symlink's content
                   is the path it points to.
      commit-msg   -MessageFile <file>: the message being committed, lines that start with # included (git keeps
                   them in a commit made with -m), and the author and committer it will carry
      pre-push     -Outgoing <range> -PushedObject <object>: the message, the author and committer, every file name
                   and the added lines of every commit about to leave, so a commit made with --no-verify is caught
                   before it is public. A file git shows no lines for, because it takes it for binary or a
                   .gitattributes entry says so, is read whole. A file is read as git holds it, never through a diff
                   driver's conversion. When the object pushed is an annotated tag, its name, its tagger and its
                   message are scanned too, and those of every tag it points through, even when the commit it points
                   to is already on the remote.
    A file with NUL bytes is read as UTF-32 or UTF-16 when it is text in one of them: by its byte order mark, or
    without one when it decodes cleanly to text with no control characters (for UTF-16, in the byte order that puts
    its zero bytes where Latin text has them). So UTF-16 text, which Windows PowerShell 5.1 writes by default, is
    scanned as text and not passed over as binary. Any other file with NUL bytes is binary and gets the name rules
    only; a file without one is read as before.

    Blocks: Entra client secrets, bearer tokens, private key blocks, Azure storage keys and SAS tokens, connection
    string passwords, cloud provider tokens, generic "secret = '...'" assignments, Teams and Slack webhooks, and
    files that should never be committed (.pfx, .pem, .lic, CLAUDE.local.md, anything under evidence/).

    Company information, two rules:
      1. A local deny list, built when the hook runs and never stored: every id, address, tenant name and Key Vault
         name in CLAUDE.local.md, the tenant ids, names and addresses in ~/tenantkeep/clients/*/profile.json, the
         client folder names there, and the lines of .githooks/denylist.local.txt when that file exists (one text
         per line, or re:<regex>; gitignored). A listed id is also matched by its first eight characters and a
         hyphen (an example made from it) and written without hyphens. A hit is reported by file and line; the
         text is never printed. There is no marker that lets a deny list hit through.
      2. An allow list for mail domains and Microsoft tenant names in tracked text. Fixtures use reserved names
         (anything.example, contoso, fabrikam, the Fernquill demo tenant); any other mail domain or
         <name>.onmicrosoft.com or <name>.sharepoint.com is refused.

    A line containing the marker  posture:allow-secret  skips the credential rules and the allow list, for
    documented test fixtures only. An author, committer or tagger, and a tag's name, are not fixture lines: the
    marker does nothing there. Dot-source this file to get the functions for unit tests and CI.
#>
[CmdletBinding()]
[System.Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Hook output is for the console.')]
param(
    [string] $MessageFile,
    [string] $Outgoing,
    [string] $PushedObject
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:AllowMarker = 'posture:allow-secret'
$script:DenyRule = 'company information (local deny list)'

$script:BlockedPathPatterns = @(
    @{ Name = 'certificate or key file'; Pattern = '\.(pfx|p12|pem|key|cer|crt|jks|keystore)$' }
    @{ Name = 'local notes file'; Pattern = '(^|/)CLAUDE\.local\.md$' }
    @{ Name = 'local deny list'; Pattern = '(^|/)denylist\.local\.txt$' }
    @{ Name = 'dotenv file'; Pattern = '(^|/)\.env(\..+)?$' }
    @{ Name = 'tenant evidence folder'; Pattern = '(^|/)evidence/' }
    @{ Name = 'CA snapshot folder'; Pattern = '(^|/)\d{8}-\d{4}-ca/' }
    @{ Name = 'transcript or error log'; Pattern = '(^|/)(transcript|errors)\.txt$' }
    @{ Name = 'ssh private key'; Pattern = '(^|/)id_(rsa|dsa|ecdsa|ed25519)$' }
    @{ Name = 'licence file'; Pattern = '\.lic$' }
)

$script:ContentPatterns = @(
    @{ Name = 'Entra client secret'; Pattern = '\b[A-Za-z0-9~._-]{3}8Q~[A-Za-z0-9~._-]{30,}\b' }
    @{ Name = 'JWT / bearer token'; Pattern = '\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}' }
    @{ Name = 'private key block'; Pattern = '-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY( BLOCK)?-----' }
    @{ Name = 'Azure storage account key'; Pattern = 'AccountKey=[A-Za-z0-9+/]{86}==' }
    @{ Name = 'Azure SAS token'; Pattern = '[?&]sig=[A-Za-z0-9%+/]{40,}={0,2}' }
    @{ Name = 'connection string password'; Pattern = '(?i)(^|;)\s*(password|pwd)\s*=\s*[^;''"\s$]{8,}(;|$)' }
    @{ Name = 'GitHub token'; Pattern = '\bgh[pousr]_[A-Za-z0-9]{36,}\b' }
    @{ Name = 'AWS access key id'; Pattern = '\bAKIA[0-9A-Z]{16}\b' }
    @{ Name = 'Teams or Slack webhook'; Pattern = 'https://(hooks\.slack\.com/services/|[a-z0-9-]+\.webhook\.office\.com/webhookb2/)' }
    @{ Name = 'generic secret assignment'; Pattern = '(?i)\b(client[_-]?secret|api[_-]?key|access[_-]?token|secret|password)\b\s*[:=]\s*[''"][A-Za-z0-9+/=_~.-]{16,}[''"]' }
)

# Names that are public by design: the publisher, the product, Microsoft's fictitious companies, the demo tenant.
# Mail domains may also be anything under the reserved .example top-level domain.
$script:AllowedMailDomains = @('example.com', 'example.org', 'example.net', 'contoso.com', 'fabrikam.com', 'kainor.com', 'tenantkeep.com', 'tenantkeep.app', 'github.com', 'users.noreply.github.com', 'anthropic.com')
# Microsoft's own JSON annotations, written property@odata.nextLink: a closed list, held to the whole of what follows the
# at sign and to its case, and none ends in a real top-level domain, so nothing that could be a mail domain passes with them.
$script:ODataAnnotations = @('odata.nextLink', 'odata.deltaLink', 'odata.count', 'odata.bind')
$script:AllowedTenantLabels = @('contoso', 'fabrikam', 'tenant', 'fernquilldemo', 'kainor')
$script:PublicNames = @('kainor', 'tenantkeep', 'lapslock', 'contoso', 'fabrikam', 'fernquill', 'fernquilldemo', 'example', 'tenant', 'client', 'clients', 'test', 'demo', 'sample')
# Words that say nothing about whose name it is: "Kainor LLC" is still only the publisher.
$script:GenericNameWords = @('llc', 'inc', 'ltd', 'limited', 'corp', 'corporation', 'co', 'company', 'gmbh', 'plc', 'the')

$script:GuidPattern = '[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}'
$script:MailPattern = '(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)'
# A tenant name at the start of a label: not inside a longer name, not after $ ) } > (string interpolation and
# placeholders such as "$Tenant.onmicrosoft.com" or "<tenant>-admin.sharepoint.com").
$script:TenantHostPattern = '(?<![\w$)}>.-])([A-Za-z0-9][A-Za-z0-9-]*)\.(?:(?:mail\.)?onmicrosoft\.com|sharepoint\.com)'

function Test-PostureAllowedMailDomain {
    <#
    .SYNOPSIS
        True for a mail domain fixtures and docs may use: a reserved example name, the publisher's, or an allowed tenant.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [string] $Domain)

    $d = $Domain.ToLowerInvariant().TrimEnd('.')
    if ($d -eq 'example' -or $d.EndsWith('.example')) { return $true }
    if ($d -in $script:AllowedMailDomains) { return $true }
    if ($d -match '^([a-z0-9-]+)\.(?:mail\.)?onmicrosoft\.com$') { return ($Matches[1] -in $script:AllowedTenantLabels) }
    return $false
}

function Get-PostureDenyRegex {
    <#
    .SYNOPSIS
        The local deny list as one case-insensitive regex, or $null when this machine has nothing to deny (CI, a fresh
        clone). Built from the local notes and the client folders each time the hook runs; nothing is written.
    .PARAMETER NotesPath
        CLAUDE.local.md. Every id, mail address, tenant name and Key Vault name in it is denied, and the organisation
        names read from its domains, in any spacing ("woodgrove-bank.test" also denies "Woodgrove Bank").
    .PARAMETER ClientsRoot
        ~/tenantkeep/clients. The same reading of each profile.json, plus the client folder names.
    .PARAMETER ExtraPath
        Optional lines to deny: plain text, or re:<regex>. Lines starting with # are comments.
    #>
    [CmdletBinding()]
    [OutputType([regex])]
    param(
        [string] $NotesPath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'CLAUDE.local.md'),
        [string] $ClientsRoot = (Join-Path $HOME 'tenantkeep' 'clients'),
        [string] $ExtraPath = (Join-Path $PSScriptRoot 'denylist.local.txt')
    )

    $ErrorActionPreference = 'Stop'
    $literals = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $patterns = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    # An organisation's name from a domain label or a folder name: "woodgrove-bank1" denies woodgrove bank in any spacing.
    $addName = {
        param([string] $Label)
        $words = @(($Label.ToLowerInvariant() -replace '\d+$', '') -split '[^a-z0-9]+' | Where-Object { $_ })
        if ($words.Count -eq 0 -or @($words | Where-Object { $_ -notin $script:PublicNames -and $_ -notin $script:GenericNameWords }).Count -eq 0) { return }
        if ((-join $words).Length -lt 5) { return }
        $null = $patterns.Add((@($words | ForEach-Object { [regex]::Escape($_) }) -join '[\s._-]*'))
    }
    $addText = {
        param([string] $Text)
        foreach ($m in [regex]::Matches($Text, $script:GuidPattern)) { $null = $literals.Add($m.Value) }
        foreach ($m in [regex]::Matches($Text, $script:MailPattern)) {
            $null = $literals.Add($m.Value)
            $domain = $m.Groups[1].Value
            if ($domain -notmatch '\.[A-Za-z]{2,}$' -or (Test-PostureAllowedMailDomain -Domain $domain)) { continue }
            $null = $literals.Add($domain)
            & $addName ($domain -split '\.')[0]
        }
        foreach ($m in [regex]::Matches($Text, $script:TenantHostPattern)) {
            $label = ($m.Groups[1].Value -replace '-(admin|my)$', '')
            if ($label.ToLowerInvariant() -in $script:AllowedTenantLabels) { continue }
            $null = $literals.Add($m.Value)
            & $addName $label
        }
        # Key Vault names in the usual prefix form: a vault name is a public DNS name, so it stays out of tracked text.
        foreach ($m in [regex]::Matches($Text, '(?<![A-Za-z0-9-])kv-[a-z0-9]+(?:-[a-z0-9]+)+(?![A-Za-z0-9-])')) { $null = $literals.Add($m.Value) }
    }

    if ($NotesPath -and (Test-Path -LiteralPath $NotesPath -PathType Leaf)) { & $addText (Get-Content -Raw -LiteralPath $NotesPath) }
    if ($ClientsRoot -and (Test-Path -LiteralPath $ClientsRoot -PathType Container)) {
        foreach ($dir in Get-ChildItem -LiteralPath $ClientsRoot -Directory) {
            & $addName $dir.Name
            $profilePath = Join-Path $dir.FullName 'profile.json'
            if (-not (Test-Path -LiteralPath $profilePath -PathType Leaf)) { continue }
            $text = Get-Content -Raw -LiteralPath $profilePath
            & $addText $text
            try { $name = [string](ConvertFrom-Json -InputObject $text -AsHashtable)['clientName'] } catch { $name = '' }
            if ($name) { & $addName $name }
        }
    }
    if ($ExtraPath -and (Test-Path -LiteralPath $ExtraPath -PathType Leaf)) {
        foreach ($line in Get-Content -LiteralPath $ExtraPath) {
            $t = $line.Trim()
            if (-not $t -or $t.StartsWith('#')) { continue }
            if ($t.StartsWith('re:')) { $null = $patterns.Add($t.Substring(3)) } else { $null = $literals.Add($t) }
        }
    }
    # A listed id in two more forms: its first eight characters and a hyphen, which is how an example made from it
    # starts ("<first eight>-0000-0000-0000-000000000000"), and the id written without hyphens.
    foreach ($literal in @($literals)) {
        foreach ($m in [regex]::Matches($literal, $script:GuidPattern)) {
            $null = $patterns.Add([regex]::Escape($m.Value.Substring(0, 8)) + '-')
            $null = $patterns.Add([regex]::Escape($m.Value.Replace('-', '')))
        }
    }

    $parts = @(@($literals | ForEach-Object { [regex]::Escape($_) }) + @($patterns) | Where-Object { $_ })
    if ($parts.Count -eq 0) { return $null }
    return [regex]::new('(?:' + ($parts -join '|') + ')', [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
}

function Get-PostureCachedDenyRegex {
    <#
    .SYNOPSIS
        The deny list, built once per process.
    #>
    [CmdletBinding()]
    [OutputType([regex])]
    param()

    if (-not (Get-Variable -Name PostureDenyLoaded -Scope Script -ValueOnly -ErrorAction SilentlyContinue)) {
        $script:PostureDenyRegex = Get-PostureDenyRegex
        $script:PostureDenyLoaded = $true
    }
    return $script:PostureDenyRegex
}

function Get-PostureGitBlob {
    <#
    .SYNOPSIS
        The bytes of a file as git holds it, unchanged: ":<path>" for the staged copy, "<commit>:<path>" for a
        commit's. Read from git's output stream itself, because PowerShell reads a native command's output as lines
        of text in the console's encoding, and a byte order mark does not survive that. With -Type tag, the raw
        annotated tag object instead.
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param(
        [Parameter(Mandatory)] [string] $Object,
        [ValidateSet('blob', 'tag')] [string] $Type = 'blob'
    )

    $ErrorActionPreference = 'Stop'
    $start = [System.Diagnostics.ProcessStartInfo]::new('git')
    foreach ($a in @('cat-file', $Type, $Object)) { $start.ArgumentList.Add($a) }
    # The repository PowerShell is in, which is not always the process's current folder.
    $start.WorkingDirectory = (Get-Location -PSProvider FileSystem).ProviderPath
    $start.RedirectStandardOutput = $true
    $start.UseShellExecute = $false
    $process = [System.Diagnostics.Process]::Start($start)
    try {
        $buffer = [System.IO.MemoryStream]::new()
        $process.StandardOutput.BaseStream.CopyTo($buffer)
        $process.WaitForExit()
        # Git's own message, above this one, says which file. This one does not repeat it: the name may be on the deny list.
        if ($process.ExitCode -ne 0) { throw "git cat-file could not read a file the scan needs (exit $($process.ExitCode)), so the scan cannot pass it." }
        return , $buffer.ToArray()
    }
    finally { $process.Dispose() }
}

function ConvertFrom-PostureStrictText {
    <#
    .SYNOPSIS
        Bytes decoded with an encoding that refuses what it cannot decode, or $null when it refuses them. With
        -TextOnly, also $null when the text holds a NUL or another control character that text does not have
        (tab, line ends, form feed and escape are text).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [System.Text.Encoding] $Encoding,
        [Parameter(Mandatory)] [byte[]] $Byte,
        [int] $Offset = 0,
        # Bytes left off the end: a stray byte after the last whole character.
        [int] $Trim = 0,
        [switch] $TextOnly
    )

    try { $text = $Encoding.GetString($Byte, $Offset, $Byte.Length - $Offset - $Trim) }
    catch [System.ArgumentException] { return $null }   # DecoderFallbackException: not this encoding
    if ($TextOnly -and $text -match '[\x00-\x08\x0E-\x1A\x1C-\x1F]') { return $null }
    return $text
}

function ConvertFrom-PostureFileByte {
    <#
    .SYNOPSIS
        A file's bytes as the text the scan reads. A file with a NUL byte is read as UTF-32 or UTF-16 when it is text
        in one of them, by its byte order mark or without one. Any other file is read as git's output reaches
        PowerShell, which is how the scan read a staged file until now and how it reads the pre-push diff. A line
        ends at CR, LF or CRLF, and the lines are joined with LF.
    .DESCRIPTION
        The NUL byte is the condition because a file without one was read as text before and is read the same way
        now, mark and all, so nothing that was found in it is missed. A file with one was taken for binary, and only
        its name was checked. In this order:
          1. A UTF-32 byte order mark, when the rest decodes as UTF-32. First, because the little endian one starts
             with UTF-16's.
          2. A UTF-16 byte order mark, little or big endian: read as UTF-16, as before.
          3. No mark: UTF-32, little then big endian, when the bytes decode cleanly to text with no control
             characters. UTF-32 decodes only when every fourth byte is zero, so binary data almost never passes.
          4. No mark: UTF-16 the same way, a stray last byte left out. Both byte orders decode Latin text cleanly, so the one taken is the one
             with more characters below U+0100, that is, the one that puts the zero bytes in the high half of a
             character, where Latin text has them. A file with no such character at all is not taken for UTF-16.
        Binary data that passes 3 or 4 is read as text; a hit in it refuses the commit, as a hit in any text does.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [byte[]] $Byte)

    $text = $null
    if ($Byte.Length -ge 2 -and [Array]::IndexOf($Byte, [byte]0) -ge 0) {
        $utf32 = @([System.Text.UTF32Encoding]::new($false, $false, $true), [System.Text.UTF32Encoding]::new($true, $false, $true))
        $utf16 = @([System.Text.UnicodeEncoding]::new($false, $false, $true), [System.Text.UnicodeEncoding]::new($true, $false, $true))
        if ($Byte.Length -ge 4 -and $Byte[0] -eq 0xFF -and $Byte[1] -eq 0xFE -and $Byte[2] -eq 0 -and $Byte[3] -eq 0) { $text = ConvertFrom-PostureStrictText -Encoding $utf32[0] -Byte $Byte -Offset 4 }
        elseif ($Byte.Length -ge 4 -and $Byte[0] -eq 0 -and $Byte[1] -eq 0 -and $Byte[2] -eq 0xFE -and $Byte[3] -eq 0xFF) { $text = ConvertFrom-PostureStrictText -Encoding $utf32[1] -Byte $Byte -Offset 4 }
        if ($null -eq $text) {
            if ($Byte[0] -eq 0xFF -and $Byte[1] -eq 0xFE) { $text = [System.Text.UnicodeEncoding]::new($false, $false).GetString($Byte, 2, $Byte.Length - 2) }
            elseif ($Byte[0] -eq 0xFE -and $Byte[1] -eq 0xFF) { $text = [System.Text.UnicodeEncoding]::new($true, $false).GetString($Byte, 2, $Byte.Length - 2) }
            else {
                if ($Byte.Length % 4 -eq 0) {
                    foreach ($encoding in $utf32) {
                        $text = ConvertFrom-PostureStrictText -Encoding $encoding -Byte $Byte -TextOnly
                        if ($null -ne $text) { break }
                    }
                }
                if ($null -eq $text) {
                    $best = 0
                    foreach ($encoding in $utf16) {
                        # An odd byte count: one stray byte at the end, left out.
                        $candidate = ConvertFrom-PostureStrictText -Encoding $encoding -Byte $Byte -Trim ($Byte.Length % 2) -TextOnly
                        if ($null -eq $candidate) { continue }
                        $latin = $candidate.Length - [regex]::Replace($candidate, '[\u0001-\u00FF]', '').Length
                        if ($latin -gt $best) { $best = $latin; $text = $candidate }
                    }
                }
            }
        }
    }
    if ($null -eq $text) {
        # As PowerShell reads a command's output: in the console's encoding, and without a flush at the end, so an
        # unfinished character at the very end is left out as its reader leaves it out.
        $decoder = [Console]::OutputEncoding.GetDecoder()
        $chars = [char[]]::new($decoder.GetCharCount($Byte, 0, $Byte.Length, $false))
        $null = $decoder.GetChars($Byte, 0, $Byte.Length, $chars, 0, $false)
        $text = [string]::new($chars)
    }
    $reader = [System.IO.StringReader]::new($text)
    $lines = [System.Collections.Generic.List[string]]::new()
    while ($null -ne ($line = $reader.ReadLine())) { $lines.Add($line) }
    return ($lines -join "`n")
}

function Test-PostureStagedContent {
    <#
    .SYNOPSIS
        Scans one file's content and returns a finding object per hit. Empty output means clean.
    .PARAMETER Deny
        The deny list. Default: this machine's (Get-PostureDenyRegex). Tests pass their own, or $null for none.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter()] [AllowEmptyString()] [string] $Content = '',
        [Parameter()] [AllowNull()] [regex] $Deny = (Get-PostureCachedDenyRegex),
        # The content is not a fixture line (an identity, a tag name): the allow marker does nothing.
        [switch] $NoAllowMarker
    )

    $ErrorActionPreference = 'Stop'

    foreach ($p in $script:BlockedPathPatterns) {
        if ($Path -match $p.Pattern) {
            [pscustomobject]@{ Path = $Path; Line = 0; Rule = $p.Name; Text = '(file name)' }
        }
    }
    if ($Deny -and $Deny.IsMatch($Path)) { [pscustomobject]@{ Path = '(withheld)'; Line = 0; Rule = $script:DenyRule; Text = '(file name; text withheld)' } }

    if ($Content.Contains([char]0)) { return }   # binary, path rules only

    $lineNumber = 0
    foreach ($line in ($Content -split "`r?`n")) {
        $lineNumber++
        # The deny list first, and no marker lets it through.
        if ($Deny -and $Deny.IsMatch($line)) {
            [pscustomobject]@{ Path = $Path; Line = $lineNumber; Rule = $script:DenyRule; Text = '(text withheld)' }
            continue
        }
        if (-not $NoAllowMarker -and $line.Contains($script:AllowMarker)) { continue }
        $hit = $false
        foreach ($p in $script:ContentPatterns) {
            if ($line -match $p.Pattern) {
                $shown = if ($line.Length -gt 120) { $line.Substring(0, 120) + '...' } else { $line }
                [pscustomobject]@{ Path = $Path; Line = $lineNumber; Rule = $p.Name; Text = $shown.Trim() }
                $hit = $true
                break
            }
        }
        if ($hit) { continue }
        # Mail domains and tenant names: reserved and public names only.
        $unknown = [System.Collections.Generic.List[string]]::new()
        foreach ($m in [regex]::Matches($line, $script:MailPattern)) {
            $domain = $m.Groups[1].Value
            if ($domain -cin $script:ODataAnnotations) { continue }
            # A version after an at sign (actions/checkout@v4.1.0) is not a mail domain.
            if ($domain -match '\.[A-Za-z]{2,}$' -and -not (Test-PostureAllowedMailDomain -Domain $domain)) { $unknown.Add($domain) }
        }
        if ($unknown.Count -gt 0) {
            [pscustomobject]@{ Path = $Path; Line = $lineNumber; Rule = 'mail domain not on the allow list'; Text = (@($unknown | Select-Object -Unique) -join ', ') }
            continue
        }
        foreach ($m in [regex]::Matches($line, $script:TenantHostPattern)) {
            $label = ($m.Groups[1].Value -replace '-(admin|my)$', '').ToLowerInvariant()
            if ($label -notin $script:AllowedTenantLabels) { $unknown.Add($m.Value) }
        }
        if ($unknown.Count -gt 0) { [pscustomobject]@{ Path = $Path; Line = $lineNumber; Rule = 'tenant name not on the allow list'; Text = (@($unknown | Select-Object -Unique) -join ', ') } }
    }
}

function Write-PostureScanFinding {
    <#
    .SYNOPSIS
        Prints the findings of a scan and what to do about them.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Hook,
        [Parameter(Mandatory)] [string] $What,
        [Parameter(Mandatory)] [object[]] $Finding
    )

    Write-Host "$($Hook): refusing, $What" -ForegroundColor Red
    foreach ($f in $Finding) { Write-Host ("  {0}:{1}  [{2}]  {3}" -f $f.Path, $f.Line, $f.Rule, $f.Text) }
    if (@($Finding | Where-Object { $_.Rule -eq $script:DenyRule }).Count) { Write-Host 'A deny list hit names something in CLAUDE.local.md or a client folder. Take it out; there is no marker for it.' -ForegroundColor Yellow }
    if (@($Finding | Where-Object { $_.Path -match ' (author|committer|tagger)$' }).Count) { Write-Host 'An author, committer or tagger comes from git config user.name and user.email, or from --author. Set an identity that may be public.' -ForegroundColor Yellow }
    if (@($Finding | Where-Object { $_.Rule -like '*allow list' }).Count) { Write-Host 'Fixtures use reserved names: name@contoso.example, contoso.onmicrosoft.com, contoso.sharepoint.com.' -ForegroundColor Yellow }
    # The marker lets through a line of a file or a message only: not a file name (line 0), not an identity or a tag
    # name, and never the deny list.
    $markable = @($Finding | Where-Object { $_.Rule -ne $script:DenyRule -and $_.Line -gt 0 -and $_.Path -notmatch ' (author|committer|tagger|tag name)$' })
    if ($markable.Count) { Write-Host "If a line is a documented fake used by a test, add the marker '$script:AllowMarker' to it." -ForegroundColor Yellow }
}

function Get-PostureStagedFile {
    <#
    .SYNOPSIS
        The staged files pre-commit scans, each with its mode in the index: every file added, copied, changed,
        renamed or retyped (T: a symlink that became a file, or the reverse), a renamed or copied one by its new
        name. A submodule has mode 160000; a symlink, 120000, is read as the path it points to, which is its content
        in git.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $ErrorActionPreference = 'Stop'
    # Renamed files too (R): git takes a moved file that was also changed for a rename. --raw -z gives
    # ":<old mode> <new mode> <old id> <new id> <status>" and then the name, or for a rename or a copy the old and the
    # new name, each field ended by NUL.
    $fields = @((git diff --cached --raw -z --no-color --diff-filter=ACMRT | Out-String) -split "`0")
    for ($i = 0; $i -lt $fields.Count; $i++) {
        $m = [regex]::Match($fields[$i], '^\s*:\d{6} (\d{6}) \S+ \S+ ([ACMRT])\d*$')
        if (-not $m.Success) { continue }
        if ($m.Groups[2].Value -in 'R', 'C') { $i++ }
        $i++
        if ($i -lt $fields.Count -and $fields[$i]) { [pscustomobject]@{ Path = $fields[$i]; Mode = $m.Groups[1].Value } }
    }
}

function Invoke-PostureStagedScan {
    <#
    .SYNOPSIS
        pre-commit: scans the staged files. Returns the exit code.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param()

    $ErrorActionPreference = 'Stop'
    $staged = @(Get-PostureStagedFile)
    $findings = foreach ($file in $staged) {
        if ($file.Path -eq '.githooks/Test-StagedSecrets.ps1') { continue }   # the pattern list would match itself
        # A submodule is a commit id in the index, with no file to read; its name is still held to the rules.
        $content = if ($file.Mode -eq '160000') { '' } else { ConvertFrom-PostureFileByte -Byte (Get-PostureGitBlob -Object ":$($file.Path)") }
        Test-PostureStagedContent -Path $file.Path -Content $content
    }

    if ($findings) {
        Write-PostureScanFinding -Hook 'pre-commit' -What 'possible secret, tenant data or company information staged:' -Finding @($findings)
        return 1
    }
    Write-Host "pre-commit: scan clean ($($staged.Count) file(s))"
    return 0
}

function Test-PostureCommitMessage {
    <#
    .SYNOPSIS
        Scans a commit message, every line of it, and returns a finding object per hit.
    .DESCRIPTION
        Lines that start with # are scanned too: git keeps them in a commit made with -m or -F, and the hook cannot
        tell such a message from one whose comment lines git is about to strip. So a message is also refused for a
        line git would have stripped.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Message,
        [string] $Label = 'commit message',
        [Parameter()] [AllowNull()] [regex] $Deny = (Get-PostureCachedDenyRegex)
    )

    Test-PostureStagedContent -Path $Label -Content $Message -Deny $Deny
}

function Test-PostureIdentity {
    <#
    .SYNOPSIS
        Scans one identity published with a commit or a tag, as every hook reads it: "Name <address>", with the date
        git var and a tag object put after it left out. The allow marker does nothing here.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Label,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $Ident,
        [Parameter()] [AllowNull()] [regex] $Deny = (Get-PostureCachedDenyRegex)
    )

    # "Name <address> 1764000000 +0000": the date is not part of who it is.
    Test-PostureStagedContent -Path $Label -Content ($Ident -replace '\s+\d+\s+[+-]\d{4}\s*$', '') -Deny $Deny -NoAllowMarker
}

function Test-PostureCommitIdentity {
    <#
    .SYNOPSIS
        commit-msg: scans the author and the committer the commit will carry, both published with it. Returns a
        finding object per hit.
    .DESCRIPTION
        git var gives each as git commit will write it: git commit puts an --author, or the author of the commit
        being amended, in the hook's environment, and the committer comes from the same settings and variables.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter()] [AllowNull()] [regex] $Deny = (Get-PostureCachedDenyRegex))

    $ErrorActionPreference = 'Stop'
    foreach ($role in 'author', 'committer') {
        $ident = [string](git var "GIT_$($role.ToUpperInvariant())_IDENT")
        if ($LASTEXITCODE -ne 0 -or -not $ident) { throw "commit-msg: git var gave no $role, so the $role cannot be scanned." }
        Test-PostureIdentity -Label "commit $role" -Ident $ident -Deny $Deny
    }
}

function Invoke-PostureMessageScan {
    <#
    .SYNOPSIS
        commit-msg: scans the message file git hands over, and the author and committer. Returns the exit code.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)] [string] $Path)

    $ErrorActionPreference = 'Stop'
    $findings = @(Test-PostureCommitMessage -Message ([string](Get-Content -Raw -LiteralPath $Path))) + @(Test-PostureCommitIdentity)
    if ($findings.Count -gt 0) {
        Write-PostureScanFinding -Hook 'commit-msg' -What 'the commit message, its author or its committer carries a possible secret or company information:' -Finding $findings
        return 1
    }
    return 0
}

function Get-PostureBinaryChange {
    <#
    .SYNOPSIS
        The files a commit adds, copies, changes, renames or retypes that git shows no lines for because it takes
        them for binary (UTF-16 text among them for its NUL bytes) or a .gitattributes entry such as -diff says so.
        A renamed or copied file by its new name.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Commit)

    $ErrorActionPreference = 'Stop'
    # --numstat -z: "added<TAB>deleted<TAB>name" per file, with "-" for both counts when git takes it for binary. A
    # rename or a copy has no name there; the old and the new name are the next two fields.
    $fields = @((git show --format= --numstat -z --no-textconv --diff-filter=ACMRT $Commit | Out-String) -split "`0")
    for ($i = 0; $i -lt $fields.Count; $i++) {
        $m = [regex]::Match($fields[$i], '^\s*(-|\d+)\t(-|\d+)\t(.*)$')
        if (-not $m.Success) { continue }
        $name = $m.Groups[3].Value
        if (-not $name -and $i + 2 -lt $fields.Count) { $name = $fields[$i + 2]; $i += 2 }
        if ($m.Groups[1].Value -eq '-' -and $name) { $name }
    }
}

function Test-PostureOutgoingCommit {
    <#
    .SYNOPSIS
        Scans the commits a push would publish: each message, author and committer, each added, copied, changed,
        renamed or retyped file name, each added line, and the whole of each such file git takes for binary. Returns
        a finding object per hit, with the commit in Path.
    .DESCRIPTION
        The message is scanned whole, lines that start with # too: they are in the commit as published. The diff is
        git's own, with no diff driver's conversion (--no-textconv, --no-ext-diff), so a .gitattributes entry cannot
        show the scan something other than what git holds.
    .PARAMETER Range
        What git rev-list takes: "<remote sha>..<local sha>", or "<local sha> --not --remotes" for a new branch.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Range,
        [Parameter()] [AllowNull()] [regex] $Deny = (Get-PostureCachedDenyRegex)
    )

    $ErrorActionPreference = 'Stop'
    $revArgs = @($Range -split '\s+' | Where-Object { $_ })
    $commits = @(git rev-list @revArgs)
    if ($LASTEXITCODE -ne 0) { throw "git rev-list $Range failed." }
    foreach ($sha in $commits) {
        $short = $sha.Substring(0, 7)
        Test-PostureStagedContent -Path "$short message" -Content ((git log -1 --format=%B $sha) -join "`n") -Deny $Deny
        # The author and the committer are published with the commit.
        $who = @(git log -1 --format='%an <%ae>%n%cn <%ce>' $sha)
        Test-PostureIdentity -Label "$short author" -Ident $who[0] -Deny $Deny
        Test-PostureIdentity -Label "$short committer" -Ident $who[1] -Deny $Deny
        # Added lines per file, from a zero-context diff. Deleted lines and context are not published by this commit.
        $file = $null
        $added = [System.Collections.Generic.List[string]]::new()
        $flush = {
            if ($file -and $file -ne '.githooks/Test-StagedSecrets.ps1') { Test-PostureStagedContent -Path "$short $file" -Content ($added -join "`n") -Deny $Deny }
            $added.Clear()
        }
        # A retyped file shows as the old one deleted and the new one added; the added side is read like any other.
        foreach ($line in @(git show --format= --unified=0 --no-color --no-ext-diff --no-textconv --diff-filter=ACMRT $sha)) {
            if ($line.StartsWith('+++ ')) { . $flush; $file = $(if ($line -eq '+++ /dev/null') { $null } else { $line.Substring(4) -replace '^b/', '' }); continue }
            if ($line.StartsWith('diff --git ')) { . $flush; $file = $null; continue }
            if ($file -and $line.StartsWith('+')) { $added.Add($line.Substring(1)) }
        }
        . $flush
        # Every file name, a binary file's too, is held to the path rules and the deny list. The rules are matched on
        # the name alone, as in pre-commit, since most start at the beginning of the name; the commit goes into the
        # finding afterwards. A deny list hit keeps its withheld path.
        foreach ($name in @(git show --format= --name-only -z --diff-filter=ACMRT $sha | ForEach-Object { $_ -split "`0" } | Where-Object { $_ })) {
            foreach ($hit in @(Test-PostureStagedContent -Path $name -Content '' -Deny $Deny)) {
                if ($hit.Path -eq $name) { $hit.Path = "$short $name" }
                $hit
            }
        }
        # A file git takes for binary has no added lines. It is read whole, by its byte order mark, so UTF-16 text
        # is scanned as text; a file that is binary after all gets the name rules only, as above.
        foreach ($name in @(Get-PostureBinaryChange -Commit $sha)) {
            # A file retyped to a submodule shows as binary too, but a submodule is a commit id with no file to read,
            # and that commit is usually not in this repository; its name was held to the rules above. Decided by the
            # mode in the commit's tree, as pre-commit decides by the mode in the index. Anything else is read, and
            # a file that cannot be read stops the push.
            $entry = (@(git ls-tree -z --full-tree $sha -- $name) -join '') -split "`0" | Select-Object -First 1
            if ($LASTEXITCODE -ne 0) { throw 'git ls-tree could not list a file the scan needs, so the scan cannot pass it.' }
            if ($entry -match '^160000 ') { continue }
            Test-PostureStagedContent -Path "$short $name" -Content (ConvertFrom-PostureFileByte -Byte (Get-PostureGitBlob -Object "$($sha):$name")) -Deny $Deny
        }
    }
}

function Test-PostureOutgoingTag {
    <#
    .SYNOPSIS
        Scans an annotated tag a push would publish, and every tag it points through: each one's name, tagger and
        message. Returns a finding object per hit, with the tag object in Path. Nothing for an object that is not a
        tag (a branch, a lightweight tag): its commits are Test-PostureOutgoingCommit's.
    .DESCRIPTION
        The tag object is published whatever it points to, so it is scanned even when its commit is already on the
        remote and the push carries no commit at all. The message is scanned whole, lines that start with # too, and
        the signature a signed tag ends with.
    .PARAMETER Object
        The object the pushed ref points to, as pre-push hands it over.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string] $Object,
        [Parameter()] [AllowNull()] [regex] $Deny = (Get-PostureCachedDenyRegex)
    )

    $ErrorActionPreference = 'Stop'
    $current = $Object
    while ($true) {
        $type = [string](git cat-file -t $current)
        if ($LASTEXITCODE -ne 0) { throw 'git cat-file could not read an object being pushed, so the scan cannot pass it.' }
        if ($type.Trim() -ne 'tag') { return }
        $short = $current.Substring(0, [Math]::Min(7, $current.Length))
        $lines = @((ConvertFrom-PostureFileByte -Byte (Get-PostureGitBlob -Object $current -Type tag)) -split "`n")
        # "object <id>", "type <type>", "tag <name>", "tagger <ident>", a blank line, then the message.
        $next = $null
        $i = 0
        for (; $i -lt $lines.Count -and $lines[$i]; $i++) {
            if ($lines[$i] -match '^object (\S+)$') { $next = $Matches[1] }
            elseif ($lines[$i].StartsWith('tag ')) { Test-PostureStagedContent -Path "$short tag name" -Content $lines[$i].Substring(4) -Deny $Deny -NoAllowMarker }
            elseif ($lines[$i].StartsWith('tagger ')) { Test-PostureIdentity -Label "$short tagger" -Ident $lines[$i].Substring(7) -Deny $Deny }
        }
        # The message to the end, a signed tag's signature too: a line that only looks like the start of one must not
        # end the scan, and a signature's base64 matches none of the rules.
        Test-PostureStagedContent -Path "$short tag message" -Content (@($lines | Select-Object -Skip ($i + 1)) -join "`n") -Deny $Deny
        if (-not $next) { throw 'A tag being pushed names no object, so the scan cannot follow it.' }
        $current = $next
    }
}

function Invoke-PostureOutgoingScan {
    <#
    .SYNOPSIS
        pre-push: scans the commits about to leave, and the annotated tag when the pushed ref points to one. Returns
        the exit code.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)] [string] $Range,
        [string] $PushedObject
    )

    $ErrorActionPreference = 'Stop'
    # The same finding from a file name rule and from the diff is reported once.
    $all = @(Test-PostureOutgoingCommit -Range $Range)
    if ($PushedObject) { $all += @(Test-PostureOutgoingTag -Object $PushedObject) }
    $findings = @($all | Sort-Object Path, Line, Rule -Unique)
    if ($findings.Count -gt 0) {
        Write-PostureScanFinding -Hook 'pre-push' -What 'a commit about to be pushed carries a possible secret or company information:' -Finding $findings
        Write-Host 'The commit is in the history being pushed even when a later commit removed the text: rewrite it before pushing.' -ForegroundColor Yellow
        return 1
    }
    Write-Host 'pre-push: outgoing commits and tags scan clean'
    return 0
}

if ($MyInvocation.InvocationName -ne '.') {
    if ($MessageFile) { exit (Invoke-PostureMessageScan -Path $MessageFile) }
    if ($Outgoing) { exit (Invoke-PostureOutgoingScan -Range $Outgoing -PushedObject $PushedObject) }
    exit (Invoke-PostureStagedScan)
}
