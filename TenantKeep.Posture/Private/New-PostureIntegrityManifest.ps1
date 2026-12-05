# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.

# Writes the signed release manifest, integrity.json (docs/licensing.md, Hardening). The file list, the canonical form
# and the check itself are in TenantKeep.Posture.psm1, which verifies the manifest before any file here is loaded; this
# function uses those same definitions, so what the build signs is what the import verifies.

function New-PostureIntegrityManifest {
    <#
    .SYNOPSIS
        Writes integrity.json into a staged module folder. Build-time only (build.ps1 -Task Integrity); needs the private
        key as a PEM path or a -Signer scriptblock that takes the canonical bytes and returns the signature bytes (Key Vault).
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string] $ModuleRoot,
        [Parameter(Mandatory)] [string] $KeyId,
        [string] $PrivateKeyPath,
        [scriptblock] $Signer
    )
    $ErrorActionPreference = 'Stop'
    if (-not $PrivateKeyPath -and -not $Signer) { throw 'New-PostureIntegrityManifest needs -PrivateKeyPath or -Signer.' }
    $root = (Resolve-Path -LiteralPath $ModuleRoot).Path
    $version = [string](Import-PowerShellDataFile -Path (Join-Path $root 'TenantKeep.Posture.psd1')).ModuleVersion
    $manifest = [ordered]@{ format = 'tenantkeep-integrity/1'; version = $version; generatedUtc = [datetime]::UtcNow.ToString('o'); keyId = $KeyId; files = $null; algorithm = 'ES256'; signature = $null }
    $files = Get-PostureIntegrityFileList -ModuleRoot $root
    # Ordinal keys, as the file list's: [ordered]@{} would fold two file names that differ only in case into one.
    $ordered = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    foreach ($k in @($files.get_Keys() | Sort-Object -Culture ([cultureinfo]::InvariantCulture))) {
        # The same rule the import applies: a path that could stand for two lines of the canonical form is never signed.
        $problem = Get-PostureIntegrityEntryProblem -Path $k -Hash $files[$k]
        if ($problem) { throw "The module folder cannot be signed: $problem ($k)." }
        $ordered[$k] = $files[$k]
    }
    $manifest.files = $ordered
    $bytes = ConvertTo-PostureIntegrityCanonical -Manifest $manifest
    if ($Signer) { $sig = [byte[]](& $Signer $bytes) }
    else {
        $ecdsa = [System.Security.Cryptography.ECDsa]::Create()
        $ecdsa.ImportFromPem((Get-Content -Raw -LiteralPath $PrivateKeyPath))
        $sig = $ecdsa.SignData($bytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    }
    $manifest.signature = [Convert]::ToBase64String($sig)
    $path = Join-Path $root 'integrity.json'
    if ($PSCmdlet.ShouldProcess($path, 'Write integrity manifest')) { [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $manifest -Depth 5) + "`n", [System.Text.UTF8Encoding]::new($false)) }
    return $path
}
