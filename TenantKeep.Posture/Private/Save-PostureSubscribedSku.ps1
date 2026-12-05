# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Save-PostureSubscribedSku {
    <#
    .SYNOPSIS
        Reads the tenant's subscription list (Graph v1.0 subscribedSkus) and writes 01-subscribed-skus.json, the list
        as Graph sent it, with 01-subscribed-skus.csv beside it for people to open. Returns the JSON file's path.
    .DESCRIPTION
        One read for the two places that take it: the Entra collector, and Export-PostureCaSnapshot, so that a
        snapshot on its own says which licences the tenant holds and the Conditional Access checks that need one can
        be judged (Get-PostureSubscriptionLicence). Directory.Read.All covers it, as it does the rest of the snapshot.
        Both files are written whole or not at all (Write-PostureEvidence, then a .part file renamed for the CSV). An
        empty list (a tenant with no subscription) is written as [] and a CSV of the header line alone. A read that
        fails throws before anything is written; the caller runs this inside Invoke-PostureStep, which
        records the failure.
    .PARAMETER Folder
        The evidence folder to write into.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string] $Folder)

    $ErrorActionPreference = 'Stop'
    $skus = @(Invoke-PostureGraphRequest -Uri 'subscribedSkus' -ApiVersion 'v1.0')
    $flat = @($skus | ForEach-Object {
            [ordered]@{
                # A table for people to open; the JSON beside it is the list as Graph sent it, so this is read with
                # Get-PostureValue and a property Graph did not send is an empty cell.
                SkuPartNumber = (Get-PostureValue $_ 'skuPartNumber'); SkuId = (Get-PostureValue $_ 'skuId'); CapabilityStatus = (Get-PostureValue $_ 'capabilityStatus'); ConsumedUnits = (Get-PostureValue $_ 'consumedUnits')
                Enabled = (Get-PostureValue $_ 'prepaidUnits.enabled'); Suspended = (Get-PostureValue $_ 'prepaidUnits.suspended'); Warning = (Get-PostureValue $_ 'prepaidUnits.warning')
                ServicePlans = (@(Get-PostureValue $_ 'servicePlans' | Where-Object { (Get-PostureValue $_ 'provisioningStatus') -eq 'Success' } | ForEach-Object { Get-PostureValue $_ 'servicePlanName' }) -join ';')
            }
        })
    $json = Write-PostureEvidence -Folder $Folder -Name '01-subscribed-skus' -InputObject $skus -AsArray
    $skuCsv = Join-Path $Folder '01-subscribed-skus.csv'
    # A tenant with no subscription: Graph's answer is an empty list, which the JSON keeps as []. Export-Csv has no row
    # to take the columns from, so the CSV is the header line alone, which a reader opens as a table with no rows.
    if ($flat.Count -eq 0) {
        $columns = 'SkuPartNumber', 'SkuId', 'CapabilityStatus', 'ConsumedUnits', 'Enabled', 'Suspended', 'Warning', 'ServicePlans'
        [System.IO.File]::WriteAllText("$skuCsv.part", ((@($columns | ForEach-Object { '"' + $_ + '"' }) -join ',') + [Environment]::NewLine), [System.Text.UTF8Encoding]::new($false))
    }
    else { @($flat | ForEach-Object { [pscustomobject]$_ }) | Export-Csv -Path "$skuCsv.part" }
    [System.IO.File]::Move("$skuCsv.part", $skuCsv, $true)
    return $json
}
