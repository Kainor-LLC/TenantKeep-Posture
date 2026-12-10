# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
function Get-AzureFixtureQuery {
    <#
    .SYNOPSIS
        Synthetic Resource Graph answers by query text, for mocking Invoke-PostureAzureQuery. Every value is made up.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Query)

    $o = { param([hashtable] $h) [pscustomobject]$h }
    switch -Regex ($Query) {
        # Azure AI accounts by kind: one Azure OpenAI account and two Speech accounts in sub-1.
        'cognitiveservices/accounts.*by subscriptionId, kind' { & $o @{ subscriptionId = 'sub-1'; kind = 'OpenAI'; Count = 1 }; & $o @{ subscriptionId = 'sub-1'; kind = 'SpeechServices'; Count = 2 }; break }
        # Network security policies. A Premium firewall policy that only alerts on threat intelligence and has no TLS
        # inspection, beside a Standard one that denies; an Application Gateway WAF policy in Detection with no flood
        # rules, beside one that is attached to nothing; a Front Door Premium policy with everything on.
        # Public IPs and what they are attached to. pip-web inherits from a network with no DDoS plan; pip-fw has its own
        # protection; pip-lb inherits, through a load balancer and the interface behind it, from a network that has a
        # plan; pip-odd is attached to something this run cannot place; pip-spare is attached to nothing.
        "publicipaddresses'.*ddosSettings" {
            & $o @{ id = '/subscriptions/sub-1/resourcegroups/rg-web/providers/microsoft.network/publicipaddresses/pip-web'; name = 'pip-web'; subscriptionId = 'sub-1'; resourceGroup = 'rg-web'; mode = 'VirtualNetworkInherited'; ipConfig = '/subscriptions/sub-1/resourcegroups/rg-web/providers/microsoft.network/networkinterfaces/nic-web/ipconfigurations/ipconfig1' }
            & $o @{ id = '/subscriptions/sub-1/resourcegroups/rg-net/providers/microsoft.network/publicipaddresses/pip-fw'; name = 'pip-fw'; subscriptionId = 'sub-1'; resourceGroup = 'rg-net'; mode = 'Enabled'; ipConfig = '/subscriptions/sub-1/resourcegroups/rg-net/providers/microsoft.network/azurefirewalls/fw1/azurefirewallipconfigurations/c1' }
            & $o @{ id = '/subscriptions/sub-1/resourcegroups/rg-app/providers/microsoft.network/publicipaddresses/pip-lb'; name = 'pip-lb'; subscriptionId = 'sub-1'; resourceGroup = 'rg-app'; mode = 'VirtualNetworkInherited'; ipConfig = '/subscriptions/sub-1/resourcegroups/rg-app/providers/microsoft.network/loadbalancers/lb1/frontendipconfigurations/fe' }
            & $o @{ id = '/subscriptions/sub-1/resourcegroups/rg-x/providers/microsoft.network/publicipaddresses/pip-odd'; name = 'pip-odd'; subscriptionId = 'sub-1'; resourceGroup = 'rg-x'; mode = 'VirtualNetworkInherited'; ipConfig = '/subscriptions/sub-1/resourcegroups/rg-x/providers/microsoft.network/somethings/x/ipconfigurations/y' }
            & $o @{ id = '/subscriptions/sub-1/resourcegroups/rg-x/providers/microsoft.network/publicipaddresses/pip-spare'; name = 'pip-spare'; subscriptionId = 'sub-1'; resourceGroup = 'rg-x'; mode = ''; ipConfig = '' }
            break
        }
        "mv-expand ipc = properties\.ipConfigurations" {
            & $o @{ owner = '/subscriptions/sub-1/resourcegroups/rg-web/providers/microsoft.network/networkinterfaces/nic-web'; vnet = '/subscriptions/sub-1/resourcegroups/rg-net/providers/microsoft.network/virtualnetworks/vnet-prod' }
            & $o @{ owner = '/subscriptions/sub-1/resourcegroups/rg-net/providers/microsoft.network/azurefirewalls/fw1'; vnet = '/subscriptions/sub-1/resourcegroups/rg-net/providers/microsoft.network/virtualnetworks/vnet-hub' }
            & $o @{ owner = '/subscriptions/sub-1/resourcegroups/rg-app/providers/microsoft.network/networkinterfaces/nic-app'; vnet = '/subscriptions/sub-1/resourcegroups/rg-net/providers/microsoft.network/virtualnetworks/vnet-hub' }
            break
        }
        "gatewayIPConfigurations" { @(); break }
        "backendAddressPools" { & $o @{ owner = '/subscriptions/sub-1/resourcegroups/rg-app/providers/microsoft.network/loadbalancers/lb1'; nic = '/subscriptions/sub-1/resourcegroups/rg-app/providers/microsoft.network/networkinterfaces/nic-app' }; break }
        "virtualnetworks'.*enableDdosProtection" {
            & $o @{ vnet = '/subscriptions/sub-1/resourcegroups/rg-net/providers/microsoft.network/virtualnetworks/vnet-prod'; name = 'vnet-prod'; ddos = $false }
            & $o @{ vnet = '/subscriptions/sub-1/resourcegroups/rg-net/providers/microsoft.network/virtualnetworks/vnet-hub'; name = 'vnet-hub'; ddos = $true }
            break
        }
        # The Front Door profiles: a Premium one fd-main is attached to, and a Standard one.
        "microsoft\.cdn/profiles' \| where" {
            & $o @{ id = '/subscriptions/sub-2/resourceGroups/rg-edge/providers/Microsoft.Cdn/profiles/fd1'; name = 'fd1'; subscriptionId = 'sub-2'; resourceGroup = 'rg-edge'; sku = 'Premium_AzureFrontDoor' }
            & $o @{ id = '/subscriptions/sub-2/resourceGroups/rg-edge/providers/Microsoft.Cdn/profiles/fd-small'; name = 'fd-small'; subscriptionId = 'sub-2'; resourceGroup = 'rg-edge'; sku = 'Standard_AzureFrontDoor' }
            break
        }
        # What the diagnostic settings are read for: a firewall, a gateway with a WAF and a Front Door profile.
        "microsoft\.cdn/profiles'" {
            # As Resource Graph lists them: the type in whatever case it keeps, the gateway's tier, the profile's SKU.
            # A gateway without a web application firewall and a classic CDN profile are listed too and left out.
            & $o @{ id = '/subscriptions/sub-1/resourceGroups/rg-net/providers/Microsoft.Network/azureFirewalls/fw1'; name = 'fw1'; type = 'microsoft.network/azurefirewalls'; subscriptionId = 'sub-1'; resourceGroup = 'rg-net'; tier = 'Standard'; skuName = '' }
            & $o @{ id = '/subscriptions/sub-1/resourceGroups/rg-web/providers/Microsoft.Network/applicationGateways/agw1'; name = 'agw1'; type = 'Microsoft.Network/applicationGateways'; subscriptionId = 'sub-1'; resourceGroup = 'rg-web'; tier = 'WAF_v2'; skuName = '' }
            & $o @{ id = '/subscriptions/sub-1/resourceGroups/rg-web/providers/Microsoft.Network/applicationGateways/agw-plain'; name = 'agw-plain'; type = 'microsoft.network/applicationgateways'; subscriptionId = 'sub-1'; resourceGroup = 'rg-web'; tier = 'Standard_v2'; skuName = '' }
            & $o @{ id = '/subscriptions/sub-2/resourceGroups/rg-edge/providers/Microsoft.Cdn/profiles/fd1'; name = 'fd1'; type = 'microsoft.cdn/profiles'; subscriptionId = 'sub-2'; resourceGroup = 'rg-edge'; tier = ''; skuName = 'Premium_AzureFrontDoor' }
            & $o @{ id = '/subscriptions/sub-2/resourceGroups/rg-edge/providers/Microsoft.Cdn/profiles/cdn-old'; name = 'cdn-old'; type = 'microsoft.cdn/profiles'; subscriptionId = 'sub-2'; resourceGroup = 'rg-edge'; tier = ''; skuName = 'Standard_Microsoft' }
            break
        }
        "microsoft\.network/firewallpolicies'" {
            & $o @{ name = 'fw-hub'; subscriptionId = 'sub-1'; resourceGroup = 'rg-net'; tier = 'Premium'; threatIntelMode = 'Alert'; idpsMode = 'Deny'; tlsCa = ''; firewalls = 1 }
            & $o @{ name = 'fw-edge'; subscriptionId = 'sub-1'; resourceGroup = 'rg-net'; tier = 'Standard'; threatIntelMode = 'Deny'; idpsMode = ''; tlsCa = ''; firewalls = 1 }
            break
        }
        "applicationgatewaywebapplicationfirewallpolicies'" {
            & $o @{ name = 'waf-shop'; subscriptionId = 'sub-1'; resourceGroup = 'rg-web'; attached = 1; state = 'Enabled'; mode = 'Detection'; bodyCheck = 'true'; ruleSets = @((& $o @{ ruleSetType = 'OWASP'; ruleSetVersion = '3.2' }), (& $o @{ ruleSetType = 'Microsoft_BotManagerRuleSet'; ruleSetVersion = '1.1' })); customRules = @((& $o @{ name = 'limit'; ruleType = 'RateLimitRule'; state = 'Enabled'; action = 'Block' }), (& $o @{ name = 'old-challenge'; ruleType = 'MatchRule'; state = 'Disabled'; action = 'JSChallenge' })) }
            & $o @{ name = 'waf-unused'; subscriptionId = 'sub-1'; resourceGroup = 'rg-web'; attached = 0; state = 'Disabled'; mode = 'Detection'; bodyCheck = 'false'; ruleSets = @(); customRules = @() }
            break
        }
        "frontdoorwebapplicationfirewallpolicies'" {
            & $o @{ name = 'fd-main'; subscriptionId = 'sub-2'; resourceGroup = 'rg-edge'; sku = 'Premium_AzureFrontDoor'; attached = 2; securityPolicies = @((& $o @{ id = '/subscriptions/sub-2/resourceGroups/rg-edge/providers/Microsoft.Cdn/profiles/fd1/securityPolicies/all-domains' })); state = 'Enabled'; mode = 'Prevention'; bodyCheck = 'Enabled'; ruleSets = @((& $o @{ ruleSetType = 'Microsoft_DefaultRuleSet' }), (& $o @{ ruleSetType = 'Microsoft_BotManagerRuleSet' }), (& $o @{ ruleSetType = 'Microsoft_HTTPDDoSRuleSet' })); customRules = @((& $o @{ ruleType = 'RateLimitRule'; enabledState = 'Enabled'; action = 'Block' }), (& $o @{ ruleType = 'MatchRule'; enabledState = 'Enabled'; action = 'JSChallenge' }), (& $o @{ ruleType = 'MatchRule'; enabledState = 'Enabled'; action = 'Captcha' })) }
            break
        }
        "microsoft\.resources/subscriptions'" { & $o @{ subscriptionId = 'sub-1'; name = 'Prod'; state = 'Enabled'; chain = @(@{ displayName = 'Landing zones'; name = 'lz' }, @{ displayName = 'Tenant Root Group'; name = 'root' }) }; & $o @{ subscriptionId = 'sub-2'; name = 'Sandbox'; state = 'Enabled'; chain = @(@{ displayName = 'Tenant Root Group'; name = 'root' }) }; break }
        # The root management group, whose name is the tenant's id. TKP_AZ_MGROOT 'none': the sign-in does not see it.
        "managementgroups' \| where name =~ tostring\(tenantId\)" { if ($env:TKP_AZ_MGROOT -ne 'none') { & $o @{ name = 'tenant-guid' } }; break }
        "microsoft\.management/managementgroups'" { & $o @{ name = 'lz'; displayName = 'Landing zones'; parent = 'root' }; break }
        "microsoft\.security/securescores'" { & $o @{ subscriptionId = 'sub-1'; name = 'ascScore'; current = 30.5; max = 58; percentage = 0.53 }; break }
        "microsoft\.security/assessments'.*summarize Count" { & $o @{ subscriptionId = 'sub-1'; status = 'Unhealthy'; severity = 'High'; Count = 4 }; break }
        "microsoft\.security/assessments'" { & $o @{ displayName = 'Management ports should be closed'; severity = 'High'; assessmentType = 'BuiltIn'; Affected = 3 }; break }
        # Policy states: two subscriptions, and the assignments most resources break. More specific than the next rows, so first.
        "policyinsights/policystates'.*by subscriptionId" { & $o @{ subscriptionId = 'sub-1'; Resources = 40; NonCompliant = 12 }; & $o @{ subscriptionId = 'sub-2'; Resources = 10; NonCompliant = 3 }; break }
        "policyinsights/policystates'.*by assignmentId" { & $o @{ assignmentId = '/providers/microsoft.management/managementgroups/lz/providers/microsoft.authorization/policyassignments/mcsb'; assignment = 'mcsb'; Resources = 11 }; & $o @{ assignmentId = '/subscriptions/sub-2/providers/microsoft.authorization/policyassignments/tags'; assignment = 'tags'; Resources = 4 }; break }
        # Azure Lighthouse: a partner with Contributor on a subscription, one that only reads a resource group, and an assignment whose definition cannot be read.
        # Asked of any other table, Azure answers Bad Request (a live run met that with the table's name misspelt).
        "^(?!managedservicesresources \|).*managedservices/registration" { throw "Operation returned an invalid status code 'BadRequest'" }
        "managedservices/registrationassignments'" {
            & $o @{ id = '/subscriptions/sub-1/providers/Microsoft.ManagedServices/registrationAssignments/a1'; subscriptionId = 'sub-1'; resourceGroup = ''; definitionId = '/subscriptions/sub-1/providers/microsoft.managedservices/registrationdefinitions/d1' }
            & $o @{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.ManagedServices/registrationAssignments/a2'; subscriptionId = 'sub-1'; resourceGroup = 'rg1'; definitionId = '/subscriptions/sub-1/providers/microsoft.managedservices/registrationdefinitions/d2' }
            & $o @{ id = '/subscriptions/sub-2/providers/Microsoft.ManagedServices/registrationAssignments/a3'; subscriptionId = 'sub-2'; resourceGroup = ''; definitionId = '/subscriptions/sub-2/providers/microsoft.managedservices/registrationdefinitions/gone' }
            break
        }
        "managedservices/registrationdefinitions'" {
            & $o @{ definitionId = '/subscriptions/sub-1/providers/microsoft.managedservices/registrationdefinitions/d1'; offer = 'Managed Azure'; managedByTenantId = '99999999-9999-9999-9999-999999999999'; managedByTenantName = 'Fabrikam Managed Services'; authorizations = @(@{ principalId = 'p1'; roleDefinitionId = 'b24988ac-6180-42a0-ab88-20f7382dd24c' }, @{ principalId = 'p2'; roleDefinitionId = '/subscriptions/x/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7' }); eligible = @() }
            & $o @{ definitionId = '/subscriptions/sub-1/providers/microsoft.managedservices/registrationdefinitions/d2'; offer = 'Monitoring'; managedByTenantId = '88888888-8888-8888-8888-888888888888'; managedByTenantName = 'Northwind Monitoring'; authorizations = @(@{ principalId = 'p3'; roleDefinitionId = '43d0d8ad-25c7-4714-9337-8ba259a9fe05' }); eligible = $null }
            break
        }
        "microsoft\.authorization/policyassignments'" { & $o @{ id = '/providers/Microsoft.Management/managementGroups/lz/providers/Microsoft.Authorization/policyAssignments/mcsb'; name = 'mcsb'; displayName = 'Microsoft cloud security benchmark'; scope = '/providers/Microsoft.Management/managementGroups/lz'; policyDefinitionId = '/providers/Microsoft.Authorization/policySetDefinitions/1f3afdf9-d0c9-4c3d-847f-89da613e70a8'; enforcementMode = 'Default' }; & $o @{ id = '/subscriptions/sub-1/providers/Microsoft.Authorization/policyAssignments/tags'; name = 'tags'; displayName = 'Require owner tag'; scope = '/subscriptions/sub-1'; policyDefinitionId = '/providers/Microsoft.Authorization/policyDefinitions/custom-tags'; enforcementMode = 'Default' }; break }
        "microsoft\.authorization/roledefinitions'" { & $o @{ id = '/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635'; roleName = 'Owner'; roleType = 'BuiltInRole'; actions = @('*'); dataActions = @() }; & $o @{ id = '/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c'; roleName = 'Contributor'; roleType = 'BuiltInRole'; actions = @('*'); dataActions = @() }; & $o @{ id = '/subscriptions/sub-1/providers/Microsoft.Authorization/roleDefinitions/custom-1'; roleName = 'Everything'; roleType = 'CustomRole'; actions = @('*'); dataActions = @() }; break }
        "microsoft\.authorization/roleassignments'" {
            & $o @{ id = 'ra1'; principalId = 'u1'; principalType = 'User'; roleDefinitionId = '/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635'; scope = '/subscriptions/sub-1'; createdOn = '2025-01-01' }
            & $o @{ id = 'ra2'; principalId = 'u2'; principalType = 'User'; roleDefinitionId = '/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635'; scope = '/'; createdOn = '2025-01-01' }
            & $o @{ id = 'ra3'; principalId = 'g1'; principalType = 'Group'; roleDefinitionId = '/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635'; scope = '/subscriptions/sub-1'; createdOn = '2025-01-01' }
            & $o @{ id = 'ra4'; principalId = 'g2'; principalType = 'User'; roleDefinitionId = '/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c'; scope = '/subscriptions/sub-1/resourceGroups/rg1'; createdOn = '2025-01-01' }
            & $o @{ id = 'ra5'; principalId = 'sp9'; principalType = 'ServicePrincipal'; roleDefinitionId = '/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c'; scope = '/subscriptions/sub-1'; createdOn = '2025-01-01' }
            & $o @{ id = 'ra6'; principalId = 'gone'; principalType = 'Unknown'; roleDefinitionId = '/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c'; scope = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/st1'; createdOn = '2025-01-01' }
            break
        }
        'summarize Count = count\(\) by subscriptionId, type' { & $o @{ subscriptionId = 'sub-1'; type = 'microsoft.compute/virtualmachines'; Count = 3 }; & $o @{ subscriptionId = 'sub-1'; type = 'microsoft.storage/storageaccounts'; Count = 2 }; & $o @{ subscriptionId = 'sub-2'; type = 'microsoft.storage/storageaccounts'; Count = 1 }; break }
        'summarize Total = count\(\), Tagged' { & $o @{ Total = 20; Tagged = 15 }; break }
        "microsoft\.compute/disks'" { & $o @{ Count = 2 }; break }
        "microsoft\.network/publicipaddresses'" { & $o @{ Count = 0 }; break }
        "microsoft\.network/networkinterfaces'" { & $o @{ Count = 1 }; break }
        'subscriptions/resourcegroups' { & $o @{ Count = 0 }; break }
        # Resource Graph lists no lock in any table (Azure Resource Graph table and resource type reference, 2026-11-10).
        "microsoft\.authorization/locks'" { @(); break }
        "microsoft\.dataprotection/backupvaults'" { & $o @{ name = 'rsv1'; type = 'microsoft.recoveryservices/vaults'; subscriptionId = 'sub-1'; resourceGroup = 'rg1'; softDelete = 'AlwaysON'; immutability = 'Disabled' }; break }
        "microsoft\.network/networksecuritygroups'" { & $o @{ nsg = 'nsg-web'; subscriptionId = 'sub-1'; resourceGroup = 'rg1'; rule = 'allow-rdp'; port = '3389'; ports = '[]' }; & $o @{ nsg = 'nsg-web'; subscriptionId = 'sub-1'; resourceGroup = 'rg1'; rule = 'allow-https'; port = '443'; ports = '[]' }; & $o @{ nsg = 'nsg-app'; subscriptionId = 'sub-1'; resourceGroup = 'rg1'; rule = 'allow-range'; port = ''; ports = '["20-25","8080"]' }; break }
        "microsoft\.operationsmanagement/solutions'" { if ($env:TKP_AZ_NO_SENTINEL) { return }; & $o @{ workspaceId = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/law-sec'; subscriptionId = 'sub-1' }; break }
        # The Log Analytics workspaces, one of them made by Defender for Cloud.
        "microsoft\.operationalinsights/workspaces'" { & $o @{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/law-sec' }; & $o @{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/law-app' }; & $o @{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/law-closed' }; & $o @{ id = '/subscriptions/sub-1/resourceGroups/DefaultResourceGroup-EUS/providers/Microsoft.OperationalInsights/workspaces/DefaultWorkspace-sub-1-EUS' }; break }
        # Microsoft Sentinel configuration: one workbook and one data collection rule for the workspace, and the
        # playbook an automation rule runs is a Logic App that is turned off.
        "microsoft\.insights/workbooks'" { & $o @{ source = '/subscriptions/sub-1/resourcegroups/rg1/providers/microsoft.operationalinsights/workspaces/law-sec' }; break }
        "microsoft\.insights/datacollectionrules'" { & $o @{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.Insights/dataCollectionRules/dcr-windows'; workspace = '/subscriptions/sub-1/resourcegroups/rg1/providers/microsoft.operationalinsights/workspaces/law-sec'; flows = 2 }; break }
        "microsoft\.logic/workflows'" { & $o @{ id = '/subscriptions/sub-1/resourcegroups/rg1/providers/microsoft.logic/workflows/isolate-device'; state = 'Disabled' }; break }
        "microsoft\.aad/domainservices'" { @(); break }
        "microsoft\.recoveryservices/vaults'" { & $o @{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.KeyVault/vaults/kv1'; name = 'kv1'; type = 'microsoft.keyvault/vaults'; subscriptionId = 'sub-1'; resourceGroup = 'rg1' }; & $o @{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.RecoveryServices/vaults/rsv1'; name = 'rsv1'; type = 'microsoft.recoveryservices/vaults'; subscriptionId = 'sub-1'; resourceGroup = 'rg1' }; break }
        "microsoft\.keyvault/vaults' \| project" { & $o @{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.KeyVault/vaults/kv1'; name = 'kv1'; subscriptionId = 'sub-1'; rbac = $true; purge = $true; softDelete = $true; publicNetworkAccess = 'Disabled'; defaultAction = 'Deny' }; & $o @{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.KeyVault/vaults/kv2'; name = 'kv2'; subscriptionId = 'sub-1'; rbac = $false; purge = $false; softDelete = $true; publicNetworkAccess = 'Enabled'; defaultAction = 'Allow' }; break }
        "microsoft\.storage/storageaccounts' \| project" { & $o @{ id = 'st1'; name = 'st1'; subscriptionId = 'sub-1'; sharedKey = $false; blobPublic = $false; httpsOnly = $true; minTls = 'TLS1_2'; publicNetworkAccess = 'Enabled' }; & $o @{ id = 'st2'; name = 'legacy2019'; subscriptionId = 'sub-2'; sharedKey = $true; blobPublic = $true; httpsOnly = $true; minTls = 'TLS1_0'; publicNetworkAccess = 'Enabled' }; break }
        "microsoft\.sql/servers'" { @(); break }
        # User-assigned managed identities: id-deploy trusts GitHub by a repository path, id-release by its numeric ids,
        # and id-closed, in sub-2, was deleted after the list was read (404 ResourceNotFound); with TKP_AZ_MI_REFUSE set to
        # 'type' it answers 404 InvalidResourceType, as for a version Azure does not know, and to anything else 403.
        "microsoft\.managedidentity/userassignedidentities'" {
            foreach ($n in @(@('id-closed', 'sub-2', 'rg-ops'), @('id-deploy', 'sub-1', 'rg-ci'), @('id-release', 'sub-1', 'rg-ci'))) { & $o @{ id = "/subscriptions/$($n[1])/resourceGroups/$($n[2])/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n[0])"; name = $n[0]; subscriptionId = $n[1]; resourceGroup = $n[2] } }
            break
        }
        default { throw "Fixture has no Resource Graph answer for: $Query" }
    }
}

function Get-AzureFixtureRequest {
    <#
    .SYNOPSIS
        Synthetic Resource Manager answers by path, for mocking Invoke-PostureAzureRequest.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)

    # A subscription that refuses one read: TKP_AZ_REFUSE names the subscription, and its security contacts are denied.
    if ($env:TKP_AZ_REFUSE -and $Path -match "/subscriptions/$([regex]::Escape($env:TKP_AZ_REFUSE))/providers/Microsoft\.Security/securityContacts") { throw "GET $Path returned 403: AuthorizationFailed: the client does not have authorization to perform action Microsoft.Security/securityContacts/read" }
    # An answer of 400 or more as Invoke-PostureAzureRequest throws it: the message names the request, and the exception
    # carries the status and Azure's error code (tests/AzureRequests.Tests.ps1 holds the wrapper to that shape). The
    # message holds an object id with the digits 404 in it, as a real refusal can.
    $refuse = {
        param([int] $Status, [string] $Code)
        $e = [System.Exception]::new("GET $Path returned $($Status): {`"error`":{`"code`":`"$Code`",`"message`":`"The client 'reader@contoso.example' with object id '40440404-0000-4000-8000-000000000404' was refused.`"}}")
        $e.Data['StatusCode'] = $Status; $e.Data['ErrorCode'] = $Code
        throw $e
    }
    # TKP_AZ_CLASSIC 'refuse': sub-1 refuses classic administrators with a 403; 'retired': every subscription answers
    # 404 InvalidResourceType, the answer once the resource type is gone.
    if ($env:TKP_AZ_CLASSIC -and $Path -match '/providers/Microsoft\.Authorization/classicAdministrators') {
        if ($env:TKP_AZ_CLASSIC -eq 'retired') { & $refuse 404 'InvalidResourceType' }
        if ($Path -match '/subscriptions/sub-1/') { & $refuse 403 'AuthorizationFailed' }
    }
    # TKP_AZ_SENTINEL_HEALTH, how Sentinel's health and audit logging is set up: 'workspace', a setting on the workspace
    # and none on Sentinel's own resource; 'some', Sentinel's resource sends only automation events; 'categories', it
    # sends all three categories named one by one; 'refused', Sentinel's resource refuses the read.
    if ($env:TKP_AZ_SENTINEL_HEALTH -and $Path -match '/diagnosticSettings' -and $Path -match '/workspaces/law-sec') {
        $toLaw = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/law-sec'
        $onSentinel = $Path -match '/settings/SentinelHealth/'
        switch ($env:TKP_AZ_SENTINEL_HEALTH) {
            'workspace' { if ($onSentinel) { & $refuse 404 'NotFound' } else { return @{ name = 'workspace-audit'; properties = @{ workspaceId = $toLaw; logs = @(@{ categoryGroup = 'allLogs'; enabled = $true }) } } } }
            'some' { if ($onSentinel) { return @{ name = 'health'; properties = @{ workspaceId = $toLaw; logs = @(@{ category = 'Automation'; enabled = $true }, @{ category = 'Analytics'; enabled = $false }) } } } else { return @() } }
            'categories' { if ($onSentinel) { return @{ name = 'health'; properties = @{ workspaceId = $toLaw; logs = @(@{ category = 'DataConnectors'; enabled = $true }, @{ category = 'Analytics'; enabled = $true }, @{ category = 'Automation'; enabled = $true }) } } } else { return @() } }
            'refused' { if ($onSentinel) { & $refuse 403 'AuthorizationFailed' } else { return @() } }
        }
    }
    # Whether Sentinel is on: yes on law-sec, no (404) on law-app, refused on law-closed.
    if ($Path -match '/providers/Microsoft\.SecurityInsights/onboardingStates/default') {
        if ($Path -match '/law-sec/') { return @{ name = 'default'; properties = @{ customerManagedKey = $false } } }
        if ($Path -match '/law-closed/') { & $refuse 403 'AuthorizationFailed' }
        & $refuse 404 'NotFound'
    }
    switch -Regex ($Path) {
        # The federated credentials of the user-assigned managed identities, as Microsoft's REST reference shows them
        # (2024-11-30): a name and properties with issuer, subject and audiences. id-deploy also trusts a cluster's workload.
        'userAssignedIdentities/id-deploy/federatedIdentityCredentials\?api-version=2024-11-30$' {
            @{ name = 'gh-main'; type = 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials'; properties = @{ issuer = 'https://token.actions.githubusercontent.com'; subject = 'repo:owner/repo:ref:refs/heads/main'; audiences = @('api://AzureADTokenExchange') } }
            @{ name = 'aks-worker'; type = 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials'; properties = @{ issuer = 'https://eastus.oic.prod-aks.azure.com/tenant-guid/cluster-1/'; subject = 'system:serviceaccount:apps:worker'; audiences = @('api://AzureADTokenExchange') } }
            break
        }
        'userAssignedIdentities/id-release/federatedIdentityCredentials\?api-version=2024-11-30$' { @{ name = 'gh-release'; properties = @{ issuer = 'https://token.actions.githubusercontent.com'; subject = 'repo:owner@1234/repo@5678:environment:production'; audiences = @('api://AzureADTokenExchange') } }; break }
        'userAssignedIdentities/id-closed/federatedIdentityCredentials\?' { if ($env:TKP_AZ_MI_REFUSE -eq 'type') { & $refuse 404 'InvalidResourceType' } elseif ($env:TKP_AZ_MI_REFUSE) { & $refuse 403 'AuthorizationFailed' } else { & $refuse 404 'ResourceNotFound' } }
        # Diagnostic settings of the network resources: the firewall sends logs to a workspace, the gateway has no
        # setting, Front Door has one with every category off, one protected address sends to storage and the other refuses.
        # Microsoft Sentinel configuration, for the workspace law-sec: two rules on (one of them Fusion), one automation
        # rule that is active and runs a playbook beside one that has expired, behaviour analytics never turned on,
        # health logging on Sentinel's own resource, and an audit table kept 90 days on the Basic plan.
        '/providers/Microsoft\.SecurityInsights/alertRules' { @{ kind = 'Fusion'; properties = @{ enabled = $true } }, @{ kind = 'Scheduled'; properties = @{ enabled = $true } }, @{ kind = 'NRT'; properties = @{ enabled = $false } }; break }
        '/providers/Microsoft\.SecurityInsights/automationRules' { @{ properties = @{ triggeringLogic = @{ isEnabled = $true }; actions = @(@{ actionType = 'RunPlaybook'; actionConfiguration = @{ logicAppResourceId = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.Logic/workflows/Isolate-Device' } }) } }, @{ properties = @{ triggeringLogic = @{ isEnabled = $true; expirationTimeUtc = '2020-01-01T00:00:00Z' }; actions = @(@{ actionType = 'ModifyProperties' }) } }; break }
        '/providers/Microsoft\.SecurityInsights/watchlists' { @{ name = 'vip-accounts'; properties = @{ isDeleted = $false } }; @{ name = 'old-list'; properties = @{ isDeleted = $true } }; break }
        '/providers/Microsoft\.SecurityInsights/settings/Ueba\?' { throw "GET $Path returned 404: NotFound" }
        '/providers/Microsoft\.SecurityInsights/threatIntelligence/main/metrics' { @{ properties = @{ sourceMetrics = @(@{ metricName = 'Microsoft Defender Threat Intelligence'; metricValue = 4200 }, @{ metricName = 'TAXII'; metricValue = 300 }) } }; break }
        '/providers/Microsoft\.SecurityInsights/settings/SentinelHealth/providers/microsoft\.insights/diagnosticSettings' { @{ name = 'health'; properties = @{ workspaceId = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/law-sec'; logs = @(@{ categoryGroup = 'allLogs'; enabled = $true }) } }; break }
        '/workspaces/law-sec/providers/microsoft\.insights/diagnosticSettings' { @(); break }
        '/providers/Microsoft\.SecurityInsights/bookmarks' { @(); break }
        '/providers/Microsoft\.SecurityInsights/contentPackages' { @{ properties = @{ displayName = 'Microsoft Entra ID' } }, @{ properties = @{ displayName = 'Microsoft Defender XDR' } }; break }
        '/workspaces/law-sec/savedSearches' { @{ properties = @{ category = 'Hunting Queries' } }, @{ properties = @{ category = 'General Exploration' } }; break }
        '/workspaces/law-sec/tables' { @{ name = 'SigninLogs'; properties = @{ plan = 'Analytics'; retentionInDays = 90; totalRetentionInDays = 365 } }, @{ name = 'AuditLogs'; properties = @{ plan = 'Basic'; retentionInDays = 30; totalRetentionInDays = 90 } }, @{ name = 'NetworkAccessTraffic'; properties = @{ plan = 'Analytics'; retentionInDays = 30; totalRetentionInDays = 30 } }, @{ name = 'Heartbeat'; properties = @{ plan = 'Analytics'; retentionInDays = 30; totalRetentionInDays = 30 } }; break }
        '/workspaces/law-sec\?api-version' { @{ properties = @{ retentionInDays = 90 } }; break }
        'azureFirewalls/fw1/providers/Microsoft\.Insights/diagnosticSettings' { @{ name = 'to-law'; properties = @{ workspaceId = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/law'; logs = @(@{ categoryGroup = 'allLogs'; enabled = $true }) } }; break }
        'applicationGateways/agw1/providers/Microsoft\.Insights/diagnosticSettings' { @(); break }
        'profiles/fd1/providers/Microsoft\.Insights/diagnosticSettings' { @{ name = 'empty'; properties = @{ workspaceId = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/law'; logs = @(@{ category = 'FrontDoorAccessLog'; enabled = $false }) } }; break }
        'publicipaddresses/pip-fw/providers/Microsoft\.Insights/diagnosticSettings' { @{ name = 'to-storage'; properties = @{ storageAccountId = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.Storage/storageAccounts/logs'; logs = @(@{ category = 'DDoSProtectionNotifications'; enabled = $true }); metrics = @(@{ category = 'AllMetrics'; enabled = $true }) } }; @{ name = 'flows'; properties = @{ eventHubAuthorizationRuleId = '/subscriptions/sub-1/hub'; logs = @(@{ category = 'DDoSMitigationFlowLogs'; enabled = $true }) } }; break }
        'publicipaddresses/pip-lb/providers/Microsoft\.Insights/diagnosticSettings' { throw 'GET returned 403: AuthorizationFailed' }
        '/subscriptions/sub-1/providers/Microsoft\.Security/pricings' { @{ name = 'VirtualMachines'; properties = @{ pricingTier = 'Standard'; subPlan = 'P2' } }, @{ name = 'StorageAccounts'; properties = @{ pricingTier = 'Free' } }, @{ name = 'Arm'; properties = @{ pricingTier = 'Standard' } }, @{ name = 'CloudPosture'; properties = @{ pricingTier = 'Free' } }; break }
        '/subscriptions/sub-2/providers/Microsoft\.Security/pricings' { @{ name = 'StorageAccounts'; properties = @{ pricingTier = 'Standard' } }, @{ name = 'Arm'; properties = @{ pricingTier = 'Free' } }; break }
        '/subscriptions/sub-1/providers/Microsoft\.Security/securityContacts' { @{ name = 'default'; properties = @{ emails = 'soc@contoso.example'; isEnabled = $true; alertNotifications = @{ state = 'On'; minimalSeverity = 'High' }; notificationsByRole = @{ roles = @('Owner') } } }; break }
        '/subscriptions/sub-2/providers/Microsoft\.Security/securityContacts' { @(); break }
        '/subscriptions/sub-1/providers/Microsoft\.Insights/diagnosticSettings' { @{ name = 'to-law'; properties = @{ workspaceId = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/law'; logs = @(@{ category = 'Administrative'; enabled = $true }, @{ category = 'Security'; enabled = $true }) } }; break }
        '/subscriptions/sub-2/providers/Microsoft\.Insights/diagnosticSettings' { @(); break }
        # The locks of each subscription, those on its resource groups and resources included.
        '/subscriptions/sub-1/providers/Microsoft\.Authorization/locks' { @{ id = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.KeyVault/vaults/kv1/providers/Microsoft.Authorization/locks/keep'; name = 'keep'; type = 'Microsoft.Authorization/locks'; properties = @{ level = 'CanNotDelete' } }; break }
        '/providers/Microsoft\.Authorization/locks' { @(); break }
        # At or above the subscription: the Owner at the root that Resource Graph lists too, and one on a management group it does not.
        '/providers/Microsoft\.Authorization/roleAssignments\?\$filter=atScope\(\)' {
            @{ id = '/providers/Microsoft.Authorization/roleAssignments/ra2'; properties = @{ principalId = 'u2'; principalType = 'User'; roleDefinitionId = '/subscriptions/sub-1/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635'; scope = '/'; createdOn = '2025-01-01'; condition = $null } }
            @{ id = '/providers/Microsoft.Management/managementGroups/root/providers/Microsoft.Authorization/roleAssignments/ra7'; properties = @{ principalId = 'u7'; principalType = 'User'; roleDefinitionId = '/subscriptions/sub-1/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635'; scope = '/providers/Microsoft.Management/managementGroups/root'; createdOn = '2025-01-01' } }
            @{ id = '/subscriptions/sub-1/providers/Microsoft.Authorization/roleAssignments/ra1'; properties = @{ principalId = 'u1'; principalType = 'User'; roleDefinitionId = '/subscriptions/sub-1/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635'; scope = '/subscriptions/sub-1'; createdOn = '2025-01-01' } }
            break
        }
        '/subscriptions/sub-sql/providers/Microsoft\.Sql/servers\?\$expand=administrators/activedirectory' {
            @{ id = '/subscriptions/sub-sql/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-passwords'; properties = @{ administratorLogin = 'sa1' } }
            @{ id = '/subscriptions/sub-sql/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-entra'; properties = @{ administrators = @{ azureADOnlyAuthentication = $true } } }
            break
        }
        '/providers/Microsoft\.Authorization/classicAdministrators' { if ($Path -match 'sub-2') { @{ properties = @{ emailAddress = 'old@contoso.example'; role = 'CoAdministrator' } } } else { @() }; break }
        '/providers/Microsoft\.ADHybridHealthService/services' { @{ serviceName = 'AadSyncService-contoso'; type = 'AadSyncService'; health = 'Healthy'; activeAlerts = 0 }; break }
        # The hierarchy settings of the root group. TKP_AZ_MGROOT 'unset': there are none (404); 'refuse': a 403.
        '/managementGroups/tenant-guid/settings/default' { if ($env:TKP_AZ_MGROOT -eq 'unset') { & $refuse 404 'NotFound' } elseif ($env:TKP_AZ_MGROOT -eq 'refuse') { & $refuse 403 'AuthorizationFailed' } else { @{ name = 'default'; properties = @{ tenantId = 'tenant-guid'; requireAuthorizationForGroupCreation = $true } } }; break }
        # The tenant's subscription policy (AZ-060). TKP_AZ_SUBPOLICY 'unset': never saved, the 404 with the code Maester 3.0.0
        # reads that way; 'notfound': a 404 with another code; 'refuse': a 403; 'partial': a policy without the entering
        # setting. Otherwise saved, letting subscriptions leave and blocking them from coming in.
        '^/providers/Microsoft\.Subscription/policies/default' {
            switch ([string]$env:TKP_AZ_SUBPOLICY) {
                'unset' { & $refuse 404 'TenantPolicyNotFound' }
                'notfound' { & $refuse 404 'NotFound' }
                'refuse' { & $refuse 403 'AuthorizationFailed' }
                'partial' { @{ id = 'providers/Microsoft.Subscription/policies/default'; name = 'default'; properties = @{ policyId = 'pol-1'; blockSubscriptionsLeavingTenant = $true } } }
                default { @{ id = 'providers/Microsoft.Subscription/policies/default'; name = 'default'; properties = @{ policyId = 'pol-1'; blockSubscriptionsLeavingTenant = $false; blockSubscriptionsIntoTenant = $true; exemptedPrincipals = @() } } }
            }
            break
        }
        # One Intune setting, with one log on and one off.
        '/providers/microsoft\.intune/diagnosticSettings' { @{ name = 'intune-to-law'; properties = @{ workspaceId = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/law'; logs = @(@{ category = 'AuditLogs'; enabled = $true }, @{ category = 'OperationalLogs'; enabled = $false }) } }; break }
        '/providers/microsoft\.aadiam/diagnosticSettings' { @{ name = 'entra-to-law'; properties = @{ workspaceId = '/subscriptions/sub-1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/law'; logs = @(@{ category = 'AuditLogs'; enabled = $true }, @{ category = 'SignInLogs'; enabled = $true }, @{ category = 'ProvisioningLogs'; enabled = $false }) } }; break }
        # sub-1 has a budget that emails someone at 80 percent and one with no alert at all.
        '/subscriptions/sub-1/providers/Microsoft\.Consumption/budgets' { @{ name = 'monthly'; properties = @{ amount = 500; notifications = @{ Actual_GreaterThan_80_Percent = @{ enabled = $true; operator = 'GreaterThan'; threshold = 80; contactEmails = @('finance@contoso.example'); contactRoles = @(); contactGroups = @() } } } }, @{ name = 'silent'; properties = @{ amount = 100; notifications = @{} } }; break }
        '/providers/Microsoft\.Consumption/budgets' { @(); break }
        '/providers/Microsoft\.SecurityInsights/dataConnectors' { @{ kind = 'AzureActiveDirectory' }, @{ kind = 'Office365' }, @{ kind = 'MicrosoftThreatProtection' }; break }
        default { throw "Fixture has no Resource Manager answer for: $Path" }
    }
}
