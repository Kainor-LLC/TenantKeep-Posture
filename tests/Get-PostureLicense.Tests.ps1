# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Set-StrictMode -Version Latest
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force   # a fresh import: no entitlement override from earlier files
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-lic-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root -Force | Out-Null
    # The licence is looked for under the home root too: a temporary one, so no test reads the real home folder.
    $script:FakeHome = Join-Path $script:Root 'home'
    Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { $script:FakeHome }
    # A throwaway key pair: the module is told to trust it through the private -PublicKeys parameter only.
    $k = [System.Security.Cryptography.ECDsa]::Create(); $k.GenerateKey([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
    $script:PrivatePem = Join-Path $script:Root 'test.private.pem'
    [System.IO.File]::WriteAllText($script:PrivatePem, $k.ExportECPrivateKeyPem())
    $script:Keys = @{ 'test-key' = $k.ExportSubjectPublicKeyInfoPem() }
    $script:Issuer = Join-Path $PSScriptRoot '..' 'deploy' 'licensing' 'New-PostureLicense.ps1'
    $script:Tenant = 'aaaaaaaa-1111-2222-3333-444444444444'
    $script:Lic = & $script:Issuer -TenantId $script:Tenant -Tier full -Customer 'Contoso Ltd' -KeyId test-key -PrivateKeyPath $script:PrivatePem -OutputPath (Join-Path $script:Root 'tenantkeep.lic')
    $script:Ev = Join-Path $script:Root 'evidence'; New-Item -ItemType Directory -Path $script:Ev | Out-Null
    @{ tenantId = $script:Tenant; timestampUtc = [datetime]::UtcNow.ToString('o'); collectors = @('Entra') } | ConvertTo-Json | Set-Content (Join-Path $script:Ev 'collection.json')
}
AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Licence verification (offline, ECDSA P-256)' {
    It 'accepts a licence the issuer signed, for its tenant, before expiry' {
        InModuleScope TenantKeep.Posture -Parameters @{ P = $script:Lic; T = $script:Tenant; K = $script:Keys } {
            $r = Test-PostureLicense -Path $P -TenantId $T -PublicKeys $K
            $r.valid | Should -BeTrue -Because $r.reason
            $r.tier | Should -Be 'full'
            $r.licence.customer | Should -Be 'Contoso Ltd'
        }
    }
    It 'rejects it for another tenant, after expiry, and when any field is edited' {
        InModuleScope TenantKeep.Posture -Parameters @{ P = $script:Lic; T = $script:Tenant; K = $script:Keys; Root = $script:Root } {
            (Test-PostureLicense -Path $P -TenantId 'bbbbbbbb-1111-2222-3333-444444444444' -PublicKeys $K).reason | Should -Match 'not bbbbbbbb'
            (Test-PostureLicense -Path $P -TenantId $T -AsOfUtc ([datetime]::UtcNow.AddYears(2)) -PublicKeys $K).reason | Should -Match 'expired'
            $doc = Get-Content -Raw $P | ConvertFrom-Json -AsHashtable
            foreach ($edit in @(@{ tenantId = 'bbbbbbbb-1111-2222-3333-444444444444' }, @{ tier = 'full'; expiresUtc = [datetime]::UtcNow.AddYears(20).ToString('o') }, @{ customer = 'Someone else' })) {
                $copy = Get-Content -Raw $P | ConvertFrom-Json -AsHashtable
                foreach ($field in $edit.Keys) { $copy.licence[$field] = $edit[$field] }   # not $k: that is the key table (PowerShell variables are case-insensitive)
                $f = Join-Path $Root "edited-$([guid]::NewGuid().ToString('n')).lic"
                $copy | ConvertTo-Json -Depth 5 | Set-Content $f
                $tenant = [string]$copy.licence.tenantId
                $r = Test-PostureLicense -Path $f -TenantId $tenant -PublicKeys $K
                $r.valid | Should -BeFalse -Because "editing $($edit.Keys -join ',') must break the signature"
                $r.reason | Should -Match 'signature'
            }
            $doc.licence.keyId | Should -Be 'test-key'
        }
    }
    It 'rejects a licence signed by a key the module does not trust (the shipped table has no test key)' {
        InModuleScope TenantKeep.Posture -Parameters @{ P = $script:Lic; T = $script:Tenant } {
            (Test-PostureLicense -Path $P -TenantId $T).reason | Should -Match 'unknown key'
        }
    }
    It 'the shipped public key table holds PEM public keys only' {
        InModuleScope TenantKeep.Posture {
            $script:PostureLicenceKeys.Count | Should -BeGreaterThan 0
            foreach ($k in $script:PostureLicenceKeys.Keys) { $script:PostureLicenceKeys[$k] | Should -Match '^-----BEGIN PUBLIC KEY-----' ; $script:PostureLicenceKeys[$k] | Should -Not -Match 'PRIVATE' }
        }
    }
}

Describe 'Trial licences' {
    It 'marks a licence of 45 days or less as a trial and a longer one as not' {
        InModuleScope TenantKeep.Posture {
            $now = [datetime]::UtcNow
            $short = ConvertTo-PostureEntitlementRecord -Entitlement @{ licensed = $true; tier = 'full'; licence = @{ customer = 'C'; licenceId = '1'; issuedUtc = $now.ToString('o'); expiresUtc = $now.AddDays(30).ToString('o') } }
            $long = ConvertTo-PostureEntitlementRecord -Entitlement @{ licensed = $true; tier = 'full'; licence = @{ customer = 'C'; licenceId = '2'; issuedUtc = $now.ToString('o'); expiresUtc = $now.AddMonths(2).ToString('o') } }
            $none = ConvertTo-PostureEntitlementRecord -Entitlement @{ licensed = $false; tier = 'free'; reason = 'No licence file found.' }
            $short.trial | Should -BeTrue
            $long.trial | Should -BeFalse
            $none.trial | Should -BeFalse
        }
    }
}

Describe 'Entitlement gate' {
    It 'without a licence only the Conditional Access domain is evaluated and the run records why' {
        $env:TENANTKEEP_LICENSE = $null
        $run = Invoke-PostureChecks -Evidence $script:Ev -Domain ca, identity -PassThru
        $run.entitlement.licensed | Should -BeFalse
        $run.entitlement.reason | Should -Match 'No licence file'
        @($run.results | Where-Object { $_.domain -eq 'identity' -and $_.status -ne 'notEvaluated' }).Count | Should -Be 0
        @($run.results | Where-Object { $_.domain -eq 'identity' })[0].reason | Should -Match 'Not licensed'
        @($run.results | Where-Object { $_.domain -eq 'ca' -and $_.reason -match 'Not licensed' }).Count | Should -Be 0 -Because 'the Conditional Access domain is free'
    }
    It 'with a trusted full licence every domain is evaluated' {
        InModuleScope TenantKeep.Posture -Parameters @{ K = $script:Keys } { $script:PostureLicenceKeys['test-key'] = $K['test-key'] }   # trust the test key for this one test
        try {
            $run = Invoke-PostureChecks -Evidence $script:Ev -Domain ca, identity -LicensePath $script:Lic -PassThru
            $run.entitlement.licensed | Should -BeTrue -Because $run.entitlement.reason
            $run.entitlement.tier | Should -Be 'full'
            $run.entitlement.customer | Should -Be 'Contoso Ltd'
            @($run.results | Where-Object { $_.domain -eq 'identity' -and $_.reason -match 'Not licensed' }).Count | Should -Be 0
            (Get-PostureLicense -Path $script:Lic -Evidence $script:Ev).Valid | Should -BeTrue
        }
        finally { InModuleScope TenantKeep.Posture { $script:PostureLicenceKeys.Remove('test-key') } }
    }
    It 'Get-PostureLicense reports a missing file and an untrusted key in plain words' {
        (Get-PostureLicense -Path (Join-Path $script:Root 'nope.lic') -TenantId $script:Tenant).Reason | Should -Match 'No licence file'
        (Get-PostureLicense -Path $script:Lic -TenantId $script:Tenant).Reason | Should -Match 'unknown key'
    }
}

Describe 'A line break in a signed field' {
    # The signature covers the fields one per line. A field holding line breaks could be read back with the fields
    # shifted and the same signed text: here a ca licence whose customer name holds the right lines, issued and
    # signed as it is, and a copy that moves those lines into the licence id and reads as the full tier.
    BeforeAll {
        $script:Lined = InModuleScope TenantKeep.Posture -Parameters @{ Pem = [System.IO.File]::ReadAllText($script:PrivatePem); T = $script:Tenant; Root = $script:Root } {
            $signer = [System.Security.Cryptography.ECDsa]::Create(); $signer.ImportFromPem($Pem)
            $id = [guid]::NewGuid().ToString(); $now = [datetime]::UtcNow
            $fields = { param([string] $LicenceId, [string] $Tier, [string] $Customer) [ordered]@{ licenceId = $LicenceId; product = 'tenantkeep'; tenantId = $T; tier = $Tier; customer = $Customer; issuedUtc = $now.ToString('o'); expiresUtc = $now.AddMonths(13).ToString('o'); keyId = 'test-key' } }
            $issued = & $fields $id 'ca' "Foo`ntenantkeep`n$T`nfull`nBar"
            $moved = & $fields "$id`ntenantkeep`n$T`nca`nFoo" 'full' 'Bar'
            $signature = [Convert]::ToBase64String($signer.SignData((ConvertTo-PostureLicenceCanonical -Licence $issued), [System.Security.Cryptography.HashAlgorithmName]::SHA256))
            $write = { param($Licence, [string] $Name) $f = Join-Path $Root $Name; [ordered]@{ format = 'tenantkeep-licence/1'; licence = $Licence; algorithm = 'ES256'; signature = $signature } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $f; $f }
            @{ Issued = (& $write $issued 'lined-issued.lic'); Moved = (& $write $moved 'lined-moved.lic') }
        }
    }

    It 'is a real shift: both files have the same signed text, so one signature covers both' {
        InModuleScope TenantKeep.Posture -Parameters @{ A = $script:Lined.Issued; B = $script:Lined.Moved } {
            $text = { param([string] $File) [Convert]::ToBase64String((ConvertTo-PostureLicenceCanonical -Licence (Get-Content -Raw -LiteralPath $File | ConvertFrom-Json -AsHashtable -Depth 5)['licence'])) }
            & $text $B | Should -Be (& $text $A)
        }
    }

    It 'refuses the licence with the line breaks in <Where>' -ForEach @(
        @{ Where = 'the customer name, as issued'; File = 'Issued'; Field = 'customer' }
        @{ Where = 'the licence id, moved there to read as the full tier'; File = 'Moved'; Field = 'licenceId' }
    ) {
        $r = InModuleScope TenantKeep.Posture -Parameters @{ P = $script:Lined[$File]; T = $script:Tenant; K = $script:Keys } { Test-PostureLicense -Path $P -TenantId $T -PublicKeys $K }
        $r.valid | Should -BeFalse -Because 'a field with a line break in it can be shifted into its neighbour'
        $r.tier | Should -Be 'none'
        $r.reason | Should -Match "'$Field' holds a line break"
    }

    It 'is not issued with a line break in <Where>' -ForEach @(
        @{ Where = 'the customer name'; Change = @{ Customer = "Foo`ntenantkeep`naaaaaaaa-1111-2222-3333-444444444444`nfull`nBar" } }
        @{ Where = 'the tenant id (the pattern it is held to takes a line break at the end)'; Change = @{ TenantId = "aaaaaaaa-1111-2222-3333-444444444444`n" } }
        @{ Where = 'the key id'; Change = @{ KeyId = "test-key`nfull" } }
    ) {
        $out = Join-Path $script:Root "refused-$([guid]::NewGuid().ToString('n')).lic"
        $issue = @{ TenantId = $script:Tenant; Tier = 'ca'; Customer = 'Contoso Ltd'; KeyId = 'test-key'; PrivateKeyPath = $script:PrivatePem; OutputPath = $out }
        foreach ($name in $Change.Keys) { $issue[$name] = $Change[$name] }
        { & $script:Issuer @issue } | Should -Throw '*line break*'
        $out | Should -Not -Exist
    }
}

Describe 'Which tenant a licence is checked against' {
    It 'throws when the caller names neither a tenant nor -AnyTenant, or names an empty tenant' {
        InModuleScope TenantKeep.Posture -Parameters @{ P = $script:Lic; K = $script:Keys } {
            { Test-PostureLicense -Path $P -PublicKeys $K } | Should -Throw '*-TenantId*-AnyTenant*'
            { Test-PostureLicense -Path $P -TenantId '' -PublicKeys $K } | Should -Throw
        }
    }

    It 'with -AnyTenant checks everything but the tenant, and takes only one of the two' {
        InModuleScope TenantKeep.Posture -Parameters @{ P = $script:Lic; T = $script:Tenant; K = $script:Keys } {
            $r = Test-PostureLicense -Path $P -AnyTenant -PublicKeys $K
            $r.valid | Should -BeTrue -Because $r.reason
            $r.licence.tenantId | Should -Be $T
            (Test-PostureLicense -Path $P -AnyTenant -AsOfUtc ([datetime]::UtcNow.AddYears(2)) -PublicKeys $K).reason | Should -Match 'expired'
            { Test-PostureLicense -Path $P -TenantId $T -AnyTenant -PublicKeys $K } | Should -Throw
        }
    }

    It 'Get-PostureLicense shows a licence without a tenant, and compares when given one' {
        InModuleScope TenantKeep.Posture -Parameters @{ K = $script:Keys } { $script:PostureLicenceKeys['test-key'] = $K['test-key'] }
        try {
            $shown = Get-PostureLicense -Path $script:Lic
            $shown.Valid | Should -BeTrue -Because $shown.Reason
            $shown.TenantId | Should -Be $script:Tenant
            (Get-PostureLicense -Path $script:Lic -TenantId 'bbbbbbbb-1111-2222-3333-444444444444').Reason | Should -Match 'not bbbbbbbb'
        }
        finally { InModuleScope TenantKeep.Posture { $script:PostureLicenceKeys.Remove('test-key') } }
    }

    It 'grants a tier only against the tenant in the evidence: without one it is the free tier, however good the licence' {
        $bare = Join-Path $script:Root 'evidence-without-tenant'
        New-Item -ItemType Directory -Path $bare -Force | Out-Null
        @{ timestampUtc = [datetime]::UtcNow.ToString('o'); collectors = @('Entra') } | ConvertTo-Json | Set-Content (Join-Path $bare 'collection.json')
        InModuleScope TenantKeep.Posture -Parameters @{ K = $script:Keys; L = $script:Lic; E = $bare } {
            $script:PostureLicenceKeys['test-key'] = $K['test-key']
            try {
                (Get-PostureEntitlement -Evidence $E -LicensePath $L).licensed | Should -BeFalse
                (Confirm-PostureEntitlement -Entitlement @{ licensed = $true; tier = 'full'; domains = '*'; source = $L }).licensed | Should -BeFalse -Because 'an entitlement record with no tenant id is not re-verified into a tier'
            }
            finally { $script:PostureLicenceKeys.Remove('test-key') }
        }
    }

    It 'is called with -AnyTenant only where a licence is shown, and with -TenantId wherever a tier is granted' {
        $calls = foreach ($file in Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture') -Recurse -Filter '*.ps1') {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Test-PostureLicense' }, $true)) {
                $named = @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object { $_.ParameterName })
                [pscustomobject]@{ File = $file.Name; Tenant = ($named -contains 'TenantId'); Any = ($named -contains 'AnyTenant'); Splat = @($c.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.VariableExpressionAst] -and $_.Splatted }).Count }
            }
        }
        @($calls).Count | Should -BeGreaterThan 3
        foreach ($c in $calls) {
            $c.Splat | Should -Be 0 -Because "the call in $($c.File) must say which it is where a reader can see it"
            ([int]$c.Tenant + [int]$c.Any) | Should -Be 1 -Because "the call in $($c.File) names a tenant or says the licence is only shown"
        }
        @($calls | Where-Object Any | ForEach-Object File | Sort-Object -Unique) | Should -Be @('Get-PostureLicense.ps1', 'Initialize-PostureClient.ps1')
        @($calls | Where-Object { $_.File -eq 'Get-PostureEntitlement.ps1' }).Count | Should -Be 2 -Because 'Get-PostureEntitlement and Confirm-PostureEntitlement grant the tier'
        @($calls | Where-Object { $_.File -eq 'Get-PostureEntitlement.ps1' -and -not $_.Tenant }).Count | Should -Be 0
    }
}
