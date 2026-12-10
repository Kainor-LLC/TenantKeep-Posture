# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'TenantKeep.Posture.psd1') -Force
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) "tkp-cause-$([guid]::NewGuid().ToString('n'))"
    New-Item -ItemType Directory -Path $script:Root | Out-Null
}

AfterAll { if (Test-Path $script:Root) { Remove-Item -LiteralPath $script:Root -Recurse -Force } }

Describe 'Why a step failed' {
    # The texts below are the ones live runs logged (tenant details removed).
    It 'classifies <Text> as <Cause>' -ForEach @(
        @{ Text = 'Response status code does not indicate success: Forbidden (Forbidden). [GET https://graph.microsoft.com/v1.0/directory/onPremisesSynchronization] Insufficient privileges to complete the operation.'; Cause = 'permission' }
        @{ Text = 'Attempted to perform an unauthorized operation.'; Cause = 'permission' }
        @{ Text = 'Get-InformationBarrierPolicy is not available; import ExchangeOnlineManagement and connect first.'; Cause = 'permission' }
        @{ Text = "Get-AutoSensitivityLabelPolicy is not in this session: the signed-in roles or the tenant's licences do not expose it."; Cause = 'unavailable' }
        @{ Text = 'You do not have the required license to perform this operation.'; Cause = 'licence' }
        @{ Text = 'Response status code does not indicate success: Forbidden (Forbidden). AadPremiumLicenseRequired'; Cause = 'licence' }
        @{ Text = 'Response status code does not indicate success: NotFound (Not Found). [GET https://graph.microsoft.com/v1.0/deviceManagement/applePushNotificationCertificate]'; Cause = 'notProvisioned' }
        @{ Text = 'GET /subscriptions/x/providers/Microsoft.Authorization/classicAdministrators?api-version=2015-06-01 returned 404: { "error": { "code": "x" } }'; Cause = 'notProvisioned' }
        @{ Text = 'GroupPolicy module not available; GPO inventory skipped.'; Cause = 'module' }
        @{ Text = 'Response status code does not indicate success: TooManyRequests (Too Many Requests).'; Cause = 'throttled' }
        @{ Text = 'The operation has timed out.'; Cause = 'network' }
        @{ Text = 'InvalidAuthenticationToken: Lifetime validation failed, the token is expired.'; Cause = 'token' }
        @{ Text = 'One or more properties are invalid. Parameter name: msLAPS-PasswordExpirationTime'; Cause = 'unknown' }
        @{ Text = 'Not readable with this sign-in: the Teams module reads Get-AllM365TeamsApps with a Microsoft 365 token (substrate.office.com) that a session opened with access tokens does not carry.'; Cause = 'notReadable' }
    ) {
        InModuleScope TenantKeep.Posture -Parameters @{ Text = $Text } { param($Text) Get-PostureFailureCause -Message $Text } | Should -Be $Cause
    }

    It 'names the step''s own role, scopes and licence, and falls back to the collector''s' {
        InModuleScope TenantKeep.Posture {
            $r = Resolve-PostureStepRequirement -Collector Entra -Label 'Risky users'
            $r.roles | Should -Contain 'Security Reader'
            $r.scopes | Should -Contain 'IdentityRiskyUser.Read.All'
            $r.licence | Should -Match 'P2'
            $d = Resolve-PostureStepRequirement -Collector Purview -Label 'DLP policies'
            $d.roles[0] | Should -Match 'View-Only DLP Compliance Management'
            $f = Resolve-PostureStepRequirement -Collector Entra -Label 'Domains'
            $f.roles | Should -Be @('Global Reader')
            (Resolve-PostureStepRequirement -Collector Exchange -Label 'Org config').roles | Should -Not -Contain 'Exchange Administrator' -Because 'the run never asks for a write role in Exchange'
        }
    }

    It 'names Global Reader for each Purview step the recorded least-privilege run saw it read, and for none it did not' {
        InModuleScope TenantKeep.Posture {
            # The Purview collector's note records a least-privilege run of 2026-11-20: Global Reader read sensitivity
            # labels, DLP, retention, alert policies and role groups, and not Insider Risk, Communication Compliance,
            # audit retention or eDiscovery. The step entries are what Run Health quotes, so they say the same.
            $note = [string](Get-PostureRequirementMap).collectors['Purview'].note
            $note | Should -Match '^Global Reader reads sensitivity labels, DLP, retention, alert policies and role groups \(seen on a least-privilege run, 2026-11-20\)'
            foreach ($label in 'Sensitivity labels', 'Label policies', 'DLP policies', 'DLP rules', 'Retention policies', 'Retention rules', 'Retention labels', 'Alert policies', 'Purview role groups') {
                (Resolve-PostureStepRequirement -Collector Purview -Label $label).roles | Should -Contain 'Global Reader' -Because "the run of 2026-11-20 saw Global Reader read $label"
            }
            foreach ($label in 'Insider Risk policies', 'Communication Compliance', 'Communication Compliance rules', 'Audit retention policies', 'eDiscovery cases') {
                @((Resolve-PostureStepRequirement -Collector Purview -Label $label).roles | Where-Object { $_ -like 'Global Reader*' }) | Should -BeNullOrEmpty -Because "the run of 2026-11-20 saw Global Reader refused $label"
            }
            # Steps the note does not name keep Global Reader marked as not seen.
            (Resolve-PostureStepRequirement -Collector Purview -Label 'Auto-labeling policies').roles | Should -Contain 'Global Reader (verify)'
            @((Resolve-PostureStepRequirement -Collector Purview -Label 'Information barriers').roles | Where-Object { $_ -eq 'Global Reader' }) | Should -BeNullOrEmpty
        }
    }

    It 'compares permission names without regard to case, since a token or an older manifest can spell one differently' {
        # Microsoft's permissions reference (the excerpt vendored for the upkeep test) spells BitlockerKey.ReadBasic.All
        # with a small l. requirements.json and app.json keep the reference's spelling (app.json wrote BitLockerKey
        # until 2026-12-05; tests/ClientAppSetup.Tests.ps1 now holds every name to the reference). A token, or an
        # app.json from an older release, can still carry the other case, so every comparison of a scope with the
        # manifest or a token is made without regard to case, as PowerShell's -in, -contains and -notin are.
        # (verify) which form a live token's scp claim carries.
        $reference = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'Fixtures' 'upkeep' 'permissions-reference.md')
        $listed = @([regex]::Matches($reference, '(?m)^### (\S+)\s*$') | ForEach-Object { $_.Groups[1].Value })
        $requirements = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'requirements.json') | ConvertFrom-Json -AsHashtable -Depth 10
        $named = @(foreach ($entry in @($requirements['collectors'].Values) + @($requirements['steps'])) { foreach ($k in 'scopes', 'applicationScopes') { if ($entry.Contains($k)) { @($entry[$k]) } } }) | Where-Object { $_ } | Sort-Object -Unique
        foreach ($scope in $named) {
            $same = @($listed | Where-Object { $_ -eq $scope })
            if ($same.Count -gt 0) { $same[0] | Should -BeExactly $scope -Because "requirements.json spells $scope as Microsoft's permissions reference does" }
        }
        $named | Should -Contain 'BitlockerKey.ReadBasic.All'
        $graph = @(@((Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'app.json') | ConvertFrom-Json -AsHashtable -Depth 10)['resources'] | Where-Object { $_['name'] -eq 'graph' })[0]['scopes'])
        $graph | Should -Contain 'BitlockerKey.ReadBasic.All' -Because 'the manifest carries the permission requirements.json names, whatever the case'
        InModuleScope TenantKeep.Posture {
            # The consent screen's list of what reads with each permission looks the manifest's spelling up in
            # requirements.json; a step failure compares the step's list with the token's (the test below for
            # 'records the permission the sign-in did not carry' gives a token BitLockerKey.ReadBasic.All).
            Get-PostureScopeConsumer -Scope 'BitLockerKey.ReadBasic.All' -Resource graph | Should -Be 'Intune: BitLocker recovery keys'
            Get-PostureScopeConsumer -Scope 'BitlockerKey.ReadBasic.All' -Resource graph | Should -Be 'Intune: BitLocker recovery keys'
        }
    }

    It 'has a requirement for every collector, and every step pattern is a valid regex for a known collector' {
        InModuleScope TenantKeep.Posture {
            $map = Get-PostureRequirementMap
            foreach ($c in 'Entra', 'Intune', 'Defender', 'Exchange', 'Purview', 'SharePoint', 'Teams', 'Azure') { $map.collectors.Keys | Should -Contain $c }
            foreach ($s in $map.steps) { $map.collectors.Keys | Should -Contain $s.collector; { [regex]::new($s.match) } | Should -Not -Throw }
        }
    }

    It 'checks the account''s roles before the run: ok, missing with what to grant, unknown for role groups' {
        InModuleScope TenantKeep.Posture {
            Mock Assert-PostureGraphScope { @{ Scopes = @('Directory.Read.All') } }
            Mock Invoke-PostureGraphRequest { @(@{ displayName = 'Security Reader' }) }
            $rows = @(Test-PostureRoleCoverage -Collector Entra, Defender, Exchange, Azure)
            ($rows | Where-Object Collector -eq 'Defender').Status | Should -Be 'ok'
            $entra = $rows | Where-Object Collector -eq 'Entra'
            $entra.Status | Should -Be 'missing'
            $entra.Detail | Should -Match 'needs Global Reader; you have Security Reader'
            ($rows | Where-Object Collector -eq 'Exchange').Status | Should -Be 'unknown' -Because 'View-Only Organization Management is an Exchange role group Graph cannot see'
            ($rows | Where-Object Collector -eq 'Azure').Status | Should -Be 'unknown'
            Mock Invoke-PostureGraphRequest { @(@{ displayName = 'Exchange Administrator' }) }
            $exo = @(Test-PostureRoleCoverage -Collector Exchange)[0]
            $exo.Status | Should -Be 'ok'
            $exo.Detail | Should -Match 'more than this run needs' -Because 'Exchange Administrator works, and says it is more than needed'
            Mock Invoke-PostureGraphRequest { @(@{ displayName = 'Global Administrator' }) }
            @(Test-PostureRoleCoverage -Collector Entra, Intune | Where-Object Status -ne 'ok').Count | Should -Be 0
        }
    }

    It 'writes the failure to errors.jsonl with its cause and role, and reads old errors.txt lines too' {
        InModuleScope TenantKeep.Posture -Parameters @{ root = $script:Root } {
            param($root)
            $f = Join-Path $root 'run'; New-Item -ItemType Directory -Path $f | Out-Null
            $script:PostureCurrentCollector = 'Entra'
            $null = Invoke-PostureStep -Label 'Risky users' -Folder $f -Script { throw 'Response status code does not indicate success: Forbidden (Forbidden).' } -WarningAction SilentlyContinue
            $script:PostureCurrentCollector = $null
            Add-Content -LiteralPath (Join-Path $f 'errors.txt') -Value 'Purview collector :: Get-DlpCompliancePolicy is not available; import ExchangeOnlineManagement and connect first.'
            $all = @(Read-PostureRunFailure -Folder $f)
            $all.Count | Should -Be 2
            $all[0].collector | Should -Be 'Entra'
            $all[0].cause | Should -Be 'permission'
            $all[0].roles | Should -Contain 'Security Reader'
            $all[1].collector | Should -Be 'Purview'
            $all[1].cause | Should -Be 'permission'
        }
    }

    It 'shows the failures in the report: a banner on the overview, and Run Health with the role to grant and the resume command' {
        # The report and the README write the home folder as ~ (ConvertTo-PostureTildePath). The temporary folder is
        # under the home folder on Windows (C:\Users\<name>\AppData\Local\Temp), so the home folder here is one the
        # run is not in, and the folder is written out in full on every system.
        Mock -ModuleName TenantKeep.Posture Get-PostureHomeRoot { Join-Path $script:Root 'home' }
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
        . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
        $ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'report-run')
        InModuleScope TenantKeep.Posture -Parameters @{ ev = $ev } {
            param($ev)
            $script:PostureCurrentCollector = 'Entra'
            $null = Invoke-PostureStep -Label 'Risky users' -Folder $ev -Script { throw 'Response status code does not indicate success: Forbidden (Forbidden).' } -WarningAction SilentlyContinue
            $script:PostureCurrentCollector = $null
        }
        $r = New-PostureReport -Evidence $ev -PassThru
        $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
        $html | Should -Match '1 step could not be read'
        $html | Should -Match '<section class="view" id="health">'
        $html | Should -Match 'Give the account that runs the assessment one of: Security Reader, Global Reader'
        $html | Should -Match ([regex]::Escape([System.Net.WebUtility]::HtmlEncode("Resume-PostureRun -Path '$ev'")))
        Get-Content -Raw (@($r.Files) -like '*.md')[0] | Should -Match '### Run health'
        InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
    }

    It 'tells a scheduled run that only a signed-in person can make a read Microsoft offers no application' {
        InModuleScope TenantKeep.Posture {
            $failure = [ordered]@{ collector = 'Entra'; step = 'Automatic enrolment'; cause = 'permission'; roles = @('Global Reader', 'Intune Administrator'); scopes = @('Policy.Read.All'); licence = ''; message = 'Forbidden'; signIn = 'application'; scopesMissing = @() }
            $advice = Get-PostureFailureAdvice -Failure $failure
            $advice | Should -Match 'only to a signed-in person'
            $advice | Should -Match 'DEV-046'
            $advice | Should -Not -Match 'Give the' -Because 'no role or permission lets an application make this read'
            $failure.signIn = 'app'
            Get-PostureFailureAdvice -Failure $failure | Should -Match 'Global Reader, Intune Administrator' -Because 'a person refused needs the role'
            $failure.step = 'Authentication flows policy'; $failure.signIn = 'application'
            Get-PostureFailureAdvice -Failure $failure | Should -Not -Match 'signed-in person'
        }
    }

    Context 'A refusal that does not say whether a permission or a role was missing' {
        # Microsoft answers 403 for both. The run records which of the step's permissions the sign-in did not carry.
        BeforeAll {
            $script:Refused = 'Response status code does not indicate success: Forbidden (Forbidden). [GET https://graph.microsoft.com/v1.0/informationProtection/bitlocker/recoveryKeys?$select=id,deviceId,createdDateTime,volumeType]'
            $script:Fail = {
                param([string] $Folder, [string] $Message, $Context, $Session, [string] $Collector = 'Intune', [string] $Label = 'BitLocker recovery keys')
                InModuleScope TenantKeep.Posture -Parameters @{ Folder = $Folder; Message = $Message; Context = $Context; Session = $Session; Collector = $Collector; Label = $Label } {
                    param($Folder, $Message, $Context, $Session, $Collector, $Label)
                    New-Item -ItemType Directory -Path $Folder -Force | Out-Null
                    Mock Get-MgContext { $Context }
                    $script:PostureSession = $Session
                    $script:PostureCurrentCollector = $Collector
                    try { $null = Invoke-PostureStep -Label $Label -Folder $Folder -Script { throw $Message } -WarningAction SilentlyContinue }
                    finally { $script:PostureCurrentCollector = $null; $script:PostureSession = $null }
                    @(Read-PostureRunFailure -Folder $Folder)[0]
                }
            }
        }

        It 'records the permission the sign-in did not carry, and says to approve the app again, then names the role' {
            # BitlockerKey.Read.All also reads the keys, and the app shared with TenantKeep On-Call can carry it, so
            # the missing permission is not known to be the cause: the role is named after it.
            $context = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @('Directory.Read.All', 'Policy.Read.All'); AuthType = 'UserProvidedAccessToken' }
            $f = & $script:Fail (Join-Path $script:Root 'lacks') $script:Refused $context @{ account = 'admin@contoso.example'; tokens = @{} }
            $f['cause'] | Should -Be 'permission'
            $f['signIn'] | Should -Be 'app'
            @($f['scopesMissing']) | Should -Be @('BitlockerKey.ReadBasic.All')
            $advice = InModuleScope TenantKeep.Posture -Parameters @{ f = $f } { param($f) Get-PostureFailureAdvice -Failure $f }
            $advice | Should -Match "^The tenant's approval of the TenantKeep app does not include the permission BitlockerKey\.ReadBasic\.All, which this read can need\."
            $advice | Should -Match 'A Global Administrator approves the app again'
            $advice | Should -Match 'If the step is refused again after that, give the account one of: Global Reader'
            $advice | Should -Not -Match 'whatever role'
        }

        It 'does not say a missing permission is the whole cause when a broader one the sign-in carries can make the read' {
            # The Users step names User.Read.All and AuditLog.Read.All. A sign-in that carries Directory.Read.All lacks
            # both by name, and Directory.Read.All reads users too: the refusal then came from a role or a licence.
            $context = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @('Directory.Read.All', 'Policy.Read.All'); AuthType = 'UserProvidedAccessToken' }
            $f = & $script:Fail (Join-Path $script:Root 'broader') 'Response status code does not indicate success: Forbidden (Forbidden).' $context @{ account = 'admin@contoso.example'; tokens = @{} } 'Entra' 'Users'
            @($f['scopesMissing']) | Should -Be @('User.Read.All', 'AuditLog.Read.All') -Because 'every permission the step names is missing'
            $advice = InModuleScope TenantKeep.Posture -Parameters @{ f = $f } { param($f) Get-PostureFailureAdvice -Failure $f }
            $advice | Should -Match "^The tenant's approval of the TenantKeep app does not include the permissions User\.Read\.All, AuditLog\.Read\.All, which this read can need\."
            $advice | Should -Match 'If the step is refused again after that, give the account one of: Global Reader, Reports Reader\.$'
            $advice | Should -Not -Match 'whatever role'
        }

        It 'says Microsoft refuses the read whatever the role only for a step on the list of reads no broader permission makes' {
            $context = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @('Directory.Read.All', 'Policy.Read.All'); AuthType = 'UserProvidedAccessToken' }
            $f = & $script:Fail (Join-Path $script:Root 'only') 'Response status code does not indicate success: Forbidden (Forbidden).' $context @{ account = 'admin@contoso.example'; tokens = @{} } 'Entra' 'Risky users'
            @($f['scopesMissing']) | Should -Be @('IdentityRiskyUser.Read.All', 'IdentityRiskEvent.Read.All')
            $advice = InModuleScope TenantKeep.Posture -Parameters @{ f = $f } { param($f) Get-PostureFailureAdvice -Failure $f }
            $advice | Should -Match "^The tenant's approval of the TenantKeep app does not include the permissions IdentityRiskyUser\.Read\.All, IdentityRiskEvent\.Read\.All, and Microsoft refuses this read without them, whatever role the account holds\."
            $advice | Should -Not -Match 'If the step is refused again'
            # A Graph session the admin opened can carry any permission, the ReadWrite form among them, so there it is
            # not certain.
            $graph = $f.Clone(); $graph['signIn'] = 'graph'
            InModuleScope TenantKeep.Posture -Parameters @{ f = $graph } { param($f) Get-PostureFailureAdvice -Failure $f } | Should -Match '^The Graph session does not carry the permissions IdentityRiskyUser\.Read\.All, IdentityRiskEvent\.Read\.All, which this read can need\.'
        }

        It 'holds every entry on the list to a reason, and to a step that names permissions' {
            $req = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'requirements.json') | ConvertFrom-Json -AsHashtable -Depth 10
            $listed = @($req['steps'] | Where-Object { $_.Contains('noBroaderPermission') })
            $listed.Count | Should -BeGreaterThan 0
            foreach ($step in $listed) {
                ([string]$step['noBroaderPermission']).Length | Should -BeGreaterThan 60 -Because "$($step['match']) says why no broader permission makes the read"
                @($step['scopes'] | Where-Object { $_ }).Count | Should -BeGreaterThan 0 -Because "$($step['match']) is on the list, so it names the permissions it reads with"
                foreach ($scope in @($step['scopes'])) { [string]$step['noBroaderPermission'] | Should -Match ([regex]::Escape([string]$scope)) -Because 'the reason names each permission it is about' }
            }
            @($req['steps'] | Where-Object { [string]$_['match'] -match 'BitLocker|\^Users\$' -and $_.Contains('noBroaderPermission') }).Count | Should -Be 0 -Because 'BitlockerKey.Read.All and Directory.Read.All make those reads'
        }

        It 'says the sign-in carries what the step''s list names, not that a permission is not missing, whatever its spelling' {
            $context = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @('Directory.Read.All', 'BitLockerKey.ReadBasic.All'); AuthType = 'Delegated' }
            $f = & $script:Fail (Join-Path $script:Root 'carries') $script:Refused $context $null
            $f['signIn'] | Should -Be 'graph'
            @($f['scopesMissing']).Count | Should -Be 0
            $advice = InModuleScope TenantKeep.Posture -Parameters @{ f = $f } { param($f) Get-PostureFailureAdvice -Failure $f }
            $advice | Should -Match '^The sign-in carries what this step''s list names \(BitlockerKey\.ReadBasic\.All\)\. Give the account that runs the assessment one of: Global Reader'
            $advice | Should -Not -Match 'not what is missing' -Because 'the list may not name the permission the read really needs'
            $advice | Should -Match 'It also needs Intune\.$'
        }

        It 'records and names the application permission an app-only sign-in reads company branding with' {
            # A person reads branding with User.Read and a role; an application with OrganizationalBranding.Read.All,
            # which the grant script gives the managed identity. Advice for the identity names that one.
            $context = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @('Directory.Read.All', 'Policy.Read.All'); AuthType = 'ManagedIdentity' }
            $f = & $script:Fail (Join-Path $script:Root 'branding-app') 'Response status code does not indicate success: Forbidden (Forbidden).' $context $null 'Entra' 'Company branding'
            $f['signIn'] | Should -Be 'application'
            @($f['scopes']) | Should -Be @('OrganizationalBranding.Read.All')
            @($f['scopesMissing']) | Should -Be @('OrganizationalBranding.Read.All')
            $advice = InModuleScope TenantKeep.Posture -Parameters @{ f = $f } { param($f) Get-PostureFailureAdvice -Failure $f }
            $advice | Should -Match '^The identity the run signs in as has not been granted the permission OrganizationalBranding\.Read\.All, which this read can need\.'
            $advice | Should -Not -Match 'User\.Read\b'
            # A person's sign-in keeps the delegated list.
            $person = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @('Directory.Read.All', 'User.Read'); AuthType = 'Delegated' }
            @((& $script:Fail (Join-Path $script:Root 'branding-person') 'Response status code does not indicate success: Forbidden (Forbidden).' $person $null 'Entra' 'Company branding')['scopes']) | Should -Be @('User.Read')
        }

        It 'records nothing about permissions when the sign-in''s own list is not known, or the refusal is about a licence' {
            $unknown = & $script:Fail (Join-Path $script:Root 'unknown') $script:Refused $null $null
            $unknown.Contains('scopesMissing') | Should -BeFalse -Because 'not known must not read as nothing missing'
            $advice = InModuleScope TenantKeep.Posture -Parameters @{ f = $unknown } { param($f) Get-PostureFailureAdvice -Failure $f }
            # With no Graph session the sign-in is not known either, so no app is named: the run may not have used one.
            $advice | Should -Match '^Give the account that runs the assessment one of: Global Reader.* The sign-in needs the delegated permission BitlockerKey\.ReadBasic\.All too\.'
            $advice | Should -Not -Match 'TenantKeep app'
            $empty = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @(); AuthType = 'Delegated' }
            $e = & $script:Fail (Join-Path $script:Root 'empty') $script:Refused $empty $null
            $e.Contains('scopesMissing') | Should -BeFalse
            $e['signIn'] | Should -Be 'graph' -Because 'the kind of sign-in is known when its permission list is not'
            $context = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @('Directory.Read.All'); AuthType = 'Delegated' }
            $licence = & $script:Fail (Join-Path $script:Root 'licence') 'Response status code does not indicate success: Forbidden (Forbidden). AadPremiumLicenseRequired' $context $null
            $licence['cause'] | Should -Be 'licence'
            $licence.Contains('scopesMissing') | Should -BeFalse
        }

        It 'names the sign-in a run used when its permission list could not be read: <Case>' -ForEach @(
            # A managed identity with no Graph role yet lists nothing, and so can a Connect-MgGraph session. The kind is
            # known from the session all the same, and the advice is for that sign-in, never the TenantKeep app's.
            @{ Case = 'a managed identity listing nothing'; AuthType = 'ManagedIdentity'; NoContext = $false; SignIn = 'application'; Expect = '^Give the identity the run signs in as one of: Global Reader, .* The identity the run signs in as needs the application permission BitlockerKey\.ReadBasic\.All too: grant it \(a managed identity: deploy/automation/Grant-ManagedIdentityGraphRole\.ps1 -IncludePosture; an app registration of your own: add it to the registration with admin consent\), and the next run tries this step again\. It also needs Intune\.$' }
            @{ Case = 'a Connect-MgGraph session listing nothing'; AuthType = 'Delegated'; NoContext = $false; SignIn = 'graph'; Expect = '^Give the account that runs the assessment one of: Global Reader, .* The Graph session needs the delegated permission BitlockerKey\.ReadBasic\.All too: connect again with it in -Scopes, then collect this step again\. It also needs Intune\.$' }
            @{ Case = 'no Graph session at all'; AuthType = ''; NoContext = $true; SignIn = $null; Expect = '^Give the account that runs the assessment one of: Global Reader, .* The sign-in needs the delegated permission BitlockerKey\.ReadBasic\.All too\. It also needs Intune\.$' }
        ) {
            $context = $(if ($NoContext) { $null } else { [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @(); AuthType = $AuthType } })
            $f = & $script:Fail (Join-Path $script:Root "kind-$AuthType-$NoContext") $script:Refused $context $null
            $f['cause'] | Should -Be 'permission'
            $f.Contains('scopesMissing') | Should -BeFalse -Because 'a list that could not be read is not a list of what is missing'
            if ($SignIn) { $f['signIn'] | Should -Be $SignIn } else { $f.Contains('signIn') | Should -BeFalse }
            $advice = InModuleScope TenantKeep.Posture -Parameters @{ f = $f } { param($f) Get-PostureFailureAdvice -Failure $f }
            $advice | Should -Match $Expect
            $advice | Should -Not -Match 'TenantKeep app'
        }

        It 'names the TenantKeep app for a run signed in through it whose permission list could not be read' {
            # The run's own session, with a token that carries no scp claim and a context that lists nothing.
            $context = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @(); AuthType = 'UserProvidedAccessToken' }
            $f = & $script:Fail (Join-Path $script:Root 'app-unlisted') $script:Refused $context @{ account = 'admin@contoso.example'; tokens = @{} }
            $f['signIn'] | Should -Be 'app'
            $f.Contains('scopesMissing') | Should -BeFalse
            InModuleScope TenantKeep.Posture -Parameters @{ f = $f } { param($f) Get-PostureFailureAdvice -Failure $f } | Should -Match "The TenantKeep app needs the delegated permission BitlockerKey\.ReadBasic\.All too, which the tenant's consent grants\."
        }

        It 'words the fix for <Kind>' -ForEach @(
            @{ Kind = 'application'; Expect = '^The identity the run signs in as has not been granted the permission AttackSimulation\.Read\.All, and Microsoft refuses this read without it, whatever role the identity holds\. Grant it \(a managed identity: deploy/automation/Grant-ManagedIdentityGraphRole\.ps1 -IncludePosture; an app registration of your own: add it to the registration with admin consent\), and the next run reads this step\.$' }
            @{ Kind = 'graph'; Expect = '^The Graph session does not carry the permission AttackSimulation\.Read\.All, which this read can need\. Connect again with it in -Scopes, then collect this step again\. If the step is refused again after that, give the account one of: Security Reader\.$' }
            @{ Kind = 'app'; Expect = 'and Microsoft refuses this read without it, whatever role the account holds\. A Global Administrator approves the app again, from the link the run prints when collecting starts, then Resume-PostureRun -Path \{run} -Collector Exchange collects this step\.$' }
        ) {
            InModuleScope TenantKeep.Posture -Parameters @{ Kind = $Kind } {
                param($Kind)
                Get-PostureFailureAdvice -Failure @{ collector = 'Exchange'; step = 'Attack simulations'; cause = 'permission'; roles = @('Security Reader'); scopes = @('AttackSimulation.Read.All'); licence = ''; message = 'Forbidden'; signIn = $Kind; scopesMissing = @('AttackSimulation.Read.All'); scopesReadWrite = @() }
            } | Should -Match $Expect
        }

        It 'names, when the run recorded no missing permission, what the sign-in it used needs: <Case>' -ForEach @(
            # The permission sentence names the TenantKeep app only for a run that signed in through it. A run made
            # with Connect-MgGraph or as a managed identity is told about its own sign-in.
            @{ Case = 'the TenantKeep app'; SignIn = 'app'; Own = ''; Scopes = @('BitlockerKey.ReadBasic.All'); Expect = "Give the account that runs the assessment one of: Global Reader. The TenantKeep app needs the delegated permission BitlockerKey.ReadBasic.All too, which the tenant's consent grants." }
            @{ Case = 'the organisation''s own registration'; SignIn = 'app'; Own = '99999999-8888-7777-6666-555555555555'; Scopes = @('BitlockerKey.ReadBasic.All'); Expect = 'Give the account that runs the assessment one of: Global Reader. Your own registration 99999999-8888-7777-6666-555555555555 needs the delegated permission BitlockerKey.ReadBasic.All too, with admin consent: run deploy/setup/New-PostureOwnApp.ps1 again, or grant it in the Microsoft Entra admin center.' }
            @{ Case = 'a Graph session'; SignIn = 'graph'; Own = ''; Scopes = @('BitlockerKey.ReadBasic.All'); Expect = 'Give the account that runs the assessment one of: Global Reader. The Graph session needs the delegated permission BitlockerKey.ReadBasic.All too: connect again with it in -Scopes, then collect this step again.' }
            @{ Case = 'a Graph session, two permissions'; SignIn = 'graph'; Own = ''; Scopes = @('Policy.Read.All', 'Directory.Read.All'); Expect = 'Give the account that runs the assessment one of: Global Reader. The Graph session needs the delegated permissions Policy.Read.All, Directory.Read.All too: connect again with them in -Scopes, then collect this step again.' }
            @{ Case = 'a managed identity'; SignIn = 'application'; Own = ''; Scopes = @('BitlockerKey.ReadBasic.All'); Expect = 'Give the identity the run signs in as one of: Global Reader. The identity the run signs in as needs the application permission BitlockerKey.ReadBasic.All too: grant it (a managed identity: deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -IncludePosture; an app registration of your own: add it to the registration with admin consent), and the next run tries this step again.' }
            @{ Case = 'a managed identity, two permissions'; SignIn = 'application'; Own = ''; Scopes = @('Policy.Read.All', 'Directory.Read.All'); Expect = 'Give the identity the run signs in as one of: Global Reader. The identity the run signs in as needs the application permissions Policy.Read.All, Directory.Read.All too: grant them (a managed identity: deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -IncludePosture; an app registration of your own: add them to the registration with admin consent), and the next run tries this step again.' }
            @{ Case = 'a sign-in not recorded'; SignIn = ''; Own = ''; Scopes = @('BitlockerKey.ReadBasic.All'); Expect = 'Give the account that runs the assessment one of: Global Reader. The sign-in needs the delegated permission BitlockerKey.ReadBasic.All too.' }
            @{ Case = 'a sign-in not recorded, own registration'; SignIn = ''; Own = '99999999-8888-7777-6666-555555555555'; Scopes = @('BitlockerKey.ReadBasic.All'); Expect = 'Give the account that runs the assessment one of: Global Reader. Your own registration 99999999-8888-7777-6666-555555555555 needs the delegated permission BitlockerKey.ReadBasic.All too, with admin consent: run deploy/setup/New-PostureOwnApp.ps1 again, or grant it in the Microsoft Entra admin center.' }
        ) {
            $advice = InModuleScope TenantKeep.Posture -Parameters @{ SignIn = $SignIn; Own = $Own; Scopes = $Scopes } {
                param($SignIn, $Own, $Scopes)
                Get-PostureFailureAdvice -Failure @{ collector = 'Entra'; step = 'Made-up step'; cause = 'permission'; roles = @('Global Reader'); scopes = @($Scopes); licence = ''; message = 'Forbidden'; signIn = $SignIn } -OwnClientId $Own
            }
            $advice | Should -BeExactly $Expect
            if ($SignIn -ne 'app') { $advice | Should -Not -Match 'TenantKeep app' }
            if ($SignIn -ne 'app' -and -not $Own) { $advice | Should -Not -Match 'own registration' }
        }

        It 'is not certain when the sign-in carries the ReadWrite form of the permission it lacks' {
            # A customer's own app-only session (Connect-PostureSession -ClientId, or their own Graph session) can
            # hold AttackSimulation.ReadWrite.All. That reads the simulations too, so the refusal came from a role
            # or a licence, and "whatever role" would be untrue.
            $context = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @('Directory.Read.All', 'AttackSimulation.ReadWrite.All'); AuthType = 'AppOnly' }
            $f = & $script:Fail (Join-Path $script:Root 'readwrite') 'Response status code does not indicate success: Forbidden (Forbidden).' $context $null 'Exchange' 'Attack simulations'
            $f['signIn'] | Should -Be 'application'
            @($f['scopesMissing']) | Should -Be @('AttackSimulation.Read.All')
            @($f['scopesReadWrite']) | Should -Be @('AttackSimulation.ReadWrite.All')
            $advice = InModuleScope TenantKeep.Posture -Parameters @{ f = $f } { param($f) Get-PostureFailureAdvice -Failure $f }
            $advice | Should -Not -Match 'whatever role'
            $advice | Should -Be 'The identity the run signs in as has not been granted the permission AttackSimulation.Read.All, which this read can need. Grant it (a managed identity: deploy/automation/Grant-ManagedIdentityGraphRole.ps1 -IncludePosture; an app registration of your own: add it to the registration with admin consent), and the next run tries this step again. If the step is refused again after that, give the identity one of: Security Reader, Attack Simulation Administrator.'
            # The same sign-in without the ReadWrite form records an empty list, and the sentence is certain.
            $plain = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @('Directory.Read.All'); AuthType = 'AppOnly' }
            $g = & $script:Fail (Join-Path $script:Root 'readwrite-none') 'Response status code does not indicate success: Forbidden (Forbidden).' $plain $null 'Exchange' 'Attack simulations'
            $g.Contains('scopesReadWrite') | Should -BeTrue
            @($g['scopesReadWrite']).Count | Should -Be 0
            InModuleScope TenantKeep.Posture -Parameters @{ f = $g } { param($f) Get-PostureFailureAdvice -Failure $f } | Should -Match 'whatever role the identity holds\.'
            # The TenantKeep app's sign-in is held to the same rule when its scopes hold the ReadWrite form.
            $app = $f.Clone(); $app['signIn'] = 'app'
            InModuleScope TenantKeep.Posture -Parameters @{ f = $app } { param($f) Get-PostureFailureAdvice -Failure $f } | Should -Not -Match 'whatever role'
        }

        It 'is not certain for an app-only sign-in recorded before its ReadWrite permissions were' {
            # A run made before 0.4.1 did not record them, and the identity may be the customer's own app.
            $old = @{ collector = 'Exchange'; step = 'Attack simulations'; cause = 'permission'; roles = @('Security Reader'); scopes = @('AttackSimulation.Read.All'); licence = ''; message = 'Forbidden'; signIn = 'application'; scopesMissing = @('AttackSimulation.Read.All') }
            $advice = InModuleScope TenantKeep.Posture -Parameters @{ f = $old } { param($f) Get-PostureFailureAdvice -Failure $f }
            $advice | Should -Match 'which this read can need\. Grant it .*, and the next run tries this step again\. If the step is refused again after that, give the identity one of: Security Reader\.$'
            # The TenantKeep app asks for read permissions only (tests/ClientAppSetup.Tests.ps1), so its old record stays certain.
            $oldApp = $old.Clone(); $oldApp['signIn'] = 'app'
            InModuleScope TenantKeep.Posture -Parameters @{ f = $oldApp } { param($f) Get-PostureFailureAdvice -Failure $f } | Should -Match 'whatever role the account holds\.'
        }

        It 'gives a failure that names no step the softer sentence' {
            InModuleScope TenantKeep.Posture {
                Get-PostureFailureAdvice -Failure @{ cause = 'permission'; roles = @('Global Reader'); scopes = @('X.Read.All'); licence = ''; message = 'Forbidden'; signIn = 'app'; scopesMissing = @('X.Read.All') }
            } | Should -Match 'does not include the permission X\.Read\.All, which this read can need\..* If the step is refused again after that, give the account one of: Global Reader\.$'
        }

        It 'still names the role when only some of a step''s permissions are missing, since the step may not read with them' {
            $advice = InModuleScope TenantKeep.Posture {
                Get-PostureFailureAdvice -Failure @{ cause = 'permission'; roles = @('Security Reader', 'Global Reader'); scopes = @('IdentityRiskyUser.Read.All', 'IdentityRiskEvent.Read.All'); licence = ''; message = 'Forbidden'; signIn = 'app'; scopesMissing = @('IdentityRiskEvent.Read.All') }
            }
            $advice | Should -Match 'does not include the permission IdentityRiskEvent\.Read\.All, which this read can need\.'
            $advice | Should -Match 'If the step is refused again after that, give the account one of: Security Reader, Global Reader\.$'
            $advice | Should -Not -Match 'whatever role'
        }

        It 'shows it in the report as a permission to approve, with the address to approve the app at' {
            InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
            . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
            $ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'approve-run')
            @{ tenantId = '11111111-2222-3333-4444-555555555555' } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $ev 'metadata.json')
            $context = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @('Directory.Read.All'); AuthType = 'UserProvidedAccessToken' }
            $null = & $script:Fail $ev $script:Refused $context @{ account = 'admin@contoso.example'; tokens = @{} }
            $r = New-PostureReport -Evidence $ev -PassThru
            $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
            $html | Should -Match '<span class="status fail">Needs a permission</span>'
            $html | Should -Match 'approves the app again, from the link the run prints when collecting starts, then Resume-PostureRun -Path &#39;[^&]+&#39;( -Collector \w+)? collects this step\. If the step is refused again after that, give the account one of: [^<]+\. <a href="https://login\.microsoftonline\.com/11111111-2222-3333-4444-555555555555/v2\.0/adminconsent\?[^"]*BitLockerKey\.ReadBasic\.All[^"]*" target="_blank" rel="noopener">Approve the app again</a>'
            $html | Should -Not -Match 'Give the account that runs the assessment one of: Global Reader, Security Reader, Cloud Device Administrator'
            Get-Content -Raw (@($r.Files) -like '*.md')[0] | Should -Match 'A Global Administrator approves the TenantKeep app again here: https://login\.microsoftonline\.com/11111111-2222-3333-4444-555555555555/'
            InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
        }

        It 'names the app a run signed in with, and never the TenantKeep app, when Connect-PostureSession used another registration' {
            # Connect-PostureSession -ClientId with the organisation's own registration, then a collection made without
            # Start-PostureRun: no sign-in record tells the report it was the organisation's own, so the failure carries
            # the client id itself.
            $own = '99999999-8888-7777-6666-555555555555'
            $context = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @('Directory.Read.All', 'Policy.Read.All'); AuthType = 'UserProvidedAccessToken' }
            $f = & $script:Fail (Join-Path $script:Root 'other-app') $script:Refused $context @{ account = 'admin@contoso.example'; tokens = @{}; clientId = $own }
            $f['signIn'] | Should -Be 'app'
            $f['signInClientId'] | Should -Be $own
            $advice = InModuleScope TenantKeep.Posture -Parameters @{ f = $f } { param($f) Get-PostureFailureAdvice -Failure $f }
            $advice | Should -Match "^The app this run signed in with \($own\) does not include the permission BitlockerKey\.ReadBasic\.All, which this read can need\. Add it to that app with admin consent in the Microsoft Entra admin center, then "
            $advice | Should -Not -Match 'TenantKeep'
            # The sentence for a failure that recorded no missing permission says the same.
            $plain = $f.Clone(); $null = $plain.Remove('scopesMissing')
            $short = InModuleScope TenantKeep.Posture -Parameters @{ f = $plain } { param($f) Get-PostureFailureAdvice -Failure $f }
            $short | Should -Match "The app this run signed in with \($own\) needs the delegated permission BitlockerKey\.ReadBasic\.All too, with admin consent: grant it in the Microsoft Entra admin center\."
            $short | Should -Not -Match 'TenantKeep'
            # A run that did record its own registration is told about that registration, as before.
            InModuleScope TenantKeep.Posture -Parameters @{ f = $f; Own = $own } { param($f, $Own) Get-PostureFailureAdvice -Failure $f -OwnClientId $Own } | Should -Match "^Your own registration $own does not include"
            # The shipped app's client id still gets the shipped app's sentence.
            $shipped = (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..' 'TenantKeep.Posture' 'app.json') | ConvertFrom-Json).clientId
            $g = & $script:Fail (Join-Path $script:Root 'shipped-app') $script:Refused $context @{ account = 'admin@contoso.example'; tokens = @{}; clientId = $shipped }
            $g['signInClientId'] | Should -Be $shipped
            InModuleScope TenantKeep.Posture -Parameters @{ f = $g } { param($f) Get-PostureFailureAdvice -Failure $f } | Should -Match "^The tenant's approval of the TenantKeep app does not include"
        }

        It 'puts no address to approve the TenantKeep app in the report of a run that signed in with another registration' {
            InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
            . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
            $ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'other-app-run')
            @{ tenantId = '11111111-2222-3333-4444-555555555555' } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $ev 'metadata.json')
            $context = [pscustomobject]@{ TenantId = '11111111-2222-3333-4444-555555555555'; Scopes = @('Directory.Read.All'); AuthType = 'UserProvidedAccessToken' }
            $null = & $script:Fail $ev $script:Refused $context @{ account = 'admin@contoso.example'; tokens = @{}; clientId = '99999999-8888-7777-6666-555555555555' }
            $r = New-PostureReport -Evidence $ev -PassThru
            $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
            $html | Should -Match '<span class="status fail">Needs a permission</span>'
            $html | Should -Match 'The app this run signed in with \(99999999-8888-7777-6666-555555555555\) does not include the permission BitlockerKey\.ReadBasic\.All'
            $html | Should -Not -Match 'adminconsent\?[^"]*BitLockerKey\.ReadBasic\.All'
            $html | Should -Not -Match 'Approve the app again'
            Get-Content -Raw (@($r.Files) -like '*.md')[0] | Should -Not -Match 'approves the TenantKeep app again'
            InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
        }
    }

    Context 'A read the run was not asked to make' {
        BeforeAll {
            $script:NotAsked = 'Not readable with this sign-in: the Teams module reads Get-AllM365TeamsApps with a Microsoft 365 token (substrate.office.com) that a session opened with access tokens does not carry. Start-PostureRun -TeamsAppSignIn reads it: Teams then asks for a sign-in of its own.'
        }

        It 'says how to read the two Teams app settings, and keeps "nothing to do" for a read nothing changes' {
            InModuleScope TenantKeep.Posture -Parameters @{ NotAsked = $script:NotAsked } {
                param($NotAsked)
                $offer = @{ cause = 'notReadable'; roles = @(); scopes = @(); licence = ''; message = $NotAsked }
                Test-PostureTeamsSignInOffer -Failure $offer | Should -BeTrue
                Get-PostureFailureAdvice -Failure $offer | Should -Match "^Read only through the Teams module's own sign-in, which this run was not asked to make\. To read it, collect Teams again with: Resume-PostureRun -Path \{run} -Collector Teams -TeamsAppSignIn\."
                # A run that asked and was refused by the tenant's own policy, and a read Microsoft keeps for other applications.
                foreach ($message in @(
                        "Not readable with this sign-in: Conditional Access in this tenant refused the Teams module's own sign-in, which outside Windows can only be made with a device code. That is the tenant's policy working, and nothing in the run changes it. On Windows the Teams module signs in through the browser instead, so these two reads can be collected there with -TeamsAppSignIn."
                        'Not readable with this sign-in: Microsoft 365 Backup refused the read of its protection policies although the sign-in carries BackupRestore-Configuration.Read.All.'
                    )) {
                    $other = @{ cause = 'notReadable'; roles = @(); scopes = @(); licence = ''; message = $message }
                    Test-PostureTeamsSignInOffer -Failure $other | Should -BeFalse
                    Get-PostureFailureAdvice -Failure $other | Should -Match 'Nothing to grant, and collecting again says the same'
                }
            }
        }

        It 'shows it in the report as needing the Teams sign-in, and does not say that nothing is fixed by collecting again' {
            InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = @{ tier = 'full'; source = 'test fixtures carry no licence' } }
            . (Join-Path $PSScriptRoot 'Fixtures' 'CollectionFixture.ps1')
            $ev = Initialize-CollectionFixture -Root (Join-Path $script:Root 'teams-offer-run')
            InModuleScope TenantKeep.Posture -Parameters @{ ev = $ev; NotAsked = $script:NotAsked } {
                param($ev, $NotAsked)
                $script:PostureCurrentCollector = 'Teams'
                $null = Invoke-PostureStep -Label 'Teams app availability' -Folder $ev -Script { throw $NotAsked } -WarningAction SilentlyContinue
                $script:PostureCurrentCollector = $null
            }
            $r = New-PostureReport -Evidence $ev -PassThru
            $html = Get-Content -Raw (@($r.Files) -like '*.html')[0]
            $html | Should -Match '<span class="status fail">Needs the Teams sign-in</span>'
            $html | Should -Match 'collect Teams again with: Resume-PostureRun -Path &#39;[^&]+&#39; -Collector Teams -TeamsAppSignIn\.'
            # One step failed, so the report speaks of it in the singular.
            $html | Should -Match '1 step could not be read\. The row says why\. It is not fixed by collecting again the same way: .* A row that can be read another way says how\.'
            $html | Should -Match 'it is not fixed by collecting again the same way, and a row that can be read another way says how'
            $html | Should -Not -Match 'It is not fixed by collecting again: '
            Get-Content -Raw (@($r.Files) -like '*.md')[0] | Should -Match '1 step could not be read\. It is not fixed by collecting again the same way'
            InModuleScope TenantKeep.Posture { $script:PostureEntitlementOverride = $null }
        }
    }
}
