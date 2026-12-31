BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    Import-Module (Join-Path $root 'src/ConditionalAccessAuditor/ConditionalAccessAuditor.psd1') -Force

    $script:samples = Join-Path $root 'samples'
    $script:globalAdmin = '62e90394-69f5-4237-9190-012177145e10'
    $script:asOf = [datetimeoffset]'2026-12-29T00:00:00Z'
    $script:legacyTypes = @('exchangeActiveSync', 'other')
    $script:resistant = @{ operator = 'OR'; authenticationStrength = @{ id = 'custom'; requirementsSatisfied = 'mfa'; allowedCombinations = @('fido2') } }

    # A policy that requires MFA for everyone unless a test overrides something.
    function Get-TestPolicy {
        param(
            [string] $Name = 'Test policy',
            [string] $State = 'enabled',
            [string] $Modified = '2026-12-01T00:00:00Z',
            [hashtable] $Users = @{ includeUsers = @('All') },
            [hashtable] $Apps = @{ includeApplications = @('All') },
            [string[]] $ClientTypes = @('all'),
            [hashtable] $Conditions = @{},
            [hashtable] $Grant = @{ operator = 'OR'; builtInControls = @('mfa') }
        )
        $all = @{ users = $Users; applications = $Apps; clientAppTypes = $ClientTypes } + $Conditions
        # The round trip gives the same object types as a real export.
        @{ displayName = $Name; state = $State; modifiedDateTime = $Modified; conditions = $all; grantControls = $Grant } |
            ConvertTo-Json -Depth 20 | ConvertFrom-Json
    }

    function Get-TestCheck {
        param([string] $Id, [object[]] $Policies = @(), [string[]] $Emergency = @(), [bool] $SecurityDefaults = $false)
        $snapshot = [pscustomobject]@{ securityDefaultsEnabled = $SecurityDefaults; policies = $Policies }
        $audit = Invoke-ConditionalAccessAudit -Snapshot $snapshot -EmergencyAccountId $Emergency -AsOf $script:asOf
        $audit.Checks | Where-Object Id -EQ $Id
    }
}

Describe 'CA-01: MFA is required for everyone' {
    It 'passes when one policy covers all users and apps' {
        (Get-TestCheck 'CA-01' (Get-TestPolicy)).Passed | Should -BeTrue
    }

    It 'is critical when nothing requires MFA' {
        (Get-TestCheck 'CA-01').Findings[0].Severity | Should -Be 'Critical'
    }

    It 'ignores policies that are <_>' -ForEach 'disabled', 'enabledForReportingButNotEnforced' {
        (Get-TestCheck 'CA-01' (Get-TestPolicy -State $_)).Findings[0].Severity | Should -Be 'Critical'
    }

    It 'rejects MFA that can be swapped for a compliant device' {
        $grant = @{ operator = 'OR'; builtInControls = @('mfa', 'compliantDevice') }
        (Get-TestCheck 'CA-01' (Get-TestPolicy -Grant $grant)).Findings[0].Severity | Should -Be 'Critical'
    }

    It 'accepts MFA combined with a compliant device' {
        $grant = @{ operator = 'AND'; builtInControls = @('mfa', 'compliantDevice') }
        (Get-TestCheck 'CA-01' (Get-TestPolicy -Grant $grant)).Passed | Should -BeTrue
    }

    It 'rejects an authentication strength that does not satisfy MFA' {
        $grant = @{ operator = 'OR'; authenticationStrength = @{ id = 'custom'; requirementsSatisfied = 'none'; allowedCombinations = @('password') } }
        (Get-TestCheck 'CA-01' (Get-TestPolicy -Grant $grant)).Findings[0].Severity | Should -Be 'Critical'
    }

    It 'explains the gap when a policy <Reason>' -ForEach @(
        @{ Reason = 'is skipped in excluded or trusted locations'; Override = @{ Conditions = @{ locations = @{ includeLocations = @('All'); excludeLocations = @('AllTrusted') } } } }
        @{ Reason = 'applies only to some device platforms'; Override = @{ Conditions = @{ platforms = @{ includePlatforms = @('android') } } } }
        @{ Reason = 'applies only to risky sign-ins'; Override = @{ Conditions = @{ signInRiskLevels = @('high') } } }
        @{ Reason = 'covers only some users'; Override = @{ Users = @{ includeGroups = @('group-1') } } }
        @{ Reason = 'excludes 1 app(s)'; Override = @{ Apps = @{ includeApplications = @('All'); excludeApplications = @('app-1') } } }
        @{ Reason = 'covers only some client types'; Override = @{ ClientTypes = @('browser') } }
    ) {
        $finding = (Get-TestCheck 'CA-01' (Get-TestPolicy @Override)).Findings[0]
        $finding.Severity | Should -Be 'High'
        $finding.Detail | Should -Be "Test policy: $Reason"
    }

    It 'passes when security defaults are on' {
        (Get-TestCheck 'CA-01' -SecurityDefaults $true).Passed | Should -BeTrue
    }
}

Describe 'CA-02: Legacy sign-in is blocked' {
    BeforeAll { $script:block = @{ operator = 'OR'; builtInControls = @('block') } }

    It 'passes when one policy blocks both legacy types' {
        (Get-TestCheck 'CA-02' (Get-TestPolicy -ClientTypes $legacyTypes -Grant $block)).Passed | Should -BeTrue
    }

    It 'passes when two policies block one type each' {
        $policies = @(
            Get-TestPolicy -ClientTypes 'exchangeActiveSync' -Grant $block
            Get-TestPolicy -ClientTypes 'other' -Grant $block
        )
        (Get-TestCheck 'CA-02' $policies).Passed | Should -BeTrue
    }

    It 'names the type that is still open' {
        $finding = (Get-TestCheck 'CA-02' (Get-TestPolicy -ClientTypes 'other' -Grant $block)).Findings[0]
        $finding.Severity | Should -Be 'High'
        $finding.Detail | Should -Be 'Not blocked: Exchange ActiveSync clients'
    }

    It 'is only medium when an MFA policy already covers every client' {
        (Get-TestCheck 'CA-02' (Get-TestPolicy)).Findings[0].Severity | Should -Be 'Medium'
    }
}

Describe 'CA-03: Admins use phishing-resistant MFA' {
    It 'passes when everyone must use phishing-resistant methods' {
        (Get-TestCheck 'CA-03' (Get-TestPolicy -Grant $resistant)).Passed | Should -BeTrue
    }

    It 'does not accept ordinary MFA' {
        $finding = (Get-TestCheck 'CA-03' (Get-TestPolicy)).Findings[0]
        $finding.Severity | Should -Be 'High'
        $finding.Detail.Count | Should -Be 14
    }

    It 'does not accept a strength that also allows weaker methods' {
        $grant = @{ operator = 'OR'; authenticationStrength = @{ id = 'custom'; requirementsSatisfied = 'mfa'; allowedCombinations = @('fido2', 'password,sms') } }
        (Get-TestCheck 'CA-03' (Get-TestPolicy -Grant $grant)).Passed | Should -BeFalse
    }

    It 'is medium when only lesser roles are missing' {
        $policy = Get-TestPolicy -Users @{ includeRoles = @($globalAdmin) } -Grant $resistant
        $finding = (Get-TestCheck 'CA-03' $policy).Findings[0]
        $finding.Severity | Should -Be 'Medium'
        $finding.Detail | Should -Not -Contain 'Global Administrator'
        $finding.Detail.Count | Should -Be 13
    }
}

Describe 'CA-04: Policies are switched on' {
    It 'flags a disabled policy as low' {
        (Get-TestCheck 'CA-04' (Get-TestPolicy -State 'disabled')).Findings[0].Severity | Should -Be 'Low'
    }

    It 'allows a recent report-only policy' {
        $check = Get-TestCheck 'CA-04' (Get-TestPolicy -State 'enabledForReportingButNotEnforced')
        $check.Passed | Should -BeTrue
        $check.Findings[0].Severity | Should -Be 'Info'
    }

    It 'flags a report-only policy that was forgotten' {
        $policy = Get-TestPolicy -State 'enabledForReportingButNotEnforced' -Modified '2026-09-20T00:00:00Z'
        $finding = (Get-TestCheck 'CA-04' $policy).Findings[0]
        $finding.Severity | Should -Be 'Medium'
        $finding.Summary | Should -Match '100 days'
    }
}

Describe 'CA-05: Exclusions are safe' {
    It 'warns when nobody is excluded' {
        (Get-TestCheck 'CA-05' (Get-TestPolicy)).Findings[0].Severity | Should -Be 'Medium'
    }

    It 'passes when only the emergency group is excluded' {
        $policy = Get-TestPolicy -Users @{ includeUsers = @('All'); excludeGroups = @('emergency') }
        (Get-TestCheck 'CA-05' $policy -Emergency 'emergency').Passed | Should -BeTrue
    }

    It 'is high when the emergency account is not excluded' {
        (Get-TestCheck 'CA-05' (Get-TestPolicy) -Emergency 'emergency').Findings[0].Severity | Should -Be 'High'
    }

    It 'also protects emergency accounts from admin policies' {
        $policy = Get-TestPolicy -Users @{ includeRoles = @($globalAdmin) }
        (Get-TestCheck 'CA-05' $policy -Emergency 'emergency').Findings[0].Severity | Should -Be 'High'
    }

    It 'lists exclusions that are not emergency accounts' {
        $policy = Get-TestPolicy -Users @{ includeUsers = @('All'); excludeUsers = @('user-1'); excludeGroups = @('emergency') }
        $finding = (Get-TestCheck 'CA-05' $policy -Emergency 'emergency').Findings[0]
        $finding.Severity | Should -Be 'Medium'
        $finding.Detail | Should -Be 'user-1'
    }

    It 'flags excluded guests' {
        $users = @{ includeUsers = @('All'); excludeUsers = @('GuestsOrExternalUsers'); excludeGroups = @('emergency') }
        (Get-TestCheck 'CA-05' (Get-TestPolicy -Users $users) -Emergency 'emergency').Findings[0].Summary | Should -Match 'guests'
    }

    It 'flags guests who are excluded from a legacy sign-in block' {
        $users = @{ includeUsers = @('All'); excludeGuestsOrExternalUsers = @{ guestOrExternalUserTypes = 'b2bCollaborationGuest' }; excludeGroups = @('emergency') }
        $block = @{ operator = 'OR'; builtInControls = @('block') }

        $legacy = Get-TestPolicy -Users $users -ClientTypes $legacyTypes -Grant $block
        $finding = (Get-TestCheck 'CA-05' $legacy -Emergency 'emergency').Findings[0]
        $finding.Severity | Should -Be 'Medium'
        $finding.Summary | Should -Match 'legacy sign-in'

        $other = Get-TestPolicy -Users $users -Conditions @{ authenticationFlows = @{ transferMethods = 'deviceCodeFlow' } } -Grant $block
        (Get-TestCheck 'CA-05' $other -Emergency 'emergency').Passed | Should -BeTrue
    }

    It 'flags an excluded admin role only when nothing stronger covers it' {
        $users = @{ includeUsers = @('All'); excludeRoles = @($globalAdmin); excludeGroups = @('emergency') }
        $weak = Get-TestPolicy -Users $users
        $strong = Get-TestPolicy -Users @{ includeRoles = @($globalAdmin); excludeGroups = @('emergency') } -Grant $resistant

        (Get-TestCheck 'CA-05' $weak -Emergency 'emergency').Findings[0].Severity | Should -Be 'High'
        (Get-TestCheck 'CA-05' @($weak, $strong) -Emergency 'emergency').Passed | Should -BeTrue
    }
}

Describe 'Invoke-ConditionalAccessAudit' {
    It 'scores the weak sample 20' {
        $audit = Invoke-ConditionalAccessAudit (Join-Path $samples 'weak-tenant.json') -AsOf $asOf
        $audit.Score | Should -Be 20
        $audit.PolicyCount | Should -Be 5
        $audit.Checks.PointsLost | Should -Be @(20, 20, 20, 10, 10)
    }

    It 'scores the strong sample 100' {
        $audit = Invoke-ConditionalAccessAudit (Join-Path $samples 'strong-tenant.json') -EmergencyAccountId '11111111-1111-4111-8111-111111111111' -AsOf $asOf
        $audit.Score | Should -Be 100
    }

    It 'reads a raw Microsoft Graph response' {
        $file = Join-Path $TestDrive 'raw.json'
        @{ value = @(Get-TestPolicy) } | ConvertTo-Json -Depth 20 | Set-Content $file
        (Invoke-ConditionalAccessAudit $file).PolicyCount | Should -Be 1
    }

    It 'refuses a file that is not a policy export' {
        $file = Join-Path $TestDrive 'other.json'
        '{"hello":"world"}' | Set-Content $file
        { Invoke-ConditionalAccessAudit $file } | Should -Throw '*not a Conditional Access export*'
    }
}

Describe 'Compare-ConditionalAccessAudit' {
    BeforeAll {
        $script:weak = Invoke-ConditionalAccessAudit (Join-Path $samples 'weak-tenant.json') -AsOf $asOf
        $script:strong = Invoke-ConditionalAccessAudit (Join-Path $samples 'strong-tenant.json') -EmergencyAccountId '11111111-1111-4111-8111-111111111111' -AsOf $asOf
    }

    It 'reports every check that improved' {
        $rows = @(Compare-ConditionalAccessAudit $weak $strong)
        $rows.Id | Should -Be @('CA-01', 'CA-02', 'CA-03', 'CA-04', 'CA-05')
        $rows.Before | Should -Be @(-20, -20, -20, -10, -10)
        $rows.After | Should -Be @(0, 0, 0, 0, 0)
        $rows.Result | Select-Object -Unique | Should -Be 'Better'
    }

    It 'reports checks that got worse' {
        (Compare-ConditionalAccessAudit $strong $weak).Result | Select-Object -Unique | Should -Be 'Worse'
    }

    It 'reports checks that did not change' {
        (Compare-ConditionalAccessAudit $weak $weak).Result | Select-Object -Unique | Should -Be 'Same'
    }

    It 'refuses audits with different checks' {
        $partial = [pscustomobject]@{ Checks = @($weak.Checks | Where-Object Id -NE 'CA-05') }
        { Compare-ConditionalAccessAudit $partial $weak } | Should -Throw '*no CA-05 check*'
    }
}

Describe 'Export-ConditionalAccessReport' {
    It 'encodes policy names so they cannot inject HTML' {
        $snapshot = [pscustomobject]@{ policies = @(Get-TestPolicy -Name '<script>alert(1)</script>' -State 'disabled') }
        $file = Invoke-ConditionalAccessAudit -Snapshot $snapshot | Export-ConditionalAccessReport -Path (Join-Path $TestDrive 'report.html')
        $html = Get-Content $file.FullName -Raw
        $html | Should -Not -Match '<script>'
        $html | Should -Match '&lt;script&gt;'
    }
}

Describe 'Get-ConditionalAccessSnapshot' {
    BeforeAll {
        # Stand-ins, so the tests need neither the Graph module nor a tenant.
        function global:Get-MgContext { }
        function global:Invoke-MgGraphRequest { param($Method, $Uri, $OutputType) }
    }
    AfterAll { Remove-Item -Path 'function:Get-MgContext', 'function:Invoke-MgGraphRequest' -ErrorAction SilentlyContinue }

    It 'asks the user to connect first' {
        Mock Get-MgContext { $null } -ModuleName ConditionalAccessAuditor
        { Get-ConditionalAccessSnapshot } | Should -Throw '*Connect-MgGraph*'
    }

    It 'follows every page and only sends GET requests' {
        Mock Get-MgContext { [pscustomobject]@{ TenantId = 'test' } } -ModuleName ConditionalAccessAuditor
        Mock Invoke-MgGraphRequest -ModuleName ConditionalAccessAuditor {
            switch -Wildcard ($Uri) {
                '*SecurityDefaults*' { [pscustomobject]@{ isEnabled = $true } }
                'page-2' { [pscustomobject]@{ value = @([pscustomobject]@{ displayName = 'Second' }) } }
                default { [pscustomobject]@{ value = @([pscustomobject]@{ displayName = 'First' }); '@odata.nextLink' = 'page-2' } }
            }
        }

        $snapshot = Get-ConditionalAccessSnapshot

        $snapshot.policies.displayName | Should -Be @('First', 'Second')
        $snapshot.securityDefaultsEnabled | Should -BeTrue
        Should -Invoke Invoke-MgGraphRequest -ModuleName ConditionalAccessAuditor -Times 3 -Exactly
        Should -Invoke Invoke-MgGraphRequest -ModuleName ConditionalAccessAuditor -Times 0 -Exactly -ParameterFilter { $Method -ne 'GET' }
    }
}
