function Invoke-ConditionalAccessAudit {
    <#
    .SYNOPSIS
    Checks Conditional Access policies for common gaps and scores the result.
    .PARAMETER Path
    A JSON file saved from Get-ConditionalAccessSnapshot, or a raw Microsoft Graph policy list.
    .PARAMETER Snapshot
    The output of Get-ConditionalAccessSnapshot.
    .PARAMETER EmergencyAccountId
    Object IDs of your emergency access users or groups. Improves the exclusion check.
    .PARAMETER ReportOnlyGraceDays
    How long a policy may stay report-only before it counts against the score.
    .PARAMETER AsOf
    The date to measure policy age from. Defaults to now.
    .EXAMPLE
    Invoke-ConditionalAccessAudit ./samples/weak-tenant.json
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Path')] [string] $Path,
        [Parameter(Mandatory, ValueFromPipeline, ParameterSetName = 'Snapshot')] [psobject] $Snapshot,
        [string[]] $EmergencyAccountId = @(),
        [ValidateRange(0, 3650)] [int] $ReportOnlyGraceDays = 30,
        [datetimeoffset] $AsOf = [datetimeoffset]::UtcNow
    )

    process {
        $data = if ($PSCmdlet.ParameterSetName -eq 'Path') {
            Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        }
        else { $Snapshot }

        # A file with neither property must fail, not pass as "no policies".
        $properties = @($data.PSObject.Properties.Name)
        $rawPolicies = if ($properties -contains 'policies') { $data.policies }
        elseif ($properties -contains 'value') { $data.value }
        else { throw 'This is not a Conditional Access export. Expected a "policies" or "value" list.' }

        $policies = @(ConvertTo-List $rawPolicies | ConvertTo-PolicyModel)
        $securityDefaults = $data.securityDefaultsEnabled -eq $true

        $checks = @(
            @{ Id = 'CA-01'; Title = 'MFA is required for everyone'; Findings = if (-not $securityDefaults) { Get-MfaFinding $policies } }
            @{ Id = 'CA-02'; Title = 'Legacy sign-in is blocked'; Findings = if (-not $securityDefaults) { Get-LegacyAuthFinding $policies } }
            @{ Id = 'CA-03'; Title = 'Admins use phishing-resistant MFA'; Findings = Get-AdminFinding $policies }
            @{ Id = 'CA-04'; Title = 'Policies are switched on'; Findings = Get-StateFinding $policies -GraceDays $ReportOnlyGraceDays -AsOf $AsOf }
            @{ Id = 'CA-05'; Title = 'Exclusions are safe'; Findings = Get-ExclusionFinding $policies -EmergencyAccountId $EmergencyAccountId }
        )

        $score = 100
        $results = foreach ($check in $checks) {
            $findings = @(ConvertTo-List $check.Findings | Sort-Object { $script:SeverityPoints[$_.Severity] } -Descending -Stable)
            $lost = if ($findings.Count -gt 0) { $script:SeverityPoints[$findings[0].Severity] } else { 0 }
            $score -= $lost

            [pscustomobject]@{
                Id         = $check.Id
                Title      = $check.Title
                Passed     = $lost -eq 0
                PointsLost = $lost
                Findings   = $findings
            }
        }

        [pscustomobject]@{
            Score                   = [math]::Max(0, $score)
            PolicyCount             = $policies.Count
            SecurityDefaultsEnabled = $securityDefaults
            AuditedAt               = $AsOf
            Checks                  = @($results)
        }
    }
}
