function Compare-ConditionalAccessAudit {
    <#
    .SYNOPSIS
    Shows how each check changed between two audits.
    .PARAMETER Before
    The earlier output of Invoke-ConditionalAccessAudit.
    .PARAMETER After
    The later output of Invoke-ConditionalAccessAudit.
    .EXAMPLE
    $before = Invoke-ConditionalAccessAudit ./samples/weak-tenant.json
    $after = Invoke-ConditionalAccessAudit ./samples/strong-tenant.json
    Compare-ConditionalAccessAudit $before $after | Format-Table
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, Position = 0)] [psobject] $Before,
        [Parameter(Mandatory, Position = 1)] [psobject] $After
    )

    foreach ($check in $After.Checks) {
        $old = $Before.Checks | Where-Object { $_.Id -eq $check.Id }
        if ($null -eq $old) { throw "The earlier audit has no $($check.Id) check. Run both audits with the same version of this module." }

        $change = $old.PointsLost - $check.PointsLost
        [pscustomobject]@{
            Id     = $check.Id
            Title  = $check.Title
            Before = -$old.PointsLost
            After  = -$check.PointsLost
            Result = if ($change -gt 0) { 'Better' } elseif ($change -lt 0) { 'Worse' } else { 'Same' }
        }
    }
}
