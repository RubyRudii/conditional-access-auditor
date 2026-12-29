function Get-ConditionalAccessSnapshot {
    <#
    .SYNOPSIS
    Reads the Conditional Access policies of the connected Microsoft Entra tenant.
    .DESCRIPTION
    Sends GET requests only. Connect first, with the read-only permission:
    Connect-MgGraph -Scopes Policy.Read.All
    .EXAMPLE
    Get-ConditionalAccessSnapshot | Invoke-ConditionalAccessAudit
    .EXAMPLE
    Get-ConditionalAccessSnapshot | ConvertTo-Json -Depth 20 | Set-Content my-tenant.snapshot.json
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    if (-not (Get-Command Invoke-MgGraphRequest -ErrorAction SilentlyContinue)) {
        throw 'Microsoft Graph PowerShell is missing. Run: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
    }
    if (-not (Get-MgContext)) {
        throw 'Not connected to a tenant. Run: Connect-MgGraph -Scopes Policy.Read.All'
    }

    $policies = [System.Collections.Generic.List[object]]::new()
    $uri = 'v1.0/identity/conditionalAccess/policies'
    while ($uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType PSObject -ErrorAction Stop
        foreach ($policy in @(ConvertTo-List $page.value)) { $policies.Add($policy) }
        $uri = $page.'@odata.nextLink'
    }

    $defaults = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/policies/identitySecurityDefaultsEnforcementPolicy' -OutputType PSObject -ErrorAction Stop

    [pscustomobject]@{
        securityDefaultsEnabled = [bool]$defaults.isEnabled
        policies                = $policies.ToArray()
    }
}
