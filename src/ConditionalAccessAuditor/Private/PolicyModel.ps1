# Turns a raw Microsoft Graph policy into a flat object that answers the
# questions the checks ask, so the checks never deal with Graph's nesting.

function ConvertTo-List {
    # Graph uses null and [] interchangeably. Call as @(ConvertTo-List $x).
    [CmdletBinding()]
    param([AllowNull()] $Value)

    $Value | Where-Object { $null -ne $_ }
}

function Get-StrengthType {
    # Sorts an authentication strength into phishing-resistant, mfa or weak.
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Strength)

    $methods = @(ConvertTo-List $Strength.allowedCombinations)
    $weaker = @($methods | Where-Object { $_ -notin $script:PhishingResistantMethods })

    if ($methods.Count -gt 0 -and $weaker.Count -eq 0) { return 'phishingResistantStrength' }
    if ($Strength.id -eq '00000000-0000-0000-0000-000000000004') { return 'phishingResistantStrength' }
    if ($Strength.requirementsSatisfied -eq 'none') { return 'weakStrength' }
    'mfaStrength'
}

function Get-GrantOption {
    # Lists everything a user could be asked for under a policy's grant controls.
    [CmdletBinding()]
    param([AllowNull()] $GrantControls)

    if ($null -eq $GrantControls) { return }

    ConvertTo-List $GrantControls.builtInControls
    foreach ($item in @(ConvertTo-List $GrantControls.termsOfUse)) { "termsOfUse:$item" }
    foreach ($item in @(ConvertTo-List $GrantControls.customAuthenticationFactors)) { "custom:$item" }
    if ($null -ne $GrantControls.authenticationStrength) {
        Get-StrengthType $GrantControls.authenticationStrength
    }
}

function Test-GrantRequirement {
    # True when nobody can satisfy the policy without one of the accepted options.
    # With OR, a single weaker alternative means the requirement can be skipped.
    [CmdletBinding()]
    param(
        [AllowNull()] $GrantControls,
        [Parameter(Mandatory)] [string[]] $Accepted
    )

    $options = @(Get-GrantOption $GrantControls)
    $matching = @($options | Where-Object { $_ -in $Accepted })

    if ($matching.Count -eq 0) { return $false }
    if ($GrantControls.operator -eq 'AND') { return $true }
    $matching.Count -eq $options.Count
}

function Get-PolicyLimit {
    # Describes every condition that stops a policy from applying to all sign-ins.
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Policy)

    $conditions = $Policy.conditions

    if (@(ConvertTo-List $conditions.userRiskLevels).Count -gt 0) { 'applies only to risky users' }
    if (@(ConvertTo-List $conditions.signInRiskLevels).Count -gt 0) { 'applies only to risky sign-ins' }
    if ($conditions.insiderRiskLevels) { 'applies only at certain insider risk levels' }

    if ($null -ne $conditions.platforms) {
        $included = @(ConvertTo-List $conditions.platforms.includePlatforms)
        $excluded = @(ConvertTo-List $conditions.platforms.excludePlatforms)
        if ($included -notcontains 'all' -or $excluded.Count -gt 0) { 'applies only to some device platforms' }
    }

    if ($null -ne $conditions.locations) {
        $included = @(ConvertTo-List $conditions.locations.includeLocations)
        $excluded = @(ConvertTo-List $conditions.locations.excludeLocations)
        if ($included -notcontains 'All') { 'applies only in some locations' }
        elseif ($excluded.Count -gt 0) { 'is skipped in excluded or trusted locations' }
    }

    if ($null -ne $conditions.devices.deviceFilter) { 'applies only to devices that match a filter' }
    if ($null -ne $conditions.applications.applicationFilter) { 'applies only to apps that match a filter' }
    if ($null -ne $conditions.clientApplications) { 'applies to workload identities' }

    $flow = $conditions.authenticationFlows.transferMethods
    if ($flow -and $flow -ne 'none') { 'applies only to certain sign-in flows' }
}

function ConvertTo-PolicyModel {
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)] $Policy)

    process {
        $users = $Policy.conditions.users
        $apps = $Policy.conditions.applications
        $changed = if ($Policy.modifiedDateTime) { $Policy.modifiedDateTime } else { $Policy.createdDateTime }

        # Older policies mark guests with a special value in the user list.
        $excludedUsers = @(ConvertTo-List $users.excludeUsers)
        $excludesGuests = $null -ne $users.excludeGuestsOrExternalUsers -or $excludedUsers -contains 'GuestsOrExternalUsers'

        [pscustomobject]@{
            Name                         = $Policy.displayName
            State                        = $Policy.state
            ChangedAt                    = if ($changed) { [datetimeoffset]$changed } else { $null }
            IncludeUsers                 = @(ConvertTo-List $users.includeUsers)
            IncludeRoles                 = @(ConvertTo-List $users.includeRoles)
            ExcludeRoles                 = @(ConvertTo-List $users.excludeRoles)
            ExcludeAccounts              = @(
                $excludedUsers | Where-Object { $_ -ne 'GuestsOrExternalUsers' }
                ConvertTo-List $users.excludeGroups
            )
            ExcludesGuests               = $excludesGuests
            IncludeApps                  = @(ConvertTo-List $apps.includeApplications)
            ExcludeApps                  = @(ConvertTo-List $apps.excludeApplications)
            ClientTypes                  = @(ConvertTo-List $Policy.conditions.clientAppTypes)
            Limits                       = @(Get-PolicyLimit $Policy)
            Blocks                       = @(ConvertTo-List $Policy.grantControls.builtInControls) -contains 'block'
            RequiresMfa                  = Test-GrantRequirement $Policy.grantControls -Accepted 'mfa', 'mfaStrength', 'phishingResistantStrength'
            RequiresPhishingResistantMfa = Test-GrantRequirement $Policy.grantControls -Accepted 'phishingResistantStrength'
        }
    }
}

function Get-AppGap {
    # Explains why a policy does not cover every app and every modern sign-in.
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Policy)

    $Policy.Limits
    if ($Policy.IncludeApps -notcontains 'All') { 'covers only some apps' }
    if ($Policy.ExcludeApps.Count -gt 0) { "excludes $($Policy.ExcludeApps.Count) app(s)" }

    $modern = @('browser', 'mobileAppsAndDesktopClients' | Where-Object { $_ -in $Policy.ClientTypes })
    if ($Policy.ClientTypes -notcontains 'all' -and $modern.Count -lt 2) { 'covers only some client types' }
}

function Get-CoverageGap {
    # Same as Get-AppGap, but the policy must also target every user.
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Policy)

    if ($Policy.IncludeUsers -notcontains 'All') { 'covers only some users' }
    Get-AppGap $Policy
}
