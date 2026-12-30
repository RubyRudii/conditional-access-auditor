# Each check returns findings, or nothing when it passes. $Policies is always
# the output of ConvertTo-PolicyModel.

function ConvertTo-Finding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')] [string] $Severity,
        [Parameter(Mandatory)] [string] $Summary,
        [Parameter(Mandatory)] [string] $Fix,
        [string[]] $Detail = @()
    )

    [pscustomobject]@{
        Severity = $Severity
        Summary  = $Summary
        Detail   = $Detail
        Fix      = $Fix
    }
}

function Get-MfaFinding {
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Policies)

    $mfaPolicies = @($Policies | Where-Object { $_.State -eq 'enabled' -and $_.RequiresMfa })
    $complete = @($mfaPolicies | Where-Object { @(Get-CoverageGap $_).Count -eq 0 })
    if ($complete.Count -gt 0) { return }

    $fix = 'Create a policy that requires MFA for all users and all apps, with no other conditions. Exclude only your emergency access accounts.'

    if ($mfaPolicies.Count -eq 0) {
        ConvertTo-Finding -Severity Critical -Summary 'No active policy requires MFA.' -Fix $fix
        return
    }

    $detail = foreach ($policy in $mfaPolicies) {
        "$($policy.Name): $(@(Get-CoverageGap $policy) -join ', ')"
    }
    ConvertTo-Finding -Severity High -Summary 'No single policy requires MFA for every user and app.' -Detail $detail -Fix $fix
}

function Get-LegacyAuthFinding {
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Policies)

    $legacyTypes = @('exchangeActiveSync', 'other')
    $blocking = @($Policies | Where-Object {
            $_.State -eq 'enabled' -and $_.Blocks -and
            $_.IncludeUsers -contains 'All' -and $_.IncludeApps -contains 'All' -and
            $_.ExcludeApps.Count -eq 0 -and $_.Limits.Count -eq 0
        })
    $blockedTypes = @($blocking | ForEach-Object { $_.ClientTypes })
    $open = @($legacyTypes | Where-Object { $blockedTypes -notcontains 'all' -and $_ -notin $blockedTypes })
    if ($open.Count -eq 0) { return }

    # Legacy clients cannot complete MFA, so an MFA policy that includes them
    # stops them in practice. An explicit block is still clearer and safer.
    $stoppedByMfa = @($Policies | Where-Object {
            $_.State -eq 'enabled' -and $_.RequiresMfa -and @(Get-CoverageGap $_).Count -eq 0 -and
            ($_.ClientTypes -contains 'all' -or ($_.ClientTypes -contains 'exchangeActiveSync' -and $_.ClientTypes -contains 'other'))
        }).Count -gt 0

    $names = @{ exchangeActiveSync = 'Exchange ActiveSync clients'; other = 'Other legacy clients, such as IMAP, POP and SMTP' }
    $severity = if ($stoppedByMfa) { 'Medium' } else { 'High' }
    $summary = if ($stoppedByMfa) {
        'Legacy sign-in is not explicitly blocked. Your MFA policy should stop it, but only while that policy stays unchanged.'
    }
    else {
        'Legacy sign-in is not blocked for everyone. Attackers use it to get around MFA.'
    }
    ConvertTo-Finding -Severity $severity -Summary $summary -Detail @($open | ForEach-Object { "Not blocked: $($names[$_])" }) -Fix 'Create a policy that blocks Exchange ActiveSync and other legacy clients for all users and all apps. Check the sign-in logs first for anything that still uses them.'
}

function Get-UnprotectedRole {
    # IDs of privileged roles that no active phishing-resistant policy covers.
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Policies)

    $strong = @($Policies | Where-Object {
            $_.State -eq 'enabled' -and $_.RequiresPhishingResistantMfa -and @(Get-AppGap $_).Count -eq 0
        })

    foreach ($role in $script:PrivilegedRoles.Keys) {
        $covering = @($strong | Where-Object {
                ($_.IncludeUsers -contains 'All' -or $_.IncludeRoles -contains $role) -and $_.ExcludeRoles -notcontains $role
            })
        if ($covering.Count -eq 0) { $role }
    }
}

function Get-AdminFinding {
    [CmdletBinding()]
    param([AllowEmptyCollection()] [object[]] $Policies)

    $unprotected = @(Get-UnprotectedRole $Policies)
    if ($unprotected.Count -eq 0) { return }

    $severity = if ($unprotected -contains $script:GlobalAdministrator) { 'High' } else { 'Medium' }
    ConvertTo-Finding -Severity $severity `
        -Summary "$($unprotected.Count) of $($script:PrivilegedRoles.Count) privileged roles do not require phishing-resistant MFA." `
        -Detail @($unprotected | ForEach-Object { $script:PrivilegedRoles[$_] }) `
        -Fix 'Require the phishing-resistant authentication strength for these roles on all apps. Make sure admins have registered a passkey, Windows Hello or certificate first, or they will be locked out.'
}

function Get-StateFinding {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Policies,
        [Parameter(Mandatory)] [int] $GraceDays,
        [Parameter(Mandatory)] [datetimeoffset] $AsOf
    )

    foreach ($policy in $Policies) {
        if ($policy.State -eq 'disabled') {
            ConvertTo-Finding -Severity Low -Summary "'$($policy.Name)' is turned off." -Fix 'Turn it on, or delete it so nobody assumes it is working.'
        }
        elseif ($policy.State -eq 'enabledForReportingButNotEnforced') {
            $days = if ($null -ne $policy.ChangedAt) { [int][math]::Floor(($AsOf - $policy.ChangedAt).TotalDays) } else { $null }
            $fix = 'Review its results in the sign-in logs, then turn it on.'

            if ($null -eq $days) {
                ConvertTo-Finding -Severity Medium -Summary "'$($policy.Name)' is report-only, so it enforces nothing." -Fix $fix
            }
            elseif ($days -gt $GraceDays) {
                ConvertTo-Finding -Severity Medium -Summary "'$($policy.Name)' has been report-only for at least $days days, so it enforces nothing." -Fix $fix
            }
            else {
                ConvertTo-Finding -Severity Info -Summary "'$($policy.Name)' is report-only and was last changed $days day(s) ago." -Fix $fix
            }
        }
    }
}

function Get-ExclusionFinding {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [object[]] $Policies,
        [AllowEmptyCollection()] [string[]] $EmergencyAccountId
    )

    $unprotected = @(Get-UnprotectedRole $Policies)
    $emergencyKnown = $EmergencyAccountId.Count -gt 0

    foreach ($policy in @($Policies | Where-Object { $_.State -eq 'enabled' })) {
        # Excluding a role is fine when a stronger admin policy covers it.
        $exposed = @($policy.ExcludeRoles | Where-Object { $_ -in $unprotected })
        if ($exposed.Count -gt 0) {
            ConvertTo-Finding -Severity High `
                -Summary "'$($policy.Name)' excludes privileged roles that no stronger policy covers." `
                -Detail @($exposed | ForEach-Object { $script:PrivilegedRoles[$_] }) `
                -Fix 'Remove these roles from the exclusions, or cover them with a phishing-resistant MFA policy.'
        }

        if ($policy.ExcludesGuests -and $policy.RequiresMfa) {
            ConvertTo-Finding -Severity Medium -Summary "'$($policy.Name)' does not require MFA from guests." -Fix 'Remove the guest exclusion, or add a separate MFA policy for guests.'
        }

        $blocksLegacy = $policy.Blocks -and ($policy.ClientTypes -contains 'exchangeActiveSync' -or $policy.ClientTypes -contains 'other')
        if ($policy.ExcludesGuests -and $blocksLegacy) {
            ConvertTo-Finding -Severity Medium -Summary "'$($policy.Name)' lets guests use legacy sign-in." -Fix 'Remove the guest exclusion. Guests can use legacy sign-in to get around MFA too.'
        }

        $others = @($policy.ExcludeAccounts | Where-Object { $_ -notin $EmergencyAccountId })
        if ($others.Count -gt 0) {
            $severity = if ($emergencyKnown) { 'Medium' } else { 'Low' }
            $summary = if ($emergencyKnown) {
                "'$($policy.Name)' excludes $($others.Count) user(s) or group(s) that are not emergency access accounts."
            }
            else {
                "'$($policy.Name)' excludes $($others.Count) user(s) or group(s). Confirm they are emergency access accounts."
            }
            ConvertTo-Finding -Severity $severity -Summary $summary -Detail $others -Fix 'Remove anyone who does not need the exclusion. Pass your emergency account or group IDs with -EmergencyAccountId to have them recognized.'
        }

        # Emergency accounts are Global Administrators, so admin policies count too.
        $reachesEmergency = $policy.IncludeUsers -contains 'All' -or $policy.IncludeRoles -contains $script:GlobalAdministrator
        $canLockOut = $reachesEmergency -and ($policy.Blocks -or $policy.RequiresMfa)
        if ($canLockOut) {
            $lockoutFix = 'Exclude at least one emergency access account, so a mistake in this policy cannot lock everyone out.'
            $excludedEmergency = @($policy.ExcludeAccounts | Where-Object { $_ -in $EmergencyAccountId })

            if ($emergencyKnown -and $excludedEmergency.Count -eq 0) {
                ConvertTo-Finding -Severity High -Summary "'$($policy.Name)' applies to your emergency access accounts." -Fix $lockoutFix
            }
            elseif (-not $emergencyKnown -and $policy.ExcludeAccounts.Count -eq 0) {
                ConvertTo-Finding -Severity Medium -Summary "'$($policy.Name)' has no exclusion for an emergency access account." -Fix $lockoutFix
            }
        }
    }
}
