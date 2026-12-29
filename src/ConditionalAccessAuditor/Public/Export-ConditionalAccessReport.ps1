function Export-ConditionalAccessReport {
    <#
    .SYNOPSIS
    Saves an audit as a single HTML file that works offline.
    .EXAMPLE
    Invoke-ConditionalAccessAudit ./samples/weak-tenant.json | Export-ConditionalAccessReport -Path report.html
    #>
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Mandatory, ValueFromPipeline)] [psobject] $Audit,
        [Parameter(Mandatory)] [string] $Path
    )

    process {
        # Policy names come from the tenant, so every value is encoded.
        function ConvertTo-SafeHtml([string] $Text) { [System.Net.WebUtility]::HtmlEncode($Text) }

        $sections = foreach ($check in $Audit.Checks) {
            $result = if ($check.Passed) { 'Pass' } else { "-$($check.PointsLost)" }
            $class = if ($check.Passed) { 'pass' } else { 'fail' }

            $findings = foreach ($finding in $check.Findings) {
                $detail = if ($finding.Detail.Count -gt 0) {
                    $items = foreach ($line in $finding.Detail) { "<li>$(ConvertTo-SafeHtml $line)</li>" }
                    "<ul>$($items -join '')</ul>"
                }
                @"
<div class="finding">
<p><span class="tag $($finding.Severity.ToLowerInvariant())">$($finding.Severity)</span> $(ConvertTo-SafeHtml $finding.Summary)</p>
$detail
<p class="fix"><strong>Fix:</strong> $(ConvertTo-SafeHtml $finding.Fix)</p>
</div>
"@
            }

            @"
<section>
<h2><span>$(ConvertTo-SafeHtml $check.Title) <small>$($check.Id)</small></span><span class="$class">$result</span></h2>
$($findings -join "`n")
</section>
"@
        }

        $passed = @($Audit.Checks | Where-Object { $_.Passed }).Count
        $defaults = if ($Audit.SecurityDefaultsEnabled) { '<p>Security defaults are on, which covers CA-01 and CA-02.</p>' }
        $date = $Audit.AuditedAt.ToString('d MMMM yyyy', [cultureinfo]::InvariantCulture)

        $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Conditional Access audit</title>
<style>
:root { color-scheme: light dark; --bg: #ffffff; --text: #1b1f24; --muted: #57606a; --line: #d0d7de; --red: #b42318; --amber: #8a5300; --green: #1a7f37; }
@media (prefers-color-scheme: dark) { :root { --bg: #14171a; --text: #e6e8ea; --muted: #a0a8b0; --line: #363c42; --red: #ff8a7a; --amber: #f0b252; --green: #63d17f; } }
body { max-width: 46rem; margin: 0 auto; padding: 2.5rem 1.25rem; background: var(--bg); color: var(--text); font: 1rem/1.55 system-ui, sans-serif; overflow-wrap: anywhere; }
h1 { margin: 0; font-size: 1.5rem; }
.score { margin: 1rem 0 0; font-size: 3.5rem; font-weight: 700; line-height: 1; }
.score small { font-size: 1.25rem; font-weight: 400; color: var(--muted); }
.meta { color: var(--muted); }
section { padding: 1.25rem 0; border-top: 1px solid var(--line); }
h2 { display: flex; justify-content: space-between; gap: 1rem; margin: 0; font-size: 1.125rem; }
h2 small, .fix { font-weight: 400; color: var(--muted); }
.pass, .fail { flex: none; }
.pass { color: var(--green); }
.fail, .critical, .high { color: var(--red); }
.medium { color: var(--amber); }
.low, .info { color: var(--muted); }
.finding { margin-top: 1rem; }
.finding p, .finding ul { margin: .35rem 0; }
.tag { font-weight: 700; }
</style>
</head>
<body>
<h1>Conditional Access audit</h1>
<p class="score">$($Audit.Score)<small> / 100</small></p>
<p class="meta">$passed of $($Audit.Checks.Count) checks passed. $($Audit.PolicyCount) policies audited on $date.</p>
$defaults
$($sections -join "`n")
</body>
</html>
"@

        Set-Content -LiteralPath $Path -Value $html -Encoding utf8 -ErrorAction Stop
        Get-Item -LiteralPath $Path
    }
}
