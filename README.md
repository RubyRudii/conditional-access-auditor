# Conditional Access Auditor

A read-only PowerShell module that checks Microsoft Entra Conditional Access policies for common gaps, scores them out of 100, and writes an HTML report.

<img src="docs/sample-report.png" width="640" alt="Top of the report for the weak sample tenant. It scores 20 out of 100, and the first two checks, MFA for everyone and blocking legacy sign-in, each lose 20 points.">

*The top of the report for the made-up weak tenant.*

## Try it without a tenant

You need PowerShell 7.2 or later.

```powershell
git clone https://github.com/RubyRudii/conditional-access-auditor
cd conditional-access-auditor
Import-Module ./src/ConditionalAccessAuditor/ConditionalAccessAuditor.psd1

Invoke-ConditionalAccessAudit ./samples/weak-tenant.json |
    Export-ConditionalAccessReport -Path report.html
```

The samples are made up. `weak-tenant.json` scores 20. `strong-tenant.json` scores 100 when you identify its emergency access group:

```powershell
Invoke-ConditionalAccessAudit ./samples/strong-tenant.json -EmergencyAccountId 11111111-1111-4111-8111-111111111111
```

## What it checks

| ID | Check | Examples of what it catches |
|---|---|---|
| CA-01 | MFA is required for everyone | MFA skipped in trusted locations, or replaceable by a compliant device |
| CA-02 | Legacy sign-in is blocked | Exchange ActiveSync or IMAP left open |
| CA-03 | Admins use phishing-resistant MFA | Privileged roles that can still sign in with a text message code |
| CA-04 | Policies are switched on | Policies left off, or forgotten in report-only mode |
| CA-05 | Exclusions are safe | Unexplained exclusions, guests left out of MFA or legacy blocking, or no emergency access account |

CA-03 uses [Microsoft's minimum list of 14 roles](https://learn.microsoft.com/entra/identity/conditional-access/policy-admin-phish-resistant-mfa).

### Scoring

Each check loses points for its worst finding only: Critical 40, High 20, Medium 10, Low 3, Info 0. The score helps you compare audits over time. It is not a measure of overall security.

### Compare two audits

See which checks got better or worse after a change:

```powershell
$before = Invoke-ConditionalAccessAudit ./samples/weak-tenant.json
$after = Invoke-ConditionalAccessAudit ./samples/strong-tenant.json -EmergencyAccountId 11111111-1111-4111-8111-111111111111

Compare-ConditionalAccessAudit $before $after | Format-Table
```

`Before` and `After` show the points each check lost.

## Audit a real tenant

**Get permission first if the tenant is not yours.** An audit reveals exactly where a tenant is weak.

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Connect-MgGraph -Scopes Policy.Read.All

Get-ConditionalAccessSnapshot |
    Invoke-ConditionalAccessAudit -EmergencyAccountId '<user or group object ID>' |
    Export-ConditionalAccessReport -Path report.html
```

The module sends only GET requests and `Policy.Read.All` cannot change anything. Reports and `*.snapshot.json` files are ignored by Git, because they describe real security gaps.

## Limits

- **Each policy is judged alone.** If two policies cover everyone only when combined, CA-01 still reports a gap. Treat that as a prompt to review.
- **It does not expand groups.** It reports which groups are excluded, not who is in them.
- **It does not look at sign-ins.** It shows what policies say, not what happened.
- **Custom roles are not checked**, only Microsoft's recommended built-in roles.

## Related tools

This is a small learning project. For production tenants, start with one of these:

- [Maester](https://maester.dev): an open source test framework that covers Conditional Access and much more of Microsoft 365.
- [ScubaGear](https://github.com/cisagov/ScubaGear): CISA's tool for checking Microsoft 365 against its secure configuration baselines.
- [Conditional Access Optimization Agent](https://learn.microsoft.com/entra/security-copilot/conditional-access-agent-optimization): Microsoft's AI agent, which finds gaps and suggests policies. It needs Entra ID P1 and Security Copilot compute units.
- [ca-radar](https://github.com/tekdruid/ca-radar): a read-only Python tool that also produces an HTML report.

This project is meant to be small enough to read in one sitting, usable without a tenant, and clear about why each gap matters.

## Development

Tests run on Linux and Windows for every pull request. To run them yourself:

```powershell
Invoke-ScriptAnalyzer -Path src -Recurse -Settings PSScriptAnalyzerSettings.psd1
Invoke-Pester -Path tests
```
