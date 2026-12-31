@{
    RootModule           = 'ConditionalAccessAuditor.psm1'
    ModuleVersion        = '0.1.0'
    GUID                 = '5c1f1c0e-6a57-4c0b-9a44-2f8f0b6f7d31'
    Author               = 'RubyRudii'
    Description          = 'Read-only audit of Microsoft Entra Conditional Access policies.'
    PowerShellVersion    = '7.2'
    CompatiblePSEditions = @('Core')
    FunctionsToExport    = @(
        'Get-ConditionalAccessSnapshot'
        'Invoke-ConditionalAccessAudit'
        'Export-ConditionalAccessReport'
        'Compare-ConditionalAccessAudit'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
}
