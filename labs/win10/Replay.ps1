[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ExperimentsRoot,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'local-results')
)
$ErrorActionPreference = 'Stop'
$expected = Import-Csv (Join-Path $PSScriptRoot 'matrix.csv')
$rows = foreach ($case in ($expected | Group-Object Case)) {
    $root = Join-Path $ExperimentsRoot $case.Name
    foreach ($channel in 'sysmon','system','application','security') {
        $file = Join-Path $root "raw/$channel.evtx"
        if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing $file" }
    }
    $report = & "$PSScriptRoot/dynamic/Invoke-Win10LabDynamicDetection.ps1" -LogRoot $root -OutputDirectory $OutputDirectory -Quiet -PassThru
    if ($report.ErrorCount -or $report.RuleCount -ne 28) { throw "Invalid report: $root" }
    foreach ($result in $report.Results) {
        [pscustomobject]@{
            Case = $case.Name
            RuleId = $result.RuleId
            Status = $result.Status
            MatchCount = [string]$result.MatchCount
        }
    }
    Write-Host "$($case.Name): $($report.ObservedRuleCount)"
}
$rows | Export-Csv (Join-Path $OutputDirectory 'actual.csv') -NoTypeInformation
$diff = Compare-Object $expected $rows -Property Case,RuleId,Status,MatchCount
if ($diff) { $diff | Format-Table; throw 'Replay differs from matrix.csv' }
Write-Host "PASS: $($rows.Count) comparisons"
