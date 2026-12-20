$ErrorActionPreference = 'Stop'
$cases = @{
    'negative' = @('', 0)
    'network-lab1-04' = @('PMA-NET-LAB01-04-UPDATER-GET', 1)
    'network-lab3-01' = @('PMA-NET-LAB03-01-HTTP-CONNECT', 1)
    'network-lab3-02' = @('PMA-NET-LAB03-02-SERVE', 1)
    'network-lab7-01' = @('PMA-NET-LAB07-01-FLOOD-UA', 2)
}
foreach ($key in $cases.Keys) {
    $report = & "$PSScriptRoot/dynamic/Invoke-Win10LabDynamicDetection.ps1" -LogRoot "$PSScriptRoot/dynamic/tests/fixtures/$key" -OutputDirectory "$PSScriptRoot/local-results/fixtures" -Quiet -PassThru
    $id, $count = $cases[$key]
    $hits = @($report.Results | Where-Object Status -eq observed)
    if ($report.ErrorCount -or $hits.Count -ne [int]($count -gt 0) -or
        ($count -and ($hits[0].RuleId -ne $id -or $hits[0].MatchCount -ne $count))) {
        throw "Unexpected result: $key"
    }
    Write-Host "PASS: $key"
}
