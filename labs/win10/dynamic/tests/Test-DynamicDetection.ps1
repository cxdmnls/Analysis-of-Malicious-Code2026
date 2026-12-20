[CmdletBinding()]
param(
    [string]$ExperimentsRoot = (Join-Path $PSScriptRoot '..\..\..\experiments'),
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '..\..\outputs\dynamic-test')
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$detector = Join-Path $PSScriptRoot '..\Invoke-Win10LabDynamicDetection.ps1'
$experimentsRoot = [IO.Path]::GetFullPath($ExperimentsRoot)
$outputDirectory = [IO.Path]::GetFullPath($OutputDirectory)

$cases = [ordered]@{
    'lab1-01' = @{
        Expected = @(
            'PMA-DYN-LAB01-01-TRIGGER',
            'PMA-DYN-PROXY-KERNE132',
            'PMA-DYN-INFECTED-HOST-EXEC'
        )
        MustNotObserve = @('PMA-DYN-PROXY-BACKDOOR-NET')
    }
    'lab1-02' = @{
        Expected = @('PMA-DYN-LAB01-02-SERVICE', 'PMA-DYN-SERVICE-IMAGE-FROM-SCM')
        MustNotObserve = @('PMA-DYN-DOMAIN-PRACTICAL')
    }
    'lab1-03' = @{
        Expected = @('PMA-DYN-COM-IE-EMBED', 'PMA-DYN-DOMAIN-MALWAREANALYSISBOOK', 'PMA-NET-COM-AD-HTML')
        MustNotObserve = @('PMA-DYN-LAB01-01-TRIGGER')
    }
    'lab1-04' = @{
        Expected = @('PMA-DYN-LAB01-04-WINLOGON-INJECT', 'PMA-DYN-LAB01-04-WUPDMGR-DROP')
        MustNotObserve = @('PMA-DYN-DOMAIN-PRACTICAL')
    }
    'lab3-01' = @{
        Expected = @('PMA-DYN-LAB03-01-CRASH')
        MustNotObserve = @('PMA-DYN-PERSIST-VIDEODRIVER', 'PMA-DYN-DOMAIN-PRACTICAL')
    }
    'lab3-02' = @{
        Expected = @()
        MustNotObserve = @('PMA-DYN-IPRIP-SERVICE', 'PMA-DYN-SVCHOST-LOAD-LAB03-02', 'PMA-DYN-DOMAIN-PRACTICAL')
    }
    'lab3-03' = @{
        Expected = @('PMA-DYN-PSEUDO-SVCHOST')
        MustNotObserve = @('PMA-DYN-KEYLOG-FILE')
    }
    'lab3-04' = @{
        Expected = @('PMA-DYN-LAB03-04-SELFDELETE')
        MustNotObserve = @('PMA-DYN-DOMAIN-PRACTICAL')
    }
    'lab7-01' = @{
        Expected = @(
            'PMA-DYN-LAB07-01-MALSERVICE',
            'PMA-DYN-SERVICE-IMAGE-FROM-SCM',
            'PMA-DYN-DOMAIN-MALWAREANALYSISBOOK'
        )
        MustNotObserve = @('PMA-DYN-PROXY-BACKDOOR-NET')
    }
    'lab7-02' = @{
        Expected = @('PMA-DYN-COM-IE-EMBED', 'PMA-DYN-DOMAIN-MALWAREANALYSISBOOK')
        MustNotObserve = @('PMA-DYN-LAB07-03-TRIGGER')
    }
    'lab7-03' = @{
        Expected = @(
            'PMA-DYN-LAB07-03-TRIGGER',
            'PMA-DYN-PROXY-KERNE132',
            'PMA-DYN-INFECTED-HOST-EXEC'
        )
        MustNotObserve = @('PMA-DYN-PROXY-BACKDOOR-NET')
    }
}

$failures = @()
foreach ($case in $cases.GetEnumerator()) {
    $logRoot = Join-Path $experimentsRoot ($case.Key + '-logs')
    if (-not (Test-Path -LiteralPath $logRoot)) {
        $failures += ($case.Key + ': missing log root ' + $logRoot)
        continue
    }

    $report = & $detector -LogRoot $logRoot -OutputDirectory $outputDirectory -Quiet -PassThru
    if ($report.ErrorCount -ne 0) {
        $failures += ($case.Key + ': detector reported ' + $report.ErrorCount + ' rule errors')
    }
    $observed = @($report.Results | Where-Object Status -eq 'observed' | ForEach-Object RuleId)
    foreach ($ruleId in $case.Value.Expected) {
        if ($observed -notcontains $ruleId) {
            $failures += ($case.Key + ': expected rule not observed: ' + $ruleId)
        }
    }
    foreach ($ruleId in $case.Value.MustNotObserve) {
        if ($observed -contains $ruleId) {
            $failures += ($case.Key + ': unexpected rule observed: ' + $ruleId)
        }
    }
    Write-Output ($case.Key + ': observed=' + ($observed -join ',') + ' expected=' + ($case.Value.Expected -join ','))
}

if ($failures.Count -gt 0) {
    $failures | ForEach-Object { Write-Error $_ }
    exit 1
}

$networkFixtures = [ordered]@{
    'network-lab3-02' = 'PMA-NET-LAB03-02-SERVE'
    'network-lab7-01' = 'PMA-NET-LAB07-01-FLOOD-UA'
    'network-lab1-04' = 'PMA-NET-LAB01-04-UPDATER-GET'
    'network-lab3-01' = 'PMA-NET-LAB03-01-HTTP-CONNECT'
}
$fixtureOutput = Join-Path $outputDirectory 'network-fixtures'
foreach ($fixture in $networkFixtures.GetEnumerator()) {
    $fixtureRoot = Join-Path $PSScriptRoot ('fixtures\' + $fixture.Key)
    $report = & $detector -LogRoot $fixtureRoot -OutputDirectory $fixtureOutput -Quiet -PassThru
    $observed = @($report.Results | Where-Object Status -eq 'observed' | ForEach-Object RuleId)
    if ($report.ErrorCount -ne 0) {
        $failures += ($fixture.Key + ': fixture detector errors=' + $report.ErrorCount)
    }
    if ($observed -notcontains $fixture.Value) {
        $failures += ($fixture.Key + ': expected network rule not observed: ' + $fixture.Value)
    }
    Write-Output ($fixture.Key + ': observed=' + ($observed -join ','))
}

if ($failures.Count -gt 0) {
    $failures | ForEach-Object { Write-Error $_ }
    exit 1
}

Write-Output ('PASS: ' + $cases.Count + ' experiment logs passed dynamic detector regression')
