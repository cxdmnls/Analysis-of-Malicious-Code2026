[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$LogRoot,

    [string]$OutputDirectory,

    [switch]$PassThru,

    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:ChannelFiles = @{
    sysmon      = 'sysmon.evtx'
    system      = 'system.evtx'
    application = 'application.evtx'
    security    = 'security.evtx'
}
$script:EventCache = @{}

function Resolve-LabLogLayout {
    param([Parameter(Mandatory = $true)][string]$InputRoot)

    $resolved = (Resolve-Path -LiteralPath $InputRoot).Path
    if ((Test-Path -LiteralPath (Join-Path $resolved 'raw')) -and
        (Test-Path -LiteralPath (Join-Path $resolved 'raw\sysmon.evtx'))) {
        $caseRoot = $resolved
        $rawDirectory = Join-Path $resolved 'raw'
    }
    elseif (Test-Path -LiteralPath (Join-Path $resolved 'guest-artifacts')) {
        $caseRoot = $resolved
        $rawDirectory = Join-Path $resolved 'raw'
    }
    elseif (Test-Path -LiteralPath (Join-Path $resolved 'sysmon.evtx')) {
        $caseRoot = $resolved
        $rawDirectory = $resolved
    }
    else {
        $caseRoot = Split-Path -Parent $resolved
        $rawDirectory = $resolved
    }
    [pscustomobject]@{
        CaseRoot = $caseRoot
        RawDirectory = $rawDirectory
        CaseName = Split-Path -Leaf $caseRoot
    }
}

function ConvertTo-LabEvent {
    param(
        [Parameter(Mandatory = $true)]$Event,
        [Parameter(Mandatory = $true)][string]$Channel
    )

    $data = @{}
    try {
        $xml = [xml]$Event.ToXml()
        foreach ($node in $xml.Event.EventData.Data) {
            $name = [string]$node.Name
            if ($name) {
                $data[$name] = [string]$node.'#text'
            }
        }
    }
    catch {
        $data['XmlParseError'] = $_.Exception.Message
    }

    [pscustomobject]@{
        Timestamp = $Event.TimeCreated
        Channel = $Channel
        EventId = [int]$Event.Id
        RecordId = [long]$Event.RecordId
        Message = $Event.Message
        Data = $data
    }
}

function Get-LabEvents {
    param(
        [Parameter(Mandatory = $true)]$Context,
        [Parameter(Mandatory = $true)][ValidateSet('sysmon','system','application','security')][string]$Channel,
        [Parameter(Mandatory = $true)][int[]]$Ids
    )

    $sortedIds = @($Ids | Sort-Object -Unique)
    $key = $Channel + '|' + ($sortedIds -join ',')
    if ($script:EventCache.ContainsKey($key)) {
        return $script:EventCache[$key]
    }

    $file = Join-Path $Context.Layout.RawDirectory $script:ChannelFiles[$Channel]
    $items = @()
    if (Test-Path -LiteralPath $file) {
        try {
            $rawEvents = @(Get-WinEvent -FilterHashtable @{ Path = $file; Id = $sortedIds } -ErrorAction Stop)
            $items = @($rawEvents | ForEach-Object { ConvertTo-LabEvent -Event $_ -Channel $Channel })
        }
        catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
                throw
            }
        }
    }
    $script:EventCache[$key] = $items
    return $items
}

function Get-ControlledTcpLines {
    param([Parameter(Mandatory = $true)]$Context)

    $paths = @()
    $artifactRoot = Join-Path $Context.Layout.CaseRoot 'guest-artifacts'
    if (Test-Path -LiteralPath $artifactRoot) {
        $paths += @(Get-ChildItem -LiteralPath $artifactRoot -File -Filter '*controlled-tcp.log' -ErrorAction SilentlyContinue)
    }
    if (Test-Path -LiteralPath $Context.Layout.RawDirectory) {
        $paths += @(Get-ChildItem -LiteralPath $Context.Layout.RawDirectory -File -Filter '*controlled-tcp.log' -ErrorAction SilentlyContinue)
    }
    foreach ($path in $paths | Sort-Object FullName -Unique) {
        foreach ($line in @(Get-Content -LiteralPath $path.FullName -ErrorAction SilentlyContinue)) {
            [pscustomobject]@{ File = $path.Name; Line = $line }
        }
    }
}

function Get-LabArtifactTexts {
    param(
        [Parameter(Mandatory = $true)]$Context,
        [string[]]$Patterns = @('*controlled-http.log','*http*.log','*web*.log','*.pcap.txt')
    )

    $files = @()
    $artifactRoot = Join-Path $Context.Layout.CaseRoot 'guest-artifacts'
    if (Test-Path -LiteralPath $artifactRoot) {
        foreach ($pattern in $Patterns) {
            $files += @(Get-ChildItem -LiteralPath $artifactRoot -File -Filter $pattern -ErrorAction SilentlyContinue)
        }
    }
    if (Test-Path -LiteralPath $Context.Layout.RawDirectory) {
        foreach ($pattern in $Patterns) {
            $files += @(Get-ChildItem -LiteralPath $Context.Layout.RawDirectory -File -Filter $pattern -ErrorAction SilentlyContinue)
        }
    }
    foreach ($path in $files | Sort-Object FullName -Unique) {
        # Bind the URI, Host and UA to one request header, never the whole capture.
        $text = [string](Get-Content -LiteralPath $path.FullName -Raw)
        $headers = [regex]::Matches($text, '(?im)^(?:GET|CONNECT) [^\r\n]+(?:\r?\n[\w-]+:[^\r\n]*)*')
        foreach ($header in $headers) {
            [pscustomobject]@{
                File = $path.Name
                Path = $path.FullName
                Text = $header.Value
            }
        }
    }
}

function New-LabEvidence {
    param(
        [Parameter(Mandatory = $true)]$Event,
        [Parameter(Mandatory = $true)][string]$Summary
    )

    [pscustomobject]@{
        timestamp = if ($Event.Timestamp) { $Event.Timestamp.ToString('o') } else { $null }
        channel = $Event.Channel
        event_id = $Event.EventId
        record_id = $Event.RecordId
        summary = $Summary
        data = $Event.Data
    }
}

function New-ArtifactEvidence {
    param(
        [Parameter(Mandatory = $true)]$Artifact,
        [Parameter(Mandatory = $true)][string]$Summary
    )

    [pscustomobject]@{
        timestamp = $null
        channel = 'controlled-tcp-artifact'
        event_id = $null
        record_id = $null
        summary = $Summary
        data = @{ file = $Artifact.File; line = $Artifact.Line }
    }
}

function New-TextArtifactEvidence {
    param(
        [Parameter(Mandatory = $true)]$Artifact,
        [Parameter(Mandatory = $true)][string]$Summary,
        [hashtable]$Fields = @{}
    )

    $data = @{
        file = $Artifact.File
        path = $Artifact.Path
    }
    foreach ($key in $Fields.Keys) {
        $data[$key] = $Fields[$key]
    }
    [pscustomobject]@{
        timestamp = $null
        channel = 'http-artifact'
        event_id = $null
        record_id = $null
        summary = $Summary
        data = $data
    }
}

$rules = @(
    [pscustomobject]@{
        Id = 'PMA-DYN-LAB01-01-TRIGGER'
        Labs = @('lab1-01')
        Title = 'Proxy deployer invoked with its exact warning argument'
        Severity = 'high'
        Attack = 'T1204.002'
        Description = 'Sysmon process creation for Lab01-01.exe with WARNING_THIS_WILL_DESTROY_YOUR_MACHINE.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(1))) {
                $image = [string]$e.Data['Image']
                $cmd = [string]$e.Data['CommandLine']
                if ($image -match '(?i)\\Lab01-01\.exe$' -and
                    $cmd -match 'WARNING_THIS_WILL_DESTROY_YOUR_MACHINE') {
                    New-LabEvidence -Event $e -Summary 'Lab01-01.exe entered its argument-gated core path'
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-PROXY-KERNE132'
        Labs = @('lab1-01','lab7-03')
        Title = 'Proxy DLL kerne132.dll created'
        Severity = 'critical'
        Attack = 'T1574.001'
        Description = 'Sysmon file creation for kerne132.dll, the proxy/backdoor DLL used by the Lab01-01 and Lab07-03 families.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(11))) {
                $target = [string]$e.Data['TargetFilename']
                if ($target -match '(?i)\\kerne132\.dll$') {
                    New-LabEvidence -Event $e -Summary ('Proxy DLL created: ' + $target)
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-INFECTED-HOST-EXEC'
        Labs = @('lab1-01','lab7-03')
        Title = 'Executable with the observed infected host hash was launched'
        Severity = 'critical'
        Attack = 'T1574.001'
        Description = 'Sysmon process hash equals the infected decoy SHA-256 b0af3bead0de39462c0eb6d3088c85b614c617471016ccad2a9d3df5376930e6.'
        Evaluate = {
            param($Context)
            $needle = 'B0AF3BEAD0DE39462C0EB6D3088C85B614C617471016CCAD2A9D3DF5376930E6'
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(1))) {
                $hashes = ([string]$e.Data['Hashes']).ToUpperInvariant()
                if ($hashes.Contains($needle)) {
                    New-LabEvidence -Event $e -Summary ('Process launched with infected-host SHA256: ' + [string]$e.Data['Image'])
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-LAB01-02-SERVICE'
        Labs = @('lab1-02')
        Title = 'Malservice installed for Lab01-02.exe'
        Severity = 'high'
        Attack = 'T1543.003'
        Description = 'System 7045 service installation with ImagePath ending in Lab01-02.exe.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel system -Ids @(7045))) {
                $name = [string]$e.Data['ServiceName']
                $path = [string]$e.Data['ImagePath']
                if ($name -match '(?i)^Malservice$' -and $path -match '(?i)\\Lab01-02\.exe$') {
                    New-LabEvidence -Event $e -Summary ('Service installed: ' + $name + ' -> ' + $path)
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-SERVICE-IMAGE-FROM-SCM'
        Labs = @('lab1-02','lab7-01')
        Title = 'Malicious service image launched by services.exe'
        Severity = 'medium'
        Attack = 'T1543.003'
        Description = 'SCM process creation of Lab01-02.exe or Lab07_01.exe with ParentImage services.exe.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(1))) {
                $image = [string]$e.Data['Image']
                $parent = [string]$e.Data['ParentImage']
                if ($parent -match '(?i)\\services\.exe$' -and
                    $image -match '(?i)\\(Lab01-02|Lab07_01)\.exe$') {
                    New-LabEvidence -Event $e -Summary ('SCM created service process: ' + $image)
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-COM-IE-EMBED'
        Labs = @('lab1-03','lab7-02')
        Title = 'Internet Explorer COM embedding process created'
        Severity = 'medium'
        Attack = 'T1218'
        Description = 'iexplore.exe -Embedding was launched through COM activation.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(1))) {
                $image = [string]$e.Data['Image']
                $cmd = [string]$e.Data['CommandLine']
                if ($image -match '(?i)\\iexplore\.exe$' -and $cmd -match '(?i)\s-Embedding\b') {
                    New-LabEvidence -Event $e -Summary ('COM embedding IE process: PID ' + [string]$e.Data['ProcessId'])
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-DOMAIN-MALWAREANALYSISBOOK'
        Labs = @('lab1-03','lab7-01','lab7-02')
        Title = 'DNS query for www.malwareanalysisbook.com'
        Severity = 'high'
        Attack = 'T1071.001'
        Description = 'Sysmon DNS query attempt to the course domain used by Lab01-03, Lab07-01, and Lab07-02. QueryStatus/QueryResults distinguish an attempt from successful resolution.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(22))) {
                $query = [string]$e.Data['QueryName']
                if ($query -match '(?i)^www\.malwareanalysisbook\.com\.?$') {
                    New-LabEvidence -Event $e -Summary ('DNS query attempt: ' + $query + ' from ' + [string]$e.Data['Image'] + ' status=' + [string]$e.Data['QueryStatus'] + ' result=' + [string]$e.Data['QueryResults'])
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-NET-LAB01-02-WININET-ROOT'
        Labs = @('lab1-02')
        Title = 'WinINet GET / to malwareanalysisbook.com with reported UA'
        Severity = 'high'
        Attack = 'T1071.001'
        Description = 'Controlled HTTP sidecar contains GET /, Host malwareanalysisbook.com, and User-Agent Internet Explorer 8.0 from the Lab01 report.'
        Evaluate = {
            param($Context)
            foreach ($artifact in (Get-LabArtifactTexts -Context $Context)) {
                $text = $artifact.Text
                $hostMatch = [regex]::Match($text, '(?im)^Host:\s*((?:www\.)?malwareanalysisbook\.com)\s*$')
                $uaMatch = [regex]::Match($text, '(?im)^User-Agent:\s*(Internet Explorer 8\.0)\s*$')
                $requestMatch = [regex]::Match($text, '(?im)^(GET\s+/\s+HTTP/1\.[01])\s*$')
                if ($requestMatch.Success -and $hostMatch.Success -and $uaMatch.Success) {
                    New-TextArtifactEvidence -Artifact $artifact -Summary ('WinINet root request: ' + $requestMatch.Groups[1].Value + ' Host=' + $hostMatch.Groups[1].Value) -Fields @{ request = $requestMatch.Groups[1].Value; host = $hostMatch.Groups[1].Value; user_agent = $uaMatch.Groups[1].Value }
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-NET-LAB01-04-UPDATER-GET'
        Labs = @('lab1-04')
        Title = 'GET /updater.exe from practicalmalwareanalysis.com'
        Severity = 'critical'
        Attack = 'T1105'
        Description = 'Controlled HTTP request line and Host for the updater URL extracted from the Lab01-04 report and embedded resource.'
        Evaluate = {
            param($Context)
            foreach ($artifact in (Get-LabArtifactTexts -Context $Context)) {
                $requestMatch = [regex]::Match($artifact.Text, '(?im)^(GET\s+/updater\.exe(?:\?[^\s]*)?\s+HTTP/1\.[01])\s*$')
                $hostMatch = [regex]::Match($artifact.Text, '(?im)^Host:\s*((?:www\.)?practicalmalwareanalysis\.com)\s*$')
                if ($requestMatch.Success -and $hostMatch.Success) {
                    New-TextArtifactEvidence -Artifact $artifact -Summary ('Updater download request: ' + $requestMatch.Groups[1].Value + ' Host=' + $hostMatch.Groups[1].Value) -Fields @{ request = $requestMatch.Groups[1].Value; host = $hostMatch.Groups[1].Value; expected_file = 'updater.exe' }
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-NET-LAB03-01-HTTP-CONNECT'
        Labs = @('lab3-01')
        Title = 'HTTP CONNECT tunnel request to practicalmalwareanalysis.com'
        Severity = 'high'
        Attack = 'T1090'
        Description = 'Captured HTTP request line matching the report string CONNECT %s:%i HTTP/1.0 for practicalmalwareanalysis.com.'
        Evaluate = {
            param($Context)
            foreach ($artifact in (Get-LabArtifactTexts -Context $Context)) {
                $requestMatch = [regex]::Match($artifact.Text, '(?im)^(CONNECT\s+(?:www\.)?practicalmalwareanalysis\.com(?::\d+)?\s+HTTP/1\.0)\s*$')
                if ($requestMatch.Success) {
                    New-TextArtifactEvidence -Artifact $artifact -Summary ('HTTP CONNECT tunnel: ' + $requestMatch.Groups[1].Value) -Fields @{ request = $requestMatch.Groups[1].Value; expected_template = 'CONNECT %s:%i HTTP/1.0' }
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-NET-LAB03-02-SERVE'
        Labs = @('lab3-02')
        Title = 'Lab03-02 requested serve.html with the reported backdoor UA'
        Severity = 'critical'
        Attack = 'T1071.001'
        Description = 'Controlled HTTP sidecar contains GET /serve.html, Host practicalmalwareanalysis.com, and UA ef42c4d7394444a Windows XP 6.11. The report prose typo /server.html is accepted as a labelled variant.'
        Evaluate = {
            param($Context)
            foreach ($artifact in (Get-LabArtifactTexts -Context $Context)) {
                $requestMatch = [regex]::Match($artifact.Text, '(?im)^(GET\s+/(serve|server)\.html(?:\?[^\s]*)?\s+HTTP/1\.[01])\s*$')
                $hostMatch = [regex]::Match($artifact.Text, '(?im)^Host:\s*(practicalmalwareanalysis\.com)\s*$')
                $uaMatch = [regex]::Match($artifact.Text, '(?im)^User-Agent:\s*(.*ef42c4d7394444a\s+Windows XP 6\.11.*)\s*$')
                if ($requestMatch.Success -and $hostMatch.Success -and $uaMatch.Success) {
                    New-TextArtifactEvidence -Artifact $artifact -Summary ('Lab03-02 HTTP request: ' + $requestMatch.Groups[1].Value + ' Host=' + $hostMatch.Groups[1].Value + ' UA=' + $uaMatch.Groups[1].Value) -Fields @{ request = $requestMatch.Groups[1].Value; host = $hostMatch.Groups[1].Value; user_agent = $uaMatch.Groups[1].Value; canonical_path = '/serve.html'; observed_path = '/' + $requestMatch.Groups[2].Value + '.html' }
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-NET-COM-AD-HTML'
        Labs = @('lab1-03','lab7-02')
        Title = 'Browser requested /ad.html from malwareanalysisbook.com'
        Severity = 'high'
        Attack = 'T1185'
        Description = 'Controlled HTTP sidecar contains GET /ad.html and Host www.malwareanalysisbook.com for the browser advertising behavior.'
        Evaluate = {
            param($Context)
            foreach ($artifact in (Get-LabArtifactTexts -Context $Context)) {
                $requestMatch = [regex]::Match($artifact.Text, '(?im)^(GET\s+/ad\.html(?:\?[^\s]*)?\s+HTTP/1\.[01])\s*$')
                $hostMatch = [regex]::Match($artifact.Text, '(?im)^Host:\s*((?:www\.)?malwareanalysisbook\.com)\s*$')
                if ($requestMatch.Success -and $hostMatch.Success) {
                    New-TextArtifactEvidence -Artifact $artifact -Summary ('Advertising page request: ' + $requestMatch.Groups[1].Value + ' Host=' + $hostMatch.Groups[1].Value) -Fields @{ request = $requestMatch.Groups[1].Value; host = $hostMatch.Groups[1].Value }
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-NET-LAB07-01-FLOOD-UA'
        Labs = @('lab7-01')
        Title = 'Repeated HTTP target with InternetExplorer8.0 user agent'
        Severity = 'high'
        Attack = 'T1498.001'
        Description = 'Controlled HTTP sidecar contains Host malwareanalysisbook.com and the Lab07-01 User-Agent InternetExplorer8.0 (space variants accepted).'
        Evaluate = {
            param($Context)
            foreach ($artifact in (Get-LabArtifactTexts -Context $Context)) {
                $requestMatches = @([regex]::Matches($artifact.Text, '(?im)^GET\s+/\s+HTTP/1\.[01]\s*$'))
                $hostMatch = [regex]::Match($artifact.Text, '(?im)^Host:\s*((?:www\.)?malwareanalysisbook\.com)\s*$')
                $uaMatch = [regex]::Match($artifact.Text, '(?im)^User-Agent:\s*(Internet\s*Explorer\s*8\.0)\s*$')
                if ($requestMatches.Count -gt 0 -and $hostMatch.Success -and $uaMatch.Success) {
                    New-TextArtifactEvidence -Artifact $artifact -Summary ('Lab07-01-style HTTP request observed; count=' + $requestMatches.Count + ' Host=' + $hostMatch.Groups[1].Value + ' UA=' + $uaMatch.Groups[1].Value) -Fields @{ request_count = $requestMatches.Count; host = $hostMatch.Groups[1].Value; user_agent = $uaMatch.Groups[1].Value }
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-LAB01-04-WINLOGON-INJECT'
        Labs = @('lab1-04')
        Title = 'Remote thread created in a winlogon-named process'
        Severity = 'high'
        Attack = 'T1055.002'
        Description = 'Sysmon event 8 from Lab01-04.exe targeting winlogon.exe.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(8))) {
                $source = [string]$e.Data['SourceImage']
                $target = [string]$e.Data['TargetImage']
                if ($source -match '(?i)\\Lab01-04\.exe$' -and $target -match '(?i)\\winlogon\.exe$') {
                    New-LabEvidence -Event $e -Summary ('Remote thread: ' + $source + ' -> ' + $target + ' start=' + [string]$e.Data['StartAddress'])
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-LAB01-04-WUPDMGR-DROP'
        Labs = @('lab1-04')
        Title = 'wupdmgr.exe dropped by Lab01-04.exe'
        Severity = 'critical'
        Attack = 'T1036.005'
        Description = 'Sysmon file creation for wupdmgr.exe attributable to Lab01-04.exe.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(11))) {
                $image = [string]$e.Data['Image']
                $target = [string]$e.Data['TargetFilename']
                if ($image -match '(?i)\\Lab01-04\.exe$' -and $target -match '(?i)\\wupdmgr\.exe$') {
                    New-LabEvidence -Event $e -Summary ('Masqueraded updater dropped: ' + $target)
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-LAB03-01-CRASH'
        Labs = @('lab3-01')
        Title = 'Lab03-01 early access-violation context'
        Severity = 'info'
        Attack = 'T1497'
        Description = 'Application Error context showing that the Win10 run terminated before proving its intended behavior.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel application -Ids @(1000,1001))) {
                if ([string]$e.Message -match '(?i)Lab03-01\.exe' -and
                    [string]$e.Message -match '(?i)c0000005') {
                    New-LabEvidence -Event $e -Summary 'Lab03-01.exe APPCRASH with exception 0xC0000005'
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-PERSIST-VIDEODRIVER'
        Labs = @('lab3-01')
        Title = 'VideoDriver Run value or vmx32to64.exe persistence artifact'
        Severity = 'critical'
        Attack = 'T1547.001'
        Description = 'Sysmon registry Run\VideoDriver or file creation of vmx32to64.exe.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(12,13))) {
                $target = [string]$e.Data['TargetObject']
                if ($target -match '(?i)\\CurrentVersion\\Run\\VideoDriver$') {
                    New-LabEvidence -Event $e -Summary ('Run persistence set: ' + $target)
                }
            }
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(11))) {
                $target = [string]$e.Data['TargetFilename']
                if ($target -match '(?i)\\vmx32to64\.exe$') {
                    New-LabEvidence -Event $e -Summary ('Persistence payload created: ' + $target)
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-DOMAIN-PRACTICAL'
        Labs = @('lab1-02','lab3-01','lab3-02','lab3-04')
        Title = 'DNS query for practicalmalwareanalysis.com'
        Severity = 'high'
        Attack = 'T1071.001'
        Description = 'DNS lookup of a domain embedded in several Lab01/Lab03 backdoors.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(22))) {
                $query = [string]$e.Data['QueryName']
                if ($query -match '(?i)^(?:www\.)?practicalmalwareanalysis\.com\.?$') {
                    New-LabEvidence -Event $e -Summary ('DNS query: ' + $query + ' from ' + [string]$e.Data['Image'])
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-IPRIP-SERVICE'
        Labs = @('lab3-02')
        Title = 'IPRIP service installed or configured'
        Severity = 'critical'
        Attack = 'T1543.003'
        Description = 'System 7045 IPRIP service or registry service parameters written.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel system -Ids @(7045))) {
                $name = [string]$e.Data['ServiceName']
                if ($name -match '(?i)^IPRIP$') {
                    New-LabEvidence -Event $e -Summary ('IPRIP service installed: ' + [string]$e.Data['ImagePath'])
                }
            }
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(12,13,14))) {
                $target = [string]$e.Data['TargetObject']
                if ($target -match '(?i)\\Services\\IPRIP(?:\\|$)') {
                    New-LabEvidence -Event $e -Summary ('IPRIP registry modification: ' + $target)
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-LAB03-02-RUNDLL-LOAD'
        Labs = @('lab3-02')
        Title = 'Lab03-02.dll loaded by rundll32'
        Severity = 'medium'
        Attack = 'T1218.011'
        Description = 'Sysmon image load of Lab03-02.dll in a rundll32 process.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(7))) {
                $image = [string]$e.Data['Image']
                $loaded = [string]$e.Data['ImageLoaded']
                if ($image -match '(?i)\\rundll32\.exe$' -and $loaded -match '(?i)\\Lab03-02\.dll$') {
                    New-LabEvidence -Event $e -Summary ('DLL loaded: ' + $loaded + ' into ' + $image)
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-SVCHOST-LOAD-LAB03-02'
        Labs = @('lab3-02')
        Title = 'Lab03-02.dll loaded inside svchost.exe'
        Severity = 'critical'
        Attack = 'T1543.003'
        Description = 'Sysmon image load of the backdoor DLL by the service host.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(7))) {
                $image = [string]$e.Data['Image']
                $loaded = [string]$e.Data['ImageLoaded']
                if ($image -match '(?i)\\svchost\.exe$' -and $loaded -match '(?i)\\Lab03-02\.dll$') {
                    New-LabEvidence -Event $e -Summary ('svchost loaded backdoor DLL: ' + $loaded)
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-PSEUDO-SVCHOST'
        Labs = @('lab3-03')
        Title = 'Lab03-03 created a SysWOW64 svchost child'
        Severity = 'high'
        Attack = 'T1055.012'
        Description = 'Sysmon process creation whose parent is Lab03-03.exe and image path is SysWOW64\\svchost.exe.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(1))) {
                $image = [string]$e.Data['Image']
                $parent = [string]$e.Data['ParentImage']
                if ($image -match '(?i)\\SysWOW64\\svchost\.exe$' -and $parent -match '(?i)\\Lab03-03\.exe$') {
                    New-LabEvidence -Event $e -Summary ('Pseudo svchost child created: PID ' + [string]$e.Data['ProcessId'])
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-KEYLOG-FILE'
        Labs = @('lab3-03')
        Title = 'Keyboard log practicalmalwareanalysis.log created'
        Severity = 'critical'
        Attack = 'T1056.001'
        Description = 'Sysmon file creation for the keyboard logger output file.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(11))) {
                $target = [string]$e.Data['TargetFilename']
                if ($target -match '(?i)\\practicalmalwareanalysis\.log$') {
                    New-LabEvidence -Event $e -Summary ('Keyboard log created: ' + $target + ' by ' + [string]$e.Data['Image'])
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-LAB03-04-SELFDELETE'
        Labs = @('lab3-04')
        Title = 'cmd.exe /c del command removes Lab03-04.exe'
        Severity = 'high'
        Attack = 'T1070.004'
        Description = 'Sysmon process creation for cmd.exe with /c del targeting Lab03-04.exe.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(1))) {
                $image = [string]$e.Data['Image']
                $cmd = [string]$e.Data['CommandLine']
                $parent = [string]$e.Data['ParentImage']
                if ($image -match '(?i)\\cmd\.exe$' -and
                    $cmd -match '(?i)/c\s+del\s+.*Lab03-04\.exe' -and
                    $parent -match '(?i)\\Lab03-04\.exe$') {
                    New-LabEvidence -Event $e -Summary ('Self-delete command: ' + $cmd)
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-LAB07-01-MALSERVICE'
        Labs = @('lab7-01')
        Title = 'Lab07_01.exe installed Malservice'
        Severity = 'high'
        Attack = 'T1543.003'
        Description = 'System 7045 Malservice whose ImagePath is Lab07_01.exe.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel system -Ids @(7045))) {
                $name = [string]$e.Data['ServiceName']
                $path = [string]$e.Data['ImagePath']
                if ($name -match '(?i)^Malservice$' -and $path -match '(?i)\\Lab07_01\.exe$') {
                    New-LabEvidence -Event $e -Summary ('Service installed: ' + $name + ' -> ' + $path)
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-LAB07-03-TRIGGER'
        Labs = @('lab7-03')
        Title = 'Lab07-03 deployer invoked with its exact warning argument'
        Severity = 'high'
        Attack = 'T1204.002'
        Description = 'Sysmon process creation for Lab07-03.exe with WARNING_THIS_WILL_DESTROY_YOUR_MACHINE.'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(1))) {
                $image = [string]$e.Data['Image']
                $cmd = [string]$e.Data['CommandLine']
                if ($image -match '(?i)\\Lab07-03\.exe$' -and
                    $cmd -match 'WARNING_THIS_WILL_DESTROY_YOUR_MACHINE') {
                    New-LabEvidence -Event $e -Summary 'Lab07-03.exe entered the argument-gated deployment path'
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-PROXY-BACKDOOR-NET'
        Labs = @('lab1-01','lab7-03')
        Title = 'Proxy DLL backdoor connected to 127.26.152.13:80 and sent hello'
        Severity = 'critical'
        Attack = 'T1071.001'
        Description = 'Sysmon network event to 127.26.152.13:80 or controlled TCP artifact containing hello (68-65-6C-6C-6F).'
        Evaluate = {
            param($Context)
            foreach ($e in (Get-LabEvents -Context $Context -Channel sysmon -Ids @(3))) {
                $ip = [string]$e.Data['DestinationIp']
                $port = [string]$e.Data['DestinationPort']
                if ($ip -eq '127.26.152.13' -and $port -eq '80') {
                    New-LabEvidence -Event $e -Summary ('Backdoor TCP connection: ' + [string]$e.Data['Image'] + ' -> 127.26.152.13:80')
                }
            }
            foreach ($artifact in (Get-ControlledTcpLines -Context $Context)) {
                if ($artifact.Line -match '(?i)DATA_HEX=68-65-6C-6C-6F(?:-|$)') {
                    New-ArtifactEvidence -Artifact $artifact -Summary 'Controlled TCP endpoint received ASCII hello'
                }
            }
        }
    }
    [pscustomobject]@{
        Id = 'PMA-DYN-LAB03-02-IPRIP-CREATE-SERVICE-STRING'
        Labs = @('lab3-02')
        Title = 'IPRIP diagnostic string written by a process'
        Severity = 'low'
        Attack = 'T1543.003'
        Description = 'Fallback for traces that contain CreateService(IPRIP) diagnostic output in captured text artifacts.'
        Evaluate = {
            param($Context)
            $artifactRoot = Join-Path $Context.Layout.CaseRoot 'guest-artifacts'
            if (Test-Path -LiteralPath $artifactRoot) {
                foreach ($file in @(Get-ChildItem -LiteralPath $artifactRoot -File -ErrorAction SilentlyContinue)) {
                    foreach ($line in @(Get-Content -LiteralPath $file.FullName -ErrorAction SilentlyContinue)) {
                        if ($line -match '(?i)CreateService\((?:%s|IPRIP)\)' -or
                            $line -match '(?i)uninstall (?:is starting|success)') {
                            [pscustomobject]@{
                                timestamp = $null
                                channel = 'guest-artifact'
                                event_id = $null
                                record_id = $null
                                summary = 'Lab03-02 diagnostic string: ' + $line
                                data = @{ file = $file.Name; line = $line }
                            }
                        }
                    }
                }
            }
        }
    }
)

$layout = Resolve-LabLogLayout -InputRoot $LogRoot
$context = [pscustomobject]@{
    Layout = $layout
    LogRootInput = $LogRoot
}

if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path $PSScriptRoot '..\outputs\dynamic'
}
$outputPath = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $outputPath | Out-Null

$results = @()
$ruleErrors = @()
foreach ($rule in $rules) {
    try {
        $matches = @(& $rule.Evaluate $context)
        $status = if ($matches.Count -gt 0) { 'observed' } else { 'not_observed' }
        $timestamps = @($matches | Where-Object { $_.timestamp } | ForEach-Object { [string]$_.timestamp } | Sort-Object)
        $results += [pscustomobject]@{
            RuleId = $rule.Id
            Labs = @($rule.Labs)
            Title = $rule.Title
            Severity = $rule.Severity
            Attack = $rule.Attack
            Status = $status
            MatchCount = $matches.Count
            FirstSeen = if ($timestamps.Count -gt 0) { $timestamps[0] } else { $null }
            LastSeen = if ($timestamps.Count -gt 0) { $timestamps[$timestamps.Count - 1] } else { $null }
            Description = $rule.Description
            Evidence = $matches
        }
    }
    catch {
        $ruleErrors += [pscustomobject]@{
            RuleId = $rule.Id
            Error = $_.Exception.Message
            Position = $_.InvocationInfo.PositionMessage
        }
        $results += [pscustomobject]@{
            RuleId = $rule.Id
            Labs = @($rule.Labs)
            Title = $rule.Title
            Severity = $rule.Severity
            Attack = $rule.Attack
            Status = 'error'
            MatchCount = 0
            FirstSeen = $null
            LastSeen = $null
            Description = $rule.Description
            Evidence = @()
        }
    }
}

$report = [pscustomobject]@{
    GeneratedAt = (Get-Date).ToString('o')
    Detector = 'Invoke-Win10LabDynamicDetection.ps1'
    CaseName = $layout.CaseName
    LogRoot = $layout.CaseRoot
    RawDirectory = $layout.RawDirectory
    RuleCount = $rules.Count
    ObservedRuleCount = @($results | Where-Object Status -eq 'observed').Count
    ErrorCount = $ruleErrors.Count
    RuleErrors = $ruleErrors
    Results = $results
}

$jsonPath = Join-Path $outputPath ($layout.CaseName + '.detection.json')
$csvPath = Join-Path $outputPath ($layout.CaseName + '.detection.csv')
$report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $jsonPath -Encoding UTF8

$csvRows = $results |
    Select-Object RuleId,
        @{Name = 'Labs'; Expression = { $_.Labs -join ';' }},
        Title, Severity, Attack, Status, MatchCount, FirstSeen, LastSeen, Description
if ($PSVersionTable.PSVersion.Major -ge 6) {
    $csvRows | Export-Csv -LiteralPath $csvPath -Encoding UTF8
}
else {
    $csvRows | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
}

if (-not $Quiet) {
    Write-Output ('CASE ' + $layout.CaseName)
    Write-Output ('RULES ' + $rules.Count + ' OBSERVED ' + $report.ObservedRuleCount + ' ERRORS ' + $ruleErrors.Count)
    $results |
        Sort-Object @{ Expression = { switch ($_.Severity) { 'critical' { 0 } 'high' { 1 } 'medium' { 2 } 'low' { 3 } default { 4 } } } }, RuleId |
        Format-Table RuleId, Severity, Status, MatchCount, Title -AutoSize |
        Out-String -Width 240 |
        Write-Output
    Write-Output ('JSON ' + $jsonPath)
    Write-Output ('CSV  ' + $csvPath)
}

if ($ruleErrors.Count -gt 0) {
    throw ('Dynamic detection rule errors: ' + $ruleErrors.Count)
}

if ($PassThru) {
    return $report
}
