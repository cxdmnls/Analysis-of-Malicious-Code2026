rule Custom_Windows_Script_Remote_Download_And_Execute {
    meta:
        description = "Windows script combines remote transfer and execution indicators"
        confidence = "medium"
    strings:
        $ps = "powershell" ascii wide nocase
        $download = "DownloadString" ascii wide nocase
        $webclient = "Net.WebClient" ascii wide nocase
        $bits = "Start-BitsTransfer" ascii wide nocase
        $iex = "IEX" ascii wide nocase
        $invoke = "Invoke-Expression" ascii wide nocase
        $encoded = "-EncodedCommand" ascii wide nocase
        $wscript = "WScript.Shell" ascii wide nocase
        $http = "MSXML2.XMLHTTP" ascii wide nocase
        $write = "ADODB.Stream" ascii wide nocase
        $certutil = "certutil" ascii wide nocase
        $decode = "-decode" ascii wide nocase
        $mshta = "mshta" ascii wide nocase
    condition:
        (2 of ($ps, $download, $webclient, $bits, $iex, $invoke, $encoded) and 1 of ($download, $webclient, $bits) and 1 of ($iex, $invoke, $encoded)) or
        ($wscript and $http and $write) or
        ($certutil and $decode and ($ps or $mshta))
}
