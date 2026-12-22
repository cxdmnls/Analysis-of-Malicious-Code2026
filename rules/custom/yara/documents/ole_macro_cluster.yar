rule Custom_OLE_Macro_Execution_Cluster {
    meta:
        description = "OLE document combines macro automation with a process or script launch"
        confidence = "medium"
    strings:
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }
        $auto1 = "AutoOpen" ascii wide nocase
        $auto2 = "Document_Open" ascii wide nocase
        $shell = "Shell(" ascii wide nocase
        $wscript = "WScript.Shell" ascii wide nocase
        $powershell = "powershell" ascii wide nocase
        $cmd = "cmd.exe" ascii wide nocase
        $create = "CreateObject" ascii wide nocase
        $dde = "DDEAUTO" ascii wide nocase
    condition:
        $ole at 0 and 1 of ($auto1, $auto2, $dde) and 2 of ($shell, $wscript, $powershell, $cmd, $create)
}
