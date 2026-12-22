rule Custom_PE_Process_Injection_Cluster {
    meta:
        description = "Multiple process injection APIs in a PE import table"
        confidence = "medium"
    strings:
        $alloc = "VirtualAllocEx" ascii wide nocase
        $write = "WriteProcessMemory" ascii wide nocase
        $remote = "CreateRemoteThread" ascii wide nocase
        $unmap = "NtUnmapViewOfSection" ascii wide nocase
        $context = "SetThreadContext" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 2 of them
}
