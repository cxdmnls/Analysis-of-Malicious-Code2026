import "pe"

rule Course_PE_Memory_APIs {
    meta:
        description = "Heuristic indicator requiring manual review"
    condition:
        pe.is_pe and
        pe.imports("kernel32.dll", "VirtualAllocEx") and
        pe.imports("kernel32.dll", "WriteProcessMemory") and
        pe.imports("kernel32.dll", "CreateRemoteThread")
}
