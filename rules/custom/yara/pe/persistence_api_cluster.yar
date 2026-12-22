rule Custom_PE_Persistence_Indicators {
    meta:
        description = "PE combines service, scheduled task, or autorun persistence indicators"
        confidence = "low"
    strings:
        $run = "CurrentVersion\\Run" ascii wide nocase
        $service1 = "CreateServiceA" ascii wide
        $service2 = "CreateServiceW" ascii wide
        $task1 = "schtasks" ascii wide nocase
        $task2 = "ITaskService" ascii wide
        $reg1 = "RegSetValueExA" ascii wide
        $reg2 = "RegSetValueExW" ascii wide
        $startup = "\\Startup\\" ascii wide nocase
        $powershell = "powershell" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and
        2 of ($run, $service*, $task*, $reg*, $startup, $powershell)
}
