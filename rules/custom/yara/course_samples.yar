import "pe"

/*
 * 成员二：YARA 静态检测规则（完整版）
 * 覆盖课程样本：
 * - Lab01-01.exe / Lab01-01.dll / Lab01-02.exe / Lab01-03.exe / Lab01-04.exe
 * - 额外5个真实样本：WannaCrypt0r / hrtg / bug32 / yhzll / BossDaMajor
 * - Lab03-01 ~ Lab03-04
 * - Lab7-1 / Lab7-2 / Lab7-3.exe / Lab7-3.dll
 * - Lab11-01.exe / msgina32.dll / Lab11-02.dll / Lab11-03.exe / Lab11-03.dll / inet_epar32.dll
 * - Lab12-01.exe / Lab12-01.dll / Lab12-02 / Lab12-03 / Lab12-04
 * - Lab13-01 / Lab13-02 / Lab13-03
 * - R77 组件（可选）
 *
 * 单文件多 rule，便于 static.hits 区分、字符串偏移和 PE 特征展示
 */

/* ===================== Lab01 ===================== */

rule Malware_Lab01_01_EXE
{
    meta:
        author = "Member2"
        description = "Detects Lab01-01.exe DLL hijacking / file infection behavior"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab01-01.exe"

    strings:
        $e_kerne132 = "kerne132.dll" ascii wide nocase
        $e_warning  = "WARNING_THIS_WILL_DESTROY_YOUR_MACHINE" ascii wide
        $e_syspath  = "C:\\windows\\system32\\" ascii wide nocase
        $e_map1     = "CreateFileMappingA" ascii wide
        $e_map2     = "MapViewOfFile" ascii wide
        $e_find1    = "FindFirstFileA" ascii wide
        $e_find2    = "FindNextFileA" ascii wide
        $e_copy     = "CopyFileA" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($e_kerne132 and $e_warning) or
            ($e_kerne132 and 1 of ($e_syspath, $e_map1, $e_map2, $e_find1, $e_find2, $e_copy)) or
            ($e_warning and 1 of ($e_map1, $e_map2, $e_find1, $e_find2, $e_copy))
        )
}

rule Malware_Lab01_01_DLL
{
    meta:
        author = "Member2"
        description = "Detects Lab01-01.dll backdoor DLL with network/mutex/process behavior"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab01-01.dll"

    strings:
        $d_ip     = "127.26.152.13" ascii wide
        $d_ws2    = "WS2_32.dll" ascii wide nocase
        $d_mutex1 = "CreateMutexA" ascii wide
        $d_mutex2 = "OpenMutexA" ascii wide
        $d_proc   = "CreateProcessA" ascii wide
        $d_sleep  = "Sleep" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        $d_ip and $d_ws2 and
        1 of ($d_mutex1, $d_mutex2, $d_proc, $d_sleep)
}

rule Malware_Lab01_02_UPX_ServiceDownloader
{
    meta:
        author = "Member2"
        description = "Detects Lab01-02.exe UPX packed sample or unpacked service downloader"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab01-02.exe"

    strings:
        $u_url1    = "malwareanalysisbook.com" ascii wide nocase
        $u_svc1    = "CreateServiceA" ascii wide
        $u_svc2    = "OpenSCManagerA" ascii wide
        $u_svc3    = "StartServiceCtrlDispatcherA" ascii wide
        $u_tmr1    = "CreateWaitableTimerA" ascii wide
        $u_tmr2    = "SetWaitableTimer" ascii wide
        $u_net1    = "InternetOpenA" ascii wide
        $u_net2    = "InternetOpenUrlA" ascii wide
        $u_wininet = "WININET.dll" ascii wide nocase
        $u_advapi  = "ADVAPI32.dll" ascii wide nocase

        $p_upx0    = "UPX0" ascii
        $p_upx1    = "UPX1" ascii
        $p_upx_sig = "UPX!" ascii

    condition:
        uint16(0) == 0x5A4D and filesize < 1MB and
        (
            ($u_url1 and 1 of ($u_svc1, $u_svc2, $u_svc3, $u_tmr1, $u_tmr2, $u_net1, $u_net2)) or
            ($u_svc1 and $u_tmr1 and $u_net1 and 1 of ($u_wininet, $u_advapi)) or
            ($p_upx0 and $p_upx1 and filesize < 100KB and pe.number_of_sections <= 4 and 1 of ($p_upx_sig, $u_url1, $u_svc1))
        )
}

rule Malware_Lab01_03_FSG_OLE
{
    meta:
        author = "Member2"
        description = "Detects Lab01-03.exe FSG 1.0 packed sample and unpacked OLE/COM behavior"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab01-03.exe"

    strings:
        $f_fsg_sig  = "FSG!" ascii
        $f_fsg_code = { 60 BE ?? ?? ?? ?? 8D BE ?? ?? ?? ?? 57 83 CD FF EB }
        $f_sec1     = ".adata" ascii
        $f_sec2     = "PEC2" ascii

        $o_ole1 = "OLEAUT32.dll" ascii wide nocase
        $o_ole2 = "ole32.dll" ascii wide nocase
        $o_crt  = "MSVCRT.dll" ascii wide nocase
        $o_url  = "http://www.malwareanalysisbook.com/ad.html" ascii wide nocase
        $o_dom  = "malwareanalysisbook.com" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and filesize < 500KB and
        (
            (($f_fsg_sig or $f_fsg_code) and ($f_sec1 or $f_sec2)) or
            ($o_ole1 and $o_ole2 and ($o_url or $o_dom)) or
            ($o_ole1 and $o_ole2 and $o_crt)
        )
}

rule Malware_Lab01_04_Downloader
{
    meta:
        author = "Member2"
        description = "Detects Lab01-04.exe downloader/dropper behavior"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab01-04.exe"

    strings:
        $l4_dl1   = "URLDownloadToFileA" ascii wide
        $l4_dl2   = "WinExec" ascii wide
        $l4_exe1  = "winup.exe" ascii wide nocase
        $l4_exe2  = "wupdmgrd.exe" ascii wide nocase
        $l4_url1  = "practicalmalwareanlysis.com" ascii wide nocase
        $l4_url2  = "practicalmalwareanalysis.com" ascii wide nocase
        $l4_path1 = "GetWindowsDirectoryA" ascii wide
        $l4_path2 = "GetTempPathA" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($l4_dl1 and $l4_dl2 and 1 of ($l4_exe1, $l4_exe2, $l4_url1, $l4_url2)) or
            (1 of ($l4_url1, $l4_url2) and 1 of ($l4_path1, $l4_path2)) or
            ($l4_exe1 and $l4_exe2)
        )
}

/* ===================== 额外 5 个真实样本 ===================== */

rule Malware_Extra_WannaCrypt0r
{
    meta:
        author = "Member2"
        description = "Detects 1-WannaCrypt0r via embedded PE names, service/registry APIs and obfuscated Rich header"
        date = "2026-12-20"
        severity = "critical"
        sample = "1-WannaCrypt0r"

    strings:
        $w_embed1 = "taskdl.exe" ascii wide
        $w_embed2 = "taskse.exe" ascii wide
        $w_svc1   = "CreateServiceA" ascii wide
        $w_svc2   = "OpenServiceA" ascii wide
        $w_svc3   = "StartServiceA" ascii wide
        $w_reg1   = "RegCreateKeyW" ascii wide
        $w_reg2   = "RegSetValueExA" ascii wide
        $w_sys1   = "GetComputerNameW" ascii wide
        $w_sys2   = "GetWindowsDirectoryW" ascii wide
        $w_rich   = { 52 ( A4 A4 54 82 | A4 A4 55 82 ) 69 ( A4 A4 54 82 | A4 A4 55 82 ) 63 ( A4 A4 54 82 | A4 A4 55 82 ) 68 }

    condition:
        uint16(0) == 0x5A4D and
        (
            ($w_embed1 and $w_embed2 and 2 of ($w_svc1, $w_svc2, $w_svc3, $w_reg1, $w_reg2)) or
            $w_rich or
            (3 of ($w_svc1, $w_svc2, $w_svc3, $w_reg1, $w_reg2) and 1 of ($w_sys1, $w_sys2) and 1 of ($w_embed1, $w_embed2))
        )
}

rule Malware_Extra_HRTG
{
    meta:
        author = "Member2"
        description = "Detects 2-hrtg with requireAdministrator manifest and dynamic loading/anti-debug APIs"
        date = "2026-12-20"
        severity = "high"
        sample = "2-hrtg"

    strings:
        $h_manifest1 = "requireAdministrator" ascii wide
        $h_manifest2 = "E.App" ascii wide
        $h_manifest3 = "Microsoft.Windows.Common-Controls" ascii wide
        $h_api1      = "GetProcAddress" ascii wide
        $h_api2      = "LoadLibraryA" ascii wide
        //$h_api3      = "SetUnhandledExceptionFilter" ascii wide
        $h_dll1      = "ADVAPI32.dll" ascii wide nocase
        $h_dll2      = "SHELL32.dll" ascii wide nocase
        $h_dll3      = "WS2_32.dll" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        (
            ($h_manifest1 and $h_manifest2 and 1 of ($h_manifest3, $h_api1, $h_api2)) or
            ($h_manifest1 and $h_api1 and $h_api2 and 1 of ($h_dll1, $h_dll2, $h_dll3))
        )
}

rule Malware_Extra_BUG32
{
    meta:
        author = "Member2"
        description = "Detects 3-bug32 with highestAvailable manifest and VBScript/Shell execution traits"
        date = "2026-12-20"
        severity = "high"
        sample = "3-bug32"

    strings:
        $b_manifest1 = "highestAvailable" ascii wide
        $b_manifest2 = "E.App" ascii wide
        $b_manifest3 = "Microsoft.Windows.Common-Controls" ascii wide
        $b_vbs1      = "Wscript.shell" ascii wide nocase
        $b_vbs2      = "Shell.Application" ascii wide nocase
        $b_vbs3      = "Scripting.filesystemobject" ascii wide nocase
        $b_api1      = "GetProcAddress" ascii wide
        $b_api2      = "LoadLibraryA" ascii wide
        $b_api3      = "ShellExecuteExA" ascii wide
        $b_env1      = "GetEnvironmentVariableA" ascii wide
        $b_env2      = "SetEnvironmentVariableA" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($b_manifest1 and $b_manifest2 and 1 of ($b_manifest3, $b_api1, $b_api2)) or
            ($b_manifest1 and 1 of ($b_vbs1, $b_vbs2, $b_vbs3) and 1 of ($b_api1, $b_api2, $b_api3)) or
            ($b_api1 and $b_api2 and 1 of ($b_env1, $b_env2) and $b_manifest1)
        )
}

rule Malware_Extra_YHZLL
{
    meta:
        author = "Member2"
        description = "Detects 4-yhzll multimedia-disguised sample"
        date = "2026-12-20"
        severity = "high"
        sample = "4-yhzll"

    strings:
        $y_mm1    = "MSVFW32.dll" ascii wide nocase
        $y_mm2    = "AVIFIL32.dll" ascii wide nocase
        $y_app    = "E.App" ascii wide
        $y_common = "Microsoft.Windows.Common-Controls" ascii wide
        $y_net    = "WS2_32.dll" ascii wide nocase
        $y_svc    = "CreateServiceA" ascii wide
        $y_reg    = "RegSetValueExA" ascii wide
        $y_shell  = "ShellExecuteExA" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($y_mm1 and $y_mm2 and 1 of ($y_app, $y_net, $y_shell)) or
            ($y_mm1 and $y_mm2 and $y_net and 1 of ($y_svc, $y_reg)) or
            ($y_app and $y_common and 1 of ($y_svc, $y_reg, $y_net))
        )
}

rule Malware_Extra_BossDaMajor
{
    meta:
        author = "Member2"
        description = "Detects 5-BossDaMajor VBScript persistence and UAC runas chain"
        date = "2026-12-20"
        severity = "high"
        sample = "5-BossDaMajor"

    strings:
        $m_path1   = "mrsmjrgui.exe" ascii wide nocase
        $m_path2   = "mr smajor" ascii wide nocase
        $m_path3   = "mrsmajor" ascii wide nocase
        $m_path4   = "majorlauncher.vbs" ascii wide nocase
        $m_path5   = "defrez.vbs" ascii wide nocase
        $m_msg1    = "Mr Major Wanna See You!" ascii wide
        $m_msg2    = "This is not easy to turn me muted" ascii wide
        $m_vbs1    = "Wscript.shell" ascii wide nocase
        $m_vbs2    = "Scripting.filesystemobject" ascii wide nocase
        $m_vbs3    = "Shell.Application" ascii wide nocase
        $m_runas   = "RunAsAdministrator" ascii wide
        $m_special = "%TEMP%" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            (1 of ($m_path1, $m_path2, $m_path3, $m_path4, $m_path5) and 1 of ($m_vbs1, $m_vbs2, $m_vbs3)) or
            ($m_msg1 or $m_msg2) or
            ($m_vbs1 and $m_vbs2 and $m_vbs3 and $m_runas and ($m_special or $m_path4))
        )
}

/* ===================== Lab03 ===================== */

rule Malware_Lab03_01_Backdoor
{
    meta:
        author = "Member2"
        description = "Detects Lab03-01 backdoor via Run key, Active Setup and practicalmalwareanalysis.com"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab03-01.exe"

    strings:
        $l31_url  = "www.practicalmalwareanalysis.com" ascii wide nocase
        $l31_conn = "CONNECT %s:%i HTTP/1.0" ascii wide
        $l31_run1 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $l31_run2 = "SOFTWARE\\Microsoft\\Active Setup\\Installed Components\\" ascii wide nocase
        $l31_stub = "StubPath" ascii wide
        $l31_http = "Software\\Classes\\http\\shell\\open\\command" ascii wide nocase
        $l31_vm1  = "vmx32to64.exe" ascii wide nocase
        $l31_vm2  = "VideoDriver" ascii wide
        $l31_ws2  = "ws2_32" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        (
            ($l31_url and ($l31_conn or $l31_ws2)) or
            ($l31_run1 and $l31_stub and ($l31_run2 or $l31_vm1)) or
            ($l31_http and ($l31_vm1 or $l31_vm2))
        )
}

rule Malware_Lab03_02_IPRIP_Service
{
    meta:
        author = "Member2"
        description = "Detects Lab03-02 malicious DLL registered as IPRIP / INA+ service"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab03-02.dll"

    strings:
        $l32_iprip   = "IPRIP" ascii wide nocase
        $l32_ina     = "IntranetNetworkAwareness" ascii wide nocase
        $l32_serve   = "serve.html" ascii wide
        $l32_ua      = "Windows XP 6.11" ascii wide
        $l32_install = "installA" ascii wide
        $l32_dll     = "Lab03-02.dll" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        (
            ($l32_iprip and ($l32_serve or $l32_ua or $l32_install)) or
            ($l32_ina and ($l32_serve or $l32_ua)) or
            ($l32_dll and ($l32_iprip or $l32_ina))
        )
}

rule Malware_Lab03_03_Keylogger
{
    meta:
        author = "Member2"
        description = "Detects Lab03-03 keylogger log file and key markers"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab03-03.exe"

    strings:
        $l33_log     = "practicalmalwareanalysis.log" ascii wide nocase
        $l33_shift   = "[SHIFT]" ascii wide
        $l33_enter   = "[ENTER]" ascii wide
        $l33_back    = "[BACKSPACE]" ascii wide
        $l33_svchost = "svchost.exe" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        (
            ($l33_log and ($l33_shift or $l33_enter or $l33_back)) or
            ($l33_log and $l33_svchost)
        )
}

rule Malware_Lab03_04_SelfDelete_Dropper
{
    meta:
        author = "Member2"
        description = "Best-effort detection for Lab03-04 self-deleting dropper static clues"
        date = "2026-12-20"
        severity = "medium"
        sample = "Lab03-04.exe"

    strings:
        $l34_cmd1    = "cmd.exe /c del" ascii wide nocase
        $l34_cmd2    = "cmd /c del" ascii wide nocase
        $l34_self    = "Lab03-04.exe" ascii wide nocase
        $l34_conhost = "conhost.exe" ascii wide nocase
        $l34_delq    = "del /f /q" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and filesize < 200KB and
        (
            (($l34_cmd1 or $l34_cmd2) and ($l34_self or $l34_conhost)) or
            (($l34_cmd1 or $l34_cmd2) and $l34_delq)
        )
}

/* ===================== Lab7 / 实验六 ===================== */

rule Malware_Lab07_01_Service_DDoS
{
    meta:
        author = "Member2"
        description = "Detects Lab7-1 Malservice/HGL345 service-based DDoS sample"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab7-1"

    strings:
        $svc      = "Malservice" ascii wide
        $mutex    = "HGL345" ascii wide
        $url      = "http://www.malwareanalysisbook.com" ascii wide nocase
        //$ua       = "Internet Explorer 8.0" ascii wide
        $api_disp = "StartServiceCtrlDispatcherA" ascii wide
        $api_cs   = "CreateServiceA" ascii wide
        $api_osc  = "OpenSCManagerA" ascii wide
        $api_io   = "InternetOpenA" ascii wide
        $api_iou  = "InternetOpenUrlA" ascii wide
        $api_tmr1 = "CreateWaitableTimerA" ascii wide
        $api_tmr2 = "SetWaitableTimer" ascii wide
        $api_stft = "SystemTimeToFileTime" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($svc and $mutex and 1 of ($api_disp, $api_cs, $api_osc, $api_io, $api_iou)) or
            ($svc and $url and 1 of ($api_io, $api_iou)) or
            ($mutex and $url and 1 of ($api_disp, $api_tmr1, $api_tmr2, $api_stft))
        )
}

rule Malware_Lab07_02_COM_IE_Ad
{
    meta:
        author = "Member2"
        description = "Detects Lab7-2 COM/IE IWebBrowser2 ad redirect sample"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab7-2"

    strings:
        $url      = "http://www.malwareanalysisbook.com/ad.html" ascii wide nocase
        $ole_init = "OleInitialize" ascii wide
        $ole_ci   = "CoCreateInstance" ascii wide
        $ole_un   = "OleUninitialize" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        $url and
        (
            ($ole_init and $ole_ci) or
            $ole_un
        )
}

rule Malware_Lab07_03_EXE_DLLHijack_Dropper
{
    meta:
        author = "Member2"
        description = "Detects Lab7-3.exe kerne132.dll DLL hijack installer/dropper"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab7-3.exe"

    strings:
        $kerne132 = "kerne132.dll" ascii wide nocase
        $warning  = "WARNING_THIS_WILL_DESTROY_YOUR_MACHINE" ascii wide
        $syspath  = "C:\\windows\\system32\\kerne132.dll" ascii wide nocase
        $dllname  = "Lab07-03.dll" ascii wide nocase
        $cstar    = "C:\\*" ascii wide
        $exe      = ".exe" ascii wide
        $copy     = "CopyFileA" ascii wide
        $map1     = "CreateFileMappingA" ascii wide
        //$map2     = "MapViewOfFile" ascii wide
        $find1    = "FindFirstFileA" ascii wide
        $find2    = "FindNextFileA" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($kerne132 and $warning and 1 of ($dllname, $syspath, $copy)) or
            ($kerne132 and $dllname and $copy and $map1 and 1 of ($exe, $cstar, $find1, $find2)) or
            ($warning and $syspath and $dllname)
        )
}

rule Malware_Lab07_03_DLL_Backdoor
{
    meta:
        author = "Member2"
        description = "Detects Lab7-3.dll SADFHUHF mutex and C2 backdoor"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab7-3.dll"

    strings:
        $mutex = "SADFHUHF" ascii wide
        $ip    = "127.26.152.13" ascii wide
        $ws2   = "WS2_32.dll" ascii wide nocase
        $cm    = "CreateMutexA" ascii wide
        $om    = "OpenMutexA" ascii wide
        $cp    = "CreateProcessA" ascii wide
        $exec  = "exec" ascii wide
        $sleep = "sleep" ascii wide
        $hello = "hello" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($mutex and $ip and 1 of ($ws2, $cm, $om, $cp)) or
            ($mutex and $exec and $sleep and $hello and 1 of ($ws2, $ip)) or
            ($ip and $ws2 and 1 of ($exec, $hello, $sleep))
        )
}

/* ===================== Lab11 / 实验八 ===================== */

rule Malware_Lab11_01_GINA_Installer
{
    meta:
        author = "Member2"
        description = "Detects Lab11-01.exe GINA DLL installer writing Winlogon GinaDLL"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab11-01.exe"

    strings:
        $gina     = "GinaDLL" ascii wide nocase
        $winlogon = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" ascii wide nocase
        $msgina   = "msgina32.dll" ascii wide nocase
        $msutil   = "msutil32.sys" ascii wide nocase
        $reg1     = "RegCreateKeyExA" ascii wide
        $reg2     = "RegSetValueExA" ascii wide
        $tgad     = "TGAD" ascii wide
        //$res      = "LoadResource" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($gina and $winlogon and 1 of ($msgina, $reg1, $reg2)) or
            ($msgina and $msutil and 1 of ($gina, $winlogon)) or
            ($tgad and $msgina and $reg2)
        )
}

rule Malware_Lab11_01_GINA_DLL
{
    meta:
        author = "Member2"
        description = "Detects Lab11-01 released msgina32.dll GINA credential stealer"
        date = "2026-12-20"
        severity = "high"
        sample = "msgina32.dll"

    strings:
        $wlx1   = "WlxLoggedOutSAS" ascii wide
        $wlx2   = "WlxActivateUserShell" ascii wide
        $fmt    = "UN %s DM %s PW %s OLD %s" ascii wide
        $msutil = "msutil32.sys" ascii wide
        $gina   = "MSGina" ascii wide nocase
        $sysdir = "GetSystemDirectoryW" ascii wide
        $load   = "LoadLibraryW" ascii wide
        $gpa    = "GetProcAddress" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($wlx1 and $msutil and 1 of ($fmt, $gina)) or
            ($fmt and $msutil and 1 of ($wlx1, $wlx2)) or
            ($wlx1 and $sysdir and $load and $gpa)
        )
}

rule Malware_Lab11_02_AppInit_DLL
{
    meta:
        author = "Member2"
        description = "Detects Lab11-02 AppInit_DLLs persistence, mail-client hook and spoolvxx32.dll"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab11-02.dll"

    strings:
        $appinit  = "AppInit_DLLs" ascii wide nocase
        $loadapp  = "LoadAppInit_DLLs" ascii wide nocase
        $spool    = "spoolvxx32.dll" ascii wide nocase
        $dllname  = "Lab11-02.dll" ascii wide nocase
        $ini      = "Lab11-02.ini" ascii wide nocase
        $export   = "installer" ascii wide
        $mail1    = "MSIMN.EXE" ascii wide nocase
        $mail2    = "OUTLOOK.EXE" ascii wide nocase
        $mail3    = "THEBAT.EXE" ascii wide nocase
        $rcpt     = "RCPT TO:" ascii wide
        $email    = "billy@malwareanalysisbook.com" ascii wide nocase
        $snap     = "CreateToolhelp32Snapshot" ascii wide
        $tfirst   = "Thread32First" ascii wide
        $suspend  = "SuspendThread" ascii wide
        $vprotect = "VirtualProtect" ascii wide
        $rundll   = "rundll32" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        (
            ($appinit and 1 of ($loadapp, $spool, $dllname, $ini)) or
            ($spool and 1 of ($snap, $tfirst, $suspend, $vprotect)) or
            (($rcpt or $email) and 1 of ($mail1, $mail2, $mail3, $appinit)) or
            ($ini and $dllname and $export) or
            ($dllname and $export and 1 of ($appinit, $spool, $snap, $suspend, $rundll))
        )
}

rule Malware_Lab11_03_EXE_ServiceInfector
{
    meta:
        author = "Member2"
        description = "Detects Lab11-03.exe dropping inet_epar32.dll and infecting cisvc.exe service"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab11-03.exe"

    strings:
        $inet        = "inet_epar32.dll" ascii wide nocase
        $inet_path   = "C:\\WINDOWS\\System32\\inet_epar32.dll" ascii wide nocase
        $cisvc_cmd   = "net start cisvc" ascii wide nocase
        $cisvc_exe   = "cisvc.exe" ascii wide nocase
        $cisvc_path  = "C:\\WINDOWS\\System32\\cisvc.exe" ascii wide nocase
        $lab_exe     = "Lab11-03.exe" ascii wide nocase
        $patch_magic = { 78 56 34 12 }
        $copy        = "CopyFileA" ascii wide
        $map1        = "CreateFileMappingA" ascii wide
        $map2        = "MapViewOfFile" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($inet and $cisvc_cmd) or
            ($inet and $cisvc_exe and 1 of ($map1, $map2, $copy)) or
            ($lab_exe and $inet and ($cisvc_exe or $cisvc_cmd)) or
            ($inet and $patch_magic and 1 of ($map1, $map2)) or
            ($inet_path and $cisvc_path)
        )
}

rule Malware_Lab11_03_DLL_Keylogger
{
    meta:
        author = "Member2"
        description = "Detects Lab11-03.dll / inet_epar32.dll keylogger storing data to kernel64x.dll"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab11-03.dll, inet_epar32.dll"

    strings:
        $kernel64    = "kernel64x.dll" ascii wide nocase
        $kernel_path = "C:\\WINDOWS\\System32\\kernel64x.dll" ascii wide nocase
        $key1        = "GetAsyncKeyState" ascii wide
        $key2        = "GetForegroundWindow" ascii wide
        $thread      = "CreateThread" ascii wide
        $mutex       = "CreateMutexA" ascii wide
        $setfp       = "SetFilePointer" ascii wide
        $createfile  = "CreateFileA" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($kernel64 and 1 of ($key1, $key2, $thread, $mutex)) or
            ($key1 and $key2) or
            ($kernel_path and 1 of ($mutex, $createfile, $setfp))
        )
}

rule Malware_Lab11_03_Infected_cisvc_Optional
{
    meta:
        author = "Member2"
        description = "Supplementary detection for cisvc.exe patched to load inet_epar32.dll"
        date = "2026-12-20"
        severity = "medium"
        sample = "infected cisvc.exe"

    strings:
        $inet = "inet_epar32.dll" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and $inet
}

/* ===================== R77 / 实验七（可选） ===================== */

rule R77_Stager_Component
{
    meta:
        author = "Member2"
        description = "Detects R77 rootkit stager/service registry and job components (optional course tool rule)"
        date = "2026-12-20"
        severity = "medium"
        sample = "R77"

    strings:
        $stager  = "$77stager" ascii wide
        $dll32   = "$77dll32" ascii wide
        $dll64   = "$77dll64" ascii wide
        $svc32   = "$77svc32.job" ascii wide
        $svc64   = "$77svc64.job" ascii wide
        $r77x64  = "r77x64.dll" ascii wide nocase
        $r77x86  = "r77x86.dll" ascii wide nocase
        $winlog  = "winlogon.exe" ascii wide
        $dllhost = "dllhost.exe" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            (1 of ($stager, $dll32, $dll64) and 1 of ($r77x64, $r77x86, $svc32, $svc64)) or
            (1 of ($r77x64, $r77x86) and 1 of ($winlog, $dllhost)) or
            ($svc32 and $svc64 and $stager)
        )
}

/* ===================== Lab12 / 隐藏的恶意代码启动 ===================== */

rule Malware_Lab12_01_EXE_Injector
{
    meta:
        author = "Member2"
        description = "Detects Lab12-01.exe DLL injection into explorer.exe"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab12-01.exe"

    strings:
        $dll      = "Lab12-01.dll" ascii wide nocase
        $explorer = "explorer.exe" ascii wide nocase
        $psapi    = "psapi.dll" ascii wide nocase
        $enum1    = "EnumProcesses" ascii wide
        $enum2    = "EnumProcessModules" ascii wide
        //$base     = "GetModuleBaseNameA" ascii wide
        $valloc   = "VirtualAllocEx" ascii wide
        $write    = "WriteProcessMemory" ascii wide
        $remote   = "CreateRemoteThread" ascii wide
        $loadlib  = "LoadLibraryA" ascii wide
        $openproc = "OpenProcess" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        $dll and
        (
            ($explorer and $psapi and ($enum1 or $enum2)) or
            ($valloc and $write and $remote and $loadlib) or
            ($openproc and $valloc and $write)
        )
}

rule Malware_Lab12_01_DLL_Popup
{
    meta:
        author = "Member2"
        description = "Detects Lab12-01.dll periodic MessageBox popup"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab12-01.dll"

    strings:
        $msg1 = "Press OK to reboot" ascii wide
        $msg2 = "Practical Malware Analysis" ascii wide
        $mbox = "MessageBoxA" ascii wide
        $thr  = "CreateThread" ascii wide
        //$sleep = "Sleep" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        $msg1 and
        (
            $msg2 or
            ($mbox and $thr)
        )
}

rule Malware_Lab12_02_ProcessHollowing
{
    meta:
        author = "Member2"
        description = "Detects Lab12-02 process hollowing into svchost.exe with LOCALIZATION resource XOR payload"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab12-02"

    strings:
        $svchost = "\\svchost.exe" ascii wide nocase
        $res     = "LOCALIZATION" ascii wide
        $unmap   = "NtUnmapViewOfSection" ascii wide
        $ctx1    = "GetThreadContext" ascii wide
        $ctx2    = "SetThreadContext" ascii wide
        $read    = "ReadProcessMemory" ascii wide
        $write   = "WriteProcessMemory" ascii wide
        $valloc  = "VirtualAllocEx" ascii wide
        $resume  = "ResumeThread" ascii wide
        $create  = "CreateProcessA" ascii wide
        //$susp    = "CREATE_SUSPENDED" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        $svchost and $res and
        (
            ($unmap and $ctx1 and $valloc) or
            ($unmap and $read and $write and ($ctx2 or $resume)) or
            ($create and $ctx1 and $unmap)
        )
}

rule Malware_Lab12_03_Keylogger_Hook
{
    meta:
        author = "Member2"
        description = "Detects Lab12-03 message-hook keylogger writing practicalmalwareanalysis.log"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab12-03"

    strings:
        $log     = "practicalmalwareanalysis.log" ascii wide nocase
        $hook    = "SetWindowsHookExA" ascii wide
        //$unhook  = "UnhookWindowsHookEx" ascii wide
        $console = "ConsoleWindowClass" ascii wide
        $findwin = "FindWindowA" ascii wide
        $show    = "ShowWindow" ascii wide
        $msgloop = "GetMessageA" ascii wide
        $alloc   = "AllocConsole" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        $log and
        (
            ($hook and $msgloop) or
            ($console and $findwin and $show) or
            ($alloc and $hook)
        )
}

rule Malware_Lab12_04_Winlogon_SFC_Dropper
{
    meta:
        author = "Member2"
        description = "Detects Lab12-04 winlogon injection, sfc_os.dll abuse and BIN101/wupdmgr.exe dropper"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab12-04"

    strings:
        $winlogon = "winlogon.exe" ascii wide nocase
        $sfc      = "sfc_os.dll" ascii wide nocase
        $res_bin  = "BIN101" ascii wide
        $wupd     = "wupdmgr.exe" ascii wide nocase
        $updater  = "updater.exe" ascii wide nocase
        $domain   = "practicalmalwareanalysis.com" ascii wide nocase
        $psapi    = "psapi.dll" ascii wide nocase
        $enum1    = "EnumProcesses" ascii wide
        $enum2    = "EnumProcessModules" ascii wide
        //$base     = "GetModuleBaseNameA" ascii wide
        $valloc   = "VirtualAllocEx" ascii wide
        $write    = "WriteProcessMemory" ascii wide
        $remote   = "CreateRemoteThread" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($winlogon and $sfc and 1 of ($res_bin, $wupd, $updater, $domain)) or
            ($winlogon and $psapi and ($enum1 or $enum2) and ($valloc or $write or $remote)) or
            ($res_bin and $wupd and 1 of ($sfc, $updater, $domain))
        )
}

rule Malware_Lab12_04_Dropped_Wupdmgr
{
    meta:
        author = "Member2"
        description = "Detects Lab12-04 dropped BIN101 payload masquerading as wupdmgr.exe"
        date = "2026-12-20"
        severity = "high"
        sample = "wupdmgr.exe / BIN101"

    strings:
        $url1 = "http://www.practicalmalwareanalysis.com/updater.exe" ascii wide nocase
        $url2 = "practicalmalwareanalysis.com" ascii wide nocase
        $upd  = "updater.exe" ascii wide nocase
        $wupd = "wupdmgr.exe" ascii wide nocase
        $dl1  = "URLDownloadToFileA" ascii wide
        $dl2  = "WinExec" ascii wide
        $dl3  = "ShellExecuteA" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        (
            ($url1 and ($dl1 or $dl2 or $dl3)) or
            ($url2 and $upd and 1 of ($dl1, $dl2, $dl3)) or
            ($wupd and $upd and $url2)
        )
}

/* ===================== Lab13 / 加密与编码 ===================== */

rule Malware_Lab13_01_XOR_Base64_Beacon
{
    meta:
        author = "Member2"
        description = "Detects Lab13-01 RCDATA XOR resource, Base64 hostname URL and InternetReadFile beacon"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab13-01"

    strings:
        $fmt_url  = "http://%s/%s/" ascii wide
        $hostapi  = "gethostname" ascii wide
        $res1     = "FindResourceA" ascii wide
        $res2     = "LoadResource" ascii wide
        $res3     = "LockResource" ascii wide
        //$res4     = "SizeofResource" ascii wide
        $net1     = "InternetOpenA" ascii wide
        $net2     = "InternetOpenUrlA" ascii wide
        $net3     = "InternetReadFile" ascii wide
        //$net4     = "InternetCloseHandle" ascii wide
        $ws2      = "WS2_32.dll" ascii wide nocase
        $wininet  = "WININET.dll" ascii wide nocase
        //$xor_key  = { 3B ?? 3B }

    condition:
        uint16(0) == 0x5A4D and
        $fmt_url and
        (
            ($hostapi and $net2 and $net3) or
            ($res1 and $res2 and $res3 and $net2) or
            ($net1 and $net2 and $net3 and 1 of ($wininet, $ws2))
        )
}

rule Malware_Lab13_02_ScreenCapture_Encrypt
{
    meta:
        author = "Member2"
        description = "Detects Lab13-02 periodic temp screenshot capture and custom XOR/bit-op encryption"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab13-02"

    strings:
        $tmp1    = "temp%08X" ascii wide
        $tmp2    = "temp%08x" ascii wide
        $tmp3    = "temp%x" ascii wide
        $tmp4    = "temp%X" ascii wide
        $temp    = "temp" ascii wide
        $tick    = "GetTickCount" ascii wide
        $gobj    = "GetObjectA" ascii wide
        $gall    = "GlobalAlloc" ascii wide
        $glock   = "GlobalLock" ascii wide
        $sleep   = "Sleep" ascii wide
        $cfile   = "CreateFileA" ascii wide
        $wfile   = "WriteFile" ascii wide

    condition:
        uint16(0) == 0x5A4D and
        $tick and $gobj and $gall and $glock and $sleep and
        (
            1 of ($tmp1, $tmp2, $tmp3, $tmp4) or
            ($temp and ($cfile or $wfile))
        )
}

rule Malware_Lab13_03_CustomBase64_AES_ReverseShell
{
    meta:
        author = "Member2"
        description = "Detects Lab13-03 custom Base64 table, AES key and practicalmalwareanalysis.com reverse shell"
        date = "2026-12-20"
        severity = "high"
        sample = "Lab13-03"

    strings:
        $b64_table = "CDEFGHIJKLMNOPQRSTUVWXYZABcdefghijklmnopqrstuvwxyzab0123456789+/" ascii wide
        $aes_key   = "ijklmnopqrstuvwx" ascii wide
        $domain    = "www.practicalmalwareanalysis.com" ascii wide nocase
        $ws1       = "WSAStartup" ascii wide
        $ws2       = "WSASocketA" ascii wide
        $dns       = "gethostbyname" ascii wide
        $conn      = "connect" ascii wide
        $ws2dll    = "WS2_32.dll" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        (
            ($b64_table and $aes_key) or
            (($b64_table or $aes_key) and $domain) or
            ($domain and $dns and $conn and 1 of ($ws1, $ws2, $ws2dll)) or
            ($b64_table and $aes_key and 1 of ($ws1, $ws2, $dns))
        )
}