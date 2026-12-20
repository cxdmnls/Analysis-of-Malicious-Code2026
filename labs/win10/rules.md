# 规则判读表

S = Sysmon，W = System，A = Application。数字为事件 ID。HTTP 除特别注明外允许 www 前缀。末列统计正式轮命中组数，不含夹具和辅助轮。点击规则跳到实现。

|规则|条件与证据边界|组数|
|---|---|---:|
|[PMA-DYN-LAB01-01-TRIGGER](dynamic/Invoke-Win10LabDynamicDetection.ps1#L220)|S1 样本名与警告参数同时出现；不保证后续部署|1|
|[PMA-DYN-PROXY-KERNE132](dynamic/Invoke-Win10LabDynamicDetection.ps1#L239)|S11 目标文件名 kerne132.dll；核实写入进程以排除同名文件|2|
|[PMA-DYN-INFECTED-HOST-EXEC](dynamic/Invoke-Win10LabDynamicDetection.ps1#L256)|S1 Hashes 含指定宿主 SHA256；仅覆盖已知版本|2|
|[PMA-DYN-LAB01-02-SERVICE](dynamic/Invoke-Win10LabDynamicDetection.ps1#L274)|W7045 Malservice 且路径以 Lab01-02.exe 结尾；安装不等于运行|1|
|[PMA-DYN-SERVICE-IMAGE-FROM-SCM](dynamic/Invoke-Win10LabDynamicDetection.ps1#L292)|S1 services.exe 派生 Lab01-02.exe 或 Lab07_01.exe；结合 7045 区分样本|2|
|[PMA-DYN-COM-IE-EMBED](dynamic/Invoke-Win10LabDynamicDetection.ps1#L311)|S1 iexplore.exe 带 -Embedding；正常自动化也可触发|2|
|[PMA-DYN-DOMAIN-MALWAREANALYSISBOOK](dynamic/Invoke-Win10LabDynamicDetection.ps1#L329)|S22 查询 www.malwareanalysisbook.com；另查状态码|3|
|[PMA-NET-LAB01-02-WININET-ROOT](dynamic/Invoke-Win10LabDynamicDetection.ps1#L346)|HTTP GET / + malwareanalysisbook.com + Internet Explorer 8.0；与第 13 条有交集|0|
|[PMA-NET-LAB01-04-UPDATER-GET](dynamic/Invoke-Win10LabDynamicDetection.ps1#L366)|HTTP GET /updater.exe + practicalmalwareanalysis.com；请求不代表下载成功|0|
|[PMA-NET-LAB03-01-HTTP-CONNECT](dynamic/Invoke-Win10LabDynamicDetection.ps1#L384)|HTTP CONNECT practicalmalwareanalysis.com 可带端口，HTTP/1.0；不证明隧道建立|0|
|[PMA-NET-LAB03-02-SERVE](dynamic/Invoke-Win10LabDynamicDetection.ps1#L401)|HTTP GET /serve.html 或 /server.html + 裸域 practicalmalwareanalysis.com + 特征 UA；别名仅兼容报告|0|
|[PMA-NET-COM-AD-HTML](dynamic/Invoke-Win10LabDynamicDetection.ps1#L420)|HTTP GET /ad.html + malwareanalysisbook.com；不据此认定页面已显示|1|
|[PMA-NET-LAB07-01-FLOOD-UA](dynamic/Invoke-Win10LabDynamicDetection.ps1#L438)|HTTP GET / + malwareanalysisbook.com + InternetExplorer8.0（容许空格）；没有速率阈值，不能判定洪泛|0|
|[PMA-DYN-LAB01-04-WINLOGON-INJECT](dynamic/Invoke-Win10LabDynamicDetection.ps1#L457)|S8 Lab01-04.exe 向 winlogon.exe 创建远程线程；不证明载荷执行成功|1|
|[PMA-DYN-LAB01-04-WUPDMGR-DROP](dynamic/Invoke-Win10LabDynamicDetection.ps1#L475)|S11 Lab01-04.exe 创建 wupdmgr.exe；不代表文件已启动|1|
|[PMA-DYN-LAB03-01-CRASH](dynamic/Invoke-Win10LabDynamicDetection.ps1#L493)|A1000/1001 消息含 Lab03-01.exe 和 c0000005；同次崩溃可重复上报|1|
|[PMA-DYN-PERSIST-VIDEODRIVER](dynamic/Invoke-Win10LabDynamicDetection.ps1#L510)|S12/13 Run 下 VideoDriver 或 S11 创建 vmx32to64.exe；任一即报，文件单独出现不证明自启|0|
|[PMA-DYN-DOMAIN-PRACTICAL](dynamic/Invoke-Win10LabDynamicDetection.ps1#L533)|S22 查询 practicalmalwareanalysis.com；不推断 URI|0|
|[PMA-DYN-IPRIP-SERVICE](dynamic/Invoke-Win10LabDynamicDetection.ps1#L550)|W7045 服务名 IPRIP 或 S12/13/14 涉及其服务键；注册表操作不一定是创建|0|
|[PMA-DYN-LAB03-02-RUNDLL-LOAD](dynamic/Invoke-Win10LabDynamicDetection.ps1#L573)|S7 rundll32.exe 加载 Lab03-02.dll；不证明导出函数成功|0|
|[PMA-DYN-SVCHOST-LOAD-LAB03-02](dynamic/Invoke-Win10LabDynamicDetection.ps1#L591)|S7 svchost.exe 加载 Lab03-02.dll；和普通加载器区分|0|
|[PMA-DYN-PSEUDO-SVCHOST](dynamic/Invoke-Win10LabDynamicDetection.ps1#L609)|S1 Lab03-03.exe 派生 SysWOW64 下的 svchost.exe；只识别异常父子关系|1|
|[PMA-DYN-KEYLOG-FILE](dynamic/Invoke-Win10LabDynamicDetection.ps1#L627)|S11 创建 practicalmalwareanalysis.log；需内容证据才能认定记录按键|0|
|[PMA-DYN-LAB03-04-SELFDELETE](dynamic/Invoke-Win10LabDynamicDetection.ps1#L644)|S1 Lab03-04.exe 派生 cmd.exe 且命令含指向本体的删除操作；不证明删除完成|1|
|[PMA-DYN-LAB07-01-MALSERVICE](dynamic/Invoke-Win10LabDynamicDetection.ps1#L665)|W7045 Malservice 且路径以 Lab07_01.exe 结尾；用路径区分 Lab01|1|
|[PMA-DYN-LAB07-03-TRIGGER](dynamic/Invoke-Win10LabDynamicDetection.ps1#L683)|S1 Lab07-03.exe 与警告参数同时出现；结合落地与宿主哈希复核|1|
|[PMA-DYN-PROXY-BACKDOOR-NET](dynamic/Invoke-Win10LabDynamicDetection.ps1#L702)|S3 目的 127.26.152.13:80 或受控 TCP 文本含 hello 前缀；通用问候串特异性低|0|
|[PMA-DYN-LAB03-02-IPRIP-CREATE-SERVICE-STRING](dynamic/Invoke-Win10LabDynamicDetection.ps1#L725)|文本 CreateService(IPRIP) 或格式串或卸载提示；低置信度诊断线索，需服务事件佐证|0|
