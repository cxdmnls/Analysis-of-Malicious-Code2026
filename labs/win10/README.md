# Windows 10 动态行为检测实验

[28 条规则逐条分析](rules.md) · [正式轮证据索引](evidence.csv) · [全部 532 项结果](matrix.csv) · [检测器](dynamic/Invoke-Win10LabDynamicDetection.ps1)

## 实验设计与结果

对 win10-lab-deliverable-20261220.zip 中的 11 组正式记录和 8 组辅助记录做离线回放，没有重新运行样本。逐组核对 raw/SHA256SUMS.txt，76 份 EVTX 哈希一致。每组执行全部 28 条规则，不以目录名预筛。对照包内正式轮输出，308 项状态及匹配次数一致；全部 19 组回放无规则错误。

正式轮 10/11 组至少命中一条，共触发 15 种规则、21 个“实验—规则”组合。该比例描述这批日志的覆盖情况，不是检出率；没有独立良性样本集可估计误报率。MatchCount 统计证据条数，多个事件可能来自一次操作。not_observed 表示条件未满足，需区分采集缺失、行为未发生与规则覆盖不足。

## 正式实验

编号为各组内的 EventRecordID，默认 Sysmon；W 为 System，A 为 Application。不同日志的编号不可直接比较先后。

|实验|命中规则数|证据及判读|
|---|---:|---|
|01-01|3|19778 参数启动，20086 写入 kerne132.dll，20405 已知哈希宿主运行。未见目标 TCP 通信。|
|01-02|2|W601 安装 Malservice，22089 服务管理器启动对应映像。未见目标 HTTP 请求。|
|01-03|3|20659 IE 嵌入启动，26003 DNS 状态 0，受控 HTTP 日志记录 GET /ad.html。三类记录互证，未验证响应内容。|
|01-04|2|19530 指向 winlogon 的远程线程，19549 创建 wupdmgr.exe。未见 updater 请求。|
|03-01|1|A371–373 报告访问冲突，三条记录不能当成三次独立崩溃。未见 VideoDriver 持久化。|
|03-02|0|手工复核 21784：32 位 PowerShell 加载 Lab03-02.dll，并非两条规则指定的 rundll32 或 svchost；A373 为 PowerShell/CLR 异常，不能单凭同轮出现认定因果。未形成 IPRIP、服务宿主加载、HTTP 请求证据链。|
|03-03|1|18715 异常父子进程关系；未见目标日志文件，不据此判定已记录按键。|
|03-04|1|20170 创建执行自删命令的子进程。确认删除结果还需文件删除事件或前后清单。|
|07-01|3|W604 安装服务，20181 服务启动；20048、20301、20349 查询失败（10054、10054、1460）。未见 HTTP 洪泛。|
|07-02|2|19701 IE 嵌入启动，24959 DNS 状态 10054。与 01-03 相比缺少成功解析和广告页请求。|
|07-03|3|18797 参数启动，19128 代理 DLL 落地，19311 已知宿主运行。与 01-01 共享后两种特征，依据启动事件区分。|

## 辅助对照

|组别|相对正式轮的变化|
|---|---|
|01-01 wrong-cwd|只剩启动规则（18215）；参数命中不是部署成功的充分条件。|
|03-02 Install-rundll32、installA|分别命中 rundll32 加载（19714、19699），均未命中服务安装或服务宿主加载。|
|03-02 loader32-cdecl、loader64|均为零命中，现有两条加载规则并不覆盖任意宿主。|
|03-04 cc-inconclusive|未见正式轮的自删命令，保留为结果不确定的对照。|
|07-01 mutex-contention|仍命中三种规则，DNS 记录从三条变为两条，不能据此判定互斥体行为。|
|07-02 short-wait|同样命中 IE 和 DNS，未增加 HTTP 证据。|

## 复现

在 Windows PowerShell 7 中从仓库根目录运行。第一条只用仓库内的合成请求。第二条需要原包解压后的 experiments 目录，保留 raw 和 guest-artifacts。原始日志、完整事件字段及本机路径留在本地。

~~~powershell
./labs/win10/Test-Http.ps1
./labs/win10/Replay.ps1 -ExperimentsRoot 'D:\win10-lab-deliverable\experiments'
~~~

Replay 检查四个通道文件，在 local-results 下生成逐组 JSON、CSV 和 actual.csv，按实验、规则、状态、次数与冻结矩阵比较。矩阵由原检测器回放生成，用作回归基准，不是独立真值。单组复核时在 JSON 的 Results → Evidence 找对应记录，再按通道和 RecordID 查看原事件。

检测器沿用交付包的 PowerShell 规则，独立于 Web 端 Sigma。修订后按单个 HTTP 请求头匹配，避免把请求 A 的路径与请求 B 的 Host 拼成一次命中；无事件时按 PowerShell 错误标识判断，减少语言环境依赖。四组正例分别覆盖 updater、CONNECT、serve 和两次特征 UA 请求；跨请求反例应为零命中。夹具只验证规则逻辑，不计入正式结果。HTTP 输入是已还原的明文请求，不直接解析二进制抓包。
