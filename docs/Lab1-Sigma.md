# Lab1 Sigma 提交材料

本目录收录 Lab01-01 至 Lab01-04 的四条自编 Sigma 规则、合成测试事件和网页验收证据。

## 规则

| 实验 | 规则文件 | 正例命中 | 反例 |
| --- | --- | --- | --- |
| Lab01-01 | `rules/custom/sigma/lab01_01_process_creation.yml` | `Lab01-01.exe` 成功创建 | 其他进程镜像 |
| Lab01-02 | `rules/custom/sigma/lab01_02_process_creation.yml` | `Lab01-02.exe` 成功创建 | 失败结果 |
| Lab01-03 | `rules/custom/sigma/lab01_03_rng_seed.yml` | `Lab01-03.exe` 成功写入 `Cryptography\\RNG\\Seed` | 失败结果 |
| Lab01-04 | `rules/custom/sigma/lab01_04_wupdmgr.yml` | `Lab01-04.exe` 成功创建 `wupdmgr.exe` | 其他进程镜像 |

这八份事件为合成测试数据，全部标记为 `source: synthetic`，省略 `SourceFile` 和 `SourceLine`。验收验证了规则对合成日志的匹配行为。

## 本地测试

在仓库根目录运行：

```powershell
python -m unittest discover -s tests -p "test_lab1_sigma.py" -v
```

测试覆盖四个正例和四个反例。正例各命中对应规则一条，反例均无命中。

## 网页验收证据

`evidence/lab1_sigma/web/` 保存网页上传后下载的 8 份 JSON 报告。4 份正例分别命中对应规则，4 份反例均为 0 命中，任务状态均为 `completed`。网页验收使用成员一的 `frontend/index.html`，选择「文件检测 → 文件上传 → 仅自编规则」。

网页联调副本同时加载了三条 Lab11 规则，因此导出报告的规则加载记录也列出这些规则。四条 Lab1 规则的路径和 SHA-256 可在报告中核对。

## 事件转换工具

`scripts/procmon_to_jsonl.py` 将 Procmon CSV 转成课程 Sigma 引擎使用的 JSONL。`scripts/export_sigma_evidence.py` 从 JSONL 导出命中规则、事件索引和完整事件，便于保留可复核证据。
