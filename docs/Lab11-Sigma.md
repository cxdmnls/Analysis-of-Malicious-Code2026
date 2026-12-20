# Lab11 Sigma 提交材料

本目录收录 Lab11-1 至 Lab11-3 的三条自编 Sigma 规则、合成测试、真实 Procmon 转换结果、命中证据和网页验收报告。

## 规则和真实事件

| 实验 | 规则文件 | 真实 CSV | 关键字段 | 证据状态 |
| --- | --- | --- | --- | --- |
| Lab11-1 | `rules/custom/sigma/lab11_01_winlogon_ginadll.yml` | `lab11-01.CSV` | `RegSetValue`、`SUCCESS`、`Winlogon\\GinaDLL` | hit |
| Lab11-2 | `rules/custom/sigma/lab11_02_appinit_dlls.yml` | `lab11-02.CSV` | `RegSetValue`、`SUCCESS`、`AppInit_DLLs`、`spoolvxx32.dll` | hit |
| Lab11-3 | `rules/custom/sigma/lab11_03_indexing_service_request.yml` | `lab11-03.CSV` | `Process Create`、`Lab11-03.exe`、`cmd.exe`、`/c net start cisvc` | hit |

真实 JSONL 事件均标记为 `source: procmon_csv`，并保留 `SourceFile` 和 `SourceLine`。三份真实 CSV 的事件均位于第 2 行。原始 PML 和 CSV 保留在本地，哈希记录在 `evidence/lab11_sigma/raw-manifest.json`。

## 本地测试

在仓库根目录运行：

```powershell
python -m unittest discover -s tests -p "test_lab11_sigma.py" -v
```

测试覆盖三份合成正例、三份合成反例和三个规则的编译。正例各命中对应规则一条，反例均无命中。

## 真实证据和网页验收

- `evidence/lab11_sigma/jsonl/` 保存由真实 Procmon CSV 转换得到的三份 JSONL。
- `evidence/lab11_sigma/evidence/` 保存本地 Sigma 命中报告。
- `evidence/lab11_sigma/web/` 保存网页端下载的三份 JSON 报告。

三份网页报告状态均为 `completed`，各命中一条对应 Lab11 规则，命中详情包含 `procmon_csv`、源 CSV 文件名和源行号。
