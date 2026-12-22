# 静动态融合的恶意代码与行为检测

课程团队项目。YARA 分析文件内容和 PE 特征，Sigma 分析已有行为日志。批量清单以 `sample_id` 配对文件与日志。同一样本只要有一路规则命中，就保留攻击迹象及该路证据。样本标签由清单或上传者填写，用于后续评测。

## 本地启动

Windows PowerShell，使用 Python 3.12 和 Git。

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
.venv\Scripts\python.exe scripts/sync_public_rules.py
.venv\Scripts\python.exe -m app.main
```

默认访问 `http://127.0.0.1:8000`，接口文档位于 `/docs`。本地课堂版采用单服务进程和一个后台扫描线程。样本目录、日志目录、数据目录、端口和单个输入大小均可在 `.env` 配置。样本与日志只进入检测流程，系统读取文件并解析现有日志。

## 公开规则

| 来源 | 固定版本 | 加载范围 | 许可证 |
| --- | --- | --- | --- |
| [Yara-Rules/rules](https://github.com/Yara-Rules/rules) | `0f93570194a80d2f2032869055808b0ddcdfb360` | `malware/` | [GPL v2](https://github.com/Yara-Rules/rules/blob/0f93570194a80d2f2032869055808b0ddcdfb360/LICENSE)，规则文件自身的版权声明同时适用 |
| [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | `635f1c3ae68b35600caa2868b03edf44345e2ffb` | Windows 进程创建、注册表值设置 | [Detection Rule License 1.1](https://github.com/SigmaHQ/sigma/blob/635f1c3ae68b35600caa2868b03edf44345e2ffb/LICENSE) |

课件里的 Awesome YARA 是找规则来源的索引，VirusTotal Hunting 是在线狩猎服务。本项目选用上述两套可下载的本地规则。公开检出目录和编译缓存由 Git 忽略。每个任务保存已加载规则的路径、SHA-256 和编译错误，便于复现。自编与公开规则可单独选用，也可组合运行。当前快照的公开 YARA 有 405 个文件可编译，`MALW_AZORULT.yar` 因 `pe` 模块字段兼容性问题被跳过，任务详情可查询原始错误。公开 Sigma 选定目录有 1,399 个 YAML 文件可转换。

## 成员分工

| 成员 | 从哪里开始 | 联调时验证什么 |
| --- | --- | --- |
| 一 · 前端 | 在 [frontend/index.html](frontend/index.html) 修改界面和交互。 | 启动后访问 `/`，验证上传、任务进度、证据展示和报告下载。请求与响应在 `/docs` 和 [app/schemas.py](app/schemas.py) 查看。 |
| 二 · YARA | 在 [rules/custom/yara/](rules/custom/yara/) 添加自编规则，在 [yara_engine.py](app/engines/yara_engine.py) 调整静态扫描和证据提取。 | 仅选自编规则上传样本，核对结果中的 `static.hits`、字符串偏移和 PE 特征。 |
| 三 · Sigma | 在 [rules/custom/sigma/](rules/custom/sigma/) 添加自编规则，在 [sigma_engine.py](app/engines/sigma_engine.py) 调整日志解析和字段映射。 | 仅选自编规则上传日志，核对 `behavior.hits`、原始事件和 ATT&CK 标签。行为日志格式参见 [用户手册](docs/USER_MANUAL.md#行为日志)。 |
| 四 · 后端与评测 | 在 [app/main.py](app/main.py)、[app/core/](app/core/)、[app/database.py](app/database.py) 和 [scripts/](scripts/) 维护 API、规则管理、任务队列、持久化与评测。 | 用带标签的样本清单提交批量任务，核对指标和 JSON、CSV 导出。 |

从 `main` 分出各自的功能分支，例如 `feat/frontend`、`feat/yara`、`feat/sigma` 或 `feat/backend`，通过 PR 合并。修改 `schemas.py` 或引擎接口时同步给调用方，并运行冒烟测试。上游源码及改造点见 [third_party/SOURCES.md](third_party/SOURCES.md)。样本、日志、数据库、公开规则与缓存留在本地配置目录。

## 验证与交付

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p smoke_test.py -v
.venv\Scripts\python.exe scripts/evaluate.py data/manifest.json
```

报告导出到 `data/reports/`。样本清单、输入格式和指标口径见 [用户手册](docs/USER_MANUAL.md)。课程覆盖率和误报率应使用课程样本、额外真实样本、公开库批次及良性样本分批实测。提交材料包括含分工、软件设计、关键技术及实测结果的技术报告，用户手册、完整代码及所有自编规则。


## Bundled public rules

This repository includes fixed snapshots of the public YARA and Sigma rule sources under `rules/public/`. See `rules/public/VERSIONS.json` for revisions and licenses. A fresh clone can scan immediately without downloading another rules repository.


## Detection coverage update

Current scans identify file types from content signatures and structure, including extensionless PE, PDF, ZIP/OOXML, OLE, ELF, Mach-O, HTML/XML, PowerShell, batch, VBScript, JavaScript, and text inputs. YARA rules are loaded from `rules/custom/yara/` and the bundled `malware/`, `maldocs/`, and `webshells/` snapshots. Sigma rules include Windows process creation/access/tampering, file access, registry, network, and DNS categories.

The result includes a score from 0 to 100 with the contributing signals. A score below 25 is clean, 25 through 69 is suspicious, and 70 or higher is malicious. A YARA match alone currently produces a suspicious result. A paired log contributes behavior evidence only when an actual log file is supplied. Without a log, the result states `static_only`.

The pinned public snapshots currently compile as 435 YARA source files and convert as 1,718 Sigma files in the project environment. The `MALW_AZORULT.yar` compatibility adaptation is applied in memory during loading, so the upstream file stays intact. The 100 sample Malware2025_2 baseline is not included in this repository, so these changes have not been measured against that dataset. Run the smoke test with `python -m unittest discover -s tests -p smoke_test.py` after installing `requirements.txt`.
