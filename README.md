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

| 成员 | 主要目录 | 对接入口 |
| --- | --- | --- |
| 一 | `frontend/` | `/api/tasks/*`、`app/schemas.py` |
| 二 | `app/engines/yara_engine.py`、`rules/custom/yara/` | `YaraStaticEngine.scan(path, filename, max_bytes)` |
| 三 | `app/engines/sigma_engine.py`、`rules/custom/sigma/` | `SigmaBehaviorEngine.scan(path_or_events, max_bytes)` |
| 四 | `app/main.py`、`app/core/`、`app/database.py`、`scripts/` | 任务 API、规则管理、结果持久化、批量与评测 |

从 `main` 分出各自的功能分支，通过 PR 合并。修改 `schemas.py` 或引擎接口时同步给调用方，并运行冒烟测试。上游源码及改造点见 [third_party/SOURCES.md](third_party/SOURCES.md)。样本、日志、数据库、公开规则与缓存留在本地配置目录。

## 验证与交付

```powershell
.venv\Scripts\python.exe -m unittest discover -s tests -p smoke_test.py -v
.venv\Scripts\python.exe scripts/evaluate.py data/manifest.json
```

报告导出到 `data/reports/`。样本清单、输入格式和指标口径见 [用户手册](docs/USER_MANUAL.md)。课程覆盖率和误报率应使用课程样本、额外真实样本、公开库批次及良性样本分批实测。提交材料包括含分工、软件设计、关键技术及实测结果的技术报告，用户手册、完整代码及所有自编规则。
