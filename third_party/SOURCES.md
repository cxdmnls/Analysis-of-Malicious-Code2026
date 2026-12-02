# 开源引擎来源

| 项目 | 上游快照 | 许可证 | 本项目改造 |
| --- | --- | --- | --- |
| [Loki](https://github.com/Neo23x0/Loki) | [7688421](https://github.com/Neo23x0/Loki/tree/7688421a7094e95453802d97484f2a0b8694a664) | [GPL v3](Loki/LICENSE) | `app/engines/yara_engine.py` 沿用 `loki.py` 的六项 YARA 外部变量和内存文件匹配流程，增加来源、偏移量、十六进制证据与 PE 特征。`rule_manager.py` 以规则文件为单位编译和缓存。 |
| [Zircolite](https://github.com/wagga40/Zircolite) | [c392a00](https://github.com/wagga40/Zircolite/tree/c392a005c786950f7b1d4b2dffa396820c5df4c1) | [LGPL v3 或更新版本](Zircolite/LICENSE) | 上游入口 `zircolite.py` 调用 `zircolite/cli.py`。本项目参考 `core.py` 的内存 `logs` 表和 `rules.py` 的 Sigma 转换流程，直接调用 pySigma SQLite 后端，保留原始命中事件和 ATT&CK 标签。 |

保留上游版权与许可证文件。源码快照通过浅克隆取得，内层 Git 元数据已从两个源码目录移走。团队版本省略 Loki 的上游测试样本和预编译 Windows 工具，以及 Zircolite 的上游测试目录和已生成的 JSON 规则包。规则仓库另行同步，版本和许可见项目 README。
