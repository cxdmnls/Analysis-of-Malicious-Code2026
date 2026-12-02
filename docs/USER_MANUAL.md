# 用户手册

## 创建任务

- **上传文件或日志**。上传两者时会合并为一个样本。可选择自编、公开或两类规则。
- **JSON 样本清单**。以 `sample_id` 关联文件与日志，各路径相对于 `.env` 指定的样本或日志根目录。至少提供一路输入。带真实标签的样本可纳入评测。
- **扫描本地目录**。选择样本或日志，递归扫描指定相对目录。整个目录可指定同一个真实标签。

```json
{
  "groups": ["custom", "public"],
  "items": [
    {
      "sample_id": "course-01",
      "file": "course/sample-01.bin",
      "log": "course/sample-01.evtx",
      "label": "malicious"
    },
    {
      "sample_id": "benign-01",
      "file": "benign/editor.exe",
      "label": "benign"
    }
  ]
}
```

## 行为日志

支持 EVTX、JSON 对象或数组、`{"events":[...]}` 形式以及每行一个事件的 JSONL。引擎方法也可直接接收事件列表。Windows 日志根据 `Channel` 与 `EventID` 匹配进程创建或注册表值设置。JSON 事件可用 `logsource` 对象明确提供 Sigma 的 `product`、`category` 或 `service`。规则使用的实体字段应由日志生产方保留，如 `Image`、`CommandLine`、`TargetObject`。当前转换器覆盖单事件规则。涉及多事件关联、其他日志源或字段别名的规则需要补充相应映射和测试。

## 查询任务与下载报告

任务历史显示排队、扫描、完成、中断或失败。展开样本可查看命中规则、YARA 字符串偏移及十六进制片段、PE 节区熵与可疑导入、Sigma 原始事件和 ATT&CK 标签。JSON 报告包含任务规则和样本证据，CSV 报告包含指标汇总。结果和评测保存在本地 SQLite。服务重启后保留已提交的任务和历史，运行到一半的任务标为中断。

## 评测口径

已标注且完成所请求检测的样本参与混淆矩阵。扫描失败或所选规则组缺少适用日志的样本计入 `incomplete`，无标签样本计入 `unlabeled`。各指标的分母为零时结果为 `null`。

| 指标 | 计算方式 |
| --- | --- |
| Accuracy | (TP + TN) / (TP + TN + FP + FN) |
| Recall / TPR | TP / (TP + FN) |
| FPR | FP / (FP + TN) |
| Precision | TP / (TP + FP) |
| F1 | 2 × TP / (2 × TP + FP + FN) |

最低要求的评测使用 `["custom"]`。要比较公开规则的增量，在同一份清单上分别运行 `["custom"]`、`["public"]` 或 `["custom","public"]`，同时记录各次任务的规则快照和参与计分的样本数。
