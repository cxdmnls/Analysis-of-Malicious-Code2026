from collections import Counter
import csv
import io

from app.schemas import Metrics


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def evaluate(samples, rule_report=None):
    counts = Counter()
    exclusions = Counter()
    types = {}
    groups = {"custom": set(), "public": set()}
    rule_counts = Counter()
    errors = []
    misses = []
    for sample in samples:
        static = sample.get("static") or {}
        file_type = (static.get("file_type") or {}).get("name", "无静态文件")
        bucket = types.setdefault(file_type, {"total": 0, "detected": 0, "detection_rate": None})
        if static:
            bucket["total"] += 1
            bucket["detected"] += int(bool(sample.get("detected")))
        static_hits = static.get("hits", [])
        behavior_hits = (sample.get("behavior") or {}).get("hits", [])
        hit_ids = {"custom": set(), "public": set()}
        for hit in static_hits + behavior_hits:
            group = hit.get("group")
            if group in hit_ids:
                hit_ids[group].add(sample["sample_id"])
                rule_counts[group] += 1
        for group in hit_ids:
            groups[group].update(hit_ids[group])
        if sample.get("errors"):
            errors.append({"sample_id": sample["sample_id"], "errors": sample["errors"]})
        if sample["label"] is None:
            exclusions["unlabeled"] += 1
        elif sample["detected"] is None or sample["partial"]:
            exclusions["incomplete"] += 1
        elif sample["label"] == "malicious":
            counts["tp" if sample["detected"] else "fn"] += 1
            if not sample["detected"]:
                misses.append({"sample_id": sample["sample_id"], "file_type": file_type,
                               "reason": "没有规则命中或评分未达到可疑阈值"})
        else:
            counts["fp" if sample["detected"] else "tn"] += 1
    tp, fp, tn, fn = (counts[k] for k in ("tp", "fp", "tn", "fn"))
    scored = tp + fp + tn + fn
    recall = ratio(tp, tp + fn)
    for bucket in types.values():
        bucket["detection_rate"] = ratio(bucket["detected"], bucket["total"])
    overlap = len(groups["custom"] & groups["public"])
    return Metrics(tp=tp, fp=fp, tn=tn, fn=fn, accuracy=ratio(tp + tn, scored),
                   recall=recall, tpr=recall, fpr=ratio(fp, fp + tn),
                   precision=ratio(tp, tp + fp), f1=ratio(2 * tp, 2 * tp + fp + fn),
                   fnr=ratio(fn, tp + fn), total=len(samples), scored=scored, exclusions=dict(exclusions),
                   by_file_type=types,
                   rule_groups={"custom_hits": rule_counts["custom"], "public_hits": rule_counts["public"],
                                "custom_samples": len(groups["custom"]), "public_samples": len(groups["public"]),
                                "both_samples": overlap, "custom_only_samples": len(groups["custom"] - groups["public"]),
                                "public_only_samples": len(groups["public"] - groups["custom"])},
                   misses=misses, errors=errors,
                   rule_compile_errors=[{"group": group, "kind": kind, "path": path, "error": error}
                                        for name, summary in (rule_report or {}).items()
                                        for group, kind in [name.split(".", 1)]
                                        for path, error in summary.get("errors", {}).items()]).model_dump()


def export_csv(report):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["metric", "value"])
    for name, value in report.items():
        if isinstance(value, dict):
            writer.writerows((f"{name}.{key}", count) for key, count in value.items())
        else:
            writer.writerow((name, value))
    return output.getvalue()
