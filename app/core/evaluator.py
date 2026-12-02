from collections import Counter
import csv
import io

from app.schemas import Metrics


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def evaluate(samples):
    counts = Counter()
    exclusions = Counter()
    for sample in samples:
        if sample["label"] is None:
            exclusions["unlabeled"] += 1
        elif sample["detected"] is None or sample["partial"]:
            exclusions["incomplete"] += 1
        elif sample["label"] == "malicious":
            counts["tp" if sample["detected"] else "fn"] += 1
        else:
            counts["fp" if sample["detected"] else "tn"] += 1
    tp, fp, tn, fn = (counts[k] for k in ("tp", "fp", "tn", "fn"))
    scored = tp + fp + tn + fn
    recall = ratio(tp, tp + fn)
    return Metrics(tp=tp, fp=fp, tn=tn, fn=fn, accuracy=ratio(tp + tn, scored),
                   recall=recall, tpr=recall, fpr=ratio(fp, fp + tn),
                   precision=ratio(tp, tp + fp), f1=ratio(2 * tp, 2 * tp + fp + fn),
                   total=len(samples), scored=scored, exclusions=dict(exclusions)).model_dump()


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
