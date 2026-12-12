"""Chỉ số đánh giá từ kết quả đã ghi nhận."""

from __future__ import annotations


def metrics(rows: list[dict], key: str) -> dict:
    measured = [r for r in rows if type(r.get(key)) is bool and
                ("status" not in r or type(r["status"]) is int)]
    tp = sum(r["label"] == "attack" and r[key] for r in measured)
    fp = sum(r["label"] == "benign" and r[key] for r in measured)
    fn = sum(r["label"] == "attack" and not r[key] for r in measured)
    tn = sum(r["label"] == "benign" and not r[key] for r in measured)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    denominator = 2 * tp + fp + fn
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": precision, "recall": recall,
            "f1": 2 * tp / denominator if denominator else None, "excluded": len(rows) - len(measured)}


def fmt(value: float | None) -> str:
    return "-" if value is None else f"{value:.3f}"
