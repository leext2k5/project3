"""Đánh giá module AI trên bộ request có nhãn (Giai đoạn 4).

Đầu vào là kết quả từng mẫu của scripts/replay_dataset.py (JSONL qua stdin: nhãn, quyết định của
WAF, event_id nếu có luật khớp). Chạy trong container analyzer để dùng CSDL và khóa API:

    python3 scripts/replay_dataset.py --out evidence/replay_pl2.jsonl            # trên máy host
    docker compose exec -T analyzer python -m app.evaluate --repeat 2 \\
        < evidence/replay_pl2.jsonl | tee evidence/eval_ai.txt

Chỉ request có cảnh báo (có luật khớp) mới tới AI: không có cảnh báo thì không có gì để phân tích.
So sánh các cách ra quyết định (lớp dương = tấn công):
    WAF PL1       bị chặn thật ở cấu hình đang chạy (chặn theo PL1)
    WAF PL2       điểm PL2 >= 5 (nếu chuyển sang chặn ở PL2)
    WAF PL2 + AI  điểm PL2 >= 5 và AI KHÔNG kết luận "báo nhầm". AI lỗi hoặc "chưa chắc chắn" thì
                  giữ cảnh báo: AI chỉ được bớt cảnh báo khi nó chắc là báo nhầm (an toàn khi lỗi)
Kết quả từng mẫu ghi vào --out (mặc định /data/eval_ai_<thời gian>.jsonl).
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import config, queries
from .ai import AIService, payload_for_event, rule_based
from .db import connect

DECISIONS = [("waf_pl1", "WAF PL1 (đang chặn thật)"), ("waf_pl2", "WAF PL2 (nếu chặn ở PL2)"),
             ("pl2_ai_raw", "WAF PL2 + AI (chưa chốt chặn)"), ("pl2_ai", "WAF PL2 + AI + chốt chặn")]


def metrics(rows: list[dict], key: str) -> dict:
    tp = sum(r["label"] == "attack" and r[key] for r in rows)
    fp = sum(r["label"] == "benign" and r[key] for r in rows)
    fn = sum(r["label"] == "attack" and not r[key] for r in rows)
    tn = sum(r["label"] == "benign" and not r[key] for r in rows)
    p = tp / (tp + fp) if tp + fp else None
    rc = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * rc / (p + rc) if p and rc else None
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": p, "recall": rc, "f1": f1}


def fmt(x) -> str:
    return "-" if x is None else f"{x:.3f}"


def evaluate_case(svc: AIService, conn, case: dict, run: int) -> dict:
    res = {"run": run, "id": case["id"], "label": case["label"], "attack_type": case.get("attack_type"),
           "description": case.get("description", ""), "waf_pl1": bool(case["blocked"]),
           "waf_pl2": bool(case["block_pl2"]), "alert": bool(case.get("rules")), "event_id": case.get("event_id"),
           "ai_verdict": None, "ai_verdict_raw": None, "flags": [], "ai_type": None, "ai_confidence": None,
           "ai_explanation": None, "ai_error": None, "crs_type": None, "latency_ms": None, "tokens": None}
    if res["alert"]:
        e = queries.get_event(conn, case["event_id"]) if case.get("event_id") else None
        if e is None:
            res["ai_error"] = "không tìm thấy sự kiện trong CSDL"
        else:
            payload = payload_for_event(e)
            res["crs_type"] = rule_based(payload)["attack_type"]
            svc.limiter.acquire(600)
            meta = svc.analyze_payload(payload)
            ai = meta["result"] or {}
            res.update(ai_verdict=ai.get("verdict"), ai_verdict_raw=meta["raw_verdict"], flags=meta["flags"],
                       ai_type=ai.get("attack_type"), ai_confidence=ai.get("confidence"),
                       ai_explanation=ai.get("explanation"), ai_evidence=ai.get("evidence"),
                       ai_error=meta["error"], latency_ms=meta["latency_ms"], tokens=meta["tokens"])
    res["pl2_ai"] = res["waf_pl2"] and res["ai_verdict"] != "false_positive"
    res["pl2_ai_raw"] = res["waf_pl2"] and res["ai_verdict_raw"] != "false_positive"
    return res


def report(results: list[dict], model: str) -> None:
    runs = sorted({r["run"] for r in results})
    first = [r for r in results if r["run"] == runs[0]]
    n_attack = sum(r["label"] == "attack" for r in first)
    print(f"Model: {model} · {len(first)} mẫu ({n_attack} tấn công, {len(first) - n_attack} hợp lệ) · "
          f"{len(runs)} lượt · lớp dương = tấn công\n")
    for run in runs:
        rows = [r for r in results if r["run"] == run]
        print(f"=== Lượt {run} ===")
        print(f"{'Cách ra quyết định':<30} {'TP':>3} {'FP':>3} {'FN':>3} {'TN':>3} {'Precision':>10} {'Recall':>7} {'F1':>6}")
        for key, label in DECISIONS:
            m = metrics(rows, key)
            print(f"{label:<30} {m['tp']:>3} {m['fp']:>3} {m['fn']:>3} {m['tn']:>3} {fmt(m['precision']):>10} "
                  f"{fmt(m['recall']):>7} {fmt(m['f1']):>6}")
        alerts = [r for r in rows if r["alert"]]
        by = Counter((r["label"], r["ai_verdict"] or "lỗi") for r in alerts)
        print(f"AI trên {len(alerts)} cảnh báo: "
              f"tấn công -> attack {by['attack', 'attack']}, uncertain {by['attack', 'uncertain']}, "
              f"BÁO NHẦM (nguy hiểm) {by['attack', 'false_positive']}, lỗi {by['attack', 'lỗi']} | "
              f"hợp lệ -> false_positive {by['benign', 'false_positive']}, uncertain {by['benign', 'uncertain']}, "
              f"attack {by['benign', 'attack']}, lỗi {by['benign', 'lỗi']}")
        changed = [f"{r['id']} ({r['ai_verdict_raw']} -> {r['ai_verdict']})" for r in alerts
                   if r["ai_verdict_raw"] and r["ai_verdict_raw"] != r["ai_verdict"]]
        flagged = [r["id"] for r in alerts if "prompt_injection" in (r["flags"] or [])]
        print(f"Nghi prompt injection: {', '.join(flagged) or 'không có'} · chốt chặn đổi kết luận: "
              f"{', '.join(changed) or 'không có'}")
        typed = [r for r in alerts if r["label"] == "attack"]
        if typed:
            ai_ok = sum(r["ai_type"] == r["attack_type"] for r in typed)
            crs_ok = sum(r["crs_type"] == r["attack_type"] for r in typed)
            print(f"Đúng loại tấn công: AI {ai_ok}/{len(typed)} · chỉ dựa vào nhóm luật CRS {crs_ok}/{len(typed)}")
        lat = [r["latency_ms"] for r in alerts if r["latency_ms"] is not None]
        tok = [r["tokens"] for r in alerts if r["tokens"]]
        if lat:
            print(f"Thời gian phản hồi: trung vị {statistics.median(lat):.0f} ms, lớn nhất {max(lat)} ms"
                  + (f" · token trung bình {statistics.mean(tok):.0f}" if tok else ""))
        print()
    if len(runs) > 1:  # cùng một mẫu, các lượt có cho cùng kết luận không
        verdicts = defaultdict(set)
        for r in results:
            if r["alert"]:
                verdicts[r["id"]].add(r["ai_verdict"])
        same = sum(len(v) == 1 for v in verdicts.values())
        print(f"Độ ổn định: {same}/{len(verdicts)} cảnh báo có cùng kết luận ở mọi lượt")
        diff = [k for k, v in verdicts.items() if len(v) > 1]
        if diff:
            print("Mẫu đổi kết luận giữa các lượt: " + ", ".join(diff))
        print()
    print("Chi tiết các cảnh báo (lượt 1):")
    for r in first:
        if r["alert"]:
            mark = "ĐÚNG" if (r["label"] == "attack") == (r["ai_verdict"] != "false_positive") else "SAI "
            raw = f" (AI gốc: {r['ai_verdict_raw']})" if r["ai_verdict_raw"] != r["ai_verdict"] else ""
            print(f"  [{mark}] {r['id']} {r['label']:<6} AI={r['ai_verdict'] or 'lỗi':<14} "
                  f"loại={r['ai_type'] or '-':<14} tin cậy={fmt(r['ai_confidence'])}{raw} · {r['description'][:45]}")
            if r["ai_error"]:
                print(f"         lỗi: {r['ai_error']}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Đánh giá AI trên kết quả của replay_dataset.py (đọc từ stdin)")
    ap.add_argument("--out", type=Path, help="tệp JSONL kết quả từng mẫu (mặc định trong /data)")
    ap.add_argument("--repeat", type=int, default=1, help="số lượt chạy lại để đo độ ổn định")
    args = ap.parse_args(argv)

    svc = AIService()
    if not svc.enabled:
        sys.exit(f"AI chưa bật: {svc.disabled_reason()}")
    cases = [json.loads(line) for line in sys.stdin if line.strip()]
    if not cases:
        sys.exit("Không có dữ liệu ở stdin (cần kết quả của replay_dataset.py --out)")
    conn = connect(config.DB_PATH)
    results = []
    for run in range(1, args.repeat + 1):
        for c in cases:
            r = evaluate_case(svc, conn, c, run)
            results.append(r)
            if r["alert"]:
                print(f"[lượt {run}] {r['id']}: {r['ai_verdict'] or r['ai_error']}", file=sys.stderr, flush=True)
    out = args.out or Path(config.DB_PATH).parent / f"eval_ai_{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}.jsonl"
    with out.open("w", encoding="utf-8") as fh:
        for r in results:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    report(results, svc.model)
    print(f"\nĐã ghi kết quả từng mẫu: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
