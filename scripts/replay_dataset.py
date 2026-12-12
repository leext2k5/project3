#!/usr/bin/env python3
"""
Phát lại bộ request có nhãn (datasets/*.jsonl) qua WAF và đo kết quả.

Mỗi request mang mã mẫu trong User-Agent (dataset-replay/1.0 case=B001) để tìm đúng
bản ghi trong audit log. Request không có bản ghi nào = không luật nào khớp (audit log
chỉ ghi request "đáng chú ý").

Với mỗi mẫu, script tính điểm theo từng paranoia level từ các luật khớp:
    điểm PLn = tổng điểm các luật có paranoia-level <= n
Khi chạy với DETECTION_PARANOIA=2, một lần chạy cho kết quả của cả PL1 và PL2:
"PLn chặn" = điểm PLn >= ngưỡng (5). Từ nhãn thật và dự đoán, script tính
Precision / Recall / F1 (lớp dương = tấn công).

    python3 scripts/replay_dataset.py                                  # datasets/labeled_v1.jsonl
    python3 scripts/replay_dataset.py --out evidence/replay_pl1.jsonl  # lưu kết quả từng mẫu
    python3 scripts/replay_dataset.py --only benign

Chỉ dùng thư viện chuẩn.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from parse_audit import DEFAULT_LOG, normalize  # noqa: E402
from waf_metrics import fmt, metrics  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATASET = ROOT / "datasets" / "labeled_v1.jsonl"
MARKER = "dataset-replay/1.0"
CASE_RE = re.compile(re.escape(MARKER) + r" case=(\S+)")


def report_threshold() -> int:
    configured = os.environ.get("ANOMALY_INBOUND")
    env_file = ROOT / ".env"
    if configured is None and env_file.is_file():
        match = re.search(r"(?m)^\s*ANOMALY_INBOUND\s*=\s*['\"]?(\d+)", env_file.read_text(encoding="utf-8-sig"))
        if match:
            configured = match[1]
    return int(configured or "5")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def load(path: Path, only: str | None) -> list[dict]:
    cases = []
    with path.open(encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            c = json.loads(line)
            missing = {"id", "label", "method", "path"} - c.keys()
            if missing or c["label"] not in ("benign", "attack"):
                sys.exit(f"{path}:{n}: thiếu trường {missing} hoặc nhãn không phải benign/attack")
            if not only or c["label"] == only:
                cases.append(c)
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        sys.exit("Mã mẫu (id) bị trùng")
    return cases


def send(base: str, c: dict) -> int | str:
    body = c.get("body")
    req = urllib.request.Request(base + c["path"], data=body.encode() if body is not None else None,
                                 method=c["method"])
    req.add_header("User-Agent", f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) {MARKER} case={c['id']}")
    req.add_header("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
    if c.get("content_type"):
        req.add_header("Content-Type", c["content_type"])
    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=10) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, OSError) as exc:
        return f"lỗi kết nối: {exc}"


def new_events(log: Path, offset: int) -> dict[str, dict]:
    out = {}
    if not log.exists():
        return out
    with log.open(encoding="utf-8", errors="replace") as fh:
        fh.seek(offset)
        for line in fh:
            try:
                e = normalize(json.loads(line))
            except json.JSONDecodeError:
                continue
            m = CASE_RE.search(e["user_agent"] or "")
            if m:
                out[m.group(1)] = e
    return out


def pl_score(rules: list[dict], level: int) -> int:
    # Luật không gắn tag paranoia-level được tính như PL1
    return sum(r["score"] for r in rules if (r["paranoia_level"] or 1) <= level)


def main() -> int:
    ap = argparse.ArgumentParser(description="Phát lại bộ request có nhãn qua WAF")
    ap.add_argument("dataset", nargs="?", type=Path, default=DEFAULT_DATASET)
    ap.add_argument("--base-url", default="http://localhost:8080")
    ap.add_argument("--log", type=Path, default=DEFAULT_LOG)
    ap.add_argument("--only", choices=["benign", "attack"])
    ap.add_argument("--out", type=Path, help="ghi kết quả từng mẫu ra tệp JSONL")
    args = ap.parse_args()
    threshold = report_threshold()

    cases = load(args.dataset, args.only)
    base = args.base_url.rstrip("/")
    offset = args.log.stat().st_size if args.log.exists() else 0
    print(f"Phát lại {len(cases)} mẫu từ {args.dataset.name} tới {base}")
    statuses = {c["id"]: send(base, c) for c in cases}
    time.sleep(1)  # chờ ModSecurity ghi xong
    events = new_events(args.log, offset)

    results = []
    for c in cases:
        e = events.get(c["id"])
        rules = e["rules"] if e else []
        status = statuses[c["id"]]
        r = {
            "id": c["id"], "label": c["label"], "attack_type": c.get("attack_type"),
            "fp_prone": c.get("fp_prone", False), "description": c.get("description", ""),
            "status": status,
            "blocked": e["blocked"] if e else (False if isinstance(status, int) and status != 403 else None),
            "inbound_threshold": threshold,
            "event_id": e["id"] if e else None,  # để analyzer/app/evaluate.py tìm sự kiện trong CSDL
            "rules": [{"id": x["id"], "pl": x["paranoia_level"], "score": x["score"],
                       "category": x["category"], "variable": x["variable"]} for x in rules],
            "detected": bool(rules),
            "score_pl1": pl_score(rules, 1), "score_pl2": pl_score(rules, 2),
            # Điểm do chính ModSecurity tính ở 949110 (theo blocking PL), chỉ có khi đạt ngưỡng.
            # Có thể lớn hơn score_pl1 vì một luật khớp nhiều biến có thể cộng điểm nhiều lần
            # mà audit log không ghi đủ message, nên score_pln là cận dưới.
            "waf_score": e["waf_total_score"] if e else None,
        }
        r["block_pl1"] = r["score_pl1"] >= threshold
        r["block_pl2"] = r["score_pl2"] >= threshold
        results.append(r)
        mark = "CHƯA RÕ" if r["blocked"] is None else "CHẶN" if r["blocked"] else "KHỚP" if rules else "qua"
        rule_txt = ", ".join(f"{x['id']}(PL{x['pl'] or '?'})" for x in r["rules"]) or "-"
        print(f"  [{mark}] {c['id']} {c['label']:<6} {status!s:<4} WAF={r['waf_score'] if r['waf_score'] is not None else '-':<3} PL1={r['score_pl1']:<3} "
              f"PL2={r['score_pl2']:<3} {rule_txt}  · {r['description'][:50]}")

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        with args.out.open("w", encoding="utf-8") as fh:
            for r in results:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"\nĐã ghi kết quả: {args.out}")

    n_attack = sum(r["label"] == "attack" for r in results)
    n_benign = len(results) - n_attack
    print(f"\n=== KẾT QUẢ ({n_attack} tấn công, {n_benign} hợp lệ; lớp dương = tấn công) ===")
    print(f"{'Dự đoán':<34} {'TP':>4} {'FP':>4} {'FN':>4} {'TN':>4} {'Precision':>10} {'Recall':>8} {'F1':>7} {'Loại':>5}")
    for key, label in [("blocked", "WAF thực tế chặn (audit log)"), ("block_pl1", f"PL1: điểm >= {threshold}"),
                       ("block_pl2", f"PL2: điểm >= {threshold}"), ("detected", "Có luật khớp (ở PL đang ghi log)")]:
        m = metrics(results, key)
        print(f"{label:<34} {m['tp']:>4} {m['fp']:>4} {m['fn']:>4} {m['tn']:>4} "
              f"{fmt(m['precision']):>10} {fmt(m['recall']):>8} {fmt(m['f1']):>7} {m['excluded']:>5}")
    fp_rules = sorted({x["id"] for r in results if r["label"] == "benign" for x in r["rules"]})
    print(f"Luật khớp trên request hợp lệ: {', '.join(fp_rules) if fp_rules else 'không có'}")
    if not n_attack:
        print("Chưa có mẫu tấn công trong bộ dữ liệu: Recall/F1 chưa tính được.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
