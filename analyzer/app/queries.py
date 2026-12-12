"""Truy vấn CSDL, dùng chung cho API (JSON) và dashboard (HTML).

Mọi giá trị do người dùng nhập (bộ lọc) đều đi vào câu SQL qua tham số `?`,
không ghép chuỗi: chính website Flask của đề tài minh họa hậu quả của việc ghép chuỗi.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from datetime import datetime, timedelta, timezone

from .db import GROUP_STATUSES

RANGES = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30), "all": None}
ALERT_GROUP = "(g.rule_ids != '' OR g.blocked_count > 0)"


def since_for(range_key: str | None) -> str | None:
    delta = RANGES.get(range_key or "all")
    if delta is None:
        return None
    return (datetime.now(timezone.utc) - delta).isoformat(timespec="seconds")


def _row(r: sqlite3.Row | None) -> dict | None:
    if r is None:
        return None
    d = dict(r)
    for k in ("categories", "tags", "request_headers", "evidence", "flags"):
        if k in d and isinstance(d[k], str):
            try:
                d[k] = json.loads(d[k])
            except ValueError:
                pass
    return d


# --------------------------------------------------------------------------- thống kê
def stats(conn: sqlite3.Connection, since: str | None = None) -> dict:
    where, args = ("WHERE time >= ?", [since]) if since else ("", [])
    q = lambda sql, a=(): conn.execute(sql, a)  # noqa: E731

    total, alerts, blocked = q(
        f"SELECT count(*), coalesce(sum(rule_ids != ''), 0), coalesce(sum(blocked), 0) FROM events {where}",
        args,
    ).fetchone()
    by_cat = Counter()
    for (cats,) in q(f"SELECT categories FROM events {where}", args):
        for c in json.loads(cats) or []:
            by_cat[c] += 1
    ev_join = "JOIN events e ON e.id = m.event_id" + (" WHERE e.time >= ?" if since else "")
    top_rules = [dict(r) for r in q(
        f"SELECT m.rule_id, max(m.msg) AS msg, count(*) AS n FROM rule_matches m {ev_join} "
        "GROUP BY m.rule_id ORDER BY n DESC LIMIT 10", args)]
    alert_where = f"{where} {'AND' if where else 'WHERE'} rule_ids != ''"
    top_ips = [dict(r) for r in q(
        f"SELECT client_ip, count(*) AS n, sum(blocked) AS blocked FROM events {alert_where} "
        "GROUP BY client_ip ORDER BY n DESC LIMIT 10", args)]
    top_paths = [dict(r) for r in q(
        f"SELECT path, count(*) AS n, sum(blocked) AS blocked FROM events {alert_where} "
        "GROUP BY path ORDER BY n DESC LIMIT 10", args)]
    g_where, g_args = ("WHERE g.last_seen >= ?", [since]) if since else ("", [])
    by_status = {s: 0 for s in GROUP_STATUSES}
    alerts_by_status = by_status.copy()
    for r in q(f"SELECT g.status, count(*) AS n, sum({ALERT_GROUP}) AS alerts "
               f"FROM alert_groups g {g_where} GROUP BY g.status", g_args):
        by_status[r["status"]] = r["n"]
        alerts_by_status[r["status"]] = r["alerts"]
    return {
        "since": since,
        "events": total,
        "alerts": alerts,
        "blocked": blocked,
        "groups": sum(by_status.values()),
        "groups_by_status": by_status,
        "alert_groups_by_status": alerts_by_status,
        "by_category": by_cat.most_common(),
        "top_rules": top_rules,
        "top_ips": top_ips,
        "top_paths": top_paths,
        "ai": ai_summary(conn, since),
        "latest": latest(conn),
    }


def latest(conn: sqlite3.Connection) -> dict:
    """Version của dữ liệu dashboard, gồm cả thay đổi bên ngoài bộ thu log."""
    r = conn.execute(
        "SELECT count(*) AS n, max(ingested_at) AS at, "
        "(SELECT coalesce(max(id), 0) FROM ai_analysis) AS analysis_id, "
        "(SELECT max(status_updated_at) FROM alert_groups) AS status_at FROM events"
    ).fetchone()
    return {"count": r["n"], "ingested_at": r["at"],
            "revision": f"{r['n']}|{r['at'] or ''}|{r['analysis_id']}|{r['status_at'] or ''}"}


def display_time(iso: str | None, tz: timezone) -> datetime | None:
    if not iso:
        return None
    try:
        value = datetime.fromisoformat(iso)
    except ValueError:
        return None
    return value.astimezone(tz) if value.utcoffset() is not None else None


def timeline(conn: sqlite3.Connection, since: str | None, utc_offset: int) -> dict:
    """Số sự kiện theo giờ (khoảng <= 48 giờ) hoặc theo ngày, tính theo giờ địa phương."""
    rows = conn.execute(
        "SELECT time, blocked, rule_ids != '' AS alert FROM events"
        + (" WHERE time >= ?" if since else "") + " ORDER BY time",
        [since] if since else [],
    ).fetchall()
    tz = timezone(timedelta(hours=utc_offset))
    now = datetime.now(tz)
    dated = [(when, row) for row in rows if (when := display_time(row["time"], tz)) is not None]
    start = display_time(since, tz) or (dated[0][0] if dated else now)
    hourly = now - start <= timedelta(hours=48)
    step = timedelta(hours=1) if hourly else timedelta(days=1)
    fmt = "%d/%m %Hh" if hourly else "%d/%m"
    trunc = (lambda d: d.replace(minute=0, second=0, microsecond=0)) if hourly else (
        lambda d: d.replace(hour=0, minute=0, second=0, microsecond=0))
    buckets: dict[datetime, list[int]] = {}
    t = trunc(start)
    while t <= now:
        buckets[t] = [0, 0]
        t += step
    for when, r in dated:
        k = trunc(when)
        b = buckets.setdefault(k, [0, 0])
        b[0] += r["alert"]
        b[1] += r["blocked"]
    points = [{"label": k.strftime(fmt), "alerts": v[0], "blocked": v[1]} for k, v in sorted(buckets.items())]
    return {"unit": "hour" if hourly else "day", "points": points,
            "max": max((p["alerts"] for p in points), default=0)}


# --------------------------------------------------------------------------- nhóm cảnh báo
def _group_filters(f: dict) -> tuple[str, list]:
    cond, args = [], []
    if f.get("status"):
        cond.append("g.status = ?"); args.append(f["status"])
    if f.get("ip"):
        cond.append("g.client_ip = ?"); args.append(f["ip"])
    if f.get("path"):
        cond.append("g.path = ?"); args.append(f["path"])
    if f.get("rule"):
        cond.append("(',' || g.rule_ids || ',') LIKE ?"); args.append(f"%,{f['rule']},%")
    if f.get("category"):
        cond.append("EXISTS (SELECT 1 FROM json_each(g.categories) WHERE value = ?)"); args.append(f["category"])
    if f.get("since"):
        cond.append("g.last_seen >= ?"); args.append(f["since"])
    if f.get("blocked") in ("1", "0"):
        cond.append("g.blocked_count > 0" if f["blocked"] == "1" else "g.blocked_count = 0")
    if f.get("alerts_only") == "1":
        cond.append(ALERT_GROUP)
    if f.get("ai") == "none":
        cond.append(f"{AI_VERDICT_SQL} IS NULL")
    elif f.get("ai"):
        cond.append(f"{AI_VERDICT_SQL} = ?"); args.append(f["ai"])
    return ("WHERE " + " AND ".join(cond)) if cond else "", args


# Kết luận của lần phân tích AI thành công gần nhất của nhóm g
AI_VERDICT_SQL = ("(SELECT a.verdict FROM ai_analysis a WHERE a.group_id = g.id AND a.error IS NULL "
                  "ORDER BY a.created_at DESC, a.id DESC LIMIT 1)")
AI_VERDICTS = ("attack", "false_positive", "uncertain")


def list_groups(conn: sqlite3.Connection, filters: dict, limit: int = 50, offset: int = 0) -> tuple[list, int]:
    where, args = _group_filters(filters)
    total = conn.execute(f"SELECT count(*) FROM alert_groups g {where}", args).fetchone()[0]
    rows = conn.execute(
        f"SELECT g.*, (SELECT count(*) FROM ai_analysis a WHERE a.group_id = g.id) AS ai_count, "
        f"{AI_VERDICT_SQL} AS ai_verdict "
        f"FROM alert_groups g {where} ORDER BY g.last_seen DESC, g.id DESC LIMIT ? OFFSET ?",
        args + [limit, offset],
    ).fetchall()
    return [_row(r) for r in rows], total


def get_analysis(conn: sqlite3.Connection, aid: int) -> dict | None:
    return _row(conn.execute("SELECT * FROM ai_analysis WHERE id = ?", (aid,)).fetchone())


def ai_summary(conn: sqlite3.Connection, since: str | None = None) -> dict:
    """Số nhóm (có luật khớp) theo kết luận AI gần nhất; 'none' = chưa có kết quả AI."""
    where = "WHERE g.rule_ids != ''" + (" AND g.last_seen >= ?" if since else "")
    out = {v: 0 for v in AI_VERDICTS + ("none",)}
    for r in conn.execute(f"SELECT {AI_VERDICT_SQL} AS v, count(*) AS n FROM alert_groups g {where} GROUP BY v",
                          [since] if since else []):
        out[r["v"] or "none"] = r["n"]
    return out


def get_group(conn: sqlite3.Connection, gid: int, event_limit: int = 200) -> dict | None:
    g = _row(conn.execute("SELECT * FROM alert_groups WHERE id = ?", (gid,)).fetchone())
    if g is None:
        return None
    g["events"] = [_row(r) for r in conn.execute(
        "SELECT id, time, method, uri, status, blocked, anomaly_score, engine, redacted FROM events "
        "WHERE group_id = ? ORDER BY time DESC LIMIT ?", (gid, event_limit))]
    # Luật khớp trong nhóm: mỗi luật một dòng, kèm một mẫu dữ liệu khớp
    g["rules"] = [_row(r) for r in conn.execute(
        "SELECT m.rule_id, max(m.msg) AS msg, max(m.severity) AS severity, max(m.score) AS score,"
        " max(m.paranoia_level) AS paranoia_level, max(m.category) AS category,"
        " group_concat(DISTINCT m.variable) AS variables, max(m.data) AS sample_data, count(*) AS n "
        "FROM rule_matches m JOIN events e ON e.id = m.event_id WHERE e.group_id = ? "
        "GROUP BY m.rule_id ORDER BY max(m.score) DESC, m.rule_id", (gid,))]
    g["ai_analysis"] = [_row(r) for r in conn.execute(
        "SELECT * FROM ai_analysis WHERE group_id = ? ORDER BY created_at DESC, id DESC", (gid,))]
    return g


def set_group_status(conn: sqlite3.Connection, gid: int, status: str, note: str | None = None) -> dict | None:
    if status not in GROUP_STATUSES:
        raise ValueError(f"Trạng thái không hợp lệ: {status}")
    cur = conn.execute(
        "UPDATE alert_groups SET status = ?, note = ?, status_updated_at = ? WHERE id = ?",
        (status, (note or "").strip()[:1000] or None, datetime.now(timezone.utc).isoformat(), gid),
    )
    conn.commit()
    if cur.rowcount == 0:
        return None
    return _row(conn.execute("SELECT * FROM alert_groups WHERE id = ?", (gid,)).fetchone())


# --------------------------------------------------------------------------- sự kiện
def _event_filters(f: dict) -> tuple[str, list]:
    cond, args = [], []
    if f.get("ip"):
        cond.append("e.client_ip = ?"); args.append(f["ip"])
    if f.get("path"):
        cond.append("e.path = ?"); args.append(f["path"])
    if f.get("method"):
        cond.append("e.method = ?"); args.append(f["method"].upper())
    if f.get("rule"):
        cond.append("EXISTS (SELECT 1 FROM rule_matches m WHERE m.event_id = e.id AND m.rule_id = ?)")
        args.append(f["rule"])
    if f.get("category"):
        cond.append("EXISTS (SELECT 1 FROM json_each(e.categories) WHERE value = ?)"); args.append(f["category"])
    if f.get("blocked") in ("1", "0"):
        cond.append("e.blocked = ?"); args.append(int(f["blocked"]))
    if f.get("alerts_only"):
        cond.append("e.rule_ids != ''")
    if f.get("since"):
        cond.append("e.time >= ?"); args.append(f["since"])
    if f.get("until"):
        cond.append("e.time <= ?"); args.append(f["until"])
    if f.get("q"):
        # Tìm chuỗi con trong URI; % và _ trong từ khóa được escape để hiểu theo nghĩa đen
        kw = f["q"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        cond.append("e.uri LIKE ? ESCAPE '\\'"); args.append(f"%{kw}%")
    return ("WHERE " + " AND ".join(cond)) if cond else "", args


def list_events(conn: sqlite3.Connection, filters: dict, limit: int = 50, offset: int = 0) -> tuple[list, int]:
    where, args = _event_filters(filters)
    total = conn.execute(f"SELECT count(*) FROM events e {where}", args).fetchone()[0]
    rows = conn.execute(
        "SELECT e.id, e.time, e.client_ip, e.method, e.uri, e.path, e.status, e.blocked, e.engine,"
        " e.anomaly_score, e.categories, e.rule_ids, e.group_id, e.redacted "
        f"FROM events e {where} ORDER BY e.time DESC, e.id DESC LIMIT ? OFFSET ?",
        args + [limit, offset],
    ).fetchall()
    return [_row(r) for r in rows], total


def get_event(conn: sqlite3.Connection, eid: str) -> dict | None:
    e = _row(conn.execute("SELECT * FROM events WHERE id = ?", (eid,)).fetchone())
    if e is None:
        return None
    e["rules"] = [_row(r) for r in conn.execute(
        "SELECT rule_id, msg, severity, score, paranoia_level, category, variable, data, tags "
        "FROM rule_matches WHERE event_id = ? ORDER BY score DESC, rule_id", (eid,))]
    return e


def filter_options(conn: sqlite3.Connection) -> dict:
    """Giá trị cho các ô chọn trên dashboard."""
    cats = sorted({c for (cs,) in conn.execute("SELECT DISTINCT categories FROM alert_groups")
                   for c in json.loads(cs)})
    rules = [dict(r) for r in conn.execute(
        "SELECT rule_id, max(msg) AS msg FROM rule_matches GROUP BY rule_id ORDER BY rule_id")]
    return {"categories": cats, "rules": rules, "statuses": list(GROUP_STATUSES)}
