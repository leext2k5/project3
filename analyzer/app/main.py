"""FastAPI: API JSON (/api/...) và dashboard HTML cho người quản trị.

Collector chạy trong một thread nền của cùng tiến trình, nên phải chạy uvicorn với 1 worker.

Dữ liệu hiển thị lấy từ audit log, tức là do kẻ tấn công kiểm soát (URI, User-Agent,
body, dữ liệu khớp). Dashboard vì vậy phải tự bảo vệ:
  - Jinja2 autoescape: mọi giá trị được escape HTML, không dùng |safe;
  - Content-Security-Policy không cho script inline: lỡ có chỗ quên escape thì payload
    XSS cũng không chạy;
  - TrustedHostMiddleware chặn DNS rebinding (trang lạ trỏ tên miền về 127.0.0.1 để đọc dashboard);
  - request đổi dữ liệu (POST) có Origin khác dashboard bị từ chối (chống CSRF),
    và API chỉ nhận body JSON (form của trang lạ không gửi được JSON nếu không qua CORS).

Giai đoạn 3: AI worker (thread nền thứ hai) tự phân tích nhóm mới; người quản trị cũng có thể
bấm "Phân tích bằng AI". Kết quả AI chỉ là đề xuất: đổi trạng thái nhóm vẫn do người quản trị bấm.
"""

from __future__ import annotations

import logging
import re
import threading
from contextlib import asynccontextmanager
from datetime import timedelta, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import unquote_plus, urlencode, urlsplit

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import config, queries
from .ai import SUGGESTED_STATUS, AIBusy, AIService, AIUnavailable, AIWorker, build_payload, rule_based
from .collector import Collector
from .db import GROUP_STATUSES, connect
from .notifications import NotificationService

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
BASE = Path(__file__).resolve().parent
PAGE_SIZE = 50

STATUS_LABELS = {
    "new": "Mới",
    "confirmed": "Xác nhận tấn công",
    "false_positive": "Báo nhầm",
    "ignored": "Bỏ qua",
}
RANGE_LABELS = {"24h": "24 giờ", "7d": "7 ngày", "30d": "30 ngày", "all": "Tất cả"}
VERDICT_LABELS = {"attack": "Tấn công", "false_positive": "Báo nhầm", "uncertain": "Chưa chắc chắn",
                  "none": "Chưa phân tích"}
ATTACK_TYPE_LABELS = {"sqli": "SQL Injection", "xss": "XSS", "cmdi": "Command Injection",
                      "path_traversal": "Path Traversal / LFI", "rfi": "Remote File Inclusion",
                      "protocol": "Vi phạm giao thức", "scanner": "Dò quét", "other": "Khác",
                      "none": "Không phải tấn công"}
SEVERITY_LABELS = {"high": "Cao", "medium": "Trung bình", "low": "Thấp", "info": "Thông tin"}
TRIGGER_LABELS = {"auto": "tự động", "manual": "thủ công"}

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


@asynccontextmanager
async def lifespan(app: FastAPI):
    collector = Collector(config.DB_PATH, config.LOG_PATH)  # tạo/nâng cấp CSDL trước khi AI worker chạy
    ai = getattr(app.state, "ai_override", None) or AIService()
    notifications = NotificationService(config.DB_PATH)
    notifications.initialize(collector.conn)
    stop = threading.Event()
    threads = [threading.Thread(target=collector.run_forever, args=(stop,), name="collector", daemon=True),
               threading.Thread(target=AIWorker(ai, config.DB_PATH).run_forever, args=(stop,), name="ai",
                                daemon=True)]
    if notifications.email_id or notifications.vapid_key:
        threads.append(threading.Thread(target=notifications.run_forever, args=(stop,), name="notifications",
                                        daemon=True))
    app.state.collector, app.state.ai, app.state.notifications = collector, ai, notifications
    for t in threads:
        t.start()
    try:
        yield
    finally:
        stop.set()
        for t in threads:
            t.join(timeout=5)
        if not threads[0].is_alive():
            collector.conn.close()


app = FastAPI(title="AI-WAF Analyzer", version="0.3.0", lifespan=lifespan,
              description="API quản lý cảnh báo của WAF (Giai đoạn 2) và phân tích bằng AI (Giai đoạn 3)")
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")


@app.middleware("http")
async def security(request: Request, call_next):
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin and urlsplit(origin).netloc != request.headers.get("host"):
            return JSONResponse({"detail": "Từ chối request khác nguồn (Origin)"}, status_code=403)
    response = await call_next(request)
    # Trang /docs (Swagger UI) cần script từ CDN; trang này không hiển thị dữ liệu log
    if not request.url.path.startswith(("/docs", "/redoc")):
        response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def get_conn():
    conn = connect(config.DB_PATH)
    try:
        yield conn
    finally:
        conn.close()


# --------------------------------------------------------------------------- template
def localtime(iso: str | None, with_date: bool = True) -> str:
    dt = queries.display_time(iso, timezone(timedelta(hours=config.DISPLAY_UTC_OFFSET)))
    return dt.strftime("%d/%m/%Y %H:%M:%S" if with_date else "%H:%M:%S") if dt else "-"


env = Environment(loader=FileSystemLoader(BASE / "templates"), autoescape=True)
env.filters.update(
    localtime=localtime,
    decode=lambda s: unquote_plus(s or ""),
    status_label=lambda s: STATUS_LABELS.get(s, s),
    verdict_label=lambda s: VERDICT_LABELS.get(s or "none", s),
    attack_type_label=lambda s: ATTACK_TYPE_LABELS.get(s, s or "-"),
    severity_label=lambda s: SEVERITY_LABELS.get(s, s or "-"),
    trigger_label=lambda s: TRIGGER_LABELS.get(s, s or "-"),
    pct=lambda x: "-" if x is None else f"{round(100 * x)}%",
    truncate_mid=lambda s, n=80: (s if len(s or "") <= n else s[: n - 1] + "…") if s else "",
)
env.globals.update(STATUS_LABELS=STATUS_LABELS, RANGE_LABELS=RANGE_LABELS, VERDICT_LABELS=VERDICT_LABELS,
                   tz_label=f"UTC{config.DISPLAY_UTC_OFFSET:+d}")
templates = Jinja2Templates(env=env)


def page(request: Request, name: str, conn, **ctx) -> HTMLResponse:
    def url_with(**changes) -> str:
        """Giữ các bộ lọc hiện tại, chỉ đổi vài tham số (dùng cho phân trang, chọn khoảng thời gian)."""
        params = dict(request.query_params)
        params.update({k: v for k, v in changes.items() if v is not None})
        return "?" + urlencode({k: v for k, v in params.items() if v not in ("", None)})

    collector = getattr(request.app.state, "collector", None)
    ctx.update(url_with=url_with, latest=queries.latest(conn), collector=collector.status() if collector else None)
    return templates.TemplateResponse(request, name, ctx)


# --------------------------------------------------------------------------- tham số lọc
RULE_RE = re.compile(r"^\d{1,10}$")


def clean_filters(params, keys: tuple[str, ...]) -> dict:
    """Chỉ giữ tham số hợp lệ; giá trị lạ bị bỏ qua thay vì báo lỗi."""
    f = {}
    for k in keys:
        v = (params.get(k) or "").strip()[:200]
        if not v:
            continue
        if k == "status" and v not in GROUP_STATUSES:
            continue
        if k == "rule" and not RULE_RE.match(v):
            continue
        if k == "blocked" and v not in ("0", "1"):
            continue
        if k == "ai" and v not in VERDICT_LABELS:
            continue
        if k == "range":
            if v in queries.RANGES:
                f["since"] = queries.since_for(v)
            continue
        f[k] = v
    return f


def page_number(params) -> int:
    try:
        return max(1, int(params.get("page", 1)))
    except ValueError:
        return 1


GROUP_KEYS = ("status", "ip", "path", "rule", "category", "blocked", "ai", "alerts_only", "range")
EVENT_KEYS = ("ip", "path", "method", "rule", "category", "blocked", "alerts_only", "q", "range")


# --------------------------------------------------------------------------- API
class StatusUpdate(BaseModel):
    status: Literal["new", "confirmed", "false_positive", "ignored"]
    note: str | None = Field(default=None, max_length=1000)


class PushEndpoint(BaseModel):
    endpoint: str = Field(min_length=1, max_length=2048)


class PushKeys(BaseModel):
    p256dh: str = Field(min_length=1, max_length=128)
    auth: str = Field(min_length=1, max_length=64)


class PushSubscription(PushEndpoint):
    keys: PushKeys


@app.post("/api/notifications/subscribe", status_code=204, tags=["thông báo"])
def notification_subscribe(request: Request, body: PushSubscription, conn=Depends(get_conn)):
    service = request.app.state.notifications
    if not service.vapid_key:
        raise HTTPException(503, "Web Push chưa được cấu hình")
    subscription = {"endpoint": body.endpoint, "keys": {"p256dh": body.keys.p256dh, "auth": body.keys.auth}}
    try:
        service.add_subscription(conn, subscription)
    except ValueError:
        raise HTTPException(400, "Đăng ký Web Push không hợp lệ hoặc đã đạt giới hạn") from None


@app.post("/api/notifications/unsubscribe", status_code=204, tags=["thông báo"])
def notification_unsubscribe(request: Request, body: PushEndpoint, conn=Depends(get_conn)):
    try:
        request.app.state.notifications.remove_subscription(conn, body.endpoint)
    except ValueError:
        raise HTTPException(400, "Địa chỉ Web Push không hợp lệ") from None


@app.get("/notification-worker.js", include_in_schema=False)
def notification_worker():
    return FileResponse(BASE / "static" / "notification-worker.js", media_type="application/javascript",
                        headers={"Cache-Control": "no-cache"})


@app.get("/api/health", tags=["hệ thống"])
def api_health(request: Request, conn=Depends(get_conn)):
    collector = getattr(request.app.state, "collector", None)
    stats = collector.status() if collector else None
    source = stats["source"] if stats else "error"
    status = {"ready": "ok", "waiting": "waiting_for_log"}.get(source, "degraded")
    return JSONResponse({"status": status, "log_path": str(config.LOG_PATH), "collector": stats,
                         "latest": queries.latest(conn)}, status_code=503 if status == "degraded" else 200)


@app.get("/api/latest", tags=["hệ thống"])
def api_latest(request: Request, conn=Depends(get_conn)):
    collector = getattr(request.app.state, "collector", None)
    return {**queries.latest(conn), "collector": collector.status() if collector else None}


@app.get("/api/stats", tags=["thống kê"])
def api_stats(range: Literal["24h", "7d", "30d", "all"] = "all", conn=Depends(get_conn)):
    since = queries.since_for(range)
    return {**queries.stats(conn, since),
            "timeline": queries.timeline(conn, since, config.DISPLAY_UTC_OFFSET)}


@app.get("/api/groups", tags=["nhóm cảnh báo"])
def api_groups(request: Request, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0),
               conn=Depends(get_conn)):
    rows, total = queries.list_groups(conn, clean_filters(request.query_params, GROUP_KEYS), limit, offset)
    return {"total": total, "items": rows}


@app.get("/api/groups/{gid}", tags=["nhóm cảnh báo"])
def api_group(gid: int, conn=Depends(get_conn)):
    g = queries.get_group(conn, gid)
    if g is None:
        raise HTTPException(404, "Không có nhóm này")
    return g


@app.post("/api/groups/{gid}/status", tags=["nhóm cảnh báo"])
def api_group_status(gid: int, body: StatusUpdate, conn=Depends(get_conn)):
    g = queries.set_group_status(conn, gid, body.status, body.note)
    if g is None:
        raise HTTPException(404, "Không có nhóm này")
    return g


class AnalyzeRequest(BaseModel):
    """Body JSON bắt buộc (dù rỗng): form của trang lạ không gửi được, giống API đổi trạng thái."""


@app.post("/api/groups/{gid}/analyze", tags=["AI"])
def api_group_analyze(gid: int, request: Request, body: AnalyzeRequest, conn=Depends(get_conn)):
    """Phân tích nhóm bằng AI ngay. Chỉ lưu kết quả, không đổi trạng thái nhóm."""
    try:
        return request.app.state.ai.analyze_group(conn, gid, trigger="manual")
    except LookupError:
        raise HTTPException(404, "Không có nhóm này") from None
    except AIUnavailable as exc:
        raise HTTPException(503, str(exc)) from None
    except AIBusy as exc:
        raise HTTPException(429, str(exc), headers={"Retry-After": str(int(exc.retry_after) + 1)}) from None


@app.get("/api/ai/status", tags=["AI"])
def api_ai_status(request: Request, conn=Depends(get_conn)):
    return request.app.state.ai.status(conn)


@app.get("/api/events", tags=["sự kiện"])
def api_events(request: Request, limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0),
               conn=Depends(get_conn)):
    rows, total = queries.list_events(conn, clean_filters(request.query_params, EVENT_KEYS), limit, offset)
    return {"total": total, "items": rows}


@app.get("/api/events/{eid}", tags=["sự kiện"])
def api_event(eid: str, conn=Depends(get_conn)):
    e = queries.get_event(conn, eid)
    if e is None:
        raise HTTPException(404, "Không có sự kiện này")
    return e


# --------------------------------------------------------------------------- dashboard
@app.get("/notifications", response_class=HTMLResponse, include_in_schema=False)
def notifications_page(request: Request, conn=Depends(get_conn)):
    return page(request, "notifications.html", conn, notifications=request.app.state.notifications.status(conn))


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def overview(request: Request, conn=Depends(get_conn)):
    range_key = request.query_params.get("range", "all")
    range_key = range_key if range_key in queries.RANGES else "all"
    since = queries.since_for(range_key)
    recent, _ = queries.list_groups(conn, {"since": since}, limit=10)
    return page(request, "overview.html", conn, range_key=range_key, stats=queries.stats(conn, since),
                timeline=queries.timeline(conn, since, config.DISPLAY_UTC_OFFSET), recent=recent)


@app.get("/groups", response_class=HTMLResponse, include_in_schema=False)
def groups_page(request: Request, conn=Depends(get_conn)):
    f = clean_filters(request.query_params, GROUP_KEYS)
    p = page_number(request.query_params)
    rows, total = queries.list_groups(conn, f, PAGE_SIZE, (p - 1) * PAGE_SIZE)
    return page(request, "groups.html", conn, rows=rows, total=total, page_no=p,
                pages=max(1, -(-total // PAGE_SIZE)), params=request.query_params,
                options=queries.filter_options(conn))


@app.get("/groups/{gid}", response_class=HTMLResponse, include_in_schema=False)
def group_page(request: Request, gid: int, conn=Depends(get_conn)):
    g = queries.get_group(conn, gid)
    if g is None:
        raise HTTPException(404, "Không có nhóm này")
    analyses = g["ai_analysis"]
    latest_ok = next((a for a in analyses if not a["error"]), None)
    return page(request, "group_detail.html", conn, g=g, ai_status=request.app.state.ai.status(conn),
                ai_latest=latest_ok, ai_last_attempt=analyses[0] if analyses else None,
                ai_suggested=SUGGESTED_STATUS.get(latest_ok["verdict"]) if latest_ok else None,
                baseline=rule_based(build_payload(g, g["rules"], [])))


@app.get("/events", response_class=HTMLResponse, include_in_schema=False)
def events_page(request: Request, conn=Depends(get_conn)):
    f = clean_filters(request.query_params, EVENT_KEYS)
    p = page_number(request.query_params)
    rows, total = queries.list_events(conn, f, PAGE_SIZE, (p - 1) * PAGE_SIZE)
    return page(request, "events.html", conn, rows=rows, total=total, page_no=p,
                pages=max(1, -(-total // PAGE_SIZE)), params=request.query_params,
                options=queries.filter_options(conn))


@app.get("/events/{eid}", response_class=HTMLResponse, include_in_schema=False)
def event_page(request: Request, eid: str, conn=Depends(get_conn)):
    e = queries.get_event(conn, eid)
    if e is None:
        raise HTTPException(404, "Không có sự kiện này")
    return page(request, "event_detail.html", conn, e=e)
