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
"""

from __future__ import annotations

import logging
import re
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import unquote_plus, urlencode, urlsplit

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import config, queries
from .collector import Collector
from .db import GROUP_STATUSES, connect, init_db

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

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


@asynccontextmanager
async def lifespan(app: FastAPI):
    collector = Collector(config.DB_PATH, config.LOG_PATH)
    stop = threading.Event()
    thread = threading.Thread(target=collector.run_forever, args=(stop,), name="collector", daemon=True)
    thread.start()
    app.state.collector = collector
    yield
    stop.set()
    thread.join(timeout=5)


app = FastAPI(title="AI-WAF Analyzer", version="0.2.0", lifespan=lifespan,
              description="API quản lý cảnh báo của WAF (Giai đoạn 2)")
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
    if not iso:
        return "-"
    dt = datetime.fromisoformat(iso).astimezone(timezone(timedelta(hours=config.DISPLAY_UTC_OFFSET)))
    return dt.strftime("%d/%m/%Y %H:%M:%S" if with_date else "%H:%M:%S")


env = Environment(loader=FileSystemLoader(BASE / "templates"), autoescape=True)
env.filters.update(
    localtime=localtime,
    decode=lambda s: unquote_plus(s or ""),
    status_label=lambda s: STATUS_LABELS.get(s, s),
    truncate_mid=lambda s, n=80: (s if len(s or "") <= n else s[: n - 1] + "…") if s else "",
)
env.globals.update(STATUS_LABELS=STATUS_LABELS, RANGE_LABELS=RANGE_LABELS,
                   tz_label=f"UTC{config.DISPLAY_UTC_OFFSET:+d}")
templates = Jinja2Templates(env=env)


def page(request: Request, name: str, conn, **ctx) -> HTMLResponse:
    def url_with(**changes) -> str:
        """Giữ các bộ lọc hiện tại, chỉ đổi vài tham số (dùng cho phân trang, chọn khoảng thời gian)."""
        params = dict(request.query_params)
        params.update({k: v for k, v in changes.items() if v is not None})
        return "?" + urlencode({k: v for k, v in params.items() if v not in ("", None)})

    ctx.update(url_with=url_with, latest=queries.latest(conn),
               collector=getattr(request.app.state, "collector", None))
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


GROUP_KEYS = ("status", "ip", "path", "rule", "category", "blocked", "range")
EVENT_KEYS = ("ip", "path", "method", "rule", "category", "blocked", "alerts_only", "q", "range")


# --------------------------------------------------------------------------- API
class StatusUpdate(BaseModel):
    status: Literal["new", "confirmed", "false_positive", "ignored"]
    note: str | None = Field(default=None, max_length=1000)


@app.get("/api/health", tags=["hệ thống"])
def api_health(request: Request, conn=Depends(get_conn)):
    collector = getattr(request.app.state, "collector", None)
    return {"status": "ok", "log_path": str(config.LOG_PATH),
            "collector": collector.stats if collector else None, "latest": queries.latest(conn)}


@app.get("/api/latest", tags=["hệ thống"])
def api_latest(conn=Depends(get_conn)):
    return queries.latest(conn)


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
    return page(request, "group_detail.html", conn, g=g)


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
