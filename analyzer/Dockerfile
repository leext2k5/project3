# Build context là thư mục gốc của repo (để dùng lại scripts/parse_audit.py của Giai đoạn 1)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv/analyzer
COPY analyzer/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY scripts/parse_audit.py scripts/waf_metrics.py .
COPY analyzer/app/ app/
COPY analyzer/tests/ tests/

# Chạy bằng user không đặc quyền; /data chứa CSDL SQLite
RUN useradd --system --uid 10001 analyzer && mkdir -p /data && chown analyzer /data
USER analyzer

EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8000/api/health').status==200 else 1)"

# 1 worker: collector chạy trong thread nền của tiến trình này, nhiều worker sẽ có nhiều collector
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-server-header"]
