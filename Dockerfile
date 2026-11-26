FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/app/data \
    TZ=Europe/Berlin

WORKDIR /app

COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip && pip install --no-cache-dir -r /app/requirements.txt

# Unprivilegierter User (UID = Host-User, damit das Volume ./data beschreibbar ist)
ARG APP_UID=1001
RUN useradd --uid ${APP_UID} --create-home appuser && mkdir -p /app/data && chown -R appuser /app

COPY --chown=appuser backend/app /app/app
COPY --chown=appuser frontend /app/frontend

USER appuser
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=4).status==200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--no-server-header", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1,172.16.0.0/12"]
