# PQ-Sentinel — plug-and-play image.
# python:3.12-slim (Debian bookworm) ships OpenSSL 3.0; ML-KEM groups need
# OpenSSL 3.5+. The probe detects this and reports "probe-limited" honestly.
# TODO(phase1): move to a base with OpenSSL 3.5+ for hybrid detection.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl curl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY pq_sentinel/ pq_sentinel/
COPY collectors/ collectors/
COPY server/ server/
COPY dashboard/ dashboard/
RUN useradd -m sentinel && mkdir -p /data && chown sentinel /data
USER sentinel
ENV PQ_SENTINEL_DB=/data/pq_sentinel.db
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD curl -f http://localhost:8000/health || exit 1
CMD ["uvicorn","server.app:app","--host","0.0.0.0","--port","8000"]
