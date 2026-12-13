# PQ-Sentinel — plug-and-play image.
# python:3.13-slim-trixie = Debian 13 (trixie), which ships OpenSSL 3.5 —
# required for ML-KEM hybrid groups (X25519MLKEM768 etc.) and for the
# probe's negotiated-group confirmation via `openssl s_client`.
# (The previous bookworm base shipped OpenSSL 3.0: probe-limited.)
# The probe still detects the local OpenSSL at runtime and reports
# "probe-limited" honestly if it ever runs on an older stack.
FROM python:3.13-slim-trixie
RUN apt-get update && apt-get install -y --no-install-recommends openssl curl \
    && rm -rf /var/lib/apt/lists/* \
    && openssl version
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
