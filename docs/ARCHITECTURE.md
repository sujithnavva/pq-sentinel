# PQ-Sentinel Architecture (Phase 0)

```
Collectors (plugins) -> Normaliser -> Crypto Inventory -> Risk Engine -> Reports
```

- **Collectors** (`collectors/`): tls (live), files/repos/cloud/va_import/network (planned).
  Each emits `CryptoAsset` records in one shared schema. Outbound-only, read-only.
- **Core** (`pq_sentinel/`): `models.py` schema+validation, `risk.py` quantum
  classification + HNDL priority + readiness score, `cbom.py` CycloneDX 1.6
  export, `report.py` self-contained HTML report.
- **Server** (`server/app.py`): FastAPI + SQLite (demo); Postgres via compose
  profile. Endpoints: `/health`, `POST /api/scans`, `GET /api/assets`,
  `GET /api/report.html`, `GET /api/cbom.json`.
- **Deployment**: single Docker image / `docker compose up`, port 8443,
  volume-backed DB, healthcheck, non-root user. No agents on targets.
- **Trust rules**: read-only creds only, metadata only (never private keys),
  collectors push outbound, inventory treated as sensitive.

## Known limitation
Hybrid ML-KEM detection needs OpenSSL 3.5+. On older OpenSSL the TLS probe
reports key exchange as `probe-limited` (unknown), never a false negative.
