"""PQ-Sentinel server: FastAPI + SQLite (demo) / Postgres-ready schema.

Endpoints: GET /health, POST /api/scans, GET /api/assets,
GET /api/report.html, GET /api/cbom.json, GET / (dashboard placeholder).
Read-only probing only; no private keys collected.
"""
from __future__ import annotations
import json, os, sqlite3, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

from pq_sentinel.models import CryptoAsset, Exposure
from pq_sentinel.cbom import to_cbom
from pq_sentinel.report import html_report
from pq_sentinel.risk import summarise
from collectors.tls.probe import probe

DB_PATH = os.environ.get("PQ_SENTINEL_DB", str(Path(__file__).parent / "pq_sentinel.db"))
app = FastAPI(title="PQ-Sentinel", version="0.1.0")

def _db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS assets "
                 "(fingerprint TEXT PRIMARY KEY, data TEXT NOT NULL)")
    return conn

def _store(assets):
    conn=_db()
    for a in assets:
        conn.execute("INSERT OR REPLACE INTO assets VALUES (?,?)",
                     (a.fingerprint(), json.dumps(a.to_dict())))
    conn.commit(); conn.close()

def _load() -> list[CryptoAsset]:
    conn=_db(); rows=conn.execute("SELECT data FROM assets").fetchall(); conn.close()
    return [CryptoAsset.from_dict(json.loads(r[0])) for r in rows]

@app.get("/health")
def health():
    return {"status":"ok","service":"pq-sentinel","version":"0.1.0"}

@app.post("/api/scans")
async def create_scan(request: Request):
    body = await request.json()
    targets = body.get("targets", [])
    exposure = Exposure.INTERNAL if body.get("internal") else Exposure.INTERNET
    results, all_assets = [], []
    for t in targets:
        host, _, p = str(t).partition(":")
        r = probe(host, int(p) if p else 443, exposure=exposure)
        results.append(r.to_dict()); all_assets.extend(r.assets)
    _store(all_assets)
    return {"scans": results, "summary": summarise(_load())}

@app.get("/api/assets")
def assets():
    loaded=_load()
    return {"assets":[a.to_dict() for a in loaded], "summary":summarise(loaded)}

@app.get("/api/report.html", response_class=HTMLResponse)
def report():
    return html_report(_load())

@app.get("/api/cbom.json")
def cbom():
    return JSONResponse(to_cbom(_load()))

@app.get("/", response_class=HTMLResponse)
def index():
    s=summarise(_load())
    return ("<h1>PQ-Sentinel</h1><p>Readiness: <b>%s%%</b> - %s assets</p>"
            "<p><a href='/api/report.html'>Report</a> - "
            "<a href='/api/cbom.json'>CBOM</a> - <a href='/api/assets'>Assets API</a></p>"
            "<p>POST /api/scans with targets to run a scan.</p>"
            % (s["readiness_score"], s["total"]))
