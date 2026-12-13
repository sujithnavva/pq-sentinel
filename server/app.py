"""PQ-Sentinel server: FastAPI + SQLite (demo) / Postgres-ready schema.

Endpoints: GET / (dashboard), GET /health, POST /api/scans,
GET /api/assets, GET /api/summary, GET /api/assets.csv,
GET /api/report.html, GET /api/cbom.json,
POST /api/demo, DELETE /api/demo, POST /api/reset.
Read-only probing only; no private keys collected.
"""
from __future__ import annotations
import csv, io, json, os, sqlite3, sys
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from pq_sentinel.models import CryptoAsset, Exposure
from pq_sentinel.cbom import to_cbom
from pq_sentinel.report import html_report
from pq_sentinel.risk import summarise, hndl_priority, priority_band
from collectors.tls.probe import probe
from server.demo import demo_assets

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD_DIR = ROOT / "dashboard"
DB_PATH = os.environ.get("PQ_SENTINEL_DB", str(Path(__file__).parent / "pq_sentinel.db"))
app = FastAPI(title="PQ-Sentinel", version="0.2.0")

def _db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS assets "
                 "(fingerprint TEXT PRIMARY KEY, data TEXT NOT NULL)")
    return conn

def _store(assets):
    conn = _db()
    for a in assets:
        conn.execute("INSERT OR REPLACE INTO assets VALUES (?,?)",
                     (a.fingerprint(), json.dumps(a.to_dict())))
    conn.commit(); conn.close()

def _load() -> list[CryptoAsset]:
    conn = _db(); rows = conn.execute("SELECT data FROM assets").fetchall(); conn.close()
    return [CryptoAsset.from_dict(json.loads(r[0])) for r in rows]

def _enriched(a: CryptoAsset) -> dict:
    d = a.to_dict()
    score = hndl_priority(a)
    d["hndl_priority"] = score
    d["band"] = priority_band(score)
    d["demo"] = a.source == "demo"
    return d

def _summary(assets: list[CryptoAsset]) -> dict:
    s = summarise(assets)
    s["by_type"] = dict(Counter(a.asset_type.value for a in assets))
    s["by_exposure"] = dict(Counter(a.exposure.value for a in assets))
    s["demo_count"] = sum(1 for a in assets if a.source == "demo")
    return s

@app.get("/health")
def health():
    return {"status": "ok", "service": "pq-sentinel", "version": "0.2.0"}

@app.post("/api/scans")
async def create_scan(request: Request):
    body = await request.json()
    targets = [str(t).strip() for t in body.get("targets", []) if str(t).strip()]
    exposure = Exposure.INTERNAL if body.get("internal") else Exposure.INTERNET
    results, all_assets = [], []
    for t in targets:
        host, _, p = t.partition(":")
        try:
            r = probe(host, int(p) if p else 443, exposure=exposure)
        except Exception as exc:  # never 500 on a bad target
            results.append({"target": t, "collector": "tls", "assets": [],
                            "errors": [f"{type(exc).__name__}: {exc}"]})
            continue
        results.append(r.to_dict()); all_assets.extend(r.assets)
    _store(all_assets)
    return {"scans": results, "summary": _summary(_load())}

@app.get("/api/assets")
def assets():
    loaded = _load()
    ranked = sorted(loaded, key=hndl_priority, reverse=True)
    return {"assets": [_enriched(a) for a in ranked], "summary": _summary(loaded)}

@app.get("/api/summary")
def summary():
    return _summary(_load())

@app.get("/api/assets.csv")
def assets_csv():
    loaded = sorted(_load(), key=hndl_priority, reverse=True)
    buf = io.StringIO()
    fields = ["name", "asset_type", "location", "algorithm", "key_size",
              "protocol", "exposure", "owner", "expiry", "source",
              "quantum_status", "shelf_life_years", "hndl_priority", "band"]
    w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    w.writeheader()
    for a in loaded:
        w.writerow(_enriched(a))
    return PlainTextResponse(buf.getvalue(), media_type="text/csv", headers={
        "Content-Disposition": "attachment; filename=pq-sentinel-assets.csv"})

@app.get("/api/report.html", response_class=HTMLResponse)
def report():
    return html_report(_load())

@app.get("/api/cbom.json")
def cbom():
    return JSONResponse(to_cbom(_load()), headers={
        "Content-Disposition": "attachment; filename=pq-sentinel-cbom.json"})

@app.post("/api/demo")
def seed_demo():
    demo = demo_assets()
    _store(demo)
    return {"seeded": len(demo), "summary": _summary(_load())}

@app.delete("/api/demo")
def clear_demo():
    conn = _db()
    rows = conn.execute("SELECT fingerprint, data FROM assets").fetchall()
    removed = 0
    for fp, data in rows:
        if json.loads(data).get("source") == "demo":
            conn.execute("DELETE FROM assets WHERE fingerprint=?", (fp,)); removed += 1
    conn.commit(); conn.close()
    return {"removed": removed, "summary": _summary(_load())}

@app.post("/api/reset")
def reset():
    conn = _db(); conn.execute("DELETE FROM assets"); conn.commit(); conn.close()
    return {"removed": "all", "summary": _summary(_load())}

@app.get("/", response_class=HTMLResponse)
def index():
    page = DASHBOARD_DIR / "index.html"
    if page.exists():
        return page.read_text(encoding="utf-8")
    s = _summary(_load())
    return ("<h1>PQ-Sentinel</h1><p>Readiness: <b>%s%%</b> - %s assets</p>"
            % (s["readiness_score"], s["total"]))

if DASHBOARD_DIR.exists():
    app.mount("/static", StaticFiles(directory=DASHBOARD_DIR), name="static")
