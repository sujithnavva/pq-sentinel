"""PQ-Sentinel server: FastAPI + SQLite (demo) / Postgres-ready schema.

Endpoints: GET / (dashboard), GET /health, POST /api/scans,
POST /api/scans/files, GET /api/scans (history), GET /api/trends,
GET /api/assets, GET /api/summary, GET /api/assets.csv,
GET /api/report.html, GET /api/cbom.json,
POST /api/demo, DELETE /api/demo, POST /api/reset.
Read-only probing only; no private keys collected.
"""
from __future__ import annotations
import csv, io, json, os, sqlite3, sys, uuid
from collections import Counter
from datetime import datetime, timezone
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
from collectors.files.scanner import scan_path
from collectors.network.scanner import scan_network
from collectors.tier1 import (PARSERS, collect_aws, collect_azure, collect_gcp,
    collect_github_repo, collect_repo_path, reject_secret_fields)
from server.demo import demo_assets

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD_DIR = ROOT / "dashboard"
DB_PATH = os.environ.get("PQ_SENTINEL_DB", str(Path(__file__).parent / "pq_sentinel.db"))
app = FastAPI(title="PQ-Sentinel", version="0.3.0")

def _db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS assets "
                 "(fingerprint TEXT PRIMARY KEY, data TEXT NOT NULL)")
    conn.execute("CREATE TABLE IF NOT EXISTS scans ("
                 "id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, "
                 "kind TEXT NOT NULL, targets TEXT NOT NULL, "
                 "asset_count INTEGER NOT NULL, total_assets INTEGER NOT NULL, "
                 "readiness REAL NOT NULL, errors TEXT NOT NULL DEFAULT '[]')")
    return conn

def _record_scan(kind: str, targets: list, found: int, errors: list) -> dict:
    """Append a scan-history row; readiness reflects the full inventory
    after this scan's assets were stored."""
    summary = _summary(_load())
    entry = {
        "id": uuid.uuid4().hex[:16],
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "kind": kind,
        "targets": targets,
        "asset_count": found,
        "total_assets": summary["total"],
        "readiness": summary["readiness_score"],
        "errors": errors,
    }
    conn = _db()
    conn.execute("INSERT INTO scans VALUES (?,?,?,?,?,?,?,?)",
                 (entry["id"], entry["timestamp"], kind,
                  json.dumps(targets), found, entry["total_assets"],
                  entry["readiness"], json.dumps(errors)))
    conn.commit(); conn.close()
    return entry

def _scan_history() -> list[dict]:
    conn = _db()
    rows = conn.execute(
        "SELECT id, timestamp, kind, targets, asset_count, total_assets, "
        "readiness, errors FROM scans ORDER BY timestamp, rowid").fetchall()
    conn.close()
    return [{"id": r[0], "timestamp": r[1], "kind": r[2],
             "targets": json.loads(r[3]), "asset_count": r[4],
             "total_assets": r[5], "readiness": r[6],
             "errors": json.loads(r[7])} for r in rows]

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
    return {"status": "ok", "service": "pq-sentinel", "version": "0.3.0"}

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
    errors = [e for r in results for e in r["errors"]]
    history = _record_scan("tls", targets, len(all_assets), errors)
    return {"scans": results, "summary": _summary(_load()),
            "history_entry": history}

@app.post("/api/scans/files")
async def create_file_scan(request: Request):
    body = await request.json()
    raw = str(body.get("path", "")).strip()
    if not raw:
        return JSONResponse({"error": "path is required"}, status_code=400)
    path = Path(raw)
    if path.is_symlink() or not path.exists():
        return JSONResponse(
            {"error": f"path does not exist or is a symlink: {raw}"},
            status_code=400)
    # Server-side paths are internal by default.
    exposure = Exposure.INTERNET if body.get("internet") else Exposure.INTERNAL
    result = scan_path(path, exposure=exposure)
    _store(result.assets)
    history = _record_scan("files", [str(path)], len(result.assets),
                           result.errors)
    return {"scan": result.to_dict(), "summary": _summary(_load()),
            "history_entry": history}

@app.post("/api/scans/network")
def create_network_scan(body: dict):
    """Tier 0: no-credentials IP-range / CIDR scan, probes on any port.
    Sync endpoint: FastAPI runs it in a threadpool, so the scanner's
    own event loop never collides with the server's."""

    targets = [str(t).strip() for t in body.get("targets", [])
               if str(t).strip()]
    if not targets:
        return JSONResponse(
            {"error": "targets required (IP, CIDR max /24, or hostname)"},
            status_code=400)
    exposure = None
    if body.get("internal"):
        exposure = Exposure.INTERNAL
    elif body.get("internet"):
        exposure = Exposure.INTERNET
    result = scan_network(
        targets, ports=body.get("ports"),
        timeout=float(body.get("timeout", 1.5)),
        concurrency=int(body.get("concurrency", 100)),
        exposure=exposure)
    if not result["hosts"]:
        return JSONResponse({"error": "; ".join(result["errors"]) or
                             "no valid targets"}, status_code=400)
    _store(result["assets"])
    history = _record_scan("network", targets, len(result["assets"]),
                           result["errors"])
    return {"hosts": result["hosts"], "ports": result["ports"],
            "open_ports": result["open_ports"],
            "assets": [_enriched(a) for a in result["assets"]],
            "errors": result["errors"],
            "summary": _summary(_load()), "history_entry": history}


@app.post("/api/scans/tier1")
def create_tier1_scan(body: dict):
    """Tier 1 read-only collectors. Credentials: env/managed identity only;
    secret fields in the request are rejected, never stored."""
    bad = reject_secret_fields(body)
    if bad:
        return JSONResponse({"error": f"secret fields not accepted: {bad}; "
                            "use env/managed-identity credentials"}, status_code=400)
    provider = str(body.get("provider", "")).lower()
    if provider == "aws":
        out = collect_aws(region=body.get("region") or None)
    elif provider == "azure":
        out = collect_azure(vault_urls=body.get("vault_urls") or None,
                            subscription_id=body.get("subscription_id") or None)
    elif provider == "gcp":
        out = collect_gcp(project=body.get("project") or None,
                          location=body.get("location") or "global")
    elif provider == "repo":
        if not body.get("path"):
            return JSONResponse({"error": "path required for repo provider"}, status_code=400)
        out = collect_repo_path(str(body["path"]))
    elif provider == "github":
        if not body.get("github_repo"):
            return JSONResponse({"error": "github_repo (owner/repo) required"}, status_code=400)
        out = collect_github_repo(str(body["github_repo"]))
    else:
        return JSONResponse({"error": "provider must be aws|azure|gcp|repo|github"},
                            status_code=400)
    _store(out["assets"])
    history = _record_scan(f"tier1:{provider}", [provider],
                           len(out["assets"]), out["errors"])
    return {"provider": provider, "asset_count": len(out["assets"]),
            "assets": [_enriched(a) for a in out["assets"]],
            "errors": out["errors"], "summary": _summary(_load()),
            "history_entry": history}

@app.post("/api/imports/tier1")
def create_tier1_import(body: dict):
    """Import Nessus/Qualys/F5/firewall export content (text, max 5 MB)."""
    bad = reject_secret_fields(body)
    if bad:
        return JSONResponse({"error": f"secret fields not accepted: {bad}"}, status_code=400)
    fmt = str(body.get("format", "")).lower()
    content = body.get("content", "")
    if fmt not in PARSERS:
        return JSONResponse({"error": f"format must be one of {sorted(PARSERS)}"}, status_code=400)
    if not content or len(str(content)) > 5_000_000:
        return JSONResponse({"error": "content required, max 5 MB"}, status_code=400)
    out = PARSERS[fmt](str(content))
    _store(out["assets"])
    history = _record_scan(f"tier1:import:{fmt}", [fmt],
                           len(out["assets"]), out["errors"])
    return {"provider": out["provider"], "asset_count": len(out["assets"]),
            "assets": [_enriched(a) for a in out["assets"]],
            "errors": out["errors"], "summary": _summary(_load()),
            "history_entry": history}

@app.get("/api/scans")
def scan_history():
    history = _scan_history()
    return {"scans": history, "count": len(history)}

@app.get("/api/trends")
def trends():
    points = [{"timestamp": h["timestamp"], "kind": h["kind"],
               "readiness": h["readiness"],
               "asset_count": h["asset_count"],
               "total_assets": h["total_assets"]}
              for h in _scan_history()]
    return {"points": points,
            "latest_readiness": points[-1]["readiness"] if points else None}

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
    conn = _db()
    conn.execute("DELETE FROM assets"); conn.execute("DELETE FROM scans")
    conn.commit(); conn.close()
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
