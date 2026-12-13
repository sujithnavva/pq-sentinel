"""Dashboard v1 API tests: summary, CSV, demo seed/clear, reset, static UI."""
import os, tempfile
os.environ["PQ_SENTINEL_DB"] = tempfile.mktemp(suffix=".db")

import pytest
from fastapi.testclient import TestClient
from server.app import app

client = TestClient(app)

@pytest.fixture(autouse=True)
def clean():
    client.post("/api/reset")
    yield
    client.post("/api/reset")

def test_dashboard_served_at_root():
    r = client.get("/")
    assert r.status_code == 200
    assert "PQ-Sentinel" in r.text and "Readiness score" in r.text
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/styles.css").status_code == 200

def test_summary_empty_then_demo():
    s = client.get("/api/summary").json()
    assert s["total"] == 0 and s["readiness_score"] == 0.0
    r = client.post("/api/demo").json()
    assert r["seeded"] >= 10
    s = client.get("/api/summary").json()
    assert s["total"] == r["seeded"] and s["demo_count"] == r["seeded"]
    assert s["by_status"]["vulnerable"] > 0 and s["by_status"]["hybrid"] > 0
    assert {"server", "cloud", "repo", "network", "appliance", "saas"} <= set(s["by_type"])
    assert s["top_priorities"] and s["top_priorities"][0]["hndl_priority"] >= s["top_priorities"][-1]["hndl_priority"]

def test_demo_assets_marked_and_enriched():
    client.post("/api/demo")
    assets = client.get("/api/assets").json()["assets"]
    assert all(a["demo"] and a["source"] == "demo" for a in assets)
    assert all("hndl_priority" in a and "band" in a for a in assets)

def test_csv_download():
    client.post("/api/demo")
    r = client.get("/api/assets.csv")
    assert r.status_code == 200 and "text/csv" in r.headers["content-type"]
    assert "attachment" in r.headers["content-disposition"]
    lines = r.text.strip().splitlines()
    assert lines[0].startswith("name,asset_type,location,algorithm")
    assert len(lines) > 10 and "demo:" in r.text

def test_clear_demo_keeps_nothing_and_reset():
    client.post("/api/demo")
    r = client.delete("/api/demo").json()
    assert r["removed"] >= 10 and r["summary"]["total"] == 0
    client.post("/api/demo")
    r = client.post("/api/reset").json()
    assert r["summary"]["total"] == 0

def test_scan_unreachable_target_plain_error():
    r = client.post("/api/scans", json={"targets": ["nonexistent.invalid:443"]})
    assert r.status_code == 200
    scan = r.json()["scans"][0]
    assert scan["target"] == "nonexistent.invalid:443"
    assert scan["errors"] or scan["assets"] == []
