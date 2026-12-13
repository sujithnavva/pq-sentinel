"""Backend tests: file-scan endpoint, scan history, trends, group parser."""
import os
import tempfile
from datetime import datetime, timedelta, timezone

os.environ.setdefault("PQ_SENTINEL_DB", tempfile.mktemp(suffix=".db"))

import pytest
from fastapi.testclient import TestClient

from collectors.tls.probe import parse_negotiated_group
from server.app import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean():
    client.post("/api/reset")
    yield
    client.post("/api/reset")


def _write_cert(directory):
    cryptography = pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.local")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=90))
            .sign(key, hashes.SHA256()))
    (directory / "cert.pem").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM))


def test_file_scan_endpoint(tmp_path):
    _write_cert(tmp_path)
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1.2 TLSv1.3;\n")
    r = client.post("/api/scans/files", json={"path": str(tmp_path)})
    assert r.status_code == 200
    body = r.json()
    assert body["scan"]["collector"] == "file-scanner"
    assert len(body["scan"]["assets"]) >= 2
    assert body["summary"]["total"] >= 2
    entry = body["history_entry"]
    assert entry["kind"] == "files" and entry["targets"] == [str(tmp_path)]
    assert entry["asset_count"] == len(body["scan"]["assets"])
    # Server-side paths default to internal exposure.
    assert all(a["exposure"] == "internal" for a in body["scan"]["assets"])


def test_file_scan_validation():
    assert client.post("/api/scans/files", json={}).status_code == 400
    r = client.post("/api/scans/files", json={"path": "/no/such/path/xyz"})
    assert r.status_code == 400 and "error" in r.json()


def test_scan_history_and_trends(tmp_path):
    assert client.get("/api/scans").json() == {"scans": [], "count": 0}
    assert client.get("/api/trends").json()["points"] == []

    _write_cert(tmp_path)
    client.post("/api/scans/files", json={"path": str(tmp_path)})
    client.post("/api/scans", json={"targets": ["nonexistent.invalid:443"]})

    history = client.get("/api/scans").json()
    assert history["count"] == 2
    kinds = [s["kind"] for s in history["scans"]]
    assert kinds == ["files", "tls"]
    for entry in history["scans"]:
        assert entry["id"] and entry["timestamp"]
        assert "asset_count" in entry and "readiness" in entry

    trends = client.get("/api/trends").json()
    assert len(trends["points"]) == 2
    assert trends["latest_readiness"] == trends["points"][-1]["readiness"]
    # RSA cert in inventory -> readiness below 100.
    assert trends["points"][0]["readiness"] < 100

    # Reset clears history too.
    client.post("/api/reset")
    assert client.get("/api/scans").json()["count"] == 0


def test_parse_negotiated_group():
    assert parse_negotiated_group(
        "Negotiated TLS1.3 group: X25519MLKEM768\n") == "X25519MLKEM768"
    assert parse_negotiated_group(
        "Server Temp Key: X25519, 253 bits\n") == "X25519"
    assert parse_negotiated_group("no group here") is None
    assert parse_negotiated_group("") is None
