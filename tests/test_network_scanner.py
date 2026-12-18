"""Tier 0 network scanner tests: parsing + local TLS/SSH/HTTP listeners."""
import socket
import ssl
import struct
import threading
from datetime import datetime, timedelta, timezone

import pytest

from collectors.network.scanner import (parse_ports, parse_targets,
                                        parse_ssh_kexinit, scan_network,
                                        exposure_for, TOP_PORTS)
from pq_sentinel.models import Exposure, QuantumStatus


# ---------------------------------------------------------------- parsing
def test_cidr_expands_and_dedupes():
    hosts, errors = parse_targets(["192.168.1.0/30", "192.168.1.1"])
    assert errors == []
    assert hosts == ["192.168.1.1", "192.168.1.2"]


def test_cidr_over_cap_rejected():
    hosts, errors = parse_targets(["10.0.0.0/16"])
    assert hosts == []
    assert "cap is 256" in errors[0]


def test_metadata_endpoint_blocked_loopback_allowed():
    hosts, errors = parse_targets(["169.254.169.254", "127.0.0.1"])
    assert hosts == ["127.0.0.1"]
    assert any("metadata" in e for e in errors)


def test_hostname_and_invalid():
    hosts, errors = parse_targets(["api.example.com", "not a host!!"])
    assert hosts == ["api.example.com"]
    assert len(errors) == 1


def test_parse_ports():
    assert parse_ports(None)[0] == TOP_PORTS
    ports, errors = parse_ports("22,443,8000-8002")
    assert ports == [22, 443, 8000, 8001, 8002] and errors == []
    ports, errors = parse_ports("99999,abc")
    assert ports == [] and len(errors) == 2


def test_exposure():
    assert exposure_for("192.168.1.5") == Exposure.INTERNAL
    assert exposure_for("127.0.0.1") == Exposure.INTERNAL
    assert exposure_for("8.8.8.8") == Exposure.INTERNET


# ------------------------------------------------------------------- SSH
def _kexinit_packet():
    lists = [b"curve25519-sha256,ecdh-sha2-nistp256",
             b"ssh-ed25519,rsa-sha2-512",
             b"aes256-gcm@openssh.com", b"aes256-gcm@openssh.com",
             b"hmac-sha2-256", b"hmac-sha2-256",
             b"none", b"none", b"", b""]
    payload = bytes([20]) + b"\x00" * 16
    for lst in lists:
        payload += struct.pack(">I", len(lst)) + lst
    payload += b"\x00" + struct.pack(">I", 0)
    pad = 8 - ((len(payload) + 5) % 8)
    packet = struct.pack(">I", len(payload) + pad + 1) + bytes([pad]) \
        + payload + b"\x00" * pad
    return b"SSH-2.0-OpenSSH_9.6\r\n" + packet


def test_parse_ssh_kexinit():
    kex = parse_ssh_kexinit(_kexinit_packet())
    assert kex["kex_algorithms"][0] == "curve25519-sha256"
    assert "ssh-ed25519" in kex["host_key_algorithms"]


def _serve_once(handler):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handler, args=(conn,),
                             daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv, port


def test_scan_ssh_listener():
    packet = _kexinit_packet()

    def handler(conn):
        with conn:
            conn.settimeout(3)
            try:
                conn.sendall(packet)
                conn.recv(1024)
            except OSError:
                pass
    srv, port = _serve_once(handler)
    try:
        result = scan_network(["127.0.0.1"], ports=[port], timeout=2)
    finally:
        srv.close()
    assert result["open_ports"] == [
        {"host": "127.0.0.1", "port": port, "service": "ssh"}]
    algos = [a.algorithm for a in result["assets"]]
    assert any("ed25519" in a.lower() or "curve25519" in a.lower()
               for a in algos)
    assert all(a.quantum_status == QuantumStatus.VULNERABLE
               for a in result["assets"])
    assert all(a.source == "tier0-network" for a in result["assets"])


def test_scan_plain_http_listener():
    def handler(conn):
        with conn:
            conn.settimeout(3)
            try:
                data = conn.recv(2048)
                if data.startswith(b"HEAD"):
                    conn.sendall(b"HTTP/1.1 200 OK\r\nServer: test\r\n\r\n")
            except OSError:
                pass
    srv, port = _serve_once(handler)
    try:
        result = scan_network(["127.0.0.1"], ports=[port], timeout=2)
    finally:
        srv.close()
    assert result["open_ports"][0]["service"] == "http"
    asset = result["assets"][0]
    assert asset.algorithm == "none (plaintext)"
    assert asset.quantum_status == QuantumStatus.VULNERABLE


@pytest.fixture(scope="module")
def tls_server(tmp_path_factory):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(days=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
            .sign(key, hashes.SHA256()))
    tmp = tmp_path_factory.mktemp("tls")
    (tmp / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp / "key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp / "cert.pem", tmp / "key.pem")

    def handler(conn):
        try:
            with ctx.wrap_socket(conn, server_side=True):
                pass
        except Exception:
            pass
    srv, port = _serve_once(handler)
    yield port
    srv.close()


def test_scan_tls_on_custom_port(tls_server):
    result = scan_network(["127.0.0.1"], ports=[tls_server], timeout=3)
    assert result["open_ports"][0]["service"] == "tls"
    cert_assets = [a for a in result["assets"] if a.algorithm == "RSA"]
    assert cert_assets and cert_assets[0].key_size == 2048
    assert cert_assets[0].quantum_status == QuantumStatus.VULNERABLE
    assert cert_assets[0].expiry


def test_scan_closed_port_no_assets():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    result = scan_network(["127.0.0.1"], ports=[port], timeout=0.5)
    assert result["open_ports"] == [] and result["assets"] == []


def test_network_scan_api(tmp_path, monkeypatch):
    import os
    monkeypatch.setenv("PQ_SENTINEL_DB", str(tmp_path / "t.db"))
    import importlib
    import server.app as app_module
    importlib.reload(app_module)
    from fastapi.testclient import TestClient
    client = TestClient(app_module.app)
    # Oversized CIDR -> clear 400, metadata -> 400
    r = client.post("/api/scans/network", json={"targets": ["10.0.0.0/16"]})
    assert r.status_code == 400 and "cap" in r.json()["error"]
    r = client.post("/api/scans/network",
                    json={"targets": ["169.254.169.254"]})
    assert r.status_code == 400
    # Closed localhost port -> 200, no open ports, history recorded
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]; s.close()
    r = client.post("/api/scans/network",
                    json={"targets": ["127.0.0.1"], "ports": [port]})
    assert r.status_code == 200
    body = r.json()
    assert body["open_ports"] == [] and body["hosts"] == ["127.0.0.1"]
    assert body["history_entry"]["kind"] == "network"
