"""Cert/file scanner tests: certs, keystores, configs, SSH keys, safety."""
import base64
import json
import os
import struct
from datetime import datetime, timedelta, timezone

import pytest

cryptography = pytest.importorskip("cryptography")
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID

from collectors.files.scanner import scan_path
from pq_sentinel.models import Exposure, QuantumStatus


def _make_cert(tmp_path, name="cert.pem", key_size=2048):
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.local")])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=365))
            .sign(key, hashes.SHA256()))
    pem = cert.public_bytes(serialization.Encoding.PEM)
    der = cert.public_bytes(serialization.Encoding.DER)
    (tmp_path / name).write_bytes(pem)
    return key, pem, der


def _by_name(result, needle):
    return [a for a in result.assets if needle in a.name]


def test_pem_and_der_certificates(tmp_path):
    _, pem, der = _make_cert(tmp_path)
    (tmp_path / "cert.der").write_bytes(der)
    (tmp_path / "bundle.pem").write_bytes(pem + pem)  # two certs, one file
    result = scan_path(tmp_path)
    certs = [a for a in result.assets if a.protocol == "X.509"]
    assert len(certs) == 4
    assert all(a.algorithm == "RSA" and a.key_size == 2048 for a in certs)
    assert all(a.quantum_status == QuantumStatus.VULNERABLE for a in certs)
    assert all(a.expiry and a.evidence["issuer"] for a in certs)
    assert all(a.source == "file-scanner" for a in result.assets)


def test_keystore_metadata_only(tmp_path):
    (tmp_path / "app.jks").write_bytes(b"\xfe\xed\xfe\xed" + b"\x00" * 64)
    (tmp_path / "tls.p12").write_bytes(b"\x30\x82\x00\x00" + b"\x00" * 64)
    result = scan_path(tmp_path)
    stores = _by_name(result, "keystore")
    assert len(stores) == 2
    assert {a.evidence["format"] for a in stores} == {"JKS", "PKCS#12"}
    assert all(a.quantum_status == QuantumStatus.UNKNOWN for a in stores)
    assert all("not inspected" in a.evidence["contents"] for a in stores)


def test_private_key_presence_never_leaks_material(tmp_path):
    key, _, _ = _make_cert(tmp_path)
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    (tmp_path / "server.key").write_bytes(pem)
    result = scan_path(tmp_path)
    hits = _by_name(result, "private key")
    assert len(hits) == 1 and hits[0].evidence["private_key_present"]
    blob = json.dumps(result.to_dict())
    # No base64 key material anywhere in the output.
    secret_line = pem.decode().splitlines()[1]
    assert secret_line not in blob


def test_nginx_config(tmp_path):
    (tmp_path / "nginx.conf").write_text(
        "server {\n"
        "  ssl_protocols TLSv1.2 TLSv1.3;\n"
        "  ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n"
        "  ssl_ecdh_curve X25519MLKEM768:X25519;\n"
        "}\n")
    (tmp_path / "legacy.conf").write_text(
        "ssl_protocols TLSv1 TLSv1.2;\n")  # legacy enabled; nginx detected by directive
    result = scan_path(tmp_path)
    by_directive = {a.evidence["directive"]: a for a in result.assets
                    if "directive" in a.evidence and "legacy" not in a.location}
    assert by_directive["ssl_ciphers"].quantum_status == QuantumStatus.VULNERABLE
    assert by_directive["ssl_ecdh_curve"].quantum_status == QuantumStatus.HYBRID
    assert by_directive["ssl_protocols"].quantum_status == QuantumStatus.UNKNOWN
    legacy = [a for a in result.assets if "legacy" in a.location]
    assert legacy and legacy[0].quantum_status == QuantumStatus.VULNERABLE


def test_apache_config(tmp_path):
    (tmp_path / "httpd.conf").write_text(
        "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n"
        "SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256\n")
    result = scan_path(tmp_path)
    by_directive = {a.evidence["directive"]: a for a in result.assets}
    # Disabled legacy protocols are not a finding.
    assert by_directive["SSLProtocol"].quantum_status == QuantumStatus.UNKNOWN
    assert by_directive["SSLCipherSuite"].quantum_status == QuantumStatus.VULNERABLE


def test_openssh_config(tmp_path):
    (tmp_path / "sshd_config").write_text(
        "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
        "Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com\n"
        "MACs hmac-sha2-256-etm@openssh.com\n"
        "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512\n")
    result = scan_path(tmp_path)
    by_directive = {a.evidence["directive"]: a for a in result.assets}
    assert by_directive["KexAlgorithms"].quantum_status == QuantumStatus.HYBRID
    assert by_directive["Ciphers"].quantum_status == QuantumStatus.SAFE_SYMMETRIC
    assert by_directive["MACs"].quantum_status == QuantumStatus.SAFE_SYMMETRIC
    assert by_directive["HostKeyAlgorithms"].quantum_status == QuantumStatus.VULNERABLE

    (tmp_path / "sshd_config").write_text(
        "KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n")
    result = scan_path(tmp_path)
    kex = [a for a in result.assets
           if a.evidence.get("directive") == "KexAlgorithms"][0]
    assert kex.quantum_status == QuantumStatus.VULNERABLE


def _ssh_blob(key_type: bytes, *fields: bytes) -> str:
    blob = b"".join(struct.pack(">I", len(f)) + f for f in (key_type, *fields))
    return base64.b64encode(blob).decode()


def test_ssh_public_keys(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    nums = key.public_key().public_numbers()
    rsa_line = "ssh-rsa " + _ssh_blob(
        b"ssh-rsa",
        nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big"),
        nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")) + " user@host"
    (tmp_path / "id_rsa.pub").write_text(rsa_line + "\n")
    ed = ed25519.Ed25519PrivateKey.generate().public_key()
    raw = ed.public_bytes(serialization.Encoding.Raw,
                          serialization.PublicFormat.Raw)
    (tmp_path / "id_ed25519.pub").write_text(
        "ssh-ed25519 " + _ssh_blob(b"ssh-ed25519", raw) + " user@host\n")
    result = scan_path(tmp_path)
    keys = _by_name(result, "SSH public key")
    assert len(keys) == 2
    rsa_asset = [a for a in keys if a.algorithm == "RSA"][0]
    assert rsa_asset.key_size == 3072
    assert rsa_asset.quantum_status == QuantumStatus.VULNERABLE
    assert "user@host" not in json.dumps(result.to_dict())


def test_symlinks_not_followed_and_size_cap(tmp_path):
    _make_cert(tmp_path)
    outside = tmp_path.parent / "outside.pem"
    outside.write_bytes((tmp_path / "cert.pem").read_bytes())
    os.symlink(outside, tmp_path / "link.pem")
    os.symlink(tmp_path.parent, tmp_path / "linkdir")
    (tmp_path / "big.pem").write_bytes(b"x" * (6 * 1024 * 1024))
    result = scan_path(tmp_path)
    assert len([a for a in result.assets if a.protocol == "X.509"]) == 1
    assert any("too large" in e for e in result.errors)


def test_missing_path_and_single_file(tmp_path):
    result = scan_path(tmp_path / "nope")
    assert result.assets == [] and result.errors
    _make_cert(tmp_path)
    result = scan_path(tmp_path / "cert.pem", exposure=Exposure.INTERNET)
    assert len(result.assets) == 1
    assert result.assets[0].exposure == Exposure.INTERNET
