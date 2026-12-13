"""Cert/file collector: read-only filesystem crypto inventory.

Walks a directory (or single file) and inventories:
  * X.509 certificates (PEM bundles and DER)
  * PKCS#12 / JKS keystore *presence* (metadata only — never opened,
    no password attempted, no private-key material extracted or output)
  * private-key file presence (header detection only; key bytes are
    never parsed, stored, or emitted)
  * nginx / Apache TLS config directives
  * OpenSSH config directives (sshd_config / ssh_config)
  * SSH public / host keys (.pub)

Symlinks are never followed. Oversized files and unreadable entries are
skipped with a recorded error rather than aborting the scan.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import json
import os
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pq_sentinel.models import (AssetType, CryptoAsset, Exposure,
                                QuantumStatus, ScanResult)
from pq_sentinel.risk import classify

SOURCE = "file-scanner"
MAX_FILE_BYTES = 5 * 1024 * 1024        # certs/configs/keys we actually read
MAX_KEYSTORE_BYTES = 64 * 1024 * 1024   # metadata-only, stat + magic bytes
MAX_FILES = 10_000
MAX_DEPTH = 12
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv",
             ".tox", ".mypy_cache", ".pytest_cache"}

_CERT_EXTS = {".pem", ".crt", ".cer", ".der", ".cert"}
_KEYSTORE_EXTS = {".p12": "PKCS#12", ".pfx": "PKCS#12",
                  ".jks": "JKS", ".keystore": "JKS"}
_JKS_MAGIC = b"\xfe\xed\xfe\xed"
_JCEKS_MAGIC = b"\xce\xce\xce\xce"

# --- config directives -------------------------------------------------------
# (regex, protocol, kind) — kind "protocol" gets legacy-TLS handling.
_NGINX = [
    (re.compile(r"^\s*ssl_protocols\s+([^;]+);", re.M), "TLS", "protocol"),
    (re.compile(r"^\s*ssl_ciphers\s+([^;]+);", re.M), "TLS", "cipher"),
    (re.compile(r"^\s*ssl_ecdh_curve\s+([^;]+);", re.M), "TLS", "kex"),
]
_APACHE = [
    (re.compile(r"^\s*SSLProtocol\s+(.+)$", re.M), "TLS", "protocol"),
    (re.compile(r"^\s*SSLCipherSuite\s+(.+)$", re.M), "TLS", "cipher"),
    (re.compile(r"^\s*SSLOpenSSLConfCmd\s+Curves\s+(.+)$", re.M), "TLS", "kex"),
]
_OPENSSH = [
    (re.compile(r"^\s*KexAlgorithms\s*=?\s*(\S+)", re.M), "SSH", "kex"),
    (re.compile(r"^\s*Ciphers\s*=?\s*(\S+)", re.M), "SSH", "cipher"),
    (re.compile(r"^\s*MACs\s*=?\s*(\S+)", re.M), "SSH", "mac"),
    (re.compile(r"^\s*HostKeyAlgorithms\s*=?\s*(\S+)", re.M), "SSH", "hostkey"),
    (re.compile(r"^\s*PubkeyAcceptedAlgorithms\s*=?\s*(\S+)", re.M), "SSH", "hostkey"),
]
_LEGACY_TLS = re.compile(r"\b(SSLv2|SSLv3|TLSv1(?:\.0|\.1)?)\b(?!-)")
# OpenSSH hybrid/PQ KEX names classify() may not know.
_SSH_PQ_HYBRID = ("sntrup761x25519", "mlkem768x25519", "x25519mlkem768")


def _asset(name, location, algorithm, protocol, exposure, *,
           key_size=None, expiry=None, status=None, evidence=None):
    return CryptoAsset(
        name=name, asset_type=AssetType.SERVER, location=str(location),
        algorithm=algorithm, key_size=key_size, protocol=protocol,
        exposure=exposure, expiry=expiry, source=SOURCE,
        quantum_status=status if status is not None else classify(algorithm, key_size),
        evidence=evidence or {})


# --- certificates ------------------------------------------------------------

def _cert_asset(cert, path, exposure, index=0):
    from cryptography.hazmat.primitives.asymmetric import (dsa, ec, ed25519,
                                                            ed448, rsa)
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        algo, size = "RSA", pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        algo, size = "ECDSA", pub.curve.key_size
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        algo, size = "Ed25519", 256
    elif isinstance(pub, ed448.Ed448PublicKey):
        algo, size = "Ed448", 448
    elif isinstance(pub, dsa.DSAPublicKey):
        algo, size = "DSA", pub.key_size
    else:
        algo, size = type(pub).__name__, None
    from cryptography import x509
    try:
        sans = (cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
                .value.get_values_for_type(x509.DNSName))
    except Exception:
        sans = []
    suffix = f" #{index + 1}" if index else ""
    return _asset(
        f"{path.name} certificate{suffix}", path, algo, "X.509", exposure,
        key_size=size, expiry=cert.not_valid_after_utc.date().isoformat(),
        evidence={"issuer": cert.issuer.rfc4514_string(),
                  "subject": cert.subject.rfc4514_string(), "sans": sans,
                  "signature_algorithm": cert.signature_algorithm_oid._name,
                  "serial": format(cert.serial_number, "x")})


def _scan_cert_bytes(data: bytes, path: Path, exposure, result: ScanResult):
    """PEM bundle (possibly several certs) or single DER cert."""
    try:
        from cryptography import x509
    except ImportError:
        result.errors.append(f"{path}: cryptography lib not installed")
        return
    blocks = re.findall(
        rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
        data, re.S)
    if blocks:
        for i, block in enumerate(blocks):
            try:
                cert = x509.load_pem_x509_certificate(block)
                result.assets.append(_cert_asset(cert, path, exposure, i))
            except Exception as exc:
                result.errors.append(f"{path}: cert #{i + 1} parse failed: {exc}")
        return
    if path.suffix.lower() in _CERT_EXTS:
        try:
            cert = x509.load_der_x509_certificate(data)
            result.assets.append(_cert_asset(cert, path, exposure))
        except Exception:
            pass  # not a DER cert; other detectors may still apply


# --- keystores / private-key presence (metadata only) ------------------------

def _scan_keystore(path: Path, exposure, result: ScanResult):
    fmt = _KEYSTORE_EXTS[path.suffix.lower()]
    evidence = {"format": fmt, "size_bytes": path.stat().st_size,
                "contents": "not inspected (metadata only)",
                "may_contain_private_keys": True}
    try:
        with path.open("rb") as fh:
            magic = fh.read(4)
        if magic == _JKS_MAGIC:
            evidence["format"] = "JKS"
        elif magic == _JCEKS_MAGIC:
            evidence["format"] = "JCEKS"
    except OSError as exc:
        result.errors.append(f"{path}: {exc}")
        return
    result.assets.append(_asset(
        f"{path.name} keystore", path, f"{evidence['format']} keystore",
        "keystore", exposure, status=QuantumStatus.UNKNOWN, evidence=evidence))


def _scan_private_key_presence(data: bytes, path: Path, exposure,
                               result: ScanResult):
    # Header match only. Key material is never parsed or emitted.
    m = re.search(rb"-----BEGIN ([A-Z ]*PRIVATE KEY)-----", data)
    if not m:
        return
    kind = m.group(1).decode("ascii", "replace").strip()
    algo = {"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "ECDSA",
            "DSA PRIVATE KEY": "DSA"}.get(kind, "private key (algorithm unknown)")
    result.assets.append(_asset(
        f"{path.name} private key", path, algo, "private-key file", exposure,
        status=classify(algo) if algo in ("RSA", "ECDSA", "DSA")
        else QuantumStatus.UNKNOWN,
        evidence={"private_key_present": True, "pem_header": kind,
                  "note": "presence only; key material not read or stored"}))


# --- SSH public keys -----------------------------------------------------------

_SSH_ALGOS = {
    "ssh-rsa": "RSA", "rsa-sha2-256": "RSA", "rsa-sha2-512": "RSA",
    "ssh-dss": "DSA", "ssh-ed25519": "Ed25519",
    "ecdsa-sha2-nistp256": "ECDSA", "ecdsa-sha2-nistp384": "ECDSA",
    "ecdsa-sha2-nistp521": "ECDSA",
    "sk-ssh-ed25519@openssh.com": "Ed25519",
    "sk-ecdsa-sha2-nistp256@openssh.com": "ECDSA",
}


def _ssh_key_size(key_type: str, blob: bytes) -> int | None:
    """Key size from the wire blob (public data only)."""
    try:
        def read_str(buf, off):
            (n,) = struct.unpack(">I", buf[off:off + 4])
            return buf[off + 4:off + 4 + n], off + 4 + n
        _, off = read_str(blob, 0)               # algorithm name
        if key_type in ("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"):
            _, off = read_str(blob, off)         # e
            n, _ = read_str(blob, off)           # modulus
            return int.from_bytes(n, "big").bit_length()
        if "nistp256" in key_type:
            return 256
        if "nistp384" in key_type:
            return 384
        if "nistp521" in key_type:
            return 521
        if "ed25519" in key_type:
            return 256
    except Exception:
        return None
    return None


def _scan_ssh_pubkey(text: str, path: Path, exposure, result: ScanResult):
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        key_type = parts[0].removesuffix("-cert-v01@openssh.com")
        algo = _SSH_ALGOS.get(key_type)
        if not algo:
            continue
        try:
            blob = base64.b64decode(parts[1], validate=True)
        except (binascii.Error, ValueError):
            result.errors.append(f"{path}: invalid base64 in SSH public key")
            continue
        size = _ssh_key_size(key_type, blob)
        result.assets.append(_asset(
            f"{path.name} SSH public key", path, algo, "SSH", exposure,
            key_size=size,
            evidence={"ssh_key_type": parts[0],
                      "certificate": parts[0].endswith("-cert-v01@openssh.com")}))


# --- config files --------------------------------------------------------------

def _config_status(kind: str, value: str) -> QuantumStatus:
    v = value.lower()
    if kind == "protocol" and _LEGACY_TLS.search(value):
        # Legacy TLS enabled (even alongside 1.2/1.3) is a finding. Note:
        # "TLSv1.2" contains "TLSv1" — the regex requires word boundary
        # handling above; double-check 1.2/1.3-only configs stay clean.
        legacy = [t for t in re.findall(r"(SSLv2|SSLv3|TLSv1(?:\.\d)?)", value)
                  if t not in ("TLSv1.2", "TLSv1.3")]
        # Apache style: "all -SSLv3 -TLSv1" disables legacy — not a finding.
        enabled = [t for t in legacy
                   if not re.search(r"-\s*" + re.escape(t) + r"\b", value)]
        if enabled:
            return QuantumStatus.VULNERABLE
        # TLS 1.2/1.3-only: protocol version alone says nothing about
        # key exchange (hybrid groups are a separate directive/asset).
        return QuantumStatus.UNKNOWN
    if any(h in v for h in _SSH_PQ_HYBRID):
        return QuantumStatus.HYBRID
    if "mlkem" in v or "ml-kem" in v:
        return classify(value)
    # Strong-only cipher/MAC lists.
    if kind in ("cipher", "mac"):
        weak = ("rc4", "3des", "des-", "md5", "sha1", "null", "export",
                "aes128", "aes-128")
        if any(w in v for w in weak):
            return QuantumStatus.VULNERABLE
        # TLS cipher suites naming classical key exchange/auth
        # (ECDHE-RSA-AES256...) are quantum-vulnerable despite AES-256.
        if kind == "cipher" and any(t in v for t in
                                    ("ecdhe", "rsa", "dhe-", "ecdh")):
            return QuantumStatus.VULNERABLE
        if any(s in v for s in ("aes256", "aes-256", "chacha20",
                                "sha2-256", "sha2-512", "sha384", "sha512")):
            return QuantumStatus.SAFE_SYMMETRIC
    return classify(value)


def _scan_config(text: str, path: Path, exposure, result: ScanResult):
    name = path.name.lower()
    groups = []
    if "nginx" in name or "ssl_protocols" in text or "ssl_ciphers" in text:
        groups.append(("nginx", _NGINX))
    if name in ("httpd.conf", "apache2.conf") or "SSLProtocol" in text \
            or "SSLCipherSuite" in text:
        groups.append(("apache", _APACHE))
    if name in ("sshd_config", "ssh_config") or re.search(
            r"^\s*(KexAlgorithms|HostKeyAlgorithms)\b", text, re.M):
        groups.append(("openssh", _OPENSSH))
    seen = set()
    for server, directives in groups:
        for pattern, protocol, kind in directives:
            for m in pattern.finditer(text):
                value = " ".join(m.group(1).split()).strip(" ;\"'")
                directive = m.group(0).strip().split()[0].rstrip("=")
                if (directive, value) in seen or not value:
                    continue
                seen.add((directive, value))
                result.assets.append(_asset(
                    f"{path.name} {directive}", path, value[:200], protocol,
                    exposure, status=_config_status(kind, value),
                    evidence={"server": server, "directive": directive,
                              "value": value[:500]}))


# --- walker --------------------------------------------------------------------

def _scan_file(path: Path, exposure, result: ScanResult):
    try:
        size = path.stat().st_size
    except OSError as exc:
        result.errors.append(f"{path}: {exc}")
        return
    if path.suffix.lower() in _KEYSTORE_EXTS:
        if size > MAX_KEYSTORE_BYTES:
            result.errors.append(f"{path}: keystore too large ({size} bytes), skipped")
            return
        _scan_keystore(path, exposure, result)
        return
    if size > MAX_FILE_BYTES:
        result.errors.append(f"{path}: too large ({size} bytes), skipped")
        return
    try:
        data = path.read_bytes()
    except OSError as exc:
        result.errors.append(f"{path}: {exc}")
        return
    _scan_cert_bytes(data, path, exposure, result)
    _scan_private_key_presence(data, path, exposure, result)
    # Text detectors: configs + SSH public keys. Binary files decode-fail
    # or simply match nothing.
    text = data.decode("utf-8", "ignore")
    if path.suffix.lower() == ".pub" or text.lstrip().startswith(
            ("ssh-", "ecdsa-", "sk-")):
        _scan_ssh_pubkey(text, path, exposure, result)
    _scan_config(text, path, exposure, result)


def scan_path(root: str | Path,
              exposure: Exposure = Exposure.INTERNAL) -> ScanResult:
    """Scan a file or directory tree. Read-only; symlinks not followed."""
    root = Path(root)
    result = ScanResult(target=str(root), collector=SOURCE)
    if root.is_symlink():
        result.errors.append(f"{root}: symlink not followed")
        return result
    if not root.exists():
        result.errors.append(f"{root}: path does not exist")
        return result
    if root.is_file():
        _scan_file(root, exposure, result)
        return result

    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        depth = len(Path(dirpath).relative_to(root).parts)
        dirnames[:] = [d for d in dirnames
                       if d not in SKIP_DIRS
                       and not (Path(dirpath) / d).is_symlink()]
        if depth >= MAX_DEPTH:
            dirnames[:] = []
        for name in sorted(filenames):
            if count >= MAX_FILES:
                result.errors.append(f"file cap {MAX_FILES} reached; scan truncated")
                return result
            count += 1
            path = Path(dirpath) / name
            if path.is_symlink():
                continue  # never follow symlinks
            _scan_file(path, exposure, result)
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="PQ-Sentinel cert/file scanner (read-only, metadata only)")
    ap.add_argument("paths", nargs="+", help="file or directory to scan")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--internal", action="store_true",
                    help="mark exposure internal (default: internet)")
    args = ap.parse_args(argv)
    exposure = Exposure.INTERNAL if args.internal else Exposure.INTERNET
    results = [scan_path(p, exposure=exposure) for p in args.paths]
    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        for r in results:
            print(f"== {r.target} ==")
            for e in r.errors:
                print("  ERROR", e)
            for a in r.assets:
                print(f"  {a.name}: {a.algorithm} {a.key_size or ''} "
                      f"[{a.quantum_status.value}] expiry={a.expiry or '-'}")
    return 0 if all(not r.errors for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
