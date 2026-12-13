"""TLS collector: read-only handshake probe.

Reports certificate algorithm/key/expiry, TLS version, cipher, and whether
hybrid/PQC key exchange (X25519MLKEM768 etc.) is negotiated.

ML-KEM groups need OpenSSL 3.5+. On older OpenSSL the probe still works for
classical data and reports key_exchange="probe-limited" instead of a false
negative. The Docker image ships a newer OpenSSL, enabling full detection.
No private keys are ever requested or stored.
"""
from __future__ import annotations
import argparse, functools, json, re, shutil, socket, ssl, subprocess, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pq_sentinel.models import CryptoAsset, AssetType, Exposure, QuantumStatus, ScanResult
from pq_sentinel.risk import classify

PQC_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
              "MLKEM768", "MLKEM1024", "MLKEM512"]

def openssl_supports_pqc() -> bool:
    return ssl.OPENSSL_VERSION_INFO >= (3, 5, 0)

@functools.lru_cache(maxsize=1)
def openssl_cli_supports_pqc() -> bool:
    """True if the `openssl` CLI on PATH is 3.5+ (ML-KEM groups)."""
    exe = shutil.which("openssl")
    if not exe:
        return False
    try:
        out = subprocess.run([exe, "version"], capture_output=True,
                             text=True, timeout=5).stdout
    except Exception:
        return False
    m = re.search(r"OpenSSL\s+(\d+)\.(\d+)", out)
    return bool(m) and (int(m.group(1)), int(m.group(2))) >= (3, 5)

_GROUP_PATTERNS = [
    re.compile(r"Negotiated\s+(?:TLS[\d.]+\s+)?group:\s*(\S+)", re.I),
    re.compile(r"Server Temp Key:\s*([^,\s]+)", re.I),
    re.compile(r"Peer signature type:.*?\n.*?Negotiated group:\s*(\S+)", re.I | re.S),
]

def parse_negotiated_group(s_client_output: str) -> str | None:
    """Extract the negotiated key-exchange group from s_client output."""
    for pattern in _GROUP_PATTERNS:
        m = pattern.search(s_client_output or "")
        if m:
            return m.group(1).strip()
    return None

def negotiated_group(host: str, port: int, timeout: float = 8.0) -> str | None:
    """Confirm the negotiated group via `openssl s_client` (OpenSSL 3.5+).

    Python's ssl module does not expose the negotiated group, so on a
    3.5+ system we make a second handshake offering hybrid/PQC groups
    first and parse what the server actually picked. Returns None when
    confirmation is not feasible (old OpenSSL, no CLI, handshake error).
    """
    if not openssl_cli_supports_pqc():
        return None
    if not host or host.startswith("-") or any(c.isspace() for c in host):
        return None  # never let a target become an s_client option
    groups = ":".join(PQC_GROUPS + ["X25519", "prime256v1", "secp384r1"])
    try:
        proc = subprocess.run(
            ["openssl", "s_client", "-connect", f"{host}:{port}",
             "-servername", host, "-groups", groups, "-brief"],
            input="", capture_output=True, text=True, timeout=timeout)
    except Exception:
        return None
    return parse_negotiated_group(proc.stdout + proc.stderr)

def _cert_assets(host, port, der, tls_version, cipher, exposure):
    assets=[]; evidence={"tls_version":tls_version,"cipher":cipher}
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, dsa
        cert=x509.load_der_x509_certificate(der)
        pub=cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey): algo, size = "RSA", pub.key_size
        elif isinstance(pub, ec.EllipticCurvePublicKey): algo, size = "ECDSA", pub.curve.key_size
        elif isinstance(pub, ed25519.Ed25519PublicKey): algo, size = "Ed25519", 256
        elif isinstance(pub, ed448.Ed448PublicKey): algo, size = "Ed448", 448
        elif isinstance(pub, dsa.DSAPublicKey): algo, size = "DSA", pub.key_size
        else: algo, size = type(pub).__name__, None
        try: sans=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except Exception: sans=[]
        evidence.update({"issuer":cert.issuer.rfc4514_string(),
                         "subject":cert.subject.rfc4514_string(),"sans":sans,
                         "signature_algorithm":cert.signature_algorithm_oid._name})
        expiry=cert.not_valid_after_utc.date().isoformat()
    except ImportError:
        algo, size, expiry = "unknown", None, None
        evidence["cert_parse"]="cryptography lib not installed"
    assets.append(CryptoAsset(
        name=f"{host}:{port} certificate", asset_type=AssetType.SERVER,
        location=f"{host}:{port}", algorithm=algo, key_size=size,
        protocol=f"TLS/{tls_version}" if tls_version else "TLS",
        exposure=exposure, expiry=expiry, source="tls-probe",
        quantum_status=classify(algo, size), evidence=dict(evidence)))
    return assets

def probe(host: str, port: int = 443, timeout: float = 8.0,
          exposure: Exposure = Exposure.INTERNET) -> ScanResult:
    result=ScanResult(target=f"{host}:{port}", collector="tls-probe")
    ctx=ssl.create_default_context()
    ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE  # inventory, not trust decision
    pqc_offered=False
    if openssl_supports_pqc():
        try:
            ctx.set_ecdh_curve(":".join(PQC_GROUPS+["X25519","prime256v1"]))
            pqc_offered=True
        except Exception:
            pqc_offered=False
    try:
        with socket.create_connection((host,port),timeout=timeout) as sock:
            with ctx.wrap_socket(sock,server_hostname=host) as tls:
                der=tls.getpeercert(binary_form=True)
                version=tls.version(); cipher=tls.cipher()[0] if tls.cipher() else ""
                result.assets.extend(_cert_assets(host,port,der,version,cipher,exposure))
                # Key-exchange asset
                if pqc_offered:
                    group = negotiated_group(host, port, timeout)
                    if group:
                        kx_algo, kx_status = group, classify(group)
                        note = ("negotiated group confirmed via "
                                "openssl s_client (OpenSSL 3.5+)")
                    else:
                        # Offered but unconfirmed: do not claim hybrid.
                        kx_algo = "hybrid offered (unconfirmed)"
                        kx_status = QuantumStatus.UNKNOWN
                        note = ("hybrid groups offered but negotiated group "
                                "could not be confirmed (probe-limited)")
                else:
                    kx_algo, kx_status = "classical (probe-limited)", QuantumStatus.UNKNOWN
                    note=(f"local OpenSSL {ssl.OPENSSL_VERSION} has no ML-KEM; "
                          "hybrid support NOT ruled out — run Docker image (OpenSSL 3.5+)")
                result.assets.append(CryptoAsset(
                    name=f"{host}:{port} key exchange", asset_type=AssetType.SERVER,
                    location=f"{host}:{port}", algorithm=kx_algo,
                    protocol=f"TLS/{version}" if version else "TLS",
                    exposure=exposure, source="tls-probe", quantum_status=kx_status,
                    evidence={"key_exchange_note":note,"cipher":cipher,
                              "openssl":ssl.OPENSSL_VERSION}))
    except Exception as e:
        result.errors.append(f"{host}:{port}: {type(e).__name__}: {e}")
    return result

def main(argv=None):
    ap=argparse.ArgumentParser(description="PQ-Sentinel TLS probe (read-only)")
    ap.add_argument("targets", nargs="+", help="host or host:port")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--internal", action="store_true", help="mark exposure internal")
    args=ap.parse_args(argv)
    exposure=Exposure.INTERNAL if args.internal else Exposure.INTERNET
    results=[]
    for t in args.targets:
        host, _, p = t.partition(":")
        results.append(probe(host, int(p) if p else 443, exposure=exposure))
    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        for r in results:
            print(f"== {r.target} ==")
            for e in r.errors: print("  ERROR", e)
            for a in r.assets:
                print(f"  {a.name}: {a.algorithm} {a.key_size or ''} "
                      f"[{a.quantum_status.value}] expiry={a.expiry or '-'}")
    return 0 if all(not r.errors for r in results) else 1

if __name__=="__main__":
    raise SystemExit(main())
