"""Demo/sample inventory for PQ-Sentinel dashboard.

Clearly marked: source="demo", owner="demo", evidence={"demo": True}.
Lets a new user see value before scanning anything. Remove with
DELETE /api/demo (demo only) or POST /api/reset (everything).
"""
from __future__ import annotations
from pq_sentinel.models import CryptoAsset, AssetType, Exposure
from pq_sentinel.risk import classify

# name, type, location, algorithm, key_size, protocol, exposure, shelf_life, expiry
_ROWS = [
    ("demo: payments API TLS cert", "server", "api.example-bank.com:443", "RSA", 2048, "TLS 1.3", "internet", 15, "2027-03-01"),
    ("demo: web frontend key exchange", "server", "www.example-bank.com:443", "X25519MLKEM768", None, "TLS 1.3", "internet", 10, None),
    ("demo: mobile backend TLS cert", "server", "mobile.example-bank.com:443", "ECDSA P-256", 256, "TLS 1.3", "internet", 10, "2026-11-15"),
    ("demo: AWS ACM certificate", "cloud", "aws:acm:ap-southeast-1", "RSA", 2048, "TLS", "internet", 15, "2027-01-20"),
    ("demo: AWS KMS key", "cloud", "aws:kms:ap-southeast-1", "AES-256", 256, "KMS", "internal", 20, None),
    ("demo: Lambda JWT signing", "serverless", "aws:lambda:auth-token", "RS256 (RSA)", 2048, "JWT", "internet", 5, None),
    ("demo: repo hard-coded RSA", "repo", "github:example/payments:src/crypto.py:42", "RSA", 1024, "code", "internal", 15, None),
    ("demo: repo ML-DSA experiment", "repo", "github:example/pqc-pilot:sign.py:10", "ML-DSA-65", None, "code", "internal", 5, None),
    ("demo: VPN gateway IKE", "network", "vpn.example-bank.com:500", "ECDH P-384", 384, "IKEv2/IPsec", "internet", 20, None),
    ("demo: load balancer TLS policy", "network", "lb-prod-01:443", "ECDHE X25519", None, "TLS 1.2", "internet", 10, "2027-06-01"),
    ("demo: HSM appliance", "appliance", "hsm-datacentre-rack4", "RSA", 4096, "PKCS#11", "internal", 25, None),
    ("demo: payment terminal fleet", "appliance", "pos-terminals-sg", "ECDSA P-256", 256, "TLS 1.2", "internet", 15, "2028-01-01"),
    ("demo: SaaS CRM TLS", "saas", "crm.vendor.example:443", "X25519MLKEM768", None, "TLS 1.3", "internet", 10, None),
    ("demo: container image OpenSSL", "container", "registry:payments-api:1.4.2", "SHA-256", None, "hash", "internal", 5, None),
]

def demo_assets() -> list[CryptoAsset]:
    assets = []
    for name, atype, loc, algo, ks, proto, expo, shelf, expiry in _ROWS:
        assets.append(CryptoAsset(
            name=name, asset_type=AssetType(atype), location=loc,
            algorithm=algo, key_size=ks, protocol=proto,
            exposure=Exposure(expo), owner="demo", expiry=expiry,
            source="demo", quantum_status=classify(algo, ks),
            shelf_life_years=shelf, evidence={"demo": True}))
    return assets
