"""Quantum-risk classification, HNDL priority and readiness scoring."""
from __future__ import annotations
import re
from .models import CryptoAsset, QuantumStatus, Exposure

_VULN = ["RSA","ECDH","ECDHE","ECDSA","DSA","ED25519","ED448","X25519","X448",
         "DH","DIFFIE-HELLMAN","CURVE25519","ELGAMAL","SECP256","SECP384",
         "SECP521","P-256","P-384","P-521","NISTP256","NISTP384","NISTP521",
         "PRIME256","BRAINPOOL","MD5","SHA1","SHA-1","3DES","RC4","DES"]
_PQC  = ["ML-KEM","MLKEM","KYBER","ML-DSA","MLDSA","DILITHIUM","SLH-DSA","SLHDSA",
         "SPHINCS","FALCON","HQC","BIKE","CLASSIC-MCELIECE","SNTRUP"]
_HYBRID_HINT = ["HYBRID"]

def classify(algorithm: str, key_size: int | None = None) -> QuantumStatus:
    """Classify an algorithm string. Hybrid groups (classical+PQC) -> HYBRID."""
    a = (algorithm or "unknown").upper().replace("_","-")
    has_pqc = any(p in a for p in _PQC)
    # strip PQC tokens before checking classical (X25519MLKEM768 contains X25519)
    rest = a
    for p in _PQC: rest = rest.replace(p,"")
    has_classical = any(re.search(r"(?<![A-Z0-9])"+re.escape(v), rest) or v in rest for v in _VULN)
    if has_pqc and (has_classical or any(h in a for h in _HYBRID_HINT)):
        return QuantumStatus.HYBRID
    if has_pqc: return QuantumStatus.PQC
    # Classical public-key present (e.g. ECDHE-RSA-AES256, SHA256withRSA)
    # dominates any symmetric/hash token in the same string.
    if has_classical: return QuantumStatus.VULNERABLE
    # symmetric / hash: safe if strong enough (Grover halves strength)
    if "AES" in a:
        size = key_size or (256 if "256" in a else 192 if "192" in a else 128 if "128" in a else None)
        return QuantumStatus.SAFE_SYMMETRIC if (size or 0) >= 192 else QuantumStatus.VULNERABLE
    if "CHACHA20" in a: return QuantumStatus.SAFE_SYMMETRIC
    if "SHA-384" in a or "SHA384" in a or "SHA-512" in a or "SHA512" in a or "SHA3" in a:
        return QuantumStatus.SAFE_SYMMETRIC
    if "SHA-256" in a or "SHA256" in a: return QuantumStatus.SAFE_SYMMETRIC
    return QuantumStatus.UNKNOWN

_STATUS_WEIGHT = {QuantumStatus.VULNERABLE:1.0, QuantumStatus.UNKNOWN:0.6,
                  QuantumStatus.HYBRID:0.35, QuantumStatus.PQC:0.0,
                  QuantumStatus.SAFE_SYMMETRIC:0.0}

def hndl_priority(asset: CryptoAsset) -> float:
    """0-100. Harvest-now-decrypt-later urgency:
    status weight x exposure x data shelf-life (capped 25y)."""
    w = _STATUS_WEIGHT[asset.quantum_status]
    exposure = 1.0 if asset.exposure == Exposure.INTERNET else 0.55
    shelf = min(asset.shelf_life_years, 25.0) / 25.0          # 0..1
    score = 100 * w * exposure * (0.45 + 0.55 * shelf)
    return round(min(score, 100.0), 1)

def priority_band(score: float) -> str:
    return "critical" if score>=70 else "high" if score>=45 else "medium" if score>=20 else "low"

def readiness_score(assets: list[CryptoAsset]) -> float:
    """% of assets that are PQC / hybrid / safe-symmetric (hybrid counts half)."""
    if not assets: return 0.0
    pts = sum(1.0 if a.quantum_status in (QuantumStatus.PQC, QuantumStatus.SAFE_SYMMETRIC)
              else 0.5 if a.quantum_status == QuantumStatus.HYBRID else 0.0
              for a in assets)
    return round(100 * pts / len(assets), 1)

def summarise(assets: list[CryptoAsset]) -> dict:
    counts = {s.value: 0 for s in QuantumStatus}
    for a in assets: counts[a.quantum_status.value] += 1
    ranked = sorted(assets, key=hndl_priority, reverse=True)
    return {"total": len(assets), "by_status": counts,
            "readiness_score": readiness_score(assets),
            "top_priorities": [{"name":a.name,"algorithm":a.algorithm,
                                "status":a.quantum_status.value,
                                "hndl_priority":hndl_priority(a),
                                "band":priority_band(hndl_priority(a))} for a in ranked[:10]]}
