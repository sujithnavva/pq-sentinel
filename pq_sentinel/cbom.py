"""CycloneDX 1.6 CBOM export."""
from __future__ import annotations
import uuid
from datetime import datetime, timezone
from .models import CryptoAsset

_ASSET_KIND = {"vulnerable":"algorithm","hybrid":"algorithm","pqc":"algorithm",
               "safe-symmetric":"algorithm","unknown":"algorithm"}

def to_cbom(assets: list[CryptoAsset], org: str = "PQ-Sentinel") -> dict:
    components=[]
    for a in assets:
        comp={
          "type":"cryptographic-asset",
          "bom-ref": a.fingerprint(),
          "name": a.name,
          "cryptoProperties":{
            "assetType":"algorithm",
            "algorithmProperties":{
              "primitive": _primitive(a.algorithm),
              "parameterSetIdentifier": str(a.key_size) if a.key_size else a.algorithm,
              "nistQuantumSecurityLevel": _nist_level(a),
            },
          },
          "properties":[
            {"name":"pq-sentinel:quantum-status","value":a.quantum_status.value},
            {"name":"pq-sentinel:asset-type","value":a.asset_type.value},
            {"name":"pq-sentinel:location","value":a.location},
            {"name":"pq-sentinel:protocol","value":a.protocol},
            {"name":"pq-sentinel:exposure","value":a.exposure.value},
            {"name":"pq-sentinel:source","value":a.source},
          ],
        }
        if a.expiry:
            comp["properties"].append({"name":"pq-sentinel:expiry","value":a.expiry})
        components.append(comp)
    return {
      "bomFormat":"CycloneDX","specVersion":"1.6",
      "serialNumber":f"urn:uuid:{uuid.uuid4()}","version":1,
      "metadata":{"timestamp":datetime.now(timezone.utc).isoformat(),
                  "tools":[{"vendor":"PQ-Sentinel","name":"pq-sentinel","version":"0.1.0"}],
                  "component":{"type":"application","name":org}},
      "components":components,
    }

def _primitive(algo: str) -> str:
    a=(algo or "").upper()
    if any(x in a for x in ("ML-KEM","KYBER","ECDH","X25519","DH")): return "key-agree"
    if any(x in a for x in ("ML-DSA","SLH-DSA","ECDSA","ED25519","DSA","RSA")): return "signature"
    if "AES" in a or "CHACHA" in a: return "block-cipher" if "AES" in a else "stream-cipher"
    if "SHA" in a or "MD5" in a: return "hash"
    return "unknown"

def _nist_level(a: CryptoAsset) -> int:
    s=a.quantum_status.value
    if s in ("vulnerable","unknown"): return 0
    if "1024" in a.algorithm or "ML-DSA-87" in a.algorithm.upper(): return 5
    if "768" in a.algorithm: return 3
    if s in ("pqc","hybrid"): return 1
    return 0
