"""Shared helpers for Tier 1 collectors.

Credentials rule: env / managed identity / instance role only.
Collectors never accept, store, or log secret values.
"""
from __future__ import annotations
import re
from pq_sentinel.models import AssetType, CryptoAsset, Exposure
from pq_sentinel.risk import classify

SECRET_FIELD = re.compile(r"(secret|password|passwd|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)", re.I)

def reject_secret_fields(body: dict) -> list[str]:
    return [k for k in (body or {}) if SECRET_FIELD.search(str(k))]

def dedupe(assets):
    seen, out = set(), []
    for a in assets:
        fp = a.fingerprint()
        if fp not in seen:
            seen.add(fp); out.append(a)
    return out

def make_asset(name, provider, algorithm="unknown", location="", asset_type=AssetType.CLOUD,
               protocol="", key_size=None, exposure=Exposure.INTERNAL, expiry=None,
               owner="", evidence=None):
    algo = str(algorithm or "unknown")
    return CryptoAsset(
        name=str(name)[:200], asset_type=asset_type, location=str(location)[:300],
        algorithm=algo, key_size=key_size, protocol=protocol, exposure=exposure,
        owner=owner, expiry=expiry, source=f"tier1:{provider}",
        quantum_status=classify(algo, key_size),
        evidence={k: v for k, v in (evidence or {}).items()
                  if not SECRET_FIELD.search(str(k))})

def as_dict(obj):
    if isinstance(obj, dict): return obj
    if hasattr(obj, "as_dict"):
        try: return obj.as_dict()
        except Exception: pass
    out = {}
    for k in dir(obj):
        if k.startswith("_"): continue
        try:
            v = getattr(obj, k)
        except Exception:
            continue
        if not callable(v): out[k] = v
    return out

def get(obj, *keys, default=None):
    d = as_dict(obj) if not isinstance(obj, dict) else obj
    for k in keys:
        if k in d and d[k] not in (None, ""): return d[k]
        # snake_case fallback
        sk = re.sub(r"(?<!^)(?=[A-Z])", "_", k).lower()
        if sk in d and d[sk] not in (None, ""): return d[sk]
    return default

def key_size_from(algorithm, explicit=None):
    if explicit:
        try: return int(explicit)
        except Exception: pass
    m = re.search(r"(2048|3072|4096|256|384|521|128|192)\b", str(algorithm or ""))
    return int(m.group(1)) if m else None

def result(provider, assets, errors):
    assets = dedupe(assets)
    return {"provider": provider, "assets": assets, "errors": errors,
            "asset_count": len(assets)}
