"""Tier 1 imports: Nessus .nessus XML, Qualys CSV/XML, generic F5/firewall JSON/CSV."""
from __future__ import annotations
import csv, io, json, re
import xml.etree.ElementTree as ET
from pq_sentinel.models import AssetType, Exposure
from .common import key_size_from, make_asset, result

ALGO_HINTS = [
    ("X25519MLKEM768", r"X25519MLKEM768|ML-?KEM|Kyber"),
    ("RSA", r"\bRSA\b"), ("ECDSA", r"\bECDSA\b"), ("ECDHE", r"\bECDHE\b"),
    ("ECDH", r"\bECDH\b"), ("Ed25519", r"Ed25519"), ("DH", r"Diffie|DHE"),
    ("AES-256", r"AES[- ]?256"), ("AES-128", r"AES[- ]?128"),
    ("3DES", r"3DES|TripleDES"), ("RC4", r"\bRC4\b"),
    ("SHA1", r"SHA-?1\b"), ("MD5", r"\bMD5\b"),
    ("TLS 1.0", r"TLSv? ?1\.0"), ("TLS 1.1", r"TLSv? ?1\.1"),
]
CRYPTO_RE = re.compile(r"(ssl|tls|ssh|cipher|certificate|crypto|rsa|ecd|diffie|key exchange|post.?quantum|ml-?kem)", re.I)

def _algo_from(text, default="unknown"):
    for algo, pat in ALGO_HINTS:
        if re.search(pat, text or "", re.I): return algo
    return default

def _text(v):
    return "" if v is None else str(v)

def parse_nessus(content):
    if isinstance(content, bytes): content = content.decode("utf-8", "replace")
    try: root = ET.fromstring(content)
    except ET.ParseError as e: return result("nessus", [], [f"nessus XML parse error: {e}"])
    assets = []
    for host in root.iter("ReportHost"):
        hostname = host.get("name", "unknown-host")
        for item in host.iter("ReportItem"):
            plugin = item.get("pluginName", "")
            output = _text(item.findtext("plugin_output"))
            if not CRYPTO_RE.search(plugin + " " + output): continue
            port = item.get("port", "")
            algo = _algo_from(plugin + " " + output)
            assets.append(make_asset(
                f"{hostname}:{port} {plugin}"[:200], "nessus", algo,
                location=f"{hostname}:{port}", asset_type=AssetType.SERVER,
                protocol=item.get("svc_name") or "tls",
                key_size=key_size_from(output),
                exposure=Exposure.INTERNET,
                evidence={"plugin_id": item.get("pluginID"), "plugin": plugin,
                          "severity": item.get("severity"),
                          "output": output[:300]}))
    return result("nessus", assets, [])

def parse_qualys(content):
    if isinstance(content, bytes): content = content.decode("utf-8", "replace")
    assets = []
    if content.lstrip().startswith("<"):
        try: root = ET.fromstring(content)
        except ET.ParseError as e: return result("qualys", [], [f"qualys XML parse error: {e}"])
        for vuln in root.iter():
            if vuln.tag.split("}")[-1].lower() not in ("vuln", "vulnerability", "detection"): continue
            fields = {c.tag.split("}")[-1].lower(): _text(c.text) for c in vuln}
            title = fields.get("title") or fields.get("qid") or "qualys finding"
            blob = " ".join(fields.values())
            if not CRYPTO_RE.search(title + blob): continue
            host = fields.get("ip") or fields.get("dns") or fields.get("host") or "unknown-host"
            port = fields.get("port", "")
            assets.append(make_asset(
                f"{host}:{port} {title}"[:200], "qualys", _algo_from(title + blob),
                location=f"{host}:{port}", protocol=fields.get("protocol") or "tls",
                exposure=Exposure.INTERNET,
                evidence={"qid": fields.get("qid"), "severity": fields.get("severity")}))
        return result("qualys", assets, [])
    rows = list(csv.DictReader(io.StringIO(content)))
    for row in rows:
        norm = {re.sub(r"[^a-z0-9]", "", k.lower()): _text(v) for k, v in row.items() if k}
        title = norm.get("title") or norm.get("vulnerability") or norm.get("qid") or ""
        blob = " ".join(norm.values())
        if not CRYPTO_RE.search(title + " " + blob): continue
        host = norm.get("ip") or norm.get("dns") or norm.get("host") or norm.get("hostname") or "unknown-host"
        port = norm.get("port", "")
        assets.append(make_asset(
            f"{host}:{port} {title}"[:200], "qualys", _algo_from(title + blob),
            location=f"{host}:{port}", protocol=norm.get("protocol") or "tls",
            exposure=Exposure.INTERNET,
            evidence={"qid": norm.get("qid"), "severity": norm.get("severity")}))
    return result("qualys", assets, [])

def parse_generic(content, provider="generic"):
    """F5/firewall/device export: JSON list/object or CSV with
    name/host, algorithm/cipher, protocol, port, expiry columns."""
    if isinstance(content, bytes): content = content.decode("utf-8", "replace")
    rows = []
    text = content.strip()
    try:
        if text.startswith(("{", "[")):
            data = json.loads(text)
            rows = data if isinstance(data, list) else data.get("assets") or data.get("items") or [data]
        else:
            rows = list(csv.DictReader(io.StringIO(content)))
    except Exception as e:
        return result(provider, [], [f"{provider} parse error: {type(e).__name__}: {e}"])
    assets = []
    for row in rows:
        if not isinstance(row, dict): continue
        norm = {re.sub(r"[^a-z0-9]", "", str(k).lower()): v for k, v in row.items()}
        name = norm.get("name") or norm.get("host") or norm.get("hostname") or norm.get("device") or "device"
        algo = norm.get("algorithm") or norm.get("cipher") or norm.get("keyexchange") or norm.get("sslprofile") or "unknown"
        port = norm.get("port", "")
        host = norm.get("host") or norm.get("hostname") or norm.get("ip") or name
        assets.append(make_asset(
            f"{name} {algo}"[:200], provider, _algo_from(str(algo), str(algo)),
            location=f"{host}:{port}" if port else str(host),
            asset_type=AssetType.NETWORK,
            protocol=str(norm.get("protocol") or "tls"),
            key_size=key_size_from(algo, norm.get("keysize")),
            exposure=Exposure.INTERNET if str(norm.get("exposure", "")).lower() == "internet" else Exposure.INTERNAL,
            expiry=str(norm.get("expiry") or norm.get("expiration") or "") or None,
            owner=str(norm.get("owner") or ""),
            evidence={"vendor": norm.get("vendor"), "model": norm.get("model")}))
    return result(provider, assets, [])

PARSERS = {"nessus": parse_nessus, "qualys": parse_qualys,
           "generic": parse_generic, "f5": lambda c: parse_generic(c, "f5"),
           "firewall": lambda c: parse_generic(c, "firewall")}
