"""Tier 1 repo crypto scanner: local path or GitHub API (env token only).

Findings are pattern evidence (file + line), never secret values:
matched lines are redacted before storage.
"""
from __future__ import annotations
import base64, json, os, re, urllib.request
from pathlib import Path
from pq_sentinel.models import AssetType, Exposure
from .common import make_asset, result

PATTERNS = [
    ("RSA", re.compile(r"\b(RSA|RS256|RS384|RS512|PS256|generateKeyPair\(['\"]rsa|rsa\.GenerateKey|KeyPairGenerator\.getInstance\(['\"]RSA)", re.I)),
    ("ECDSA", re.compile(r"\b(ECDSA|ES256|ES384|ES512|secp256|prime256|P-256|P-384|ecdsa\.GenerateKey)", re.I)),
    ("ECDH/X25519", re.compile(r"\b(ECDH|X25519|Curve25519|createECDH)", re.I)),
    ("DH", re.compile(r"\b(DiffieHellman|createDiffieHellman|DH_generate|getInstance\(['\"]DH)", re.I)),
    ("DSA/Ed25519", re.compile(r"\b(Ed25519|EdDSA|DSA_generate)", re.I)),
    ("ML-KEM", re.compile(r"\b(ML-KEM|MLKEM|Kyber)", re.I)),
    ("ML-DSA", re.compile(r"\b(ML-DSA|MLDSA|Dilithium)", re.I)),
    ("AES-128", re.compile(r"\bAES[-_/ ]?128\b", re.I)),
    ("AES-256", re.compile(r"\bAES[-_/ ]?256\b", re.I)),
    ("SHA1/MD5", re.compile(r"\b(SHA-?1|MD5)\b", re.I)),
    ("TLS<1.2", re.compile(r"\b(TLSv1[._]?[01]\b|SSLv3|TLS_1_[01]\b)", re.I)),
]
DEP_FILES = {"requirements.txt", "package.json", "go.mod", "pom.xml",
             "build.gradle", "Gemfile", "Cargo.toml", "composer.json"}
CRYPTO_DEPS = re.compile(r"(cryptography|pycryptodome|openssl|bouncycastle|node-forge|jsonwebtoken|paramiko|nacl|libsodium|ring|rustls)", re.I)
SKIP_DIRS = {".git", "node_modules", "vendor", "__pycache__", ".venv", "dist", "build"}
MAX_FILE = 512_000

def _redact(line):
    line = re.sub(r"(?i)(key|secret|token|password)\s*[:=]\s*\S+", r"\1=[REDACTED]", line.strip())
    return line[:160]

def scan_text(name, text, provider="repo", location=""):
    assets = []
    for i, line in enumerate(text.splitlines(), 1):
        for algo, pat in PATTERNS:
            if pat.search(line):
                assets.append(make_asset(
                    f"{name}:{i} {algo}", provider, algo,
                    location=f"{location or name}:{i}",
                    asset_type=AssetType.REPO, protocol="code",
                    evidence={"file": name, "line": i, "snippet": _redact(line)}))
                break
    if Path(name).name in DEP_FILES:
        for dep in sorted(set(m.group(1).lower() for m in CRYPTO_DEPS.finditer(text))):
            assets.append(make_asset(
                f"{name} dep {dep}", provider, "unknown",
                location=location or name, asset_type=AssetType.REPO,
                protocol="dependency", evidence={"file": name, "dependency": dep,
                "note": "crypto library present; algorithm depends on usage"}))
    return assets

def collect_repo_path(path):
    root = Path(path)
    if not root.exists() or root.is_symlink():
        return result("repo", [], [f"path does not exist or is a symlink: {path}"])
    assets, errors = [], []
    files = [root] if root.is_file() else [
        p for p in root.rglob("*") if p.is_file()
        and not any(part in SKIP_DIRS for part in p.parts)]
    for p in files[:5000]:
        try:
            if p.is_symlink() or p.stat().st_size > MAX_FILE: continue
            text = p.read_text(encoding="utf-8", errors="strict")
        except Exception:
            continue
        rel = str(p.relative_to(root)) if root.is_dir() else p.name
        assets.extend(scan_text(rel, text, location=f"{path}/{rel}"))
    return result("repo", assets, errors)

def collect_github_repo(full_name, fetcher=None, token=None):
    """full_name = owner/repo. Token from GITHUB_TOKEN env only."""
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", full_name or ""):
        return result("github", [], ["github repo must be owner/repo"])
    token = token if token is not None else os.environ.get("GITHUB_TOKEN", "")
    def fetch(url):
        if fetcher: return fetcher(url)
        req = urllib.request.Request(url, headers={
            "Accept": "application/vnd.github+json",
            **({"Authorization": f"Bearer {token}"} if token else {})})
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read())
    assets, errors = [], []
    try:
        repo = fetch(f"https://api.github.com/repos/{full_name}")
        branch = repo.get("default_branch", "main")
        tree = fetch(f"https://api.github.com/repos/{full_name}/git/trees/{branch}?recursive=1")
    except Exception as e:
        return result("github", [], [f"github {full_name}: {type(e).__name__}: {e}"])
    for item in tree.get("tree", [])[:2000]:
        p = item.get("path", "")
        if item.get("type") != "blob" or (item.get("size") or 0) > MAX_FILE: continue
        if any(part in SKIP_DIRS for part in Path(p).parts): continue
        try:
            blob = fetch(f"https://api.github.com/repos/{full_name}/contents/{p}?ref={branch}")
            text = base64.b64decode(blob.get("content", "")).decode("utf-8", "strict")
        except Exception:
            continue
        assets.extend(scan_text(p, text, provider="github",
                                location=f"github.com/{full_name}/{p}"))
    return result("github", assets, errors)
