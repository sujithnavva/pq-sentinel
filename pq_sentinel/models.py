"""Data model for PQ-Sentinel crypto inventory."""
from __future__ import annotations
import hashlib, uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum

class AssetType(str, Enum):
    SERVER="server"; CONTAINER="container"; SERVERLESS="serverless"; REPO="repo"
    CLOUD="cloud"; NETWORK="network"; APPLIANCE="appliance"; SAAS="saas"

class Exposure(str, Enum):
    INTERNET="internet"; INTERNAL="internal"

class QuantumStatus(str, Enum):
    VULNERABLE="vulnerable"; HYBRID="hybrid"; PQC="pqc"
    SAFE_SYMMETRIC="safe-symmetric"; UNKNOWN="unknown"

@dataclass
class CryptoAsset:
    name: str
    asset_type: AssetType = AssetType.SERVER
    location: str = ""
    algorithm: str = "unknown"
    key_size: int | None = None
    protocol: str = ""
    exposure: Exposure = Exposure.INTERNAL
    owner: str = ""
    expiry: str | None = None          # ISO date
    source: str = "manual"             # collector name
    quantum_status: QuantumStatus = QuantumStatus.UNKNOWN
    shelf_life_years: float = 5.0      # data shelf-life for HNDL scoring
    evidence: dict = field(default_factory=dict)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    discovered_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def validate(self) -> list[str]:
        errs=[]
        if not self.name: errs.append("name required")
        if self.key_size is not None and self.key_size<=0: errs.append("key_size must be positive")
        if self.shelf_life_years<0: errs.append("shelf_life_years must be >= 0")
        if self.expiry:
            try: datetime.fromisoformat(self.expiry.replace("Z","+00:00"))
            except ValueError: errs.append(f"expiry not ISO date: {self.expiry}")
        return errs

    def fingerprint(self) -> str:
        raw=f"{self.asset_type}|{self.location}|{self.algorithm}|{self.protocol}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        d=asdict(self)
        for k in ("asset_type","exposure","quantum_status"): d[k]=getattr(self,k).value
        d["fingerprint"]=self.fingerprint()
        return d

    @classmethod
    def from_dict(cls, d: dict) -> "CryptoAsset":
        d=dict(d); d.pop("fingerprint",None)
        if "asset_type" in d: d["asset_type"]=AssetType(d["asset_type"])
        if "exposure" in d: d["exposure"]=Exposure(d["exposure"])
        if "quantum_status" in d: d["quantum_status"]=QuantumStatus(d["quantum_status"])
        return cls(**{k:v for k,v in d.items() if k in cls.__dataclass_fields__})

@dataclass
class ScanResult:
    target: str
    collector: str
    assets: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    def to_dict(self):
        return {"target":self.target,"collector":self.collector,
                "assets":[a.to_dict() for a in self.assets],
                "errors":self.errors,"started_at":self.started_at}
