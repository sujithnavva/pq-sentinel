import json
from pq_sentinel.models import CryptoAsset, AssetType, Exposure, QuantumStatus
from pq_sentinel.cbom import to_cbom
from pq_sentinel.report import html_report

def _assets():
    return [CryptoAsset(name="api.example.com cert", asset_type=AssetType.SERVER,
            location="api.example.com:443", algorithm="RSA", key_size=2048,
            protocol="TLS/TLSv1.3", exposure=Exposure.INTERNET,
            expiry="2027-01-01", source="tls-probe",
            quantum_status=QuantumStatus.VULNERABLE),
            CryptoAsset(name="vpn kx", asset_type=AssetType.NETWORK,
            location="vpn:500", algorithm="X25519MLKEM768", protocol="IKEv2",
            quantum_status=QuantumStatus.HYBRID)]

def test_cbom_structure():
    cbom=to_cbom(_assets())
    assert cbom["bomFormat"]=="CycloneDX" and cbom["specVersion"]=="1.6"
    assert len(cbom["components"])==2
    c=cbom["components"][0]
    assert c["type"]=="cryptographic-asset"
    assert c["cryptoProperties"]["assetType"]=="algorithm"
    json.dumps(cbom)  # serialisable

def test_html_report():
    h=html_report(_assets())
    assert "api.example.com cert" in h and "vulnerable" in h
    assert "readiness" in h.lower() and "<table" in h

def test_model_roundtrip_and_validation():
    a=_assets()[0]
    b=CryptoAsset.from_dict(a.to_dict())
    assert b.name==a.name and b.quantum_status==a.quantum_status
    assert a.validate()==[]
    bad=CryptoAsset(name="", key_size=-1, expiry="not-a-date")
    assert len(bad.validate())==3
