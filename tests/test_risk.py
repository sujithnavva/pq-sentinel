from pq_sentinel.models import CryptoAsset, Exposure, QuantumStatus
from pq_sentinel.risk import classify, hndl_priority, readiness_score, summarise

def test_vulnerable():
    for a in ["RSA","ECDSA","ECDH","DSA","Ed25519","X25519","secp256r1","SHA1","MD5"]:
        assert classify(a) == QuantumStatus.VULNERABLE, a

def test_pqc_and_hybrid():
    assert classify("ML-KEM-768") == QuantumStatus.PQC
    assert classify("ML-DSA-65") == QuantumStatus.PQC
    assert classify("SLH-DSA") == QuantumStatus.PQC
    assert classify("X25519MLKEM768") == QuantumStatus.HYBRID
    assert classify("SecP256r1MLKEM768") == QuantumStatus.HYBRID

def test_symmetric():
    assert classify("AES-256") == QuantumStatus.SAFE_SYMMETRIC
    assert classify("AES", 256) == QuantumStatus.SAFE_SYMMETRIC
    assert classify("AES-128") == QuantumStatus.VULNERABLE
    assert classify("SHA-384") == QuantumStatus.SAFE_SYMMETRIC
    assert classify("weird-thing") == QuantumStatus.UNKNOWN

def _asset(status, exposure=Exposure.INTERNET, shelf=10):
    return CryptoAsset(name="a", algorithm="RSA", quantum_status=status,
                       exposure=exposure, shelf_life_years=shelf)

def test_hndl_ordering():
    hi = hndl_priority(_asset(QuantumStatus.VULNERABLE, Exposure.INTERNET, 25))
    lo = hndl_priority(_asset(QuantumStatus.VULNERABLE, Exposure.INTERNAL, 1))
    safe = hndl_priority(_asset(QuantumStatus.PQC))
    assert hi > lo > safe == 0
    assert hi <= 100

def test_readiness_and_summary():
    assets=[_asset(QuantumStatus.PQC), _asset(QuantumStatus.HYBRID),
            _asset(QuantumStatus.VULNERABLE), _asset(QuantumStatus.SAFE_SYMMETRIC)]
    assert readiness_score(assets) == 62.5
    assert readiness_score([]) == 0.0
    s=summarise(assets)
    assert s["total"]==4 and s["by_status"]["vulnerable"]==1
