import pytest
cryptography = pytest.importorskip("cryptography")
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from collectors.tls.probe import _cert_assets, openssl_supports_pqc
from pq_sentinel.models import Exposure, QuantumStatus

def _self_signed_der():
    key=rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"test.local")])
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name)
          .public_key(key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(datetime.now(timezone.utc))
          .not_valid_after(datetime.now(timezone.utc)+timedelta(days=365))
          .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)

def test_cert_parsing_rsa():
    assets=_cert_assets("test.local",443,_self_signed_der(),"TLSv1.3",
                        "TLS_AES_256_GCM_SHA384",Exposure.INTERNAL)
    a=assets[0]
    assert a.algorithm=="RSA" and a.key_size==2048
    assert a.quantum_status==QuantumStatus.VULNERABLE
    assert a.expiry and a.evidence["issuer"]

def test_openssl_flag_is_bool():
    assert isinstance(openssl_supports_pqc(), bool)
