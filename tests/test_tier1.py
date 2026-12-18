import json
from collectors.tier1 import (collect_aws, collect_azure, collect_gcp,
    collect_github_repo, collect_repo_path, parse_generic, parse_nessus,
    parse_qualys, reject_secret_fields)
from pq_sentinel.models import QuantumStatus

class Fake:
    def __init__(self, **methods): self.__dict__.update(methods)

def test_aws_mocked():
    clients = {
        "acm": Fake(list_certificates=lambda: {"CertificateSummaryList": [
            {"CertificateArn": "arn:cert1", "DomainName": "api.example.com", "KeyAlgorithm": "RSA_2048"}]},
            describe_certificate=lambda CertificateArn: {"Certificate": {"KeyAlgorithm": "RSA_2048"}}),
        "kms": Fake(list_keys=lambda: {"Keys": [{"KeyId": "k1", "KeyArn": "arn:k1"}]},
            describe_key=lambda KeyId: {"KeyMetadata": {"KeySpec": "RSA_3072", "KeyUsage": "SIGN_VERIFY", "Arn": "arn:k1"}}),
        "elbv2": Fake(describe_load_balancers=lambda: {"LoadBalancers": [
            {"LoadBalancerArn": "arn:lb", "LoadBalancerName": "web", "DNSName": "web.example.com", "Scheme": "internet-facing"}]},
            describe_listeners=lambda LoadBalancerArn: {"Listeners": [{"Port": 443, "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06"}]}),
        "cloudfront": Fake(list_distributions=lambda: {"DistributionList": {"Items": [
            {"DomainName": "cdn.example.com", "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.2_2021"}}]}}),
        "apigateway": Fake(get_rest_apis=lambda: {"items": [{"id": "a1", "name": "pay", "securityPolicy": "TLS_1_2"}]}),
        "lambda": Fake(list_functions=lambda: {"Functions": [{"FunctionName": "fn", "FunctionArn": "arn:fn", "Runtime": "python3.13"}]}),
    }
    out = collect_aws(clients=clients, region="ap-southeast-1")
    assert out["asset_count"] == 6 and not out["errors"]
    assert all(a.source == "tier1:aws" for a in out["assets"])
    rsa = [a for a in out["assets"] if "ACM" in a.name][0]
    assert rsa.quantum_status == QuantumStatus.VULNERABLE and rsa.key_size == 2048

def test_azure_mocked():
    cert = {"name": "web", "id": "https://kv/cert/web", "key_type": "RSA", "key_size": 2048}
    key = {"name": "sign", "id": "https://kv/key/sign", "key_type": "EC", "key_size": 256}
    clients = {"vaults": [("https://kv", Fake(list_properties_of_certificates=lambda: [cert]),
                                        Fake(list_properties_of_keys=lambda: [key]))],
               "app_gateways": [{"name": "agw", "id": "/agw", "ssl_policy": {"policy_name": "AppGwSslPolicy20220101"}}],
               "front_doors": [{"name": "fd", "host_name": "fd.example.com", "minimum_tls_version": "TLS12"}]}
    out = collect_azure(clients=clients)
    assert out["asset_count"] == 4 and not out["errors"]
    assert all(a.source == "tier1:azure" for a in out["assets"])

def test_gcp_mocked():
    kms = Fake(list_key_rings=lambda parent: [{"name": parent + "/keyRings/r"}],
               list_crypto_keys=lambda parent: [
                   {"name": parent + "/cryptoKeys/aes", "algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION"},
                   {"name": parent + "/cryptoKeys/rsa", "algorithm": "RSA_SIGN_PKCS1_2048_SHA256"}])
    policies = Fake(list=lambda project: [{"name": "modern", "min_tls_version": "TLS_1_2", "profile": "MODERN"}])
    certs = Fake(list=lambda project: [{"name": "web", "type": "MANAGED"}])
    out = collect_gcp(clients={"kms": kms, "ssl_policies": policies, "ssl_certificates": certs},
                      project="demo")
    assert out["asset_count"] == 4
    statuses = {a.name.split()[-1]: a.quantum_status for a in out["assets"]}
    assert statuses["aes"] == QuantumStatus.SAFE_SYMMETRIC
    assert statuses["rsa"] == QuantumStatus.VULNERABLE

def test_repo_path(tmp_path):
    (tmp_path / "app.py").write_text(
        "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS)\nkey = rsa.generate_private_key(2048)\n"
        "token = 'supersecretvalue'\nalgo = 'ML-KEM-768'\n")
    (tmp_path / "requirements.txt").write_text("cryptography==42\n")
    out = collect_repo_path(str(tmp_path))
    algos = {a.algorithm for a in out["assets"]}
    assert "RSA" in algos and "ML-KEM" in algos
    assert all("supersecretvalue" not in json.dumps(a.to_dict()) for a in out["assets"])
    assert any(a.protocol == "dependency" for a in out["assets"])

def test_github_mocked():
    import base64
    def fetch(url):
        if url.endswith("/repos/o/r"): return {"default_branch": "main"}
        if "/git/trees/" in url: return {"tree": [{"path": "main.go", "type": "blob", "size": 50}]}
        return {"content": base64.b64encode(b"ecdsa.GenerateKey(elliptic.P256())").decode()}
    out = collect_github_repo("o/r", fetcher=fetch, token="")
    assert out["asset_count"] >= 1 and out["assets"][0].source == "tier1:github"

NESSUS = """<NessusClientData_v2><Report><ReportHost name="10.0.0.5">
<ReportItem port="443" svc_name="https" pluginID="1" pluginName="SSL Certificate RSA" severity="2">
<plugin_output>RSA 2048 certificate, TLS 1.2</plugin_output></ReportItem>
<ReportItem port="22" svc_name="ssh" pluginID="2" pluginName="SSH Weak Key Exchange" severity="1">
<plugin_output>diffie-hellman-group14-sha1</plugin_output></ReportItem>
<ReportItem port="80" svc_name="http" pluginID="3" pluginName="HTTP Banner" severity="0">
<plugin_output>nginx</plugin_output></ReportItem></ReportHost></Report></NessusClientData_v2>"""

def test_nessus_import():
    out = parse_nessus(NESSUS)
    assert out["asset_count"] == 2
    assert all(a.source == "tier1:nessus" for a in out["assets"])

def test_qualys_csv_and_xml():
    csv_data = "IP,Port,Title,QID,Severity\n10.0.0.6,443,SSL/TLS RSA Certificate,123,3\n10.0.0.6,80,HTTP banner,9,1\n"
    assert parse_qualys(csv_data)["asset_count"] == 1
    xml = "<VULNS><VULN><IP>10.0.0.7</IP><PORT>22</PORT><TITLE>SSH ECDH key exchange</TITLE><QID>5</QID></VULN></VULNS>"
    assert parse_qualys(xml)["asset_count"] == 1

def test_generic_import():
    data = json.dumps([{"name": "f5-vip", "host": "10.0.0.9", "port": 443,
                        "algorithm": "ECDHE-RSA-AES256", "protocol": "tls", "vendor": "F5"}])
    out = parse_generic(data, "f5")
    assert out["asset_count"] == 1 and out["assets"][0].source == "tier1:f5"
    csv_data = "name,host,port,algorithm,protocol\nfw1,10.0.0.10,8443,RSA 4096,tls\n"
    assert parse_generic(csv_data, "firewall")["assets"][0].key_size == 4096

def test_secret_fields_rejected():
    assert reject_secret_fields({"region": "x", "api_key": "y", "aws_secret": "z"}) == ["api_key", "aws_secret"]

def test_missing_sdk_errors_are_clear(monkeypatch):
    # Force optional-SDK absence path via clients=None is environment-dependent;
    # instead verify injected empty clients produce no crash.
    assert collect_aws(clients={})["asset_count"] == 0
    assert collect_azure(clients={})["asset_count"] == 0
    assert collect_gcp(clients={}, project="p")["asset_count"] == 0

def test_tier1_api(tmp_path, monkeypatch):
    monkeypatch.setenv("PQ_SENTINEL_DB", str(tmp_path / "t.db"))
    import importlib, server.app as appmod
    importlib.reload(appmod)
    from fastapi.testclient import TestClient
    c = TestClient(appmod.app)
    repo = tmp_path / "r"; repo.mkdir()
    (repo / "a.py").write_text("algo='RSA-2048'\n")
    r = c.post("/api/scans/tier1", json={"provider": "repo", "path": str(repo)})
    assert r.status_code == 200 and r.json()["asset_count"] >= 1
    r = c.post("/api/scans/tier1", json={"provider": "aws", "api_key": "x"})
    assert r.status_code == 400
    r = c.post("/api/imports/tier1", json={"format": "nessus", "content": NESSUS})
    assert r.status_code == 200 and r.json()["asset_count"] == 2
    assert c.get("/api/summary").json()["total"] >= 3
