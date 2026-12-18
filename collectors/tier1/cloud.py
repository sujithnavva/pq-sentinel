"""Tier 1 cloud collectors: AWS / Azure / GCP, read-only.

Optional SDKs: boto3 / azure-* / google-cloud-* are imported lazily.
Without an SDK (or without env/managed-identity credentials) the
collector returns a clear error instead of crashing. Clients are
injectable dicts so tests mock every provider.
"""
from __future__ import annotations
import os
from pq_sentinel.models import AssetType, Exposure
from .common import get, key_size_from, make_asset, result

# ---------------- AWS ----------------

def _aws_clients(region=None):
    try:
        import boto3
    except ImportError:
        return None, ["boto3 not installed (optional Tier 1 dependency): "
                      "pip install boto3, credentials via env/instance role"]
    session = boto3.session.Session(region_name=region or os.environ.get("AWS_REGION") or "ap-southeast-1")
    return {s: session.client(s) for s in
            ("acm", "kms", "elbv2", "cloudfront", "apigateway", "lambda")}, []

def collect_aws(clients=None, region=None):
    errors = []
    if clients is None:
        clients, errors = _aws_clients(region)
        if clients is None: return result("aws", [], errors)
    assets, region = [], region or os.environ.get("AWS_REGION", "")
    def run(name, fn):
        try: fn()
        except Exception as e: errors.append(f"aws {name}: {type(e).__name__}: {e}")
    def acm():
        c = clients.get("acm")
        if not c: return
        for cert in c.list_certificates().get("CertificateSummaryList", []):
            arn = cert.get("CertificateArn", "")
            detail = {}
            try: detail = c.describe_certificate(CertificateArn=arn).get("Certificate", {})
            except Exception: pass
            algo = detail.get("KeyAlgorithm") or cert.get("KeyAlgorithm") or "RSA"
            expiry = detail.get("NotAfter")
            assets.append(make_asset(
                f"ACM cert {cert.get('DomainName') or arn}", "aws", algo,
                location=arn, protocol="TLS", key_size=key_size_from(algo),
                exposure=Exposure.INTERNET,
                expiry=expiry.isoformat() if hasattr(expiry, "isoformat") else expiry,
                evidence={"domain": cert.get("DomainName"), "region": region,
                          "in_use_by": detail.get("InUseBy", [])}))
    def kms():
        c = clients.get("kms")
        if not c: return
        for k in c.list_keys().get("Keys", []):
            meta = {}
            try: meta = c.describe_key(KeyId=k.get("KeyId")).get("KeyMetadata", {})
            except Exception: pass
            spec = meta.get("KeySpec") or meta.get("CustomerMasterKeySpec") or "SYMMETRIC_DEFAULT"
            algo = "AES-256" if "SYMMETRIC" in spec else spec
            assets.append(make_asset(
                f"KMS key {meta.get('Description') or k.get('KeyId')}", "aws", algo,
                location=meta.get("Arn") or k.get("KeyArn", ""), protocol="KMS",
                key_size=key_size_from(spec), evidence={"key_usage": meta.get("KeyUsage"), "region": region}))
    def elb():
        c = clients.get("elbv2")
        if not c: return
        for lb in c.describe_load_balancers().get("LoadBalancers", []):
            arn = lb.get("LoadBalancerArn", "")
            listeners = []
            try: listeners = c.describe_listeners(LoadBalancerArn=arn).get("Listeners", [])
            except Exception: pass
            for li in listeners or [{}]:
                policy = li.get("SslPolicy") or "unknown"
                assets.append(make_asset(
                    f"ALB {lb.get('LoadBalancerName')} :{li.get('Port','')}", "aws",
                    policy, location=lb.get("DNSName") or arn, protocol="TLS",
                    exposure=Exposure.INTERNET if lb.get("Scheme") == "internet-facing" else Exposure.INTERNAL,
                    evidence={"ssl_policy": policy, "certificates": li.get("Certificates", []), "region": region}))
    def cloudfront():
        c = clients.get("cloudfront")
        if not c: return
        items = c.list_distributions().get("DistributionList", {}).get("Items", [])
        for d in items:
            vc = d.get("ViewerCertificate", {})
            assets.append(make_asset(
                f"CloudFront {d.get('DomainName')}", "aws",
                vc.get("MinimumProtocolVersion") or "TLS", location=d.get("DomainName", ""),
                protocol="TLS", exposure=Exposure.INTERNET,
                evidence={"certificate": vc.get("ACMCertificateArn") or vc.get("IAMCertificateId"),
                          "ssl_support_method": vc.get("SSLSupportMethod")}))
    def apigw():
        c = clients.get("apigateway")
        if not c: return
        for api in c.get_rest_apis().get("items", []):
            assets.append(make_asset(
                f"API Gateway {api.get('name')}", "aws",
                api.get("securityPolicy") or "TLS", location=api.get("id", ""),
                asset_type=AssetType.SERVERLESS, protocol="TLS",
                exposure=Exposure.INTERNET, evidence={"region": region}))
    def lam():
        c = clients.get("lambda")
        if not c: return
        for fn in c.list_functions().get("Functions", []):
            assets.append(make_asset(
                f"Lambda {fn.get('FunctionName')}", "aws", "unknown",
                location=fn.get("FunctionArn", ""), asset_type=AssetType.SERVERLESS,
                protocol="TLS", evidence={"runtime": fn.get("Runtime"), "region": region,
                "note": "TLS terminated by AWS; algorithm not exposed by API"}))
    for name, fn in [("acm", acm), ("kms", kms), ("elbv2", elb),
                     ("cloudfront", cloudfront), ("apigateway", apigw), ("lambda", lam)]:
        run(name, fn)
    return result("aws", assets, errors)

# ---------------- Azure ----------------

def collect_azure(clients=None, vault_urls=None, subscription_id=None):
    errors, assets = [], []
    vault_urls = vault_urls or [v for v in os.environ.get("AZURE_KEY_VAULT_URLS", "").split(",") if v.strip()]
    subscription_id = subscription_id or os.environ.get("AZURE_SUBSCRIPTION_ID", "")
    if clients is None:
        try:
            from azure.identity import DefaultAzureCredential
            from azure.keyvault.certificates import CertificateClient
            from azure.keyvault.keys import KeyClient
        except ImportError:
            return result("azure", [], ["azure SDK not installed (optional Tier 1 dependency): "
                "pip install azure-identity azure-keyvault-certificates azure-keyvault-keys; "
                "credentials via env/managed identity"])
        cred = DefaultAzureCredential()
        clients = {"vaults": [(u, CertificateClient(u, cred), KeyClient(u, cred)) for u in vault_urls]}
        if not vault_urls:
            errors.append("no Key Vault URLs: set AZURE_KEY_VAULT_URLS or pass vault_urls")
        # App Gateway / Front Door need azure-mgmt-network; honest note.
        errors.append("App Gateway/Front Door: install azure-mgmt-network and inject network client, or use generic import")
    for entry in clients.get("vaults", []):
        url, cert_client, key_client = entry
        try:
            for cert in cert_client.list_properties_of_certificates():
                algo = get(cert, "key_type", "KeyType", default="RSA")
                assets.append(make_asset(
                    f"Key Vault cert {get(cert,'name')}", "azure", algo,
                    location=str(get(cert, "id", default=url)), protocol="TLS",
                    key_size=key_size_from(algo, get(cert, "key_size")),
                    expiry=str(get(cert, "expires_on", default="")) or None,
                    evidence={"vault": url}))
        except Exception as e: errors.append(f"azure keyvault certs {url}: {type(e).__name__}: {e}")
        try:
            for key in key_client.list_properties_of_keys():
                kty = get(key, "key_type", "kty", default="RSA")
                algo = "AES-256" if str(kty).lower() in ("oct", "oct-hsm") else kty
                assets.append(make_asset(
                    f"Key Vault key {get(key,'name')}", "azure", algo,
                    location=str(get(key, "id", default=url)), protocol="KeyVault",
                    key_size=key_size_from(algo, get(key, "key_size")),
                    evidence={"vault": url}))
        except Exception as e: errors.append(f"azure keyvault keys {url}: {type(e).__name__}: {e}")
    for gw in clients.get("app_gateways", []):
        policy = get(gw, "ssl_policy", "SslPolicy", default={}) or {}
        assets.append(make_asset(
            f"App Gateway {get(gw,'name')}", "azure",
            get(policy, "policy_name", "min_protocol_version", default="TLS"),
            location=str(get(gw, "id", default="")), protocol="TLS",
            asset_type=AssetType.NETWORK, exposure=Exposure.INTERNET,
            evidence={"subscription": subscription_id}))
    for fd in clients.get("front_doors", []):
        assets.append(make_asset(
            f"Front Door {get(fd,'name')}", "azure",
            get(fd, "minimum_tls_version", "MinimumTlsVersion", default="TLS"),
            location=str(get(fd, "host_name", "id", default="")), protocol="TLS",
            asset_type=AssetType.NETWORK, exposure=Exposure.INTERNET,
            evidence={"subscription": subscription_id}))
    return result("azure", assets, errors)

# ---------------- GCP ----------------

def collect_gcp(clients=None, project=None, location="global"):
    errors, assets = [], []
    project = project or os.environ.get("GOOGLE_CLOUD_PROJECT") or os.environ.get("GCP_PROJECT", "")
    if clients is None:
        try:
            from google.cloud import kms_v1, compute_v1
        except ImportError:
            return result("gcp", [], ["google-cloud SDK not installed (optional Tier 1 dependency): "
                "pip install google-cloud-kms google-cloud-compute; credentials via ADC env"])
        if not project:
            return result("gcp", [], ["GCP project required: pass project or set GOOGLE_CLOUD_PROJECT"])
        clients = {"kms": kms_v1.KeyManagementServiceClient(),
                   "ssl_policies": compute_v1.SslPoliciesClient(),
                   "ssl_certificates": compute_v1.SslCertificatesClient()}
    if clients.get("kms") is not None:
        try:
            parent = f"projects/{project}/locations/{location}"
            rings = clients["kms"].list_key_rings(parent=parent) if project else []
            for ring in rings:
                ring_name = get(ring, "name", default=str(ring))
                for key in clients["kms"].list_crypto_keys(parent=ring_name):
                    algo = get(key, "algorithm", default=None)
                    if algo is None:
                        vt = get(key, "version_template", default={}) or {}
                        algo = get(vt, "algorithm", default="GOOGLE_SYMMETRIC_ENCRYPTION")
                    algo = str(algo)
                    norm = "AES-256" if "SYMMETRIC" in algo else algo
                    assets.append(make_asset(
                        f"GCP KMS {str(get(key,'name',default='')).split('/')[-1]}", "gcp", norm,
                        location=str(get(key, "name", default="")), protocol="KMS",
                        key_size=key_size_from(algo), evidence={"project": project}))
        except Exception as e: errors.append(f"gcp kms: {type(e).__name__}: {e}")
    for kind, label in (("ssl_policies", "SSL policy"), ("ssl_certificates", "SSL certificate")):
        client = clients.get(kind)
        if client is None: continue
        try:
            items = client.list(project=project) if project else []
            for item in items:
                algo = get(item, "min_tls_version", "type", default="TLS")
                assets.append(make_asset(
                    f"GCP {label} {get(item,'name')}", "gcp", algo,
                    location=str(get(item, "self_link", "id", default="")), protocol="TLS",
                    asset_type=AssetType.NETWORK, exposure=Exposure.INTERNET,
                    expiry=str(get(item, "expire_time", default="")) or None,
                    evidence={"project": project, "profile": get(item, "profile")}))
        except Exception as e: errors.append(f"gcp {kind}: {type(e).__name__}: {e}")
    return result("gcp", assets, errors)
