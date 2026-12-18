# PQ-Sentinel

Post-quantum readiness for organisations: discover where quantum-vulnerable
cryptography lives, score the risk, and get a sequenced migration roadmap.

## What it does
- **Inventory (CBOM):** servers, containers, serverless, repos, cloud,
  network devices, appliances and SaaS — one cryptographic bill of materials.
- **Risk scoring:** quantum-vulnerable flags + harvest-now-decrypt-later
  priority + readiness score.
- **Roadmap:** fixes sequenced by exposure, data shelf-life and deadline.

## Collection
TLS/SSH probes · cert/file scan · code scan · cloud APIs (read-only) ·
Nessus/Qualys import · vendor attestation register.

Implemented collectors:
- **Tier 0 network scanner (no credentials)** — IP range / CIDR (max /24
  by default) / hostname discovery across top enterprise ports or a
  custom port list, then protocol probes on *any* open port: TLS
  (cert/cipher/hybrid ML-KEM), SSH (banner + KEXINIT algorithms),
  STARTTLS (SMTP/IMAP/POP3/FTP), plain HTTP. Results feed the same
  CBOM inventory, HNDL scoring and reports. Metadata endpoints blocked;
  concurrency/timeouts capped.
- **TLS probe** — cert algorithm/key/expiry, TLS version, cipher, and
  hybrid/PQC key exchange. The Docker image (Debian trixie, OpenSSL 3.5)
  confirms the negotiated group via `openssl s_client`; on older OpenSSL
  it reports `probe-limited` instead of a false negative.
- **Cert/file scanner** — walks a directory for PEM/DER certificates,
  PKCS#12/JKS keystore presence (metadata only, never opened),
  private-key file presence (header only, key material never read into
  output), nginx/Apache/OpenSSH crypto config directives, and SSH
  public/host keys. Symlinks are not followed; oversized files skipped.

## API
`POST /api/scans` (TLS targets) · `POST /api/scans/network` `{"targets":["192.168.1.0/24"],"ports":"22,443,8443"}` (Tier 0) · `POST /api/scans/tier1` `{"provider":"aws","region":"ap-southeast-1"}` · `POST /api/imports/tier1` `{"format":"nessus","content":"..."}` · `POST /api/scans/files` `{"path": "..."}`
(server-side path) · `GET /api/scans` (scan history) · `GET /api/trends`
(readiness over time) · `GET /api/assets` · `GET /api/summary` ·
`GET /api/assets.csv` · `GET /api/report.html` · `GET /api/cbom.json` ·
`POST/DELETE /api/demo` · `POST /api/reset` (clears assets + history).

## Collection tiers
- **Tier 0 — no credentials (live):** network discovery + TLS/SSH/
  STARTTLS/HTTP probes on any port. Deploy, scan in 5 minutes.
- **Tier 1 — read-only APIs (live):** AWS (ACM/KMS/ALB/CloudFront/
  API Gateway/Lambda), Azure (Key Vault certs/keys, App Gateway/Front
  Door), GCP (KMS, LB SSL policies/certs), GitHub/local repo crypto
  scan, Nessus `.nessus` + Qualys CSV/XML import, generic F5/firewall
  JSON/CSV import. Credentials from env / managed identity / instance
  role only — never entered in the UI, stored, or logged; secret
  fields in API requests are rejected. Cloud SDKs are optional
  (`pip install boto3 azure-identity azure-keyvault-certificates
  azure-keyvault-keys google-cloud-kms google-cloud-compute`); without
  them the collector returns a clear install hint.
- **Tier 2 — authenticated host scan (planned, optional):** AD/LDAP
  service account (read-only, never domain admin) or lightweight agent
  for certs/configs/keystores. Private keys never collected.
- **Tier 3 — attestation (planned):** HSMs, payment terminals, SaaS and
  vendors via questionnaire + CBOM upload.

## Why now (regulatory mapping)
- **MAS (Singapore, consultation Nov 2026):** financial institutions
  need a cryptographic asset inventory (algorithm, key length, protocol,
  system, dependency), a migration plan by **31 Dec 2027**, critical
  systems migrated by **2030**, all systems by **2034** (earlier for
  CII owners / DSIBs / NETS).
- **CSA:** CII migration plan by 31 Mar 2027, complete by 2031.
- **NIST IR 8547:** quantum-vulnerable public-key crypto deprecated
  after **2030**, disallowed after **2035**; ML-KEM/ML-DSA/SLH-DSA are
  the replacements. Harvest-now-decrypt-later makes long-life data a
  risk today.
PQ-Sentinel Tier 0 produces the Step-1 evidence regulators ask for:
automated cryptographic discovery + CBOM inventory + HNDL priorities.

## Deployment
Self-hosted server/container inside your network. Collectors are
outbound-only and read-only; no private keys are ever collected.

## Outputs
CycloneDX CBOM JSON · HTML/PDF report · CSV · SIEM JSON.

## Dashboard
`docker compose up -d --build`, then open http://localhost:8443 :
readiness score, vulnerable/hybrid/PQC counts, top HNDL risks,
filterable/searchable crypto inventory, TLS scan launcher, and
CBOM / HTML report / CSV downloads. **Load demo data** seeds a clearly
marked sample inventory (server, cloud, repo, network, appliance, SaaS)
so you see value before scanning; clear it with one click.
Dashboard is static HTML/CSS/vanilla JS served by the same container —
no build step. (React migration path kept open for Phase 2+; the API
is the contract.)

## Status
Early development. Tier 0 + Tier 1 collectors live. MVP: TLS + certificate/file scanning, scoring,
reporting, dashboard v1, scan history + readiness trends, CI on push/PR.

## Quickstart (plug-and-play)

```bash
docker compose up -d --build     # server on http://localhost:8443
curl -X POST localhost:8443/api/scans -H 'Content-Type: application/json' \
  -d '{"targets":["example.com"]}'
open http://localhost:8443                  # dashboard
curl localhost:8443/api/cbom.json            # CycloneDX CBOM
```

No Docker? CLI probe (Python 3.12 + `pip install cryptography`):

```bash
python3 -m collectors.tls.probe example.com
python3 -m collectors.tls.probe example.com --json
python3 -m collectors.network.scanner 192.168.1.0/24
python3 -m collectors.network.scanner 10.0.0.5 --ports 22,443,8443,9443 --json
python3 -m collectors.files.scanner /etc/ssl --internal
python3 -m collectors.files.scanner /etc/nginx --json
python3 -m collectors.tier1 aws --region ap-southeast-1
python3 -m collectors.tier1 azure --vault-url https://myvault.vault.azure.net
python3 -m collectors.tier1 gcp --project my-project
python3 -m collectors.tier1 repo /path/to/repo
python3 -m collectors.tier1 github owner/repo   # GITHUB_TOKEN env, optional
python3 -m collectors.tier1 import nessus scan.nessus
python3 -m collectors.tier1 import qualys export.csv
python3 -m collectors.tier1 import f5 devices.json
```

Tests: `pip install -r requirements-dev.txt && make test`
