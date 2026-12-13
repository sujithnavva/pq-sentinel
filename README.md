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
`POST /api/scans` (TLS targets) · `POST /api/scans/files` `{"path": "..."}`
(server-side path) · `GET /api/scans` (scan history) · `GET /api/trends`
(readiness over time) · `GET /api/assets` · `GET /api/summary` ·
`GET /api/assets.csv` · `GET /api/report.html` · `GET /api/cbom.json` ·
`POST/DELETE /api/demo` · `POST /api/reset` (clears assets + history).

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
Early development. MVP: TLS + certificate/file scanning, scoring,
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
python3 -m collectors.files.scanner /etc/ssl --internal
python3 -m collectors.files.scanner /etc/nginx --json
```

Tests: `pip install -r requirements-dev.txt && make test`
