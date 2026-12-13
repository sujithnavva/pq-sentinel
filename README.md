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
Early development. MVP: TLS + certificate scanning, scoring, reporting,
dashboard v1.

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
```

Tests: `pip install -r requirements-dev.txt && make test`
