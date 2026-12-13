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
Self-hosted server/container inside your network. Plug-and-play:
`docker compose up`, first scan in 5 minutes, no agents. Collectors are
outbound-only and read-only; no private keys are ever collected.

## Outputs
CycloneDX CBOM JSON · HTML/PDF report · CSV · SIEM JSON.

## Status
Early development. MVP: TLS + certificate scanning, scoring, reporting.
