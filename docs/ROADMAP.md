# PQ-Sentinel Roadmap

## Phase 0 — Setup
- [x] Name + repo
- [x] Stack scaffold: Python collectors, FastAPI server, SQLite (Postgres profile in Compose), Docker Compose
- [x] Data schema: asset, algorithm, protocol, owner, exposure, expiry, score

## Phase 1 — MVP
- [x] TLS probe: hybrid ML-KEM detection (OpenSSL 3.5 image, negotiated-group confirmation), cert algorithm/size/expiry
- [x] Cert/file scanner: PEM/DER, PKCS#12/JKS presence, nginx/Apache/OpenSSH configs, SSH public keys
- [x] Risk engine: quantum-vulnerable flag, HNDL priority, readiness score
- [x] Reports: HTML, CycloneDX CBOM, CSV
- [x] Plug-and-play: `docker compose up`, first scan in 5 minutes, no agents
- [x] Scan history + readiness trends API
- [x] CI: GitHub Actions pytest on push/PR

## Phase 2 — Coverage
- [ ] Repo scanner: hard-coded crypto, JWT, IaC
- [ ] Cloud collectors: AWS ACM/KMS/ALB/Lambda
- [ ] Nessus/Qualys API import
- [x] Dashboard v1: overview, inventory filters/search, scan launcher, downloads, demo data
- [ ] Dashboard: trends UI (API ready: `/api/trends`), scheduled scans

## Phase 3 — Enterprise
- [ ] Network probe: SSH/IKE, load balancers, firewalls
- [ ] Appliance/SaaS attestation register
- [ ] CI gate, SIEM export, RBAC/audit
- [ ] Azure/GCP collectors

## Design rules
- Collectors outbound-only, read-only; no private keys collected.
- If it needs a manual, redesign it.
