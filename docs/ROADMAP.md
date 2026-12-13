# PQ-Sentinel Roadmap

## Phase 0 — Setup
- [x] Name + repo
- [ ] Stack scaffold: Python collectors, FastAPI server, Postgres, Docker Compose
- [ ] Data schema: asset, algorithm, protocol, owner, exposure, expiry, score

## Phase 1 — MVP
- [ ] TLS probe: hybrid ML-KEM detection, cert algorithm/size/expiry
- [ ] Cert/file scanner: PEM, JKS, nginx/SSH configs
- [ ] Risk engine: quantum-vulnerable flag, HNDL priority, readiness score
- [x] Reports: HTML, CycloneDX CBOM, CSV
- [ ] Plug-and-play: `docker compose up`, first scan in 5 minutes, no agents

## Phase 2 — Coverage
- [ ] Repo scanner: hard-coded crypto, JWT, IaC
- [ ] Cloud collectors: AWS ACM/KMS/ALB/Lambda
- [ ] Nessus/Qualys API import
- [x] Dashboard v1: overview, inventory filters/search, scan launcher, downloads, demo data
- [ ] Dashboard: trends, scheduled scans

## Phase 3 — Enterprise
- [ ] Network probe: SSH/IKE, load balancers, firewalls
- [ ] Appliance/SaaS attestation register
- [ ] CI gate, SIEM export, RBAC/audit
- [ ] Azure/GCP collectors

## Design rules
- Collectors outbound-only, read-only; no private keys collected.
- If it needs a manual, redesign it.
