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
- [x] Repo scanner: hard-coded crypto patterns + crypto dependencies (local + GitHub API)
- [x] Cloud collectors: AWS ACM/KMS/ALB/CloudFront/API GW/Lambda, Azure Key Vault/App GW/Front Door, GCP KMS/LB SSL (read-only, env/managed-identity creds, optional SDKs)
- [x] Nessus .nessus + Qualys CSV/XML import, generic F5/firewall JSON/CSV import
- [x] Dashboard v1: overview, inventory filters/search, scan launcher, downloads, demo data
- [ ] Dashboard: trends UI (API ready: `/api/trends`), scheduled scans

## Tier model
- **Tier 0 — no credentials:** IP-range discovery, probes on any port.
- **Tier 1 — read-only API keys:** cloud, VA import, repos, devices.
- **Tier 2 — authenticated host scan (optional):** AD/LDAP read-only
  service account or agent; never domain admin, never private keys.
- **Tier 3 — attestation:** HSM / payment terminal / SaaS / vendor register.

## Regulatory drivers
- MAS: crypto inventory + migration plan 2027, critical systems 2030,
  all systems 2034. CSA CII: plan 2027, complete 2031.
- NIST IR 8547: deprecate quantum-vulnerable crypto after 2030,
  disallow after 2035.

## Phase 3 — Enterprise
- [x] Tier 0 network scanner: CIDR/IP/hostname input (max /24 default,
  metadata blocked), async port discovery (top ports + custom),
  TLS/SSH (KEXINIT)/STARTTLS/plain-HTTP probes on any open port,
  API + dashboard, dedupe into CBOM/HNDL inventory
- [ ] IKE/IPsec + UDP probes, load balancers, firewalls
- [ ] Appliance/SaaS attestation register
- [ ] CI gate, SIEM export, RBAC/audit

## Design rules
- Collectors outbound-only, read-only; no private keys collected.
- If it needs a manual, redesign it.
