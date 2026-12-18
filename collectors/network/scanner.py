"""Tier 0 enterprise network scanner — no credentials required.

Discovers open TCP ports across user-supplied IP ranges / CIDR blocks /
hostnames and probes whatever is listening, on ANY port (enterprise apps
rarely live only on 443):

  - TLS handshake      cert algorithm/size/expiry, TLS version, cipher,
                       hybrid ML-KEM key exchange (OpenSSL 3.5+, else
                       honest ``probe-limited`` — never a false negative)
  - SSH                banner + KEXINIT name-lists (kex / host-key /
                       cipher / MAC algorithms) parsed from the wire
  - STARTTLS           SMTP / IMAP / POP3 / LDAP upgrade detection,
                       then a TLS handshake for the certificate
  - Plain HTTP / other banner fingerprint; plaintext services are
                       flagged quantum-vulnerable (no encryption at all)

Safety: defensive, read-only probes only. No credentials, no private
keys, no exploitation. Only user-supplied targets are scanned. Cloud
metadata endpoints are blocked. Range size, port count, concurrency and
timeouts are capped so a scan cannot become a flood.
"""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import re
import socket
import ssl
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from pq_sentinel.models import (AssetType, CryptoAsset, Exposure,
                                QuantumStatus, ScanResult)
from pq_sentinel.risk import classify
from collectors.tls.probe import probe as tls_probe

# Common enterprise service ports (custom app ports included on purpose).
TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 389, 443, 445,
             465, 587, 636, 993, 995, 1433, 1521, 2049, 2376, 3000, 3306,
             3389, 5000, 5222, 5432, 5671, 5900, 5986, 6379, 6443, 7001,
             8000, 8006, 8080, 8443, 8888, 9000, 9092, 9200, 11211,
             15672, 27017]

MAX_HOSTS = 256          # one /24 by default
MAX_PORTS = 1024
MAX_CONCURRENCY = 256
BLOCKED_IPS = {"169.254.169.254",   # cloud instance metadata (AWS/Azure/GCP)
               "100.100.100.200",   # Alibaba metadata
               "fd00:ec2::254"}     # AWS IMDS IPv6
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)"
    r"(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")
_STARTTLS_PORTS = {25: "smtp", 587: "smtp", 143: "imap", 110: "pop3",
                   389: "ldap", 5222: "xmpp", 21: "ftp"}


# ---------------------------------------------------------------- parsing
def parse_targets(targets: list[str], max_hosts: int = MAX_HOSTS
                  ) -> tuple[list[str], list[str]]:
    """Expand CIDR / IP / hostname inputs. Returns (hosts, errors).

    CIDR blocks larger than ``max_hosts`` are rejected with a clear error
    (default cap = /24). Loopback/private ranges are allowed (internal
    enterprise scanning + lab testing); metadata endpoints are blocked.
    """
    hosts: list[str] = []
    errors: list[str] = []
    seen: set[str] = set()
    for raw in targets or []:
        t = str(raw).strip()
        if not t:
            continue
        if "/" in t:
            try:
                net = ipaddress.ip_network(t, strict=False)
            except ValueError:
                errors.append(f"invalid CIDR: {t}")
                continue
            if net.num_addresses > max_hosts:
                errors.append(
                    f"{t} is {net.num_addresses} addresses; cap is "
                    f"{max_hosts} (one /24). Split the range or raise "
                    f"max_hosts deliberately.")
                continue
            for ip in net.hosts() if net.num_addresses > 2 else net:
                _add_host(str(ip), hosts, seen, errors)
        else:
            try:
                ip = ipaddress.ip_address(t)
                _add_host(str(ip), hosts, seen, errors)
                continue
            except ValueError:
                pass
            if _HOSTNAME_RE.match(t) and not t[0].isdigit():
                _add_host(t.lower(), hosts, seen, errors)
            else:
                errors.append(f"invalid target (IP, CIDR or hostname): {t}")
        if len(hosts) > max_hosts:
            errors.append(f"target list exceeds cap of {max_hosts} hosts")
            hosts = hosts[:max_hosts]
            break
    return hosts, errors


def _add_host(host, hosts, seen, errors):
    if host in BLOCKED_IPS:
        errors.append(f"blocked metadata endpoint: {host}")
        return
    if host not in seen:
        seen.add(host)
        hosts.append(host)


def parse_ports(spec=None) -> tuple[list[int], list[str]]:
    """Accept None (top ports), a list, or '22,443,8000-8010' string."""
    if spec is None or spec == "" or spec == []:
        return list(TOP_PORTS), []
    ports: list[int] = []
    errors: list[str] = []
    items = spec if isinstance(spec, (list, tuple)) else str(spec).split(",")
    for item in items:
        s = str(item).strip()
        if not s:
            continue
        try:
            if "-" in s:
                lo, hi = (int(x) for x in s.split("-", 1))
                if lo > hi:
                    raise ValueError
                ports.extend(range(lo, hi + 1))
            else:
                ports.append(int(s))
        except ValueError:
            errors.append(f"invalid port spec: {s}")
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        errors.append(f"ports out of range 1-65535: {bad[:5]}")
        ports = [p for p in ports if 1 <= p <= 65535]
    ports = sorted(set(ports))
    if len(ports) > MAX_PORTS:
        errors.append(f"port list exceeds cap of {MAX_PORTS}")
        ports = ports[:MAX_PORTS]
    return ports, errors


def exposure_for(host: str) -> Exposure:
    """Private / loopback / link-local = internal, public = internet."""
    try:
        ip = ipaddress.ip_address(host)
        return (Exposure.INTERNAL if ip.is_private or ip.is_loopback
                or ip.is_link_local else Exposure.INTERNET)
    except ValueError:
        return Exposure.INTERNET  # hostname: assume reachable surface


# ------------------------------------------------------------------- SSH
def parse_ssh_kexinit(data: bytes) -> dict | None:
    """Parse an SSH KEXINIT packet (RFC 4253) into algorithm name-lists."""
    # Skip banner line(s) before the binary packet.
    idx = data.find(b"\x00")
    # Binary packet starts after the banner CRLF; find first plausible
    # packet: uint32 length, padding byte, message type 20.
    for start in range(0, max(0, len(data) - 6)):
        length = struct.unpack(">I", data[start:start + 4])[0]
        if 16 <= length <= 35000 and start + 4 + length <= len(data) \
                and data[start + 5] == 20:
            pkt = data[start + 6:start + 4 + length]
            break
    else:
        return None
    try:
        pos = 16  # cookie
        lists = []
        for _ in range(10):
            n = struct.unpack(">I", pkt[pos:pos + 4])[0]
            pos += 4
            lists.append(pkt[pos:pos + n].decode("ascii", "replace")
                         .split(",") if n else [])
            pos += n
    except Exception:
        return None
    keys = ["kex_algorithms", "host_key_algorithms", "encryption_c2s",
            "encryption_s2c", "mac_c2s", "mac_s2c", "compression_c2s",
            "compression_s2c", "languages_c2s", "languages_s2c"]
    return dict(zip(keys, lists))


def _ssh_assets(host, port, banner, kex, exposure):
    assets = []
    evidence = {"banner": banner, "service": "ssh"}
    if kex:
        evidence.update({k: v for k, v in kex.items() if v})
    host_keys = (kex or {}).get("host_key_algorithms", [])
    kex_algos = (kex or {}).get("kex_algorithms", [])
    # Prefer a PQC/hybrid signal if present; otherwise report host-key type.
    algo = next((a for a in kex_algos + host_keys
                 if "mlkem" in a.lower() or "sntrup" in a.lower()), None) \
        or (host_keys[0] if host_keys else "SSH (algorithms unknown)")
    assets.append(CryptoAsset(
        name=f"{host}:{port} SSH", asset_type=AssetType.SERVER,
        location=f"{host}:{port}", algorithm=algo, protocol="SSH",
        exposure=exposure, source="tier0-network",
        quantum_status=classify(algo), evidence=evidence))
    if kex_algos and algo not in kex_algos:
        kx = kex_algos[0]
        assets.append(CryptoAsset(
            name=f"{host}:{port} SSH key exchange",
            asset_type=AssetType.SERVER, location=f"{host}:{port}",
            algorithm=kx, protocol="SSH", exposure=exposure,
            source="tier0-network", quantum_status=classify(kx),
            evidence=dict(evidence)))
    return assets


# --------------------------------------------------------------- probing
async def _open(host, port, timeout):
    return await asyncio.wait_for(
        asyncio.open_connection(host, port), timeout)


async def _banner(host, port, timeout):
    """Read whatever the service volunteers; send nothing."""
    try:
        reader, writer = await _open(host, port, timeout)
    except Exception:
        return None, b""
    data = b""
    try:
        data = await asyncio.wait_for(reader.read(4096),
                                      min(timeout, 0.8))
    except Exception:
        pass
    finally:
        writer.close()
    return True, data or b""


async def _ssh_probe(host, port, timeout):
    try:
        reader, writer = await _open(host, port, timeout)
    except Exception:
        return "", None
    banner, data = "", b""
    try:
        writer.write(b"SSH-2.0-PQSentinel_1.0\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(8192), timeout)
        first = data.split(b"\r\n", 1)[0].decode("ascii", "replace")
        if first.startswith("SSH-"):
            banner = first.strip()
            # KEXINIT may arrive in a second read.
            if parse_ssh_kexinit(data) is None:
                try:
                    more = await asyncio.wait_for(reader.read(8192),
                                                  min(timeout, 1.0))
                    data += more or b""
                except Exception:
                    pass
    except Exception:
        pass
    finally:
        writer.close()
    return banner, parse_ssh_kexinit(data) if banner else None


def _starttls_sync(host, port, kind, timeout):
    """Blocking STARTTLS upgrade; returns (supported, der, version, cipher)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            f = s.makefile("rb")
            greeting = f.readline(1024).decode("ascii", "replace")
            if kind == "smtp":
                s.sendall(b"EHLO pq-sentinel.local\r\n")
                resp = b""
                while b"STARTTLS" not in resp and len(resp) < 8192:
                    line = f.readline(1024)
                    if not line:
                        break
                    resp += line
                    if line[3:4] == b" ":
                        break
                if b"STARTTLS" not in resp:
                    return False, None, None, None
                s.sendall(b"STARTTLS\r\n")
                if not f.readline(1024).startswith(b"220"):
                    return False, None, None, None
            elif kind == "imap":
                s.sendall(b"a001 CAPABILITY\r\n")
                resp = f.readline(2048) + f.readline(2048)
                if b"STARTTLS" not in resp.upper():
                    return False, None, None, None
                s.sendall(b"a002 STARTTLS\r\n")
                if b"OK" not in f.readline(1024).upper():
                    return False, None, None, None
            elif kind == "pop3":
                s.sendall(b"CAPA\r\n")
                resp = b""
                for _ in range(20):
                    line = f.readline(1024)
                    if not line or line.strip() == b".":
                        break
                    resp += line
                if b"STLS" not in resp.upper():
                    return False, None, None, None
                s.sendall(b"STLS\r\n")
                if not f.readline(1024).startswith(b"+OK"):
                    return False, None, None, None
            elif kind == "ftp":
                s.sendall(b"AUTH TLS\r\n")
                if not f.readline(1024).startswith(b"234"):
                    return False, None, None, None
            else:  # ldap / xmpp: report greeting only, no upgrade attempt
                return ("STARTTLS" in greeting.upper()), None, None, None
            with ctx.wrap_socket(s, server_hostname=host) as tls:
                return (True, tls.getpeercert(binary_form=True),
                        tls.version(),
                        tls.cipher()[0] if tls.cipher() else "")
    except Exception:
        return False, None, None, None


async def _http_probe(host, port, timeout):
    try:
        reader, writer = await _open(host, port, timeout)
    except Exception:
        return ""
    head = ""
    try:
        writer.write(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
        await writer.drain()
        data = await asyncio.wait_for(reader.read(2048), timeout)
        head = data.decode("iso-8859-1", "replace")
    except Exception:
        pass
    finally:
        writer.close()
    return head if head.startswith("HTTP/") else ""


async def _probe_open_port(host, port, timeout, exposure):
    """Identify the service on one open port; return (service, assets)."""
    _, banner_data = await _banner(host, port, timeout)
    banner = banner_data.decode("iso-8859-1", "replace").strip()
    first_line = banner.splitlines()[0][:200] if banner else ""

    if banner.startswith("SSH-") or port == 22:
        ssh_banner, kex = await _ssh_probe(host, port, timeout)
        if ssh_banner:
            return "ssh", _ssh_assets(host, port, ssh_banner, kex, exposure)

    # TLS on any port (blocking probe in a thread; short timeout).
    result = await asyncio.to_thread(
        tls_probe, host, port, min(timeout, 4.0), exposure)
    if result.assets and not result.errors:
        for a in result.assets:
            a.source = "tier0-network"
            a.evidence = {**a.evidence, "service": "tls",
                          "banner": first_line}
        return "tls", result.assets

    if port in _STARTTLS_PORTS:
        kind = _STARTTLS_PORTS[port]
        supported, der, version, cipher = await asyncio.to_thread(
            _starttls_sync, host, port, kind, timeout)
        if supported:
            assets = []
            if der:
                from collectors.tls.probe import _cert_assets
                assets = _cert_assets(host, port, der, version, cipher,
                                      exposure)
                for a in assets:
                    a.source = "tier0-network"
                    a.protocol = f"STARTTLS/{kind.upper()}"
                    a.evidence = {**a.evidence, "service": f"starttls-{kind}",
                                  "banner": first_line}
            else:
                assets = [CryptoAsset(
                    name=f"{host}:{port} STARTTLS ({kind})",
                    asset_type=AssetType.SERVER, location=f"{host}:{port}",
                    algorithm="unknown", protocol=f"STARTTLS/{kind.upper()}",
                    exposure=exposure, source="tier0-network",
                    quantum_status=QuantumStatus.UNKNOWN,
                    evidence={"service": f"starttls-{kind}",
                              "banner": first_line,
                              "note": "STARTTLS advertised; upgrade not "
                                      "completed by probe"})]
            return f"starttls-{kind}", assets

    http_head = await _http_probe(host, port, timeout)
    if http_head:
        server_line = next((ln.strip() for ln in http_head.splitlines()
                            if ln.lower().startswith("server:")), "")
        return "http", [CryptoAsset(
            name=f"{host}:{port} plain HTTP", asset_type=AssetType.SERVER,
            location=f"{host}:{port}", algorithm="none (plaintext)",
            protocol="HTTP", exposure=exposure, source="tier0-network",
            quantum_status=QuantumStatus.VULNERABLE,
            evidence={"service": "http", "server": server_line,
                      "note": "No encryption: harvest-now-decrypt-later "
                              "does not even need a quantum computer."})]

    return "unknown", [CryptoAsset(
        name=f"{host}:{port} unknown service", asset_type=AssetType.SERVER,
        location=f"{host}:{port}", algorithm="unknown",
        protocol=f"TCP/{port}", exposure=exposure, source="tier0-network",
        quantum_status=QuantumStatus.UNKNOWN,
        evidence={"service": "unknown", "banner": first_line})]


async def _scan_async(hosts, ports, timeout, concurrency, exposure_override):
    sem = asyncio.Semaphore(concurrency)
    open_ports: list[dict] = []
    assets: list[CryptoAsset] = []
    errors: list[str] = []

    async def check(host, port):
        async with sem:
            try:
                _, writer = await _open(host, port, timeout)
                writer.close()
            except Exception:
                return
            exposure = exposure_override or exposure_for(host)
            try:
                service, found = await _probe_open_port(
                    host, port, timeout, exposure)
            except Exception as exc:  # one bad port must not kill the scan
                errors.append(f"{host}:{port}: {type(exc).__name__}: {exc}")
                service, found = "unknown", []
            open_ports.append({"host": host, "port": port,
                               "service": service})
            assets.extend(found)

    await asyncio.gather(*(check(h, p) for h in hosts for p in ports))
    # Dedupe by host:port + algorithm/protocol fingerprint.
    deduped, seen = [], set()
    for a in assets:
        fp = a.fingerprint()
        if fp not in seen:
            seen.add(fp)
            deduped.append(a)
    open_ports.sort(key=lambda r: (r["host"], r["port"]))
    return open_ports, deduped, errors


def scan_network(targets, ports=None, timeout: float = 1.5,
                 concurrency: int = 100, max_hosts: int = MAX_HOSTS,
                 exposure: Exposure | None = None) -> dict:
    """Tier 0 scan. Returns hosts/open_ports/assets/errors (assets are
    CryptoAsset objects ready for the inventory/CBOM/risk pipeline)."""
    hosts, errors = parse_targets(list(targets or []), max_hosts=max_hosts)
    port_list, port_errors = parse_ports(ports)
    errors.extend(port_errors)
    concurrency = max(1, min(int(concurrency), MAX_CONCURRENCY))
    timeout = max(0.2, min(float(timeout), 10.0))
    if not hosts:
        return {"hosts": [], "ports": port_list, "open_ports": [],
                "assets": [], "errors": errors or ["no valid targets"]}
    open_ports, assets, scan_errors = asyncio.run(
        _scan_async(hosts, port_list, timeout, concurrency, exposure))
    return {"hosts": hosts, "ports": port_list, "open_ports": open_ports,
            "assets": assets, "errors": errors + scan_errors}


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="PQ-Sentinel Tier 0 network scanner (no credentials)")
    ap.add_argument("targets", nargs="+",
                    help="IP, CIDR (max /24) or hostname")
    ap.add_argument("--ports", help="e.g. 22,443,8000-8010 (default: top ports)")
    ap.add_argument("--timeout", type=float, default=1.5)
    ap.add_argument("--concurrency", type=int, default=100)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    result = scan_network(args.targets, ports=args.ports,
                          timeout=args.timeout,
                          concurrency=args.concurrency)
    if args.json:
        print(json.dumps({
            "hosts": result["hosts"], "open_ports": result["open_ports"],
            "assets": [a.to_dict() for a in result["assets"]],
            "errors": result["errors"]}, indent=2))
    else:
        for e in result["errors"]:
            print("ERROR", e)
        for row in result["open_ports"]:
            print(f"{row['host']}:{row['port']}  {row['service']}")
        for a in result["assets"]:
            print(f"  {a.name}: {a.algorithm} {a.key_size or ''} "
                  f"[{a.quantum_status.value}]")
        if not result["open_ports"]:
            print("No open ports found.")
    return 0 if not result["errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
