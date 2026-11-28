"""Nmap adapter: TCP connect discovery only (no scripts, no OS detection, no
raw packets). Targets arrive already filtered by the scope engine; this
module additionally validates every argument it passes to the process."""
from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional

from ..assessment.tasks import CancelToken
from .adapter import ProcResult, run_process

MAX_HOSTS = 256
TIMEOUT_SECONDS = 600
PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")

# Services that are commonly risky when reachable. Reachability alone proves
# nothing about misconfiguration, so findings built from this are POTENTIAL.
RISKY_PORTS = {
    21: "FTP (cleartext)", 23: "Telnet (cleartext)", 445: "SMB", 3389: "RDP", 5900: "VNC",
    6379: "Redis", 27017: "MongoDB", 3306: "MySQL", 5432: "PostgreSQL", 2375: "Docker API (unencrypted)",
    9200: "Elasticsearch", 11211: "Memcached",
}


class NmapError(ValueError):
    pass


@dataclass
class PortResult:
    port: int
    protocol: str
    state: str
    service: str = ""


@dataclass
class HostResult:
    address: str
    hostname: str = ""
    status: str = "up"
    ports: List[PortResult] = field(default_factory=list)


def validate_ports(spec: Optional[str]) -> Optional[str]:
    if spec is None:
        return None
    spec = spec.strip().replace(" ", "")
    if not PORTS_RE.match(spec):
        raise NmapError(f"invalid port list: {spec!r}")
    total = 0
    for part in spec.split(","):
        lo, _, hi = part.partition("-")
        a, b = int(lo), int(hi or lo)
        if not (1 <= a <= 65535 and 1 <= b <= 65535 and a <= b):
            raise NmapError(f"port out of range: {part}")
        total += b - a + 1
    if total > 1024:
        raise NmapError("at most 1024 ports per run")
    return spec


def build_args(nmap_path: str, hosts: List[str], ports: Optional[str] = None) -> List[str]:
    if not hosts or len(hosts) > MAX_HOSTS:
        raise NmapError(f"between 1 and {MAX_HOSTS} hosts required")
    clean: List[str] = []
    for h in hosts:
        h = h.strip().lower()
        try:
            ipaddress.ip_address(h)
        except ValueError:
            if not HOST_RE.match(h):
                raise NmapError(f"invalid host: {h!r}")
        clean.append(h)
    ports = validate_ports(ports)
    args = [nmap_path, "-sT", "-T3", "--max-retries", "1", "--host-timeout", "120s", "--max-rate", "100",
            "-oX", "-"]
    args += ["-p", ports] if ports else ["--top-ports", "100"]
    return args + clean


def parse_xml(xml_text: str) -> List[HostResult]:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise NmapError(f"could not parse nmap output: {exc}")
    hosts: List[HostResult] = []
    for h in root.findall("host"):
        status = h.find("status")
        addr = h.find("address")
        if addr is None:
            continue
        hn = h.find("hostnames/hostname")
        hr = HostResult(addr.get("addr", ""), hn.get("name", "") if hn is not None else "",
                        status.get("state", "unknown") if status is not None else "unknown")
        for p in h.findall("ports/port"):
            st = p.find("state")
            svc = p.find("service")
            hr.ports.append(PortResult(int(p.get("portid", "0")), p.get("protocol", "tcp"),
                                       st.get("state", "") if st is not None else "",
                                       svc.get("name", "") if svc is not None else ""))
        hosts.append(hr)
    return hosts


def run_nmap(nmap_path: str, hosts: List[str], ports: Optional[str], token: CancelToken) -> ProcResult:
    return run_process(build_args(nmap_path, hosts, ports), timeout=TIMEOUT_SECONDS, max_output=3_000_000, token=token)
