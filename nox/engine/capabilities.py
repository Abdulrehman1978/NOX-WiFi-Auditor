"""External tool registry: what NOX needs, why, and what is installed.

The framework deliberately orchestrates the best tool for each job instead of
reimplementing packet capture: aircrack-ng for discovery, hcxdumptool for
PMKID, hashcat for cracking, hostapd(-mana) for rogue APs, Kismet for passive
monitoring. This module maps features to binaries and reports readiness.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class Tool:
    binary: str
    purpose: str
    package: str
    features: Tuple[str, ...] = ()
    required: bool = False
    version_args: Tuple[str, ...] = ("--version",)


TOOLS: Dict[str, Tool] = {
    "airmon-ng": Tool("airmon-ng", "monitor-mode management", "aircrack-ng", ("recon", "handshake", "deauth", "pmkid")),
    "airodump-ng": Tool("airodump-ng", "discovery and capture", "aircrack-ng", ("recon", "handshake"), required=True),
    "aireplay-ng": Tool("aireplay-ng", "deauthentication and injection", "aircrack-ng", ("deauth", "handshake")),
    "hcxdumptool": Tool("hcxdumptool", "fast PMKID/handshake capture", "hcxdumptool", ("pmkid",)),
    "hcxpcapngtool": Tool("hcxpcapngtool", "pcapng to hashcat conversion", "hcxtools", ("pmkid", "handshake")),
    "hashcat": Tool("hashcat", "offline WPA cracking", "hashcat", ("crack",)),
    "wash": Tool("wash", "WPS access point discovery", "reaver", ("wps",)),
    "reaver": Tool("reaver", "WPS attacks", "reaver", ("wps",)),
    "bully": Tool("bully", "WPS pixie dust alternative", "bully", ("wps",)),
    "hostapd": Tool("hostapd", "rogue access point", "hostapd", ("evil_twin",)),
    "hostapd-mana": Tool("hostapd-mana", "EAP/enterprise rogue AP", "hostapd-mana", ("enterprise",)),
    "dnsmasq": Tool("dnsmasq", "DHCP/DNS for rogue AP", "dnsmasq", ("evil_twin", "enterprise")),
    "kismet": Tool("kismet", "passive wireless monitoring", "kismet", ("passive",)),
    "bettercap": Tool("bettercap", "MITM and WiFi caplets", "bettercap", ("bettercap",)),
    "responder": Tool("responder", "LLMNR/NBT-NS/mDNS poisoning", "responder", ("responder",)),
    "iw": Tool("iw", "interface and regulatory control", "iw", ("recon", "deauth")),
    "systemctl": Tool("systemctl", "stop conflicting services", "systemd", ("recon",)),
}


@dataclass
class ToolStatus:
    name: str
    tool: Tool
    path: Optional[str] = None
    version: str = ""

    @property
    def installed(self) -> bool:
        return self.path is not None


def _read_version(binary: str, args: Sequence[str]) -> str:
    try:
        completed = subprocess.run(
            [binary, *args],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    text = (completed.stdout or completed.stderr or "").strip()
    return text.splitlines()[0][:80] if text else ""


def detect(names: Optional[Sequence[str]] = None) -> List[ToolStatus]:
    statuses: List[ToolStatus] = []
    for name in names or TOOLS:
        tool = TOOLS[name]
        path = shutil.which(tool.binary)
        version = _read_version(tool.binary, tool.version_args) if path else ""
        statuses.append(ToolStatus(name=name, tool=tool, path=path, version=version))
    return statuses


def status_map(names: Optional[Sequence[str]] = None) -> Dict[str, ToolStatus]:
    return {status.name: status for status in detect(names)}


def missing_for(features: Sequence[str]) -> List[str]:
    """Binaries needed by the given features that are not installed."""
    wanted = set(features)
    return [
        tool.binary
        for tool in TOOLS.values()
        if wanted.intersection(tool.features) and shutil.which(tool.binary) is None
    ]


def tools_for(feature: str) -> List[Tool]:
    return [tool for tool in TOOLS.values() if feature in tool.features]


def doctor_text() -> str:
    statuses = detect()
    lines = ["NOX tool status", "=" * 15]
    width = max(len(s.tool.binary) for s in statuses) + 2
    for status in statuses:
        mark = "ok " if status.installed else "-- "
        version = f"  ({status.version})" if status.version else ""
        lines.append(f"[{mark}] {status.tool.binary.ljust(width)} {status.tool.purpose}{version}")
        if not status.installed:
            lines.append(f"       install: {status.tool.package}")
    missing_required = [s.tool.binary for s in statuses if s.tool.required and not s.installed]
    lines.append("")
    lines.append("required missing: " + (", ".join(missing_required) if missing_required else "none"))
    return "\n".join(lines)


def readiness(features: Sequence[str]) -> Dict[str, Dict[str, object]]:
    """Per-feature readiness used by the dashboard."""
    statuses = status_map()
    report: Dict[str, Dict[str, object]] = {}
    for feature in features:
        tools = tools_for(feature)
        missing = [t.binary for t in tools if not statuses[t.binary].installed]
        report[feature] = {
            "ready": not missing,
            "tools": [t.binary for t in tools],
            "missing": missing,
        }
    return report
