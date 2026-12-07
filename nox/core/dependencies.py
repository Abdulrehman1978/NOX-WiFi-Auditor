"""Environment checks: are the external tools this framework drives installed?"""

from __future__ import annotations

import shutil
import sys
from dataclasses import dataclass
from typing import Callable, List, Optional


@dataclass(frozen=True)
class Tool:
    binary: str
    package: str
    purpose: str
    required: bool = True


TOOLS: List[Tool] = [
    Tool("iw", "iw", "enable monitor mode and read interface capabilities"),
    Tool("airmon-ng", "aircrack-ng", "start and stop monitor mode"),
    Tool("airodump-ng", "aircrack-ng", "scan access points and capture handshakes"),
    Tool("aireplay-ng", "aircrack-ng", "deauthentication for handshake capture"),
    Tool("aircrack-ng", "aircrack-ng", "offline WPA/WPA2 cracking"),
    Tool("hcxdumptool", "hcxdumptool", "PMKID capture", required=False),
    Tool("hcxpcapngtool", "hcxtools", "convert captures for hashcat", required=False),
    Tool("hashcat", "hashcat", "GPU accelerated cracking", required=False),
    Tool("hostapd", "hostapd", "evil twin access point", required=False),
    Tool("dnsmasq", "dnsmasq", "DHCP and DNS for the evil twin", required=False),
]


@dataclass(frozen=True)
class ToolStatus:
    tool: Tool
    found: bool
    path: Optional[str]

    @property
    def ok(self) -> bool:
        return self.found or not self.tool.required


Which = Callable[[str], Optional[str]]


def check_tools(which: Which = shutil.which) -> List[ToolStatus]:
    """Return one status per known tool, without running anything."""
    return [ToolStatus(tool=tool, found=bool(which(tool.binary)), path=which(tool.binary)) for tool in TOOLS]


def missing_required(statuses: List[ToolStatus]) -> List[ToolStatus]:
    return [status for status in statuses if status.tool.required and not status.found]


def platform_supported(platform: str = sys.platform) -> bool:
    """Monitor mode and packet injection are a Linux-only story."""
    return platform.startswith("linux")


def doctor_text(statuses: List[ToolStatus], platform: str = sys.platform) -> str:
    lines = ["NOX WiFi Auditor - environment check", ""]
    if not platform_supported(platform):
        lines.append("! This platform is not Linux: scanning needs Linux, a wireless adapter")
        lines.append("  that supports monitor mode, and root privileges.")
        lines.append("")
    for status in statuses:
        mark = "ok  " if status.found else ("miss" if status.tool.required else "opt ")
        where = f"  {status.path}" if status.path else ""
        lines.append(f"[{mark}] {status.tool.binary:<14} {status.tool.purpose}{where}")
    missing = missing_required(statuses)
    lines.append("")
    if missing:
        packages = sorted({status.tool.package for status in missing})
        lines.append(f"Missing required tools. On Debian/Ubuntu: sudo apt install {' '.join(packages)}")
        lines.append("Then re-run: nox-auditor doctor")
    else:
        lines.append("All required tools are installed.")
    lines.append("")
    lines.append("Remember: only audit networks you own or have written permission to test.")
    return "\n".join(lines)
