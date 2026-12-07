"""Passive monitoring with Kismet and .netxml import.

Kismet sees management, control and data frames, detects rogue APs and
deauthentication floods, and can log GPS coordinates. NOX runs it headless
and imports the .netxml it writes so the findings land in the same report.
"""

from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List

from ..findings import Finding
from ..runner import Command, Result
from .base import Module, ModuleContext


def parse_netxml(path: Path) -> List[dict]:
    """Read the subset of Kismet .netxml that NOX needs."""
    try:
        root = ET.parse(str(path)).getroot()
    except (ET.ParseError, OSError):
        return []
    networks: List[dict] = []
    for network in root.iter("wireless-network"):
        ssid_element = network.find("SSID")
        ssid = ""
        if ssid_element is not None:
            ssid = (ssid_element.findtext("essid") or "").strip()
        encryption = ""
        for field in network.findall("SSID/encryption"):
            encryption = (field.text or "").strip()
        channel = network.findtext("channel") or ""
        bssid = network.findtext("BSSID") or ""
        clients = len(network.findall("wireless-client"))
        networks.append(
            {
                "bssid": bssid,
                "essid": ssid or "<Hidden>",
                "channel": channel,
                "encryption": encryption or "Unknown",
                "clients": clients,
            }
        )
    return networks


class PassiveModule(Module):
    name = "passive"
    description = "Passive wireless monitoring with Kismet (.netxml)"
    feature = "passive"
    requires = ("kismet",)

    def plan(self, ctx: ModuleContext) -> List[Command]:
        prefix = ctx.path(f"kismet-{time.strftime('%Y%m%d-%H%M%S')}")
        ctx.log(f"passive: monitoring {ctx.config.interface} with Kismet")
        return [
            Command(
                [
                    "kismet",
                    "-c",
                    ctx.config.interface,
                    "--no-ncurses",
                    "--log-prefix",
                    str(prefix),
                    "--log-types",
                    "kismet,netxml",
                ],
                timeout=ctx.config.limit("capture_seconds"),
                note="kismet passive capture",
            )
        ]

    def interpret(self, ctx: ModuleContext, results: List[Result]) -> List[Finding]:
        if ctx.config.dry_run:
            return []
        findings: List[Finding] = []
        for netxml in sorted(ctx.output_dir.glob("kismet-*.netxml")):
            ctx.register_capture("kismet-netxml", netxml)
            for network in parse_netxml(netxml):
                value = network["encryption"].upper()
                if "OPEN" in value or not value:
                    findings.append(
                        Finding(
                            severity="medium",
                            title=f"Open or unprotected network seen by Kismet: {network['essid']}",
                            detail=f"{network['bssid']} channel {network['channel']} with {network['clients']} client(s).",
                            target=network["bssid"],
                            evidence=network["encryption"],
                        )
                    )
                if "WEP" in value:
                    findings.append(
                        Finding(
                            severity="critical",
                            title=f"WEP network seen by Kismet: {network['essid']}",
                            detail=f"{network['bssid']} still uses WEP.",
                            target=network["bssid"],
                            evidence=network["encryption"],
                        )
                    )
        return findings
