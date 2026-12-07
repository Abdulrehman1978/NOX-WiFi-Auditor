"""PMKID capture with hcxdumptool and conversion with hcxtools.

PMKID attacks do not need a connected client: a single EAPOL frame from the AP
is enough. hcxdumptool is the fastest and most reliable collector, so NOX
orchestrates it and converts the pcapng into hashcat 22000 format.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import List

from ..findings import Finding
from ..runner import Command, Result
from .base import Module, ModuleContext


class PmkidModule(Module):
    name = "pmkid"
    description = "Capture PMKID with hcxdumptool and convert to hashcat 22000"
    feature = "pmkid"
    requires = ("hcxdumptool", "hcxpcapngtool")

    def plan(self, ctx: ModuleContext) -> List[Command]:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        pcap = ctx.path(f"pmkid-{stamp}.pcapng")
        hashes = ctx.path(f"pmkid-{stamp}.22000")
        interface = ctx.config.interface
        ctx.log(f"pmkid: collecting on {interface} for {ctx.config.limit('capture_seconds'):.0f}s")
        commands = [
            Command(
                [
                    "hcxdumptool",
                    "-i",
                    interface,
                    "-w",
                    str(pcap),
                    "--enable_status=1",
                ],
                timeout=ctx.config.limit("capture_seconds"),
                note="hcxdumptool capture",
            ),
            Command(
                ["hcxpcapngtool", "-o", str(hashes), str(pcap)],
                timeout=120,
                note="convert to hashcat 22000",
            ),
        ]
        ctx.hash_path = hashes  # type: ignore[attr-defined]
        return commands

    def interpret(self, ctx: ModuleContext, results: List[Result]) -> List[Finding]:
        if ctx.config.dry_run:
            return []
        hashes: Path = getattr(ctx, "hash_path")
        if not hashes.exists():
            return [
                Finding(
                    severity="low",
                    title="PMKID capture produced no hash file",
                    detail="The interface may be busy, the adapter may not support injection, or no AP answered.",
                    target=ctx.target.bssid if ctx.target else "",
                )
            ]
        ctx.register_capture("pmkid-hashes", hashes)
        lines = [line for line in hashes.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
        if not lines:
            return [
                Finding(
                    severity="low",
                    title="No PMKID or handshake recovered",
                    detail="No AP in range returned a usable PMKID. Try a longer capture or a handshake capture.",
                    target=ctx.target.bssid if ctx.target else "",
                )
            ]
        return [
            Finding(
                severity="critical",
                title=f"{len(lines)} PMKID/handshake hash(es) captured",
                detail=(
                    "The network can be attacked offline. Use a long random passphrase, "
                    "disable PMKID caching if supported, and rotate the PSK if this was a test."
                ),
                target=ctx.target.bssid if ctx.target else "",
                evidence=str(hashes),
            )
        ]
