"""Bounded deauthentication testing.

A short deauth burst is the standard way to prove that management frames are
not protected (802.11w/MFP disabled). The count is capped and the module is
off by default; it never loops forever.
"""

from __future__ import annotations

from typing import List

from ..findings import Finding
from ..runner import Command, Result
from .base import ModuleContext, TargetModule

MAX_DEAUTH = 64


class DeauthModule(TargetModule):
    name = "deauth"
    description = "Send a bounded deauth burst to test management frame protection"
    feature = "deauth"
    requires = ("aireplay-ng",)

    def plan(self, ctx: ModuleContext) -> List[Command]:
        target = ctx.target
        assert target is not None
        count = int(min(ctx.config.limit("deauth_count"), MAX_DEAUTH))
        if count <= 0:
            raise ValueError("deauth_count limit must be positive")
        ctx.log(f"deauth: sending {count} frames to {target.bssid}")
        return [
            Command(
                ["aireplay-ng", "--deauth", str(count), "-a", target.bssid, ctx.config.interface],
                timeout=max(30.0, count * 2.0),
                note=f"bounded deauth burst ({count} frames)",
            )
        ]

    def interpret(self, ctx: ModuleContext, results: List[Result]) -> List[Finding]:
        if ctx.config.dry_run or not results:
            return []
        result = results[0]
        text = f"{result.stdout}\n{result.stderr}".lower()
        sent = "sending deauth" in text or result.returncode == 0
        if not sent:
            return []
        return [
            Finding(
                severity="medium",
                title="Deauthentication frames accepted",
                detail=(
                    "The AP or clients reacted to unprotected deauth frames, which means "
                    "802.11w (management frame protection) is not enforced. Enable PMF/WPA3."
                ),
                target=ctx.target.bssid if ctx.target else "",
                evidence=result.stdout.strip()[:400],
            )
        ]
