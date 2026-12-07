"""LLMNR/NBT-NS/mDNS poisoning with Responder.

Windows still broadcasts name resolution requests when DNS fails. Responder
answers them and asks for NTLM authentication, which yields NetNTLMv2 hashes.
NOX runs it in analyze mode by default and only parses hashes when active.
"""

from __future__ import annotations

import re
from typing import List

from ..findings import Finding
from ..runner import Command, Result
from .base import Module, ModuleContext

HASH_RE = re.compile(r"(NTLMv2-SSP Hash|NTLMv1-SSP Hash|NTLMSSP)\s*:\s*(\S+)", re.IGNORECASE)


class ResponderModule(Module):
    name = "responder"
    description = "LLMNR/NBT-NS/mDNS poisoning with Responder"
    feature = "responder"
    requires = ("responder",)

    def plan(self, ctx: ModuleContext) -> List[Command]:
        mode = ctx.options.get("responder_mode", "analyze")
        args = ["responder", "-I", ctx.config.interface]
        if mode == "active":
            args += ["-wdv"]
        else:
            args += ["-A"]
        ctx.log(f"responder: starting in {mode} mode")
        return [Command(args, timeout=ctx.config.limit("capture_seconds"), note=f"responder ({mode})")]

    def interpret(self, ctx: ModuleContext, results: List[Result]) -> List[Finding]:
        if ctx.config.dry_run:
            return []
        text = "\n".join(f"{r.stdout}\n{r.stderr}" for r in results)
        for log in sorted(ctx.output_dir.glob("**/Responder-Session.log")):
            text += "\n" + log.read_text(encoding="utf-8", errors="replace")
        hashes = HASH_RE.findall(text)
        if not hashes:
            return []
        return [
            Finding(
                severity="critical",
                title=f"{len(hashes)} NetNTLM hash(es) captured by Responder",
                detail="Disable LLMNR and NBT-NS via GPO, and enable SMB signing.",
                evidence=", ".join(sorted({match[1][:32] for match in hashes}))[:300],
            )
        ]
