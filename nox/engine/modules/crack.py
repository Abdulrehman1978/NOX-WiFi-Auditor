"""hashcat pipeline for 22000 (WPA) and 2500 (WPS) hashes."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List

from ..findings import Finding
from ..runner import Command, Result
from .base import Module, ModuleContext

RECOVERED_RE = re.compile(r"Recovered\.+: (\d+)/(\d+)")
MODE_BY_SUFFIX = {".22000": "22000", ".hc22000": "22000", ".cap": "22000", ".hccapx": "2500"}


def hashcat_mode(path: Path) -> str:
    return MODE_BY_SUFFIX.get(path.suffix.lower(), "22000")


class CrackModule(Module):
    name = "crack"
    description = "Crack captured WPA/WPS hashes with hashcat"
    feature = "crack"
    requires = ("hashcat",)

    def plan(self, ctx: ModuleContext) -> List[Command]:
        raw_hash = (ctx.options.get("hash_file") or "").strip()
        if not raw_hash:
            raise ValueError("crack needs --hash FILE (a .22000 or .hccapx file)")
        hash_file = Path(raw_hash).expanduser()
        wordlist = Path(ctx.options.get("wordlist", "/usr/share/wordlists/rockyou.txt")).expanduser()
        mode = hashcat_mode(hash_file)
        potfile = ctx.path("nox.potfile")
        ctx.log(f"crack: hashcat mode {mode} on {hash_file.name}")
        args = [
            "hashcat",
            "-m",
            mode,
            str(hash_file),
            str(wordlist),
            "--potfile-path",
            str(potfile),
            "--status",
            "--status-timer",
            "15",
            "-w",
            "3",
            "--force",
        ]
        if ctx.options.get("rules"):
            args += ["-r", ctx.options["rules"]]
        if ctx.options.get("mask"):
            args += ["-a", "3", ctx.options["mask"]]
        return [Command(args, timeout=ctx.config.limit("crack_timeout"), note="hashcat")]

    def interpret(self, ctx: ModuleContext, results: List[Result]) -> List[Finding]:
        if ctx.config.dry_run:
            return []
        text = "\n".join(f"{r.stdout}\n{r.stderr}" for r in results)
        recovered = sum(int(match.group(1)) for match in RECOVERED_RE.finditer(text))
        potfile = ctx.path("nox.potfile")
        if potfile.exists():
            ctx.register_capture("potfile", potfile)
            recovered = max(recovered, len([l for l in potfile.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]))
        if not recovered:
            return []
        return [
            Finding(
                severity="critical",
                title=f"{recovered} passphrase(s) recovered",
                detail="The passphrase fell to a dictionary/mask attack; use a long random passphrase.",
                evidence=str(potfile),
            )
        ]
