"""Base class for NOX modules.

A module declares the feature flag and binaries it needs, builds commands in
``plan`` and turns their output into findings in ``interpret``. ``run`` adds
the guard rails: feature flag, authorization, scope, tool availability and an
audit trail in the session database.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

from ..capabilities import tools_for
from ..config import NoxConfig
from ..findings import Finding, ModuleResult
from ..runner import Command, Result, Runner
from ..session import SessionStore
from ...models.target import Target


@dataclass
class ModuleContext:
    config: NoxConfig
    runner: Runner
    output_dir: Path
    store: Optional[SessionStore] = None
    session_id: str = ""
    target: Optional[Target] = None
    options: Dict[str, str] = field(default_factory=dict)
    artifacts: Dict[str, str] = field(default_factory=dict)
    logger: Callable[[str], None] = lambda message: None

    def path(self, name: str) -> Path:
        self.output_dir.mkdir(parents=True, exist_ok=True)
        return self.output_dir / name

    def log(self, message: str, level: str = "info") -> None:
        self.logger(message)
        if self.store and self.session_id:
            self.store.log(self.session_id, message, level)

    def record(self, command: Command, result: Result) -> None:
        if self.store and self.session_id:
            self.store.record_command(self.session_id, command.text, result.returncode, result.duration, result.dry_run)

    def register_capture(self, kind: str, path: Path) -> None:
        if self.store and self.session_id and path.exists():
            self.store.add_capture(
                self.session_id, kind, path,
                bssid=self.target.bssid if self.target else "",
                essid=self.target.essid if self.target else "",
            )

    def in_scope(self) -> bool:
        if self.target is None:
            return True
        return self.config.in_scope(self.target.bssid, self.target.essid)


class Module:
    name: str = ""
    description: str = ""
    feature: Optional[str] = None
    requires: Sequence[str] = ()
    needs_target: bool = False
    active: bool = False

    # -- guards -----------------------------------------------------------
    def skip_reason(self, ctx: ModuleContext) -> str:
        if self.feature and not ctx.config.is_enabled(self.feature):
            return f"feature '{self.feature}' is disabled"
        if not ctx.config.authorized:
            return "authorization not confirmed (pass --authorized)"
        if self.needs_target and ctx.target is None:
            return "a target (--bssid/--essid) is required"
        if self.needs_target and not ctx.in_scope():
            return "target is outside the authorized scope"
        missing = [binary for binary in self.requires if shutil.which(binary) is None]
        if missing and not ctx.config.dry_run:
            return "missing tools: " + ", ".join(missing)
        return ""

    def available(self) -> bool:
        return all(shutil.which(binary) for binary in self.requires)

    # -- to implement -----------------------------------------------------
    def plan(self, ctx: ModuleContext) -> List[Command]:
        raise NotImplementedError

    def interpret(self, ctx: ModuleContext, results: List[Result]) -> List[Finding]:
        return []

    # -- execution --------------------------------------------------------
    def run(self, ctx: ModuleContext) -> ModuleResult:
        reason = self.skip_reason(ctx)
        if reason:
            ctx.log(f"{self.name}: skipped - {reason}")
            return ModuleResult(module=self.name, executed=False, skipped_reason=reason, dry_run=ctx.config.dry_run)

        ctx.log(f"{self.name}: planning")
        commands = self.plan(ctx)
        results: List[Result] = []
        for command in commands:
            if command.note:
                ctx.log(f"{self.name}: {command.note}")
            ctx.log(f"$ {command.text}", "debug")
            result = ctx.runner.run(command)
            ctx.record(command, result)
            results.append(result)
            if result.returncode != 0 and result.returncode != 124:
                ctx.log(f"{self.name}: command failed ({result.returncode}): {result.stderr.strip()[:300]}", "error")

        findings = self.interpret(ctx, results)
        for finding in findings:
            if ctx.store and ctx.session_id:
                ctx.store.add_finding(ctx.session_id, finding)
        return ModuleResult(
            module=self.name,
            findings=findings,
            commands=[command.text for command in commands],
            dry_run=ctx.config.dry_run,
        )


class TargetModule(Module):
    """Convenience base for modules that operate on one access point."""

    needs_target = True
    active = True


def tools_hint(module: Module) -> str:
    if not module.requires:
        return ""
    available = {tool.binary for tool in tools_for(module.feature or "")}
    return ", ".join(sorted(available))
