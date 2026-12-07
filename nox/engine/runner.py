"""Command execution with a dry-run mode.

Every module builds :class:`Command` objects instead of calling subprocess
directly. The engine decides whether they are printed (dry run) or executed
through a runner, which makes the whole framework testable without hardware
and gives the user an audit trail of exactly what would run.
"""

from __future__ import annotations

import shlex
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from typing import List, Optional, Sequence


@dataclass
class Command:
    """One external command, optionally with stdin and a timeout."""

    argv: Sequence[str]
    timeout: Optional[float] = None
    stdin: Optional[str] = None
    note: str = ""

    def __post_init__(self) -> None:
        self.argv = [str(part) for part in self.argv]
        if not self.argv:
            raise ValueError("command needs at least one argument")

    @property
    def text(self) -> str:
        return shlex.join(self.argv)


@dataclass
class Result:
    command: Command
    returncode: int
    stdout: str = ""
    stderr: str = ""
    duration: float = 0.0
    dry_run: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class Runner:
    """Interface implemented by dry-run and real runners."""

    def run(self, command: Command) -> Result:  # pragma: no cover - interface
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - interface
        pass


class DryRunRunner(Runner):
    """Records commands and pretends they succeeded."""

    def __init__(self) -> None:
        self.commands: List[Command] = []

    def run(self, command: Command) -> Result:
        self.commands.append(command)
        return Result(command=command, returncode=0, stdout="", stderr="", dry_run=True)

    def reset(self) -> None:
        self.commands.clear()


class SubprocessRunner(Runner):
    """Runs commands, bounded by a timeout and an overall budget."""

    def __init__(self, max_runtime: float = 900.0) -> None:
        self.max_runtime = max_runtime
        self._deadline = time.monotonic() + max_runtime

    def remaining(self) -> float:
        return max(0.0, self._deadline - time.monotonic())

    def run(self, command: Command) -> Result:
        binary = command.argv[0]
        if shutil.which(binary) is None:
            return Result(command=command, returncode=127, stderr=f"{binary} not found on PATH")
        timeout = command.timeout if command.timeout is not None else self.remaining()
        timeout = min(float(timeout), self.remaining())
        if timeout <= 0:
            return Result(command=command, returncode=124, stderr="NOX runtime budget exhausted")
        started = time.monotonic()
        try:
            completed = subprocess.run(
                list(command.argv),
                input=command.stdin,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return Result(
                command=command,
                returncode=completed.returncode,
                stdout=completed.stdout or "",
                stderr=completed.stderr or "",
                duration=time.monotonic() - started,
            )
        except subprocess.TimeoutExpired as error:
            out = error.stdout or ""
            if isinstance(out, bytes):
                out = out.decode("utf-8", "replace")
            return Result(
                command=command,
                returncode=124,
                stdout=out,
                stderr="timed out",
                duration=time.monotonic() - started,
            )
        except OSError as error:
            return Result(
                command=command,
                returncode=126,
                stderr=str(error),
                duration=time.monotonic() - started,
            )


def make_runner(dry_run: bool, max_runtime: float = 900.0) -> Runner:
    return DryRunRunner() if dry_run else SubprocessRunner(max_runtime=max_runtime)
