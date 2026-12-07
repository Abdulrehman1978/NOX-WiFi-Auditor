"""Non-interactive scan: run airodump-ng for a fixed time and parse the result.

The interactive ``AirodumpScanner`` draws a live table. This module is for
automation (cron, CI, a report pipeline): it takes an interface and a
duration, runs one capture, and returns parsed targets. The subprocess
runner is injectable so tests never touch hardware.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple

from ..models.target import Target
from ..parser import parse_airodump_csv

Runner = Callable[..., subprocess.CompletedProcess]


class ScanError(RuntimeError):
    """Raised when the capture could not be started or produced no file."""


def build_command(interface: str, prefix: str) -> List[str]:
    return [
        "airodump-ng",
        interface,
        "--write",
        prefix,
        "--output-format",
        "csv",
        "--write-interval",
        "1",
    ]


def validate_duration(duration: float) -> float:
    if duration < 1 or duration > 3600:
        raise ValueError("duration must be between 1 and 3600 seconds")
    return float(duration)


def run_scan(
    interface: str,
    duration: float = 30,
    runner: Optional[Runner] = None,
    workdir: Optional[str] = None,
) -> Tuple[List[Target], float]:
    """Capture for ``duration`` seconds and return ``(targets, elapsed)``."""
    if not interface or not interface.strip():
        raise ValueError("interface is required")
    duration = validate_duration(duration)
    run = runner or subprocess.run
    started = time.monotonic()

    with tempfile.TemporaryDirectory(dir=workdir) as directory:
        prefix = os.path.join(directory, "nox_scan")
        command = build_command(interface, prefix)
        try:
            run(command, timeout=duration, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        except subprocess.TimeoutExpired:
            # airodump-ng is meant to be killed after the capture window
            pass
        except FileNotFoundError as error:
            raise ScanError("airodump-ng was not found. Install aircrack-ng and run 'nox-auditor doctor'.") from error

        csv_path = Path(prefix + "-01.csv")
        if not csv_path.exists():
            raise ScanError("airodump-ng produced no CSV file. Are you root and is the adapter in monitor mode?")

        targets = parse_airodump_csv(csv_path.read_text(encoding="utf-8", errors="replace"))

    return targets, time.monotonic() - started


def scan_available() -> bool:
    """True when the environment could plausibly run a real capture."""
    return os.name == "posix" and os.geteuid() == 0
