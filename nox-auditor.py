#!/usr/bin/env python3
"""Launcher kept for backwards compatibility; prefer the `nox-auditor` command."""

from nox.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
