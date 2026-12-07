"""Command line interface.

``nox-auditor`` exposes small, scriptable commands next to the interactive
menu. Everything that needs hardware is behind an explicit ``--authorized``
flag, and everything that does not need hardware (reports, environment
checks) works on any machine, which is what the test suite exercises.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__
from .core.dependencies import check_tools, doctor_text, missing_required, platform_supported
from .parser import parse_airodump_csv
from .report import ScanReport, filter_targets
from .scanner.capture import ScanError, run_scan, scan_available

LEGAL_NOTICE = (
    "NOX audits wireless networks. Use it only on networks you own or have\n"
    "written permission to test. Unauthorized interception is illegal in most\n"
    "countries and this project cannot take responsibility for misuse."
)

FORMATS = ("json", "md", "html")
ENCRYPTION_CATEGORIES = {"wep", "wpa", "wpa2", "wpa3", "open", "unknown"}


def parse_encryption_filter(value: str) -> set[str]:
    categories = [item.strip().lower() for item in value.split(",")]
    if not categories or any(item not in ENCRYPTION_CATEGORIES for item in categories):
        allowed = ", ".join(sorted(ENCRYPTION_CATEGORIES))
        raise argparse.ArgumentTypeError(f"choose comma-separated encryption categories from: {allowed}")
    return set(categories)


def _add_report_filters(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--min-signal", type=int, metavar="DBM",
                        help="keep networks with signal at least this strong, e.g. -70")
    parser.add_argument("--encryption", type=parse_encryption_filter, metavar="CATEGORIES",
                        help="comma-separated categories: wpa2,wpa3")
    parser.add_argument("--hide-hidden", action="store_true", help="omit networks without a visible SSID")


def _filter_report_targets(targets, args) -> list:
    return filter_targets(targets, min_signal=args.min_signal,
                          encryption=args.encryption, hide_hidden=args.hide_hidden)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nox-auditor",
        description="NOX WiFi Auditor - modular wireless security auditing framework.",
        epilog=LEGAL_NOTICE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"nox-wifi-auditor {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="capture access points for a fixed number of seconds")
    scan.add_argument("-i", "--interface", required=True, help="wireless interface in monitor mode, e.g. wlan0mon")
    scan.add_argument("-d", "--duration", type=float, default=30, help="capture window in seconds (1-3600, default 30)")
    scan.add_argument("-f", "--format", choices=FORMATS, default="json", help="output format (default json)")
    scan.add_argument("-o", "--output", help="write to a file instead of stdout")
    scan.add_argument("--authorized", action="store_true", help="confirm you have permission to audit nearby networks")
    _add_report_filters(scan)

    report = sub.add_parser("report", help="turn a scan report (or raw airodump CSV) into a report")
    report.add_argument("-i", "--input", required=True, help="scan JSON or airodump-ng CSV file")
    report.add_argument("-f", "--format", choices=FORMATS, default="md", help="output format (default md)")
    report.add_argument("-o", "--output", help="write to a file instead of stdout")
    report.add_argument("--interface", default="unknown", help="interface name to record in the report")
    _add_report_filters(report)

    sub.add_parser("doctor", help="check the external tools this framework needs")
    sub.add_parser("interactive", help="start the classic interactive menu (needs root)")
    return parser


def _write(text: str, output: Optional[str]) -> None:
    if output:
        path = Path(output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        print(f"wrote {path}")
    else:
        print(text)


def _load_report(path: Path, interface: str) -> ScanReport:
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".json":
        return ScanReport.from_json(text)
    return ScanReport.create(interface, parse_airodump_csv(text), version=__version__)


def cmd_scan(args: argparse.Namespace) -> int:
    if not args.authorized:
        print("Refusing to scan: pass --authorized after confirming you have permission.", file=sys.stderr)
        return 2
    if not platform_supported():
        print("Scanning requires Linux, monitor mode and root.", file=sys.stderr)
        return 2
    if not scan_available():
        print("Scanning requires root. Re-run with sudo.", file=sys.stderr)
        return 2
    try:
        targets, elapsed = run_scan(args.interface, args.duration)
    except (ScanError, ValueError) as error:
        print(f"scan failed: {error}", file=sys.stderr)
        return 1
    captured_count = len(targets)
    targets = _filter_report_targets(targets, args)
    report = ScanReport.create(args.interface, targets, duration=elapsed, version=__version__)
    _write(report.render(args.format), args.output)
    print(f"captured {captured_count} networks in {elapsed:.1f}s", file=sys.stderr)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    path = Path(args.input)
    if not path.exists():
        print(f"input not found: {path}", file=sys.stderr)
        return 1
    try:
        report = _load_report(path, args.interface)
    except (ValueError, KeyError) as error:
        print(f"could not read report: {error}", file=sys.stderr)
        return 1
    report.targets = _filter_report_targets(report.targets, args)
    _write(report.render(args.format), args.output)
    return 0


def cmd_doctor(_: argparse.Namespace) -> int:
    statuses = check_tools()
    print(doctor_text(statuses))
    return 0 if not missing_required(statuses) else 1


def cmd_interactive(_: argparse.Namespace) -> int:
    from .main import NoxApp

    NoxApp().run()
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    handlers = {"scan": cmd_scan, "report": cmd_report, "doctor": cmd_doctor, "interactive": cmd_interactive}
    return handlers[args.command](args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
