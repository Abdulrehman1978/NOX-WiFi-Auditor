"""Parsers for the raw output of ``airodump-ng``.

The interactive scanner used to parse its own CSV inline, which made it
impossible to test without a wireless card. This module keeps the parsing
pure: it takes text and returns :class:`~nox.models.target.Target` objects,
so it can be exercised with fixtures on any machine.
"""

from __future__ import annotations

from typing import Dict, List

from .models.target import Target

AP_HEADER = "BSSID"
STATION_HEADER = "Station MAC"


def _clean(value: str) -> str:
    return value.strip().strip(",").strip()


def _split_sections(text: str) -> tuple[str, str]:
    """Split an airodump CSV into its access-point and station sections."""
    if STATION_HEADER not in text:
        return text, ""
    ap_part, station_part = text.split(STATION_HEADER, 1)
    return ap_part, station_part


def _station_clients(station_part: str) -> Dict[str, int]:
    """Count stations associated with each BSSID."""
    counts: Dict[str, int] = {}
    for line in station_part.splitlines()[1:]:
        columns = [column.strip() for column in line.split(",")]
        if len(columns) < 6 or not columns[0]:
            continue
        bssid = columns[5].upper()
        if bssid and bssid != "(NOT ASSOCIATED)":
            counts[bssid] = counts.get(bssid, 0) + 1
    return counts


def parse_airodump_csv(text: str) -> List[Target]:
    """Parse the CSV written by ``airodump-ng --output-format csv``.

    Only the access-point section is returned. Stations are used to fill the
    ``clients`` counter of the network they are associated with. Duplicate
    BSSIDs keep the strongest signal seen.
    """
    ap_part, station_part = _split_sections(text)
    clients = _station_clients(station_part)
    targets: Dict[str, Target] = {}

    for line in ap_part.splitlines():
        columns = [column.strip() for column in line.split(",")]
        if len(columns) < 14:
            continue
        bssid = columns[0].upper()
        if not bssid or bssid == AP_HEADER:
            continue
        if len(bssid.split(":")) != 6:
            continue
        essid = _clean(columns[13])
        try:
            power = int(columns[8])
        except ValueError:
            power = -100
        target = Target(
            bssid=bssid,
            channel=columns[3],
            power=power,
            encryption=columns[5],
            essid=essid,
            clients=clients.get(bssid, 0),
        )
        previous = targets.get(bssid)
        if previous is None or target.power > previous.power:
            targets[bssid] = target

    return sorted(targets.values(), key=lambda target: target.power, reverse=True)


def parse_airodump_stdout(text: str) -> List[Target]:
    """Parse the classic table printed by ``airodump-ng`` on the terminal.

    Useful for pasting a scan from a log file. Only the first (access point)
    table is read, up to the ``Station MAC`` header.
    """
    targets: List[Target] = []
    in_table = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(AP_HEADER):
            in_table = True
            continue
        if STATION_HEADER in stripped:
            break
        if not in_table or not stripped:
            continue
        parts = stripped.split()
        if len(parts) < 6 or len(parts[0].split(":")) != 6:
            continue
        bssid = parts[0].upper()
        try:
            power = int(parts[1])
        except (IndexError, ValueError):
            power = -100
        channel = parts[4] if len(parts) > 4 else ""
        encryption = parts[6] if len(parts) > 6 else "Unknown"
        essid = " ".join(parts[9:]) if len(parts) > 9 else " ".join(parts[8:]) if len(parts) > 8 else "<Hidden>"
        targets.append(Target(bssid=bssid, channel=channel, power=power, encryption=encryption, essid=essid))
    return targets
