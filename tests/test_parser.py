from pathlib import Path

import pytest

from nox.parser import parse_airodump_csv, parse_airodump_stdout

FIXTURE = Path(__file__).parent / "fixtures" / "sample.csv"


@pytest.fixture()
def targets():
    return parse_airodump_csv(FIXTURE.read_text(encoding="utf-8"))


def test_reads_every_access_point(targets):
    assert [target.bssid for target in targets] == [
        "AA:BB:CC:DD:EE:01",
        "AA:BB:CC:DD:EE:02",
        "AA:BB:CC:DD:EE:03",
        "BB:BB:CC:DD:EE:04",
    ]


def test_keeps_the_strongest_duplicate(targets):
    home = targets[0]
    assert home.power == -42
    assert home.essid == "HomeNet"


def test_counts_associated_clients(targets):
    home, office = targets[0], targets[1]
    assert home.clients == 2
    assert office.clients == 1


def test_hidden_essid_is_labelled(targets):
    hidden = targets[2]
    assert hidden.essid == "<Hidden>"
    assert hidden.encryption == "WEP"


def test_empty_input_returns_nothing():
    assert parse_airodump_csv("") == []
    assert parse_airodump_csv("BSSID, First time seen\n") == []


def test_parses_the_terminal_table():
    output = """BSSID              PWR  Beacons  #Data  CH  MB  ENC  CIPHER  AUTH  ESSID
 AA:BB:CC:DD:EE:01  -42       30      0   6  54  WPA2 CCMP    PSK   HomeNet
 AA:BB:CC:DD:EE:02  -70       10      2   1  54  WEP  WEP          HiddenSSID

 BSSID              STATION            PWR   Rate    Lost   Frames  Notes  Probes
"""
    targets = parse_airodump_stdout(output)
    assert len(targets) == 2
    assert targets[0].essid == "HomeNet"
    assert targets[0].power == -42
    assert targets[1].encryption == "WEP"
