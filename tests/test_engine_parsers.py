from nox.engine.modules.passive import parse_netxml
from nox.engine.modules.wps import parse_wash

NETXML = """<?xml version="1.0" encoding="UTF-8"?>
<detection-run kismet-version="2020-04">
  <wireless-network number="1" type="infrastructure">
    <SSID><essid cloaked="false">HomeLab</essid><encryption>WPA2</encryption></SSID>
    <BSSID>aa:bb:cc:dd:ee:ff</BSSID>
    <channel>6</channel>
    <wireless-client number="1" type="client">
      <client-mac>11:22:33:44:55:66</client-mac>
    </wireless-client>
  </wireless-network>
  <wireless-network number="2" type="infrastructure">
    <SSID><essid cloaked="true"></essid><encryption>WEP</encryption></SSID>
    <BSSID>00:11:22:33:44:55</BSSID>
    <channel>11</channel>
  </wireless-network>
</detection-run>
"""

WASH = """BSSID               Ch  dBm  WPS  Lck  Vendor    ESSID
AA:BB:CC:DD:EE:FF    6   -48  2.0  No   Ralink    HomeLab
00:11:22:33:44:55   11   -70  1.0  Yes  Broadcom  OldRouter
this line is not a network
"""


def test_parse_netxml(tmp_path):
    path = tmp_path / "kismet.netxml"
    path.write_text(NETXML)
    networks = parse_netxml(path)
    assert len(networks) == 2
    first, second = networks
    assert first["essid"] == "HomeLab"
    assert first["bssid"] == "aa:bb:cc:dd:ee:ff"
    assert first["clients"] == 1
    assert second["essid"] == "<Hidden>"
    assert second["encryption"] == "WEP"


def test_parse_netxml_tolerates_broken_file(tmp_path):
    path = tmp_path / "broken.netxml"
    path.write_text("<not-xml")
    assert parse_netxml(path) == []
    assert parse_netxml(tmp_path / "missing.netxml") == []


def test_parse_wash():
    networks = parse_wash(WASH)
    assert len(networks) == 2
    assert networks[0]["bssid"] == "AA:BB:CC:DD:EE:FF"
    assert networks[0]["channel"] == "6"
    assert networks[0]["locked"] == "No"
    assert networks[0]["essid"] == "HomeLab"
    assert networks[1]["locked"] == "Yes"


def test_parse_wash_empty():
    assert parse_wash("") == []
