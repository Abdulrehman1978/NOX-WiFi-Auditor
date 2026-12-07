import json

import pytest

from nox.models.target import Target
from nox.report import ScanReport, classify_encryption


def make_target(**patch):
    data = {
        "bssid": "AA:BB:CC:DD:EE:01",
        "channel": "6",
        "power": -42,
        "encryption": "WPA2",
        "essid": "HomeNet",
        "clients": 2,
    }
    data.update(patch)
    return Target(**data)


@pytest.fixture()
def report():
    return ScanReport.create(
        "wlan0mon",
        [make_target(), make_target(bssid="AA:BB:CC:DD:EE:02", encryption="WEP", essid="Old<Router>")],
        duration=30.5,
        version="1.0.0",
    )


@pytest.mark.parametrize(
    ("encryption", "expected"),
    [("WPA3", "wpa3"), ("WPA2", "wpa2"), ("WPA", "wpa"), ("WEP", "wep"), ("OPN", "open"), ("", "unknown")],
)
def test_classifies_encryption(encryption, expected):
    assert classify_encryption(encryption) == expected


def test_json_roundtrip(report):
    data = json.loads(report.to_json())
    assert data["schema"] == 1
    assert data["targets"][0]["bssid"] == "AA:BB:CC:DD:EE:01"
    again = ScanReport.from_json(report.to_json())
    assert again.to_dict() == report.to_dict()


def test_rejects_unknown_schema():
    with pytest.raises(ValueError):
        ScanReport.from_dict({"schema": 99})


def test_markdown_escapes_html(report):
    text = report.to_markdown()
    assert "# NOX WiFi Auditor" in text
    assert "Old&lt;Router&gt;" in text
    assert "WEP is broken" in text
    assert "permission" in text


def test_html_is_standalone_and_escaped(report):
    page = report.to_html()
    assert page.startswith("<!doctype html>")
    assert "Old&lt;Router&gt;" in page
    assert "<script" not in page


def test_empty_report_has_a_placeholder():
    text = ScanReport.create("wlan0mon", []).to_markdown()
    assert "No access points were captured" in text


def test_render_rejects_unknown_format(report):
    with pytest.raises(ValueError):
        report.render("pdf")
