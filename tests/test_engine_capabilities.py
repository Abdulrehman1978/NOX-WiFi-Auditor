from nox.engine import capabilities
from nox.engine.config import FEATURES


def test_registry_covers_every_feature():
    known = set(FEATURES)
    for tool in capabilities.TOOLS.values():
        assert set(tool.features) <= known


def test_detect_returns_every_tool():
    statuses = capabilities.detect()
    assert len(statuses) == len(capabilities.TOOLS)
    for status in statuses:
        assert status.name in capabilities.TOOLS
        assert isinstance(status.installed, bool)


def test_readiness_shape():
    report = capabilities.readiness(["recon", "web"])
    assert set(report) == {"recon", "web"}
    assert report["web"]["tools"] == []
    assert report["web"]["ready"] is True
    assert set(report["recon"]) == {"ready", "tools", "missing"}


def test_tools_for_feature():
    assert "hcxdumptool" in [tool.binary for tool in capabilities.tools_for("pmkid")]


def test_missing_for_unknown_feature_is_empty():
    assert capabilities.missing_for(["not-a-feature"]) == []


def test_doctor_text_lists_binaries():
    text = capabilities.doctor_text()
    assert "airodump-ng" in text
    assert "required missing" in text


def test_version_output_is_cleaned():
    assert capabilities._clean_version("wash: unrecognized option '--version'") == ""
    assert capabilities._clean_version("\x1b[1mhostapd v2.10\x1b[0m") == "hostapd v2.10"
    assert capabilities._clean_version("") == ""


def test_optional_tools_are_not_required_for_readiness(monkeypatch):
    class FakeStatus:
        installed = False

    monkeypatch.setattr(capabilities, "status_map", lambda: {name: FakeStatus() for name in capabilities.TOOLS})
    report = capabilities.readiness(["wps"])
    assert "bully" not in report["wps"]["missing"]
    assert "wash" in report["wps"]["missing"]
