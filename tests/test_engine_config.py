import pytest

from nox.engine.config import (
    DANGEROUS_FEATURES,
    DEFAULT_ENABLED,
    FEATURES,
    FeatureDisabled,
    NoxConfig,
)


def test_every_feature_has_a_default_and_a_description():
    assert set(DEFAULT_ENABLED) == set(FEATURES)
    assert all(description for description in FEATURES.values())


def test_dangerous_features_are_off_by_default():
    config = NoxConfig()
    for name in DANGEROUS_FEATURES:
        assert config.is_enabled(name) is False
    assert config.is_enabled("recon") is True
    assert config.is_enabled("pmkid") is True


def test_toggle_and_unknown_feature():
    config = NoxConfig()
    config.set_feature("deauth", True)
    assert config.is_enabled("deauth") is True
    with pytest.raises(KeyError):
        config.set_feature("not-a-feature", True)
    with pytest.raises(KeyError):
        config.is_enabled("not-a-feature")


def test_require_feature_raises_when_disabled():
    config = NoxConfig()
    with pytest.raises(FeatureDisabled):
        config.require_feature("evil_twin")
    config.set_feature("evil_twin", True)
    config.require_feature("evil_twin")


def test_scope_defaults_are_closed():
    config = NoxConfig()
    assert config.has_scope() is False
    assert config.in_scope("aa:bb:cc:dd:ee:ff", "Lab") is False
    config.allow_any_target = True
    assert config.in_scope("aa:bb:cc:dd:ee:ff", "Lab") is True


def test_scope_matches_bssid_and_ssid_case_insensitively():
    config = NoxConfig()
    config.add_scope(bssids=["AA:BB:CC:DD:EE:FF"], ssids=["HomeLab"])
    assert config.has_scope() is True
    assert config.in_scope("aa:bb:cc:dd:ee:ff")
    assert config.in_scope(essid="homelab")
    assert not config.in_scope("11:22:33:44:55:66", "Neighbour")
    assert config.in_scope("11:22:33:44:55:66", "Neighbour") is False


def test_invalid_bssid_is_rejected():
    config = NoxConfig()
    with pytest.raises(ValueError):
        config.add_scope(bssids=["not-a-bssid"])


def test_save_and_load_roundtrip(tmp_path):
    path = tmp_path / "nox.json"
    config = NoxConfig(interface="wlan1", dry_run=False, authorized=True)
    config.add_scope(bssids=["aa:bb:cc:dd:ee:ff"], ssids=["Lab"])
    config.set_feature("deauth", True)
    config.limits["capture_seconds"] = 5
    config.save(path)

    loaded = NoxConfig.load(path)
    assert loaded.interface == "wlan1"
    assert loaded.dry_run is False
    assert loaded.authorized is True
    assert loaded.is_enabled("deauth") is True
    assert loaded.scope_bssids == ["aa:bb:cc:dd:ee:ff"]
    assert loaded.scope_ssids == ["Lab"]
    assert loaded.limit("capture_seconds") == 5


def test_missing_config_file_returns_defaults(tmp_path):
    loaded = NoxConfig.load(tmp_path / "missing.json")
    assert loaded.interface == "wlan0mon"
    assert loaded.dry_run is True


def test_enabled_and_disabled_lists():
    config = NoxConfig()
    assert "recon" in config.enabled_features()
    assert "deauth" in config.disabled_features()
