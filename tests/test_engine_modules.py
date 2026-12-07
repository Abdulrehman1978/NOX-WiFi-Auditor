import pytest

from nox.engine.config import NoxConfig
from nox.engine.engine import AuditEngine
from nox.engine.modules import MODULES, get, names
from nox.engine.runner import DryRunRunner
from nox.models.target import Target


def make_engine(tmp_path, **overrides):
    config = NoxConfig(authorized=True, dry_run=True, interface="wlan0mon", **overrides)
    for name in ("deauth", "evil_twin", "enterprise", "responder", "wps"):
        config.set_feature(name, True)
    config.output_dir = str(tmp_path)
    runner = DryRunRunner()
    return AuditEngine(config=config, runner=runner, output_dir=str(tmp_path)), runner


def target():
    return Target("aa:bb:cc:dd:ee:ff", "6", -50, "WPA2", "LabNet", clients=2)


def test_registry_is_consistent():
    assert len(names()) == len(set(names())) == len(MODULES)
    for module in MODULES:
        assert module.feature in NoxConfig().features
        assert module.description
        assert not module.needs_target or module.active


def test_unknown_module_raises():
    with pytest.raises(KeyError):
        get("nope")


def test_recon_plan_uses_airodump(tmp_path):
    engine, runner = make_engine(tmp_path)
    outcome = engine.run(modules=["recon"])
    assert outcome.results[0].executed
    assert runner.commands[0].argv[0] == "airodump-ng"
    assert "--write" in runner.commands[0].argv


def test_deauth_is_opt_in_and_bounded(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.config.add_scope(bssids=["aa:bb:cc:dd:ee:ff"])
    engine.config.limits["deauth_count"] = 999
    engine.run(modules=["deauth"], target=target())
    argv = runner.commands[0].argv
    assert argv[0] == "aireplay-ng"
    assert argv[1] == "--deauth"
    assert int(argv[2]) == 64


def test_target_module_skips_without_scope(tmp_path):
    engine, _ = make_engine(tmp_path)
    outcome = engine.run(modules=["handshake"], target=target())
    assert outcome.results[0].executed is False
    assert "scope" in outcome.results[0].skipped_reason


def test_handshake_plan_with_scope(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.config.add_scope(bssids=["aa:bb:cc:dd:ee:ff"])
    engine.run(modules=["handshake"], target=target())
    commands = [command.argv[0] for command in runner.commands]
    assert commands == ["airodump-ng", "aireplay-ng", "hcxpcapngtool"]
    assert "--bssid" in runner.commands[0].argv


def test_handshake_respects_disabled_deauth(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.config.add_scope(bssids=["aa:bb:cc:dd:ee:ff"])
    engine.config.set_feature("deauth", False)
    engine.run(modules=["handshake"], target=target())
    assert "aireplay-ng" not in [command.argv[0] for command in runner.commands]


def test_disabled_feature_skips_module(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.config.set_feature("pmkid", False)
    outcome = engine.run(modules=["pmkid"])
    assert outcome.results[0].executed is False
    assert "disabled" in outcome.results[0].skipped_reason
    assert runner.commands == []


def test_pmkid_plan(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.run(modules=["pmkid"])
    assert [command.argv[0] for command in runner.commands] == ["hcxdumptool", "hcxpcapngtool"]


def test_wps_scan_and_pixie(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.config.add_scope(bssids=["aa:bb:cc:dd:ee:ff"])
    engine.run(modules=["wps", "wps-pixie"], target=target())
    assert runner.commands[0].argv[0] == "wash"
    reaver = [command for command in runner.commands if command.argv[0] == "reaver"]
    assert reaver and "-K" in reaver[0].argv and "1" in reaver[0].argv


def test_evil_twin_writes_reviewable_configs(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.config.add_scope(bssids=["aa:bb:cc:dd:ee:ff"])
    engine.run(modules=["evil-twin"], target=target())
    configs = list(tmp_path.glob("eviltwin-*/hostapd.conf"))
    assert configs, "hostapd.conf should be generated"
    text = configs[0].read_text()
    assert "ssid=LabNet" in text
    assert "channel=6" in text
    assert (configs[0].parent / "dnsmasq.conf").exists()
    assert (configs[0].parent / "portal.html").exists()
    assert runner.commands[0].argv[0] == "hostapd"


def test_enterprise_profile_contains_mana_options(tmp_path):
    engine, _ = make_engine(tmp_path)
    engine.config.add_scope(bssids=["aa:bb:cc:dd:ee:ff"])
    engine.run(modules=["enterprise"], target=target())
    conf = next(tmp_path.glob("eap-*/hostapd-mana.conf"))
    text = conf.read_text()
    assert "mana_wpe=1" in text
    assert "eap_user_file=" in text


def test_crack_requires_hash_option(tmp_path):
    engine, _ = make_engine(tmp_path)
    with pytest.raises(ValueError):
        engine.run(modules=["crack"])


def test_crack_builds_hashcat_command(tmp_path):
    engine, runner = make_engine(tmp_path)
    hashes = tmp_path / "capture.22000"
    hashes.write_text("WPA*02*...\n")
    engine.run(modules=["crack"], options={"hash_file": str(hashes), "wordlist": "/tmp/words.txt"})
    argv = runner.commands[0].argv
    assert argv[0] == "hashcat"
    assert argv[1:3] == ["-m", "22000"]
    assert str(hashes) in argv


def test_bettercap_generates_caplet(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.run(modules=["bettercap"])
    caplet = tmp_path / "bettercap" / "nox.cap"
    assert caplet.exists()
    assert "wifi.recon on" in caplet.read_text()
    assert runner.commands[0].argv[0] == "bettercap"


def test_responder_defaults_to_analyze_mode(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.run(modules=["responder"])
    assert "-A" in runner.commands[0].argv


def test_passive_uses_kismet(tmp_path):
    engine, runner = make_engine(tmp_path)
    engine.run(modules=["passive"])
    assert runner.commands[0].argv[0] == "kismet"
    assert "--log-types" in runner.commands[0].argv


def test_audit_requires_authorization(tmp_path):
    config = NoxConfig(authorized=False, output_dir=str(tmp_path))
    engine = AuditEngine(config=config, runner=DryRunRunner(), output_dir=str(tmp_path))
    with pytest.raises(PermissionError):
        engine.run(modules=["recon"])


def test_live_run_requires_scope(tmp_path):
    config = NoxConfig(authorized=True, dry_run=False, output_dir=str(tmp_path))
    engine = AuditEngine(config=config, runner=DryRunRunner(), output_dir=str(tmp_path))
    with pytest.raises(PermissionError):
        engine.run(modules=["recon"])


def test_commands_are_recorded_in_session(tmp_path):
    engine, _ = make_engine(tmp_path)
    outcome = engine.run(modules=["recon"])
    commands = engine.store.commands(outcome.session.id)
    assert commands and commands[0]["argv"].startswith("airodump-ng")
