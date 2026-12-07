import json

import pytest

from nox.cli import main


def run_cli(*args):
    return main(list(args))


def test_modules_listing(capsys):
    assert run_cli("modules") == 0
    output = capsys.readouterr().out
    assert "pmkid" in output
    assert "evil-twin" in output


def test_modules_json(capsys):
    assert run_cli("modules", "--json") == 0
    modules = json.loads(capsys.readouterr().out)
    assert {module["name"] for module in modules} >= {"recon", "handshake", "crack"}
    assert all("requires" in module for module in modules)


def test_features_json_has_every_flag(capsys):
    assert run_cli("features", "--json") == 0
    flags = json.loads(capsys.readouterr().out)
    assert flags["recon"] is True
    assert flags["deauth"] is False


def test_features_can_be_toggled_and_saved(tmp_path, capsys):
    config = tmp_path / "nox.json"
    assert run_cli("features", "--enable", "deauth", "--save", "--config", str(config)) == 0
    saved = json.loads(config.read_text())
    assert saved["features"]["deauth"] is True


def test_plan_prints_commands(tmp_path, capsys):
    assert run_cli("plan", "-m", "recon", "--out-dir", str(tmp_path), "--interface", "wlan0mon") == 0
    output = capsys.readouterr().out
    assert "airodump-ng" in output
    assert "wlan0mon" in output


def test_plan_with_target_and_scope(tmp_path, capsys):
    assert run_cli(
        "plan", "-m", "handshake", "--bssid", "aa:bb:cc:dd:ee:ff", "--essid", "Lab",
        "--channel", "6", "--out-dir", str(tmp_path), "--scope-bssid", "aa:bb:cc:dd:ee:ff",
    ) == 0
    output = capsys.readouterr().out
    assert "--bssid" in output
    assert "hcxpcapngtool" in output


def test_audit_requires_authorization(tmp_path, capsys):
    assert run_cli("audit", "-m", "recon", "--out-dir", str(tmp_path)) == 2
    assert "authorized" in capsys.readouterr().err.lower()


def test_audit_dry_run_creates_session(tmp_path, capsys):
    assert run_cli("audit", "-m", "recon", "--authorized", "--out-dir", str(tmp_path)) == 0
    assert "session" in capsys.readouterr().err
    assert run_cli("sessions", "--out-dir", str(tmp_path)) == 0
    listing = capsys.readouterr().out
    assert "wlan0mon" in listing


def test_show_unknown_session(tmp_path):
    assert run_cli("show", "missing", "--out-dir", str(tmp_path)) == 1


def test_report_from_session(tmp_path, capsys):
    assert run_cli("audit", "-m", "recon", "--authorized", "--out-dir", str(tmp_path)) == 0
    capsys.readouterr()
    # find the session id through the sessions listing
    assert run_cli("sessions", "--out-dir", str(tmp_path)) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    session_id = lines[1].split()[0]
    assert run_cli("report", "--session", session_id, "--out-dir", str(tmp_path), "-f", "json") == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["session"]["id"] == session_id


def test_unknown_module_is_rejected(tmp_path):
    assert run_cli("plan", "-m", "not-a-module", "--out-dir", str(tmp_path)) == 1
