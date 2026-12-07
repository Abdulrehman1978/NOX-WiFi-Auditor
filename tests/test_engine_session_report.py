import json
from pathlib import Path

from nox.engine.config import NoxConfig
from nox.engine.engine import AuditEngine
from nox.engine.findings import Finding, grade, risk_score, summarize, worst
from nox.engine.reporting import AuditReport
from nox.engine.runner import DryRunRunner
from nox.engine.session import SessionStore
from nox.models.target import Target


def test_session_store_roundtrip(tmp_path):
    store = SessionStore(tmp_path / "nox.sqlite3")
    session = store.create_session("wlan0mon", mode="audit", dry_run=True, notes="lab")
    store.log(session.id, "started")
    store.record_command(session.id, "airodump-ng wlan0mon", 0, 1.5, True)
    store.add_finding(session.id, Finding("high", "Open network", "no encryption", "aa:bb:cc:dd:ee:ff"))
    capture = tmp_path / "cap.pcap"
    capture.write_bytes(b"data")
    store.add_capture(session.id, "pcap", capture, "aa:bb:cc:dd:ee:ff", "Lab")
    store.finish_session(session.id)

    exported = store.export(session.id)
    assert exported["session"]["notes"] == "lab"
    assert exported["events"][0]["message"] == "started"
    assert exported["commands"][0]["returncode"] == 0
    assert exported["captures"][0]["size"] == 4
    assert exported["findings"][0]["severity"] == "high"
    assert store.latest_session().id == session.id
    assert len(store.list_sessions()) == 1
    assert json.loads(store.export_json(session.id))["session"]["id"] == session.id


def test_unknown_session_raises(tmp_path):
    store = SessionStore(tmp_path / "nox.sqlite3")
    try:
        store.export("nope")
    except KeyError:
        pass
    else:  # pragma: no cover
        raise AssertionError("unknown session should raise")


def test_scoring_and_grades():
    findings = [Finding("low", "a"), Finding("critical", "b"), Finding("medium", "c")]
    assert risk_score(findings) == 25
    assert worst(findings) == "critical"
    summary = summarize(findings)
    assert summary["counts"]["critical"] == 1
    assert summary["grade"] in {"A", "B", "C", "D", "E", "F"}
    assert grade(0) == "A"
    assert grade(100) == "F"


def test_invalid_severity_rejected():
    try:
        Finding("nope", "x")
    except ValueError:
        pass
    else:  # pragma: no cover
        raise AssertionError("invalid severity should raise")


def test_report_renders_all_formats(tmp_path):
    config = NoxConfig(authorized=True, dry_run=True, output_dir=str(tmp_path))
    config.set_feature("recon", True)
    engine = AuditEngine(config=config, runner=DryRunRunner(), output_dir=str(tmp_path))
    outcome = engine.run(modules=["recon"])
    outcome.findings.append(Finding("high", "Open network", "details", "aa:bb:cc:dd:ee:ff"))
    for finding in outcome.findings:
        engine.store.add_finding(outcome.session.id, finding)
    exported = engine.export(outcome.session.id)
    report = AuditReport.from_export(exported, targets=[Target("aa:bb:cc:dd:ee:ff", "6", -40, "WPA2", "Lab")], tool_version="2.0.0")

    as_json = json.loads(report.render("json"))
    assert as_json["schema"] == 2
    assert as_json["summary"]["total"] == len(outcome.findings)

    markdown = report.render("md")
    assert "# NOX audit report" in markdown
    assert "aa:bb:cc:dd:ee:ff" in markdown

    html = report.render("html")
    assert "NOX audit report" in html
    assert "Risk score" in html


def test_unknown_report_format(tmp_path):
    report = AuditReport(session={"id": "x"}, findings=[], targets=[], captures=[], commands=[], events=[])
    try:
        report.render("pdf")
    except ValueError:
        pass
    else:  # pragma: no cover
        raise AssertionError("unknown format should raise")


def test_latest_targets_reads_the_newest_recon_csv(tmp_path):
    config = NoxConfig(authorized=True, dry_run=True, output_dir=str(tmp_path))
    engine = AuditEngine(config=config, runner=DryRunRunner(), output_dir=str(tmp_path))
    assert engine.latest_targets() == []
    fixture = Path(__file__).parent / "fixtures" / "sample.csv"
    (tmp_path / "recon-20261207-120000.csv").write_text(fixture.read_text())
    targets = engine.latest_targets()
    assert targets and targets[0].essid == "HomeNet"
