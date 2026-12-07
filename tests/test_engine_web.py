import pytest

fastapi = pytest.importorskip("fastapi")
try:
    from fastapi.testclient import TestClient  # noqa: E402
except Exception:  # pragma: no cover - depends on starlette/httpx pairing
    pytest.skip("fastapi TestClient dependencies are not installed", allow_module_level=True)

from nox.engine.config import NoxConfig  # noqa: E402
from nox.engine.engine import AuditEngine  # noqa: E402
from nox.engine.runner import DryRunRunner  # noqa: E402
from nox.engine.web import create_app  # noqa: E402


def client(tmp_path, authorized=True):
    config = NoxConfig(authorized=authorized, dry_run=True, output_dir=str(tmp_path))
    engine = AuditEngine(config=config, runner=DryRunRunner(), output_dir=str(tmp_path))
    return TestClient(create_app(engine)), engine


def test_dashboard_renders(tmp_path):
    test_client, _ = client(tmp_path)
    response = test_client.get("/")
    assert response.status_code == 200
    assert "NOX WiFi Auditor" in response.text


def test_status_lists_features_and_tools(tmp_path):
    test_client, _ = client(tmp_path)
    payload = test_client.get("/api/status").json()
    assert payload["version"]
    assert {feature["name"] for feature in payload["features"]} >= {"recon", "pmkid", "web"}
    assert payload["tools"]
    assert payload["latest_session"] is None


def test_feature_toggle(tmp_path):
    test_client, engine = client(tmp_path)
    assert test_client.post("/api/features/deauth", json={"enabled": True}).status_code == 200
    assert engine.config.is_enabled("deauth") is True
    assert test_client.post("/api/features/nope", json={"enabled": True}).status_code == 404


def test_run_and_read_report(tmp_path):
    test_client, _ = client(tmp_path)
    response = test_client.post("/api/run", json={"modules": ["recon"], "dry_run": True})
    assert response.status_code == 200
    outcome = response.json()
    session_id = outcome["session"]["id"]
    assert outcome["summary"]["total"] >= 0

    sessions = test_client.get("/api/sessions").json()["sessions"]
    assert sessions[0]["id"] == session_id

    detail = test_client.get(f"/api/sessions/{session_id}").json()
    assert detail["session"]["id"] == session_id

    report = test_client.get(f"/api/sessions/{session_id}/report?format=md")
    assert report.status_code == 200
    assert "NOX audit report" in report.text


def test_run_without_authorization_is_403(tmp_path):
    test_client, _ = client(tmp_path, authorized=False)
    response = test_client.post("/api/run", json={"modules": ["recon"]})
    assert response.status_code == 403


def test_unknown_session_is_404(tmp_path):
    test_client, _ = client(tmp_path)
    assert test_client.get("/api/sessions/missing").status_code == 404
    assert test_client.get("/api/sessions/missing/report").status_code == 404
