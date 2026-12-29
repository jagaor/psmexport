import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from mock_server import app  # noqa: E402


@pytest.fixture(scope="module")
def client():
    """Cliente de pruebas reutilizable para la app FastAPI del mock server."""
    with TestClient(app) as c:
        yield c


def test_health(client):
    """El endpoint de salud debe responder 200 con status ok."""
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_logon(client):
    """El logon debe devolver 200 y un token no vacío."""
    resp = client.post(
        "/PasswordVault/API/auth/Cyberark/Logon",
        json={"username": "mockuser", "password": "mockpass"},
    )
    assert resp.status_code == 200
    token = resp.json()
    assert isinstance(token, str)
    assert token.strip() != ""


def test_live_sessions(client):
    """LiveSessions debe devolver 200 y respetar el límite solicitado."""
    resp = client.get("/PasswordVault/API/LiveSessions", params={"limit": 5})
    assert resp.status_code == 200
    body = resp.json()
    assert "LiveSessions" in body
    sessions = body["LiveSessions"]
    assert isinstance(sessions, list)
    assert len(sessions) <= 5


def test_audit_logs(client):
    """AuditLogs debe devolver 200 y respetar el límite solicitado."""
    resp = client.get("/PasswordVault/API/AuditLogs", params={"limit": 3})
    assert resp.status_code == 200
    body = resp.json()
    assert "AuditLogs" in body
    logs = body["AuditLogs"]
    assert isinstance(logs, list)
    assert len(logs) <= 3
