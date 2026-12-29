"""Servidor mock de la API REST de CyberArk PVWA.

Este módulo implementa un servidor FastAPI de ejemplo que simula los endpoints
básicos del PVWA de CyberArk para desarrollo y pruebas locales. NO contiene
datos reales ni realiza autenticación real: los tokens y registros devueltos
son ficticios y se cargan desde ficheros JSON estáticos en el directorio data/.

Endpoints simulados:
    - POST /PasswordVault/API/auth/Cyberark/Logon
    - GET  /PasswordVault/API/LiveSessions
    - GET  /PasswordVault/API/AuditLogs
    - GET  /health
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query
from pydantic import BaseModel

# Ruta base del proyecto (dos niveles por encima de este fichero: src/ -> raíz)
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
SESSIONS_FILE = DATA_DIR / "mock_sessions.json"
VAULT_EVENTS_FILE = DATA_DIR / "mock_vault_events.json"

# Token ficticio devuelto por el endpoint de logon. No es un secreto real.
MOCK_TOKEN = "mock-token-12345"


class LogonResponse(BaseModel):
    """Respuesta del endpoint de autenticación simulada."""

    token: str


class LiveSessionsResponse(BaseModel):
    """Respuesta del endpoint de sesiones PSM en vivo."""

    LiveSessions: list[dict[str, Any]]


class AuditLogsResponse(BaseModel):
    """Respuesta del endpoint de eventos del Vault."""

    AuditLogs: list[dict[str, Any]]


class HealthResponse(BaseModel):
    """Respuesta del endpoint de salud."""

    status: str


def _load_json(path: Path) -> list[dict[str, Any]]:
    """Carga una lista de diccionarios desde un fichero JSON.

    Si el fichero no existe o está vacío devuelve una lista vacía para no
    romper el arranque del servidor de ejemplo.
    """
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        # Algunos ficheros mock envuelven la lista en una clave superior.
        for key in ("LiveSessions", "AuditLogs", "items", "data"):
            value = data.get(key)
            if isinstance(value, list):
                return value
    return []


# Datos estáticos cargados al importar el módulo (equivalente a "al arrancar").
MOCK_SESSIONS: list[dict[str, Any]] = _load_json(SESSIONS_FILE)
MOCK_VAULT_EVENTS: list[dict[str, Any]] = _load_json(VAULT_EVENTS_FILE)

app = FastAPI(
    title="PSMExport Mock PVWA",
    description=(
        "Servidor de ejemplo que simula la API REST del PVWA de CyberArk. "
        "Devuelve datos ficticios para pruebas locales."
    ),
    version="0.1.0",
)


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Comprobación básica de salud del servidor mock."""
    return HealthResponse(status="ok")


@app.post(
    "/PasswordVault/API/auth/Cyberark/Logon",
    response_model=LogonResponse,
)
def logon() -> LogonResponse:
    """Simula el logon contra CyberArk y devuelve un token ficticio.

    No valida credenciales: cualquier petición obtiene el mismo token.
    """
    return LogonResponse(token=MOCK_TOKEN)


@app.get(
    "/PasswordVault/API/LiveSessions",
    response_model=LiveSessionsResponse,
)
def live_sessions(
    limit: int = Query(default=100, ge=0, description="Número máximo de sesiones a devolver"),
) -> LiveSessionsResponse:
    """Devuelve una lista recortada de sesiones PSM ficticias."""
    return LiveSessionsResponse(LiveSessions=MOCK_SESSIONS[:limit])


@app.get(
    "/PasswordVault/API/AuditLogs",
    response_model=AuditLogsResponse,
)
def audit_logs(
    limit: int = Query(default=100, ge=0, description="Número máximo de eventos a devolver"),
) -> AuditLogsResponse:
    """Devuelve una lista recortada de eventos del Vault ficticios."""
    return AuditLogsResponse(AuditLogs=MOCK_VAULT_EVENTS[:limit])


def run(host: str = "127.0.0.1", port: int = 8000) -> None:
    """Arranca el servidor mock con uvicorn (punto de entrada programático)."""
    import uvicorn

    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    run()
