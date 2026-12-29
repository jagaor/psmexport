import asyncio
import logging
from typing import Any

import httpx

logger = logging.getLogger(__name__)

# Configuración de reintentos
MAX_RETRIES = 3
BACKOFF_SECONDS = 0.5
TIMEOUT_SECONDS = 30.0

# Endpoints de CyberArk PVWA
AUTH_ENDPOINT = "/PasswordVault/API/auth/Cyberark/Logon"
LIVE_SESSIONS_ENDPOINT = "/PasswordVault/API/LiveSessions"
AUDIT_LOGS_ENDPOINT = "/PasswordVault/API/AuditLogs"


def _is_mock_mode(base_url: str) -> bool:
    """Detecta si se debe operar contra el mock server local."""
    return "localhost:8000" in base_url or "127.0.0.1:8000" in base_url


async def _request_with_retries(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    **kwargs: Any,
) -> httpx.Response:
    """Ejecuta una petición HTTP con reintentos y backoff exponencial simple."""
    last_exc: Exception | None = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            response = await client.request(method, url, **kwargs)
            response.raise_for_status()
            return response
        except httpx.HTTPStatusError as exc:
            logger.error(
                "Error HTTP %s en %s %s (intento %d/%d): %s",
                exc.response.status_code,
                method,
                url,
                attempt,
                MAX_RETRIES,
                exc.response.text[:200],
            )
            last_exc = exc
        except httpx.RequestError as exc:
            logger.error(
                "Error de red en %s %s (intento %d/%d): %s",
                method,
                url,
                attempt,
                MAX_RETRIES,
                exc,
            )
            last_exc = exc
        if attempt < MAX_RETRIES:
            await asyncio.sleep(BACKOFF_SECONDS * attempt)
    assert last_exc is not None
    raise last_exc


async def get_cyberark_token(base_url: str, user: str, password: str) -> str:
    """Obtiene un token de sesión desde el endpoint de autenticación de CyberArk.

    En modo mock (base_url apuntando a localhost:8000) devuelve el token literal
    'mock' sin realizar autenticación real.
    """
    if _is_mock_mode(base_url):
        logger.info("Modo mock detectado: se omite autenticación real")
        return "mock"

    url = base_url.rstrip("/") + AUTH_ENDPOINT
    payload = {"username": user, "password": password}

    async with httpx.AsyncClient(timeout=TIMEOUT_SECONDS) as client:
        response = await _request_with_retries(client, "POST", url, json=payload)

    token = response.text.strip().strip('"')
    if not token:
        raise ValueError("La respuesta de autenticación no contiene un token válido")
    logger.info("Token CyberArk obtenido correctamente")
    return token


async def fetch_psm_sessions(base_url: str, token: str, limit: int = 100) -> list[dict[str, Any]]:
    """Recupera las sesiones PSM activas desde el endpoint LiveSessions."""
    url = base_url.rstrip("/") + LIVE_SESSIONS_ENDPOINT
    params = {"limit": limit}
    headers = {"Authorization": token}

    async with httpx.AsyncClient(timeout=TIMEOUT_SECONDS) as client:
        response = await _request_with_retries(client, "GET", url, params=params, headers=headers)

    data = response.json()
    if not isinstance(data, list):
        logger.warning("Respuesta inesperada de LiveSessions: se esperaba una lista")
        return []
    logger.info("Recuperadas %d sesiones PSM", len(data))
    return data


async def fetch_vault_events(base_url: str, token: str, limit: int = 100) -> list[dict[str, Any]]:
    """Recupera los eventos del Vault desde el endpoint AuditLogs."""
    url = base_url.rstrip("/") + AUDIT_LOGS_ENDPOINT
    params = {"limit": limit}
    headers = {"Authorization": token}

    async with httpx.AsyncClient(timeout=TIMEOUT_SECONDS) as client:
        response = await _request_with_retries(client, "GET", url, params=params, headers=headers)

    data = response.json()
    if not isinstance(data, list):
        logger.warning("Respuesta inesperada de AuditLogs: se esperaba una lista")
        return []
    logger.info("Recuperados %d eventos del Vault", len(data))
    return data
