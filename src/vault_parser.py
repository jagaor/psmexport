"""Parser de eventos del Vault de CyberArk.

Transforma el JSON devuelto por el endpoint
/PasswordVault/api/Safes/{safe}/Activities en objetos VaultEvent
normalizados y listos para la capa de mapeo ECS.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

logger = logging.getLogger(__name__)


class VaultEvent(BaseModel):
    """Evento de auditoría del Vault de CyberArk."""

    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)

    event_id: str = Field(..., min_length=1)
    action: str = Field(..., min_length=1)
    user_name: str = Field(..., min_length=1)
    target_account: str | None = None
    safe_name: str | None = None
    timestamp: datetime
    source_address: str | None = None
    reason: str | None = None

    @field_validator("timestamp", mode="before")
    @classmethod
    def _normalize_timestamp(cls, value: Any) -> datetime:
        """Normaliza timestamps ISO-8601 a datetime con tz UTC."""
        return _parse_timestamp(value)

    @field_validator(
        "target_account", "safe_name", "source_address", "reason", mode="before"
    )
    @classmethod
    def _empty_to_none(cls, value: Any) -> Any:
        """Convierte cadenas vacías o solo espacios en None."""
        if isinstance(value, str) and not value.strip():
            return None
        return value


def _parse_timestamp(value: Any) -> datetime:
    """Convierte un timestamp de CyberArk (epoch o ISO-8601) a datetime UTC.

    CyberArk puede devolver el campo Time como:
      - epoch en segundos (int/float)
      - epoch en milisegundos (int/float)
      - cadena ISO-8601 (con o sin sufijo Z, con o sin offset)
    """
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)

    if isinstance(value, (int, float)):
        # Heurística: valores > 1e12 se interpretan como milisegundos.
        seconds = value / 1000.0 if value > 1_000_000_000_000 else float(value)
        return datetime.fromtimestamp(seconds, tz=timezone.utc)

    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ValueError("timestamp vacío")
        # Soportar sufijo Z y offsets tipo +0000.
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise ValueError(f"timestamp ISO-8601 inválido: {value!r}") from exc
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

    raise ValueError(f"tipo de timestamp no soportado: {type(value).__name__}")


def _pick(raw: dict[str, Any], *keys: str) -> Any:
    """Devuelve el primer valor presente entre las claves indicadas."""
    for key in keys:
        if key in raw and raw[key] is not None:
            return raw[key]
    return None


def _parse_single(raw: dict[str, Any], index: int) -> VaultEvent | None:
    """Parsea un único evento. Devuelve None si el registro es inválido."""
    if not isinstance(raw, dict):
        logger.warning("Evento Vault #%d descartado: no es un objeto JSON", index)
        return None

    try:
        event_id = _pick(raw, "AuditID", "audit_id", "id")
        action = _pick(raw, "Action", "action")
        user_name = _pick(raw, "User", "user", "UserName", "user_name")
        timestamp = _pick(raw, "Time", "time", "timestamp")

        if event_id is None or action is None or user_name is None or timestamp is None:
            logger.warning(
                "Evento Vault #%d descartado: faltan campos obligatorios "
                "(AuditID/Action/User/Time)",
                index,
            )
            return None

        return VaultEvent(
            event_id=str(event_id),
            action=str(action),
            user_name=str(user_name),
            target_account=_pick(raw, "TargetAccount", "target_account"),
            safe_name=_pick(raw, "Safe", "safe", "SafeName", "safe_name"),
            timestamp=timestamp,
            source_address=_pick(raw, "Address", "address", "SourceAddress", "source_address"),
            reason=_pick(raw, "Reason", "reason"),
        )
    except Exception as exc:  # noqa: BLE001 - se registra y se descarta el evento
        logger.warning("Evento Vault #%d descartado por error de parseo: %s", index, exc)
        return None


def parse_vault_events(raw: list[dict[str, Any]]) -> list[VaultEvent]:
    """Parsea la lista de eventos del Vault devuelta por CyberArk.

    Acepta la respuesta tal cual del endpoint (lista de dicts) o un dict
    envoltorio con la clave 'Activities'/'activities'/'value'.

    Los registros inválidos se descartan con un warning en lugar de abortar
    el lote completo, manteniendo el mismo comportamiento que parser.py.
    """
    if raw is None:
        return []

    if isinstance(raw, dict):
        for key in ("Activities", "activities", "value", "Value"):
            if key in raw and isinstance(raw[key], list):
                raw = raw[key]
                break
        else:
            logger.warning("Respuesta Vault sin lista de eventos reconocible")
            return []

    if not isinstance(raw, list):
        logger.warning("Respuesta Vault con tipo inesperado: %s", type(raw).__name__)
        return []

    events: list[VaultEvent] = []
    for index, item in enumerate(raw):
        event = _parse_single(item, index)
        if event is not None:
            events.append(event)

    logger.debug("Parseados %d/%d eventos del Vault", len(events), len(raw))
    return events
