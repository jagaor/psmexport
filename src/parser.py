"""Parser de sesiones PSM de CyberArk.

Transforma el JSON devuelto por el endpoint /PasswordVault/api/LiveSessions
en objetos Pydantic internos (PSMSession) listos para el mapeo a ECS.

Autor: Javier Garrido Ortiz
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Optional

from dateutil import parser as dateutil_parser
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

logger = logging.getLogger(__name__)


class PSMSession(BaseModel):
    """Representación normalizada de una sesión PSM de CyberArk."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="ignore")

    session_id: str = Field(..., description="Identificador único de la sesión PSM")
    user_name: str = Field(..., description="Usuario que inició la sesión")
    target_account: str = Field(..., description="Cuenta objetivo de la sesión")
    target_address: str = Field(..., description="Dirección del host objetivo")
    protocol: str = Field(..., description="Protocolo de la sesión (RDP, SSH, ...)")
    safe_name: str = Field(..., description="Caja fuerte (Safe) asociada")
    start_time: datetime = Field(..., description="Inicio de la sesión (UTC)")
    end_time: Optional[datetime] = Field(
        default=None, description="Fin de la sesión (UTC), si ha finalizado"
    )
    duration_seconds: Optional[int] = Field(
        default=None, description="Duración en segundos, calculada si hay end_time"
    )
    client_address: Optional[str] = Field(
        default=None, description="Dirección IP del cliente que originó la sesión"
    )

    @field_validator("protocol", mode="before")
    @classmethod
    def _normalize_protocol(cls, value: Any) -> str:
        """Normaliza el protocolo a mayúsculas y elimina espacios."""
        if value is None:
            return "UNKNOWN"
        return str(value).strip().upper() or "UNKNOWN"

    @field_validator("start_time", "end_time", mode="before")
    @classmethod
    def _ensure_utc(cls, value: Any) -> Any:
        """Asegura que los timestamps tengan zona horaria UTC.

        Si llega un datetime naive se asume UTC; si llega un string se deja
        que dateutil lo parsee más adelante en parse_psm_sessions.
        """
        if value is None:
            return None
        if isinstance(value, datetime):
            if value.tzinfo is None:
                return value.replace(tzinfo=timezone.utc)
            return value.astimezone(timezone.utc)
        return value


def _parse_timestamp(value: Any) -> Optional[datetime]:
    """Convierte un timestamp ISO-8601 (o similar) a datetime UTC."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = dateutil_parser.parse(str(value))
        except (ValueError, TypeError, OverflowError):
            return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _map_raw_session(raw: dict[str, Any]) -> dict[str, Any]:
    """Mapea las claves del JSON de CyberArk a los campos del modelo."""
    start_time = _parse_timestamp(raw.get("Start"))
    end_time = _parse_timestamp(raw.get("End"))

    duration_seconds: Optional[int] = None
    if start_time is not None and end_time is not None:
        delta = end_time - start_time
        duration_seconds = max(int(delta.total_seconds()), 0)

    return {
        "session_id": raw.get("SessionID"),
        "user_name": raw.get("User"),
        "target_account": raw.get("TargetAccount"),
        "target_address": raw.get("RemoteAddress"),
        "protocol": raw.get("Protocol"),
        "safe_name": raw.get("Safe"),
        "start_time": start_time,
        "end_time": end_time,
        "duration_seconds": duration_seconds,
        "client_address": raw.get("ClientAddress") or raw.get("ClientIP"),
    }


def parse_psm_sessions(raw: list[dict[str, Any]]) -> list[PSMSession]:
    """Parsea una lista de sesiones PSM en bruto a objetos PSMSession.

    Los registros que no superen la validación Pydantic se registran con
    logging.warning y se omiten, continuando con el resto.
    """
    sessions: list[PSMSession] = []
    if not raw:
        return sessions

    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            logger.warning(
                "Registro PSM en posición %d descartado: no es un objeto JSON", index
            )
            continue
        try:
            mapped = _map_raw_session(item)
            sessions.append(PSMSession(**mapped))
        except ValidationError as exc:
            logger.warning(
                "Registro PSM en posición %d descartado por validación: %s",
                index,
                exc.errors(),
            )
        except Exception as exc:  # noqa: BLE001 - se registra y se continúa
            logger.warning(
                "Registro PSM en posición %d descartado por error inesperado: %s",
                index,
                exc,
            )

    return sessions
