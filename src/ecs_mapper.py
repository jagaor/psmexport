"""Mapeo de objetos internos (PSMSession, VaultEvent) a documentos ECS 8.x.

Autor: Javier Garrido Ortiz
"""
from __future__ import annotations

from typing import Any

from parser import PSMSession
from vault_parser import VaultEvent

ECS_VERSION = "8.11.0"
DATA_STREAM_TYPE = "logs"


def _base_document(timestamp: str) -> dict[str, Any]:
    """Construye el esqueleto común de un documento ECS."""
    return {
        "@timestamp": timestamp,
        "ecs.version": ECS_VERSION,
        "data_stream.type": DATA_STREAM_TYPE,
        "event.kind": "event",
    }


def _duration_nanos(duration_seconds: float | None) -> int | None:
    """Convierte una duración en segundos a nanosegundos (event.duration)."""
    if duration_seconds is None:
        return None
    return int(round(duration_seconds * 1_000_000_000))


def map_session(session: PSMSession) -> dict[str, Any]:
    """Transforma una sesión PSM en un documento ECS listo para ingesta."""
    doc = _base_document(session.start_time.isoformat())

    doc["event.category"] = ["session"]
    doc["event.type"] = ["start"]
    doc["event.action"] = "psm.session.connect"

    duration = _duration_nanos(session.duration_seconds)
    if duration is not None:
        doc["event.duration"] = duration

    doc["user.name"] = session.username
    doc["host.ip"] = session.target_address
    doc["network.protocol"] = session.protocol.lower() if session.protocol else None
    doc["process.name"] = "psm"

    # Bloque personalizado con metadatos específicos de CyberArk
    doc["cyberark"] = {
        "session_id": session.session_id,
        "safe": session.safe,
        "target_account": session.target_account,
        "client_address": session.client_address,
    }

    return doc


def map_vault_event(event: VaultEvent) -> dict[str, Any]:
    """Transforma un evento del Vault en un documento ECS listo para ingesta."""
    doc = _base_document(event.timestamp.isoformat())

    doc["event.category"] = ["iam"]
    raw_action = event.action or ""
    doc["event.action"] = raw_action.lower().replace(".", "_")

    doc["user.name"] = event.username
    doc["source.ip"] = event.source_address

    doc["cyberark"] = {
        "safe": event.safe,
        "target_account": event.target_account,
        "reason": event.reason,
    }

    return doc
