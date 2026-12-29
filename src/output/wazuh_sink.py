"""Sink de salida hacia Wazuh mediante datagramas UDP.

Envía cada documento ECS serializado como NDJSON (una línea JSON por
mensaje) al host/puerto configurado, donde el agente Wazuh o un
listener intermedio lo recogerá para su ingesta.
"""

from __future__ import annotations

import json
import socket
from typing import Any, Iterable

from rich.console import Console

console = Console()

# Tamaño máximo de un datagrama UDP seguro (por debajo del límite de 65507 bytes).
MAX_DATAGRAM_BYTES = 65000


def _serialize(doc: dict[str, Any]) -> bytes:
    """Serializa un documento a bytes UTF-8 en formato NDJSON."""
    line = json.dumps(doc, ensure_ascii=False, separators=(",", ":"), default=str)
    return (line + "\n").encode("utf-8")


def _truncate(payload: bytes, doc_id: str | None) -> bytes:
    """Trunca un payload que excede el tamaño máximo de datagrama UDP."""
    if len(payload) <= MAX_DATAGRAM_BYTES:
        return payload
    console.print(
        f"[yellow]Advertencia:[/yellow] documento {doc_id or '<sin id>'} "
        f"({len(payload)} bytes) excede {MAX_DATAGRAM_BYTES} bytes; se trunca."
    )
    return payload[:MAX_DATAGRAM_BYTES]


def send_to_wazuh(
    documents: Iterable[dict[str, Any]],
    settings: Any,
    dry_run: bool = False,
) -> int:
    """Envía documentos ECS a Wazuh vía UDP.

    Args:
        documents: Iterable de diccionarios ya mapeados a ECS.
        settings: Objeto de configuración con WAZUH_HOST y WAZUH_PORT.
        dry_run: Si es True, solo imprime los mensajes sin abrir socket.

    Returns:
        Número de mensajes enviados (o simulados en dry_run).
    """
    host = getattr(settings, "WAZUH_HOST", None)
    port = getattr(settings, "WAZUH_PORT", None)

    if not dry_run and (not host or not port):
        raise ValueError(
            "WAZUH_HOST y WAZUH_PORT deben estar configurados para enviar a Wazuh."
        )

    sent = 0
    sock: socket.socket | None = None

    try:
        if not dry_run:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        for doc in documents:
            doc_id = None
            if isinstance(doc, dict):
                doc_id = doc.get("event", {}).get("id") if isinstance(doc.get("event"), dict) else None

            payload = _serialize(doc)
            payload = _truncate(payload, doc_id)

            if dry_run:
                console.print(payload.decode("utf-8", errors="replace").rstrip())
            else:
                assert sock is not None
                sock.sendto(payload, (host, int(port)))

            sent += 1
    finally:
        if sock is not None:
            sock.close()

    return sent
