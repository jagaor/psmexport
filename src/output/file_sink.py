"""Sink de fichero: escribe documentos ECS como NDJSON en disco.

Cada documento se serializa en una línea independiente para facilitar
la ingesta posterior por parte de agentes como Filebeat o Wazuh.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _ensure_parent(path: Path) -> None:
    """Crea el directorio padre del fichero si no existe."""
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)


def write_ndjson(documents: list[dict[str, Any]], out_path: str) -> int:
    """Añade una lista de documentos al fichero NDJSON indicado.

    - Crea el directorio padre si no existe.
    - Abre el fichero en modo append (UTF-8).
    - Serializa cada documento con ``json.dumps`` usando ``default=str``
      para soportar tipos no nativos como ``datetime`` o ``UUID``.
    - Escribe una línea por documento.

    Devuelve el número de documentos escritos.
    """
    if not documents:
        return 0

    path = Path(out_path)
    _ensure_parent(path)

    written = 0
    with path.open("a", encoding="utf-8") as fh:
        for doc in documents:
            if not isinstance(doc, dict):
                raise TypeError(
                    f"Cada documento debe ser un dict, recibido: {type(doc).__name__}"
                )
            fh.write(json.dumps(doc, default=str, ensure_ascii=False))
            fh.write("\n")
            written += 1

    return written


def clear_file(out_path: str) -> None:
    """Vacía el fichero si existe; si no existe, no hace nada."""
    path = Path(out_path)
    if path.exists() and path.is_file():
        path.write_text("", encoding="utf-8")
