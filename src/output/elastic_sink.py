import logging
from datetime import datetime

from elasticsearch import Elasticsearch, helpers
from elasticsearch.exceptions import ConnectionError as ESConnectionError

logger = logging.getLogger(__name__)


def _build_client(settings) -> Elasticsearch:
    """Construye el cliente de Elasticsearch según la configuración.

    Si ELASTIC_API_KEY está definido y no vacío, se usa autenticación
    por API key. En caso contrario se instancia sin credenciales
    (útil para clusters locales sin seguridad).
    """
    api_key = getattr(settings, "ELASTIC_API_KEY", None)
    url = settings.ELASTIC_URL

    if api_key:
        logger.debug("Conectando a Elasticsearch con API key en %s", url)
        return Elasticsearch(url, api_key=api_key)

    logger.debug("Conectando a Elasticsearch sin credenciales en %s", url)
    return Elasticsearch(url)


def _index_name(settings) -> str:
    """Genera el nombre del índice con sufijo diario YYYY.MM.DD."""
    prefix = settings.ELASTIC_INDEX_PREFIX
    date_suffix = datetime.utcnow().strftime("%Y.%m.%d")
    return f"{prefix}-{date_suffix}"


def bulk_index(documents: list[dict], settings) -> dict:
    """Indexa una lista de documentos ECS en Elasticsearch mediante bulk.

    Args:
        documents: Lista de diccionarios ya mapeados a ECS.
        settings: Objeto de configuración con ELASTIC_URL, ELASTIC_API_KEY
            y ELASTIC_INDEX_PREFIX.

    Returns:
        Diccionario con las claves 'indexed' (int) y 'errors' (int).

    Raises:
        ConnectionError: Si Elasticsearch no está disponible o falla la
            conexión durante el bulk.
    """
    if not documents:
        logger.info("No hay documentos que indexar")
        return {"indexed": 0, "errors": 0}

    index_name = _index_name(settings)
    client = _build_client(settings)

    # Comprobación explícita de disponibilidad del cluster antes del bulk
    try:
        if not client.ping():
            raise ConnectionError(
                f"Elasticsearch no responde en {settings.ELASTIC_URL}. "
                "Verifica ELASTIC_URL y que el cluster esté operativo."
            )
    except ESConnectionError as exc:
        raise ConnectionError(
            f"No se pudo conectar a Elasticsearch en {settings.ELASTIC_URL}: {exc}"
        ) from exc

    # Cada acción bulk lleva el índice destino y el documento fuente
    actions = [
        {"_index": index_name, "_source": doc}
        for doc in documents
    ]

    logger.info(
        "Indexando %d documentos en el índice %s", len(actions), index_name
    )

    try:
        success, errors = helpers.bulk(
            client,
            actions,
            raise_on_error=False,
            raise_on_exception=False,
        )
    except ESConnectionError as exc:
        raise ConnectionError(
            f"Fallo de conexión durante el bulk hacia {settings.ELASTIC_URL}: {exc}"
        ) from exc

    # helpers.bulk devuelve (n_exitosos, lista_de_errores)
    error_count = len(errors) if isinstance(errors, list) else int(errors or 0)

    if error_count:
        logger.warning(
            "Bulk completado con %d errores de %d documentos",
            error_count,
            len(actions),
        )
    else:
        logger.info("Bulk completado sin errores: %d documentos", success)

    return {"indexed": int(success), "errors": error_count}
