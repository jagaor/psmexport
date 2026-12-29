"""Punto de entrada CLI de PSMExport.

Expone dos subcomandos:
  - export: extrae sesiones PSM y eventos del Vault, los mapea a ECS y los envía al sink elegido.
  - serve: arranca el mock server FastAPI para pruebas locales.

Autor: Javier Garrido Ortiz.
"""

from __future__ import annotations

import time
from typing import List, Optional

import typer
import uvicorn
from rich.console import Console

from src.api_client import CyberArkClient, ApiClientError
from src.config import load_config
from src.ecs_mapper import map_session, map_vault_event
from src.output.elastic_sink import ElasticSink
from src.output.file_sink import FileSink
from src.output.wazuh_sink import WazuhSink

app = typer.Typer(help="PSMExport: exporta sesiones PSM y eventos del Vault a ECS.")
console = Console()


def _build_sink(output: str, out_file: str, config):
    """Instancia el sink de salida según el flag --output."""
    output = output.lower()
    if output == "file":
        return FileSink(path=out_file)
    if output == "elastic":
        return ElasticSink(
            url=config.elastic_url,
            index_prefix=config.elastic_index_prefix,
            api_key=config.elastic_api_key,
        )
    if output == "wazuh":
        return WazuhSink(
            host=config.wazuh_host,
            port=config.wazuh_port,
            protocol=config.wazuh_protocol,
        )
    raise typer.BadParameter(f"Sink de salida desconocido: {output}")


@app.command()
def export(
    source: str = typer.Option("mock", help="Origen de datos: 'mock' o 'real'."),
    output: str = typer.Option("file", help="Sink de salida: 'file', 'elastic' o 'wazuh'."),
    out_file: str = typer.Option("./output/sessions.ndjson", help="Ruta del fichero NDJSON (sink file)."),
    limit: int = typer.Option(100, help="Número máximo de elementos a exportar por fuente."),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Muestra trazas detalladas."),
) -> None:
    """Exporta sesiones PSM y eventos del Vault al sink configurado."""
    config = load_config()
    base_url = "http://localhost:8000" if source == "mock" else config.pvwa_url

    if verbose:
        console.log(f"[cyan]Origen[/cyan]: {source} ({base_url})")
        console.log(f"[cyan]Sink[/cyan]: {output}")

    client = CyberArkClient(
        base_url=base_url,
        username=config.cyberark_username,
        password=config.cyberark_password,
        verify_ssl=config.verify_ssl,
    )

    started = time.perf_counter()
    processed = 0
    errors = 0

    try:
        sink = _build_sink(output, out_file, config)
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]No se pudo inicializar el sink:[/red] {exc}")
        raise typer.Exit(code=1)

    try:
        # 1) Sesiones PSM en vivo
        try:
            raw_sessions = client.fetch_psm_sessions(limit=limit)
        except ApiClientError as exc:
            console.print(f"[red]Error obteniendo sesiones PSM:[/red] {exc}")
            raw_sessions = []
            errors += 1

        for raw in raw_sessions:
            try:
                doc = map_session(raw)
                sink.write(doc)
                processed += 1
            except Exception as exc:  # noqa: BLE001
                errors += 1
                if verbose:
                    console.log(f"[yellow]Sesión descartada:[/yellow] {exc}")

        # 2) Eventos del Vault por safe
        try:
            raw_events = client.fetch_vault_events(limit=limit)
        except ApiClientError as exc:
            console.print(f"[red]Error obteniendo eventos del Vault:[/red] {exc}")
            raw_events = []
            errors += 1

        for raw in raw_events:
            try:
                doc = map_vault_event(raw)
                sink.write(doc)
                processed += 1
            except Exception as exc:  # noqa: BLE001
                errors += 1
                if verbose:
                    console.log(f"[yellow]Evento descartado:[/yellow] {exc}")
    finally:
        try:
            sink.close()
        except Exception:  # noqa: BLE001
            pass
        client.close()

    elapsed = time.perf_counter() - started
    console.print(
        f"[bold green]Exportación completada[/bold green] "
        f"documentos={processed} errores={errors} duración={elapsed:.2f}s"
    )
    if errors and processed == 0:
        raise typer.Exit(code=1)


@app.command()
def serve(
    port: int = typer.Option(8000, help="Puerto para el mock server."),
    host: str = typer.Option("127.0.0.1", help="Interfaz de escucha."),
) -> None:
    """Arranca el mock server FastAPI que simula CyberArk PVWA."""
    from src.mock_server import app as mock_app

    console.print(f"[cyan]Mock server[/cyan] escuchando en http://{host}:{port}")
    uvicorn.run(mock_app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    app()
