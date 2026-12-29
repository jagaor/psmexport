![banner](docs/banner.png)

## Arquitectura

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

> 🇬🇧 Read this in [English](README.en.md).

[![Python 3.11](https://img.shields.io/badge/python-3.11-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![ECS 8.x](https://img.shields.io/badge/ECS-8.x-purple.svg)](https://www.elastic.co/guide/en/ecs/current/index.html)

# PSMExport

Exporta sesiones PSM y eventos del Vault de CyberArk a Elastic Common Schema (ECS) para su correlación en Wazuh y Elastic.

## El problema

La actividad de los Privileged Access Management (PAM) suele quedar aislada dentro de la consola de CyberArk. Correlacionar quién abrió una sesión privilegiada, contra qué cuenta y desde qué host, con el resto de la telemetría del SIEM requiere normalizar esos registros a un esquema común. Sin esa normalización, las búsquedas en Wazuh o Elastic son manuales, frágiles y difíciles de automatizar.

PSMExport resuelve ese hueco: consulta la API del PVWA, transforma las sesiones PSM y los eventos del Vault a documentos ECS 8.x y los entrega a los sinks que ya usas en tu pipeline.

## Qué hace PSMExport

- Consulta `/PasswordVault/api/LiveSessions` y `/PasswordVault/api/Safes/{safe}/Activities` del PVWA.
- Normaliza timestamps ISO-8601, protocolos y nombres de usuario.
- Mapea cada registro a un documento ECS 8.x con bloque personalizado `cyberark.*`.
- Envía los documentos a Elasticsearch, a un agente Wazuh (UDP/TCP o stdout) o a fichero NDJSON.
- Incluye un mock server FastAPI para desarrollo y pruebas sin tocar un PVWA real.

## Arquitectura

```mermaid
flowchart LR
    PVWA[CyberArk PVWA] --> Client[api_client.py]
    Mock[mock_server.py] --> Client
    Client --> Parser[parser.py / vault_parser.py]
    Parser --> Mapper[ecs_mapper.py]
    Mapper --> Sinks{output/}
    Sinks --> ES[elastic_sink.py]
    Sinks --> WZ[wazuh_sink.py]
    Sinks --> FS[file_sink.py]
    Main[main.py CLI] --> Client
    Main --> Sinks
    Config[config.py] --> Main
```

Cinco capas desacopladas: entrada (`api_client.py`), parseo (`parser.py`, `vault_parser.py`), mapeo (`ecs_mapper.py`), salida (`output/`) y orquestación (`main.py`). La configuración se carga en `config.py` desde variables de entorno con fallback a flags CLI.

## Instalación

Requiere Python 3.11.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Configuración

Copia `.env.example` a `.env` y rellena los valores. Nunca subas `.env` al repositorio.

```dotenv
PVWA_URL=https://pvwa.example.com
PVWA_USER=psmexport-svc
PVWA_PASS=cambia-esto
ELASTIC_URL=https://elastic.example.com:9200
ELASTIC_API_KEY=id:api_key
```

Todas las credenciales se leen de variables de entorno; no hay secretos en el código.

## Uso

Levanta el mock server para probar sin PVWA real:

```bash
python -m src.main serve --port 8000
```

Exporta sesiones PSM del mock a NDJSON por stdout:

```bash
python -m src.main export --source mock --output file --out-file sessions.ndjson --limit 50 --verbose
```

Exporta eventos del Vault a Elasticsearch (índice diario `psmexport-YYYY.MM.DD`):

```bash
python -m src.main export --source vault --output elastic --verbose
```

Envía sesiones PSM a un agente Wazuh por UDP:

```bash
python -m src.main export --source mock --output wazuh --verbose
```

Flags disponibles en `export`: `--source` (`mock` | `pvwa` | `vault`), `--output` (`file` | `elastic` | `wazuh`), `--out-file`, `--limit` y `--verbose`.

## Campos ECS producidos

| Campo ECS | Origen |
| --- | --- |
| `event.category` | `authentication` / `session` según el tipo de registro |
| `event.action` | Acción normalizada (`psm.session.start`, `vault.account.retrieve`, ...) |
| `user.name` | Usuario que inicia la sesión o recupera la credencial |
| `host.ip` | IP del cliente PSM o del origen del evento |
| `network.protocol` | Protocolo normalizado (`ssh`, `rdp`, `https`, ...) |
| `process.name` | Proceso objetivo de la sesión privilegiada |
| `cyberark.session_id` | Identificador de la sesión PSM |
| `cyberark.safe` | Safe donde reside la cuenta objetivo |
| `cyberark.target_account` | Cuenta privilegiada utilizada |

El bloque `cyberark.*` agrupa el resto de metadatos específicos del producto para no contaminar el esquema canónico.

## Uso responsable

PSMExport está pensado para entornos autorizados: auditorías internas, laboratorios de detección y despliegues corporativos con permiso explícito del propietario del PVWA. No lo uses contra sistemas de terceros sin autorización por escrito. El autor no se responsabiliza del uso indebido de la herramienta.

## Licencia

MIT. Consulta `LICENSE` para el texto completo.

Autor: Javier Garrido Ortiz.
