![banner](docs/banner.png)

## Architecture

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

> 🇪🇸 Read this in [Spanish](README.md).

# PSMExport

PSMExport exports CyberArk Privileged Session Manager (PSM) sessions and Vault events to the Elastic Common Schema (ECS) 8.x, so they can be correlated in Wazuh or Elasticsearch. It is designed for security teams that need a lightweight, auditable bridge between CyberArk and their SIEM.

## Features

- HTTP client for CyberArk PVWA with automatic retries and token management.
- Dedicated parsers for PSM sessions and Vault activities, normalizing timestamps, protocols and usernames.
- Full ECS 8.x mapping with Pydantic v2 models and a `cyberark.*` custom namespace.
- Three interchangeable output sinks: Elasticsearch, Wazuh (UDP/TCP/stdout NDJSON) and local NDJSON files.
- Built-in FastAPI mock server that serves static JSON fixtures for local development and tests.
- Typer-based CLI with a single `export` subcommand and a `serve` subcommand for the mock.

## Architecture

PSMExport is split into five decoupled layers:

1. **Input** — `api_client.py` talks to CyberArk PVWA or to the local mock server.
2. **Parsing** — `parser.py` (PSM sessions) and `vault_parser.py` (Vault events).
3. **Mapping** — `ecs_mapper.py` produces ECS 8.x documents.
4. **Output** — `output/elastic_sink.py`, `output/wazuh_sink.py`, `output/file_sink.py`.
5. **Orchestration** — `main.py` wires everything through Typer.

Configuration is loaded in `config.py` from environment variables (via `python-dotenv`), with CLI flags taking precedence.

## Requirements

- Python 3.11 or newer
- Access to a CyberArk PVWA instance (or the bundled mock server)
- Optional: Elasticsearch 8.x cluster, Wazuh manager, or a writable filesystem path

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Configuration

Copy the example file and adjust the values:

```bash
cp .env.example .env
```

Relevant environment variables:

- `CYBERARK_BASE_URL` — PVWA base URL, e.g. `https://pvwa.example.com`.
- `CYBERARK_USERNAME` — CyberArk username used for authentication.
- `CYBERARK_PASSWORD` — CyberArk password (never commit this).
- `CYBERARK_SAFE` — Safe name used to fetch Vault activities.
- `ELASTIC_URL` — Elasticsearch endpoint.
- `ELASTIC_API_KEY` — Elasticsearch API key.
- `ELASTIC_INDEX_PREFIX` — Index prefix, defaults to `psmexport`.
- `WAZUH_HOST` / `WAZUH_PORT` / `WAZUH_PROTOCOL` — Wazuh sink target.

No credentials are hardcoded anywhere in the codebase.

## Usage

### Start the mock server

```bash
python -m src.main serve --host 127.0.0.1 --port 8080
```

The mock exposes `/PasswordVault/api/LiveSessions` and `/PasswordVault/api/Safes/{safe}/Activities`, serving the JSON fixtures in `data/`.

### Export PSM sessions

```bash
python -m src.main export \
  --source psm \
  --output file \
  --out-file sessions.ndjson \
  --limit 100 \
  --verbose
```

### Export Vault events

```bash
python -m src.main export \
  --source vault \
  --output elastic \
  --limit 500
```

### Send to Wazuh

```bash
python -m src.main export \
  --source psm \
  --output wazuh \
  --verbose
```

## Output sinks

- **file** — writes NDJSON to `--out-file` (or stdout if omitted).
- **elastic** — indexes into `psmexport-YYYY.MM.DD` using `elasticsearch-py` 8.x.
- **wazuh** — sends NDJSON lines over UDP/TCP to the Wazuh agent, or to stdout.

## ECS mapping

Every document includes canonical fields such as `event.category`, `event.action`, `user.name`, `host.ip`, `network.protocol` and `process.name`. CyberArk-specific details are preserved under the `cyberark.*` namespace, so you can keep the raw context without breaking ECS compatibility.

## Testing

```bash
pytest -v
```

The suite uses `respx` to mock HTTP calls and exercises the parsers, the ECS mapper, the mock server and the file sink.

## Project layout

```
src/
  main.py
  config.py
  api_client.py
  parser.py
  vault_parser.py
  ecs_mapper.py
  mock_server.py
  output/
    file_sink.py
    elastic_sink.py
    wazuh_sink.py
data/
  mock_sessions.json
  mock_vault_events.json
tests/
```

## Security notes

- Never commit `.env` or any credential file.
- Rotate CyberArk credentials regularly and prefer short-lived tokens when possible.
- Run exports with the least privilege required to read the target Safe and sessions.

## License

See [LICENSE](LICENSE).

## Author

Javier Garrido Ortiz
